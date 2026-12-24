//! ⛔ **NET-CLOSE-1, BOTH ARMS — NETWORK's `close` closes the session by core
//! §4.0 *Close*, whichever end dialed it** (`EXTENSION-NETWORK` revision 4
//! N-16; core §4.0 *Close* (1)–(4)).
//!
//! > *"NETWORK `close` on a session with one request admitted and unanswered →
//! > that request is answered, then `CLOSE` is sent, and no
//! > `system/protocol/connect` `close` EXECUTE is sent."* … *"this peer dials
//! > B, B sends a request back over that session and it is admitted, then this
//! > peer runs NETWORK `close` → B's request is answered, a request B sends
//! > after the drain began is answered `503 session_closing`, then `CLOSE` is
//! > sent."*
//!
//! Each row holds one request admitted at the closing end (`app/hold:hold`,
//! released by the row), runs NETWORK `close` through the real handler, and
//! then reads three things in order: a later request is `503
//! session_closing` (step 1), the held one is answered `200` (a response
//! cannot be written after `CLOSE`, so this is also *answered first*), and the
//! session then ends at a `CLOSE`, not a truncation.
//!
//! **What this file measured when it was written:** `handle_close` sent the
//! retired `connect:close` EXECUTE (answered `501` by every conformant
//! responder) and then evicted the binding — a truncation — with the held
//! request still running; the end that dialed could not send `CLOSE` at all
//! (its writer was boxed as a bare `AsyncWrite`, R-CLOSE-1), and its reader
//! neither counted what it admitted nor refused while closing.
#![cfg(all(not(target_arch = "wasm32"), feature = "network"))]

use std::sync::{Arc, Mutex};

use entity_capability::{GrantEntry, IdScope, PathScope};
use entity_crypto::{IdentityKeypair, Keypair};
use entity_entity::Entity;
use entity_handler::{ExecuteOptions, Handler, HandlerContext, HandlerError, HandlerResult};
use entity_peer::remote::{RemoteEndpoint as _, SessionCloseReport};
use entity_peer::transport::MemoryTransportRegistry;
use entity_peer::transport::{Connector as _, MemoryConnector, MemoryListener};
use entity_peer::{remote, server, Peer, PeerBuilder, PeerError};
use tokio::sync::{mpsc, Semaphore};

const HOLD: &str = "app/hold";
const DEADLINE: std::time::Duration = std::time::Duration::from_secs(10);

/// At the closing end: `hold` reports that it was entered and answers only
/// once the row releases it; `quick` answers at once.
struct Hold {
    entered: mpsc::UnboundedSender<()>,
    release: Arc<Semaphore>,
}

#[async_trait::async_trait]
impl Handler for Hold {
    async fn handle(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        if ctx.operation == "hold" {
            let _ = self.entered.send(());
            self.release
                .acquire()
                .await
                .expect("the release semaphore is never closed")
                .forget();
        }
        Ok(HandlerResult::ok(ctx.params.clone()))
    }
    fn pattern(&self) -> &str {
        HOLD
    }
    fn name(&self) -> &str {
        "hold"
    }
    fn operations(&self) -> &[&str] {
        &["hold", "quick"]
    }
}

struct Held {
    entered: mpsc::UnboundedReceiver<()>,
    release: Arc<Semaphore>,
}

fn hold() -> (Hold, Held) {
    let (tx, rx) = mpsc::unbounded_channel();
    let release = Arc::new(Semaphore::new(0));
    (
        Hold {
            entered: tx,
            release: release.clone(),
        },
        Held {
            entered: rx,
            release,
        },
    )
}

/// The `--debug-grants` posture, so every request here is authorized and the
/// only thing that refuses one is the close.
fn wildcard() -> Vec<(String, Vec<GrantEntry>)> {
    vec![(
        "default".to_string(),
        vec![GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["*".into()]),
            resources: PathScope::new(vec!["/*/*".into()]),
            operations: IdScope::new(vec!["*".into()]),
            peers: Some(IdScope::all()),
            constraints: None,
            allowances: None,
        }],
    )]
}

fn keypair(seed: u8) -> IdentityKeypair {
    IdentityKeypair::Ed25519(Keypair::from_seed([seed; 32]))
}

fn params() -> Entity {
    Entity::new("primitive/any", entity_ecf::to_ecf(&entity_ecf::text("x"))).unwrap()
}

/// NETWORK's `close`, through the handler, as this peer's own act.
async fn network_close(peer: &Peer, target: &str) {
    let request = Entity::new(
        entity_network::TYPE_CLOSE_REQUEST,
        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("peer_id"), entity_ecf::text(target)),
            (entity_ecf::text("reason"), entity_ecf::text("local")),
        ])),
    )
    .unwrap();
    let r = peer
        .execute_with_options(
            "system/network",
            "close",
            request,
            ExecuteOptions::default(),
        )
        .await
        .expect("close answers");
    assert_eq!(r.status, 200, "NETWORK close itself succeeds");
}

fn code(result: &Entity) -> String {
    entity_handler::decode_error_entity(result)
        .and_then(|(c, _)| c)
        .unwrap_or_default()
}

async fn until(what: &str, mut ready: impl FnMut() -> bool) {
    tokio::time::timeout(DEADLINE, async {
        while !ready() {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for: {what}"));
}

const CLOSED: SessionCloseReport = SessionCloseReport {
    closing: true,
    close_sent: true,
    cut_off: false,
};

/// ⛔ **ARM 1 — the closing end was DIALED to.** B is a bare dialer holding
/// the session; A runs NETWORK `close` toward it with B's `hold` admitted.
///
/// ⭐ **The receiver's own reading proves the `CLOSE`:** over `ecs` a received
/// `CLOSE` tells B its outstanding requests were *not admitted*, and a
/// truncation would say *outcome unknown* (`PeerError::ConnectionBroken`).
#[tokio::test]
async fn net_close_1_the_end_that_was_dialed_answers_what_it_admitted_then_closes() {
    let registry = MemoryTransportRegistry::new();
    let (hold, mut held) = hold();
    let a = PeerBuilder::new()
        .identity_keypair(keypair(0x61))
        .with_seed_policy(wildcard())
        .handler(Arc::new(hold))
        .build()
        .unwrap();
    let a_pid = a.peer_id().to_string();
    let shared = a.shared();
    a.start_engines(&shared);
    let listener = MemoryListener::bind(a_pid.clone(), registry.clone()).unwrap();
    tokio::spawn(async move {
        let _ = server::run(listener, shared).await;
    });
    tokio::task::yield_now().await;

    let b = Arc::new(keypair(0x62));
    let b_pid = b.peer_id().to_string();
    let conn = MemoryConnector::new(registry.clone())
        .connect(&format!("memory://{a_pid}"))
        .await
        .unwrap();
    let session = Arc::new(
        remote::perform_connect(conn, b.as_ref(), entity_hash::HASH_ALGORITHM_SHA256)
            .await
            .expect("B establishes a session with A"),
    );
    let send = |op: &'static str| {
        let session = session.clone();
        let b = b.clone();
        let a_pid = a_pid.clone();
        async move {
            let rid = session.next_request_id();
            let env = remote::build_authenticated_execute(
                b.as_ref(),
                &session.capability,
                &session.auth_included,
                &std::collections::HashMap::new(),
                &rid,
                &format!("/{a_pid}/{HOLD}"),
                &a_pid,
                op,
                &params(),
                None,
                None,
                None,
                entity_hash::HASH_ALGORITHM_SHA256,
            )
            .expect("build execute");
            session
                .dispatch_raw(rid, entity_wire::encode_envelope(&env))
                .await
        }
    };

    let control = send("quick").await.expect("control answers");
    assert_eq!(
        control.status, 200,
        "control: `quick` is served on an open session"
    );

    let a_side = a
        .shared()
        .remote
        .get_inbound(&b_pid)
        .expect("A registered the session B opened");
    let held_call = tokio::spawn(send("hold"));
    tokio::time::timeout(DEADLINE, held.entered.recv())
        .await
        .expect("B's `hold` reached A's handler");

    network_close(&a, &b_pid).await;

    let later = send("quick").await.expect("a later request is answered");
    assert_eq!(
        (later.status, code(&later.result).as_str()),
        (503, "session_closing"),
        "⛔ §4.0 step 1: once A began closing this session, a later EXECUTE is NOT \
         admitted — assert the PAIR"
    );
    assert!(
        !a_side.session_close_report().unwrap().close_sent,
        "⛔ step 2: A sent CLOSE with B's `hold` admitted and unanswered"
    );

    held.release.add_permits(1);
    let answered = held_call
        .await
        .unwrap()
        .expect("⛔ the admitted `hold` is ANSWERED before CLOSE — a CLOSE first ends B's wait");
    assert_eq!(answered.status, 200, "the admitted request's own answer");

    until("A's CLOSE reaches B", || session.reader_ended()).await;
    match send("quick").await {
        Err(PeerError::NotAdmitted(_)) => {}
        other => panic!(
            "⛔ §4.0 (3): B's session ended at A's CLOSE over `ecs`, so B reads *not admitted* \
             — a truncation reads `ConnectionBroken`, outcome unknown. Got {:?}",
            other.map(|r| r.status)
        ),
    }
    assert_eq!(a_side.session_close_report(), Some(CLOSED));
}

/// ⛔ **ARM 2 — the closing end DIALED** (NET-CLOSE-1's second arm, 2026-12-11).
/// A dials B and listens nowhere, so B's requests to A ride back over A's own
/// dial and are admitted by A's dialer-side reader. A runs NETWORK `close`.
///
/// ⭐ **Also the retired EXECUTE's row:** A dialed B, so the old
/// `handle_close` found B connected and sent `connect:close` to it. B's wire
/// hook records every frame its accept loop reads from A.
#[tokio::test]
async fn net_close_1_the_end_that_dialed_answers_what_came_back_over_it_then_closes() {
    let registry = MemoryTransportRegistry::new();
    let (hold, mut held) = hold();
    let a = PeerBuilder::new()
        .identity_keypair(keypair(0x63))
        .connector(Arc::new(MemoryConnector::new(registry.clone())))
        .with_seed_policy(wildcard())
        .handler(Arc::new(hold))
        .build()
        .unwrap();
    let a_pid = a.peer_id().to_string();
    a.start_engines(&a.shared());

    let seen: Arc<Mutex<Vec<(String, String)>>> = Arc::default();
    let b = {
        let seen = seen.clone();
        PeerBuilder::new()
            .identity_keypair(keypair(0x64))
            .connector(Arc::new(MemoryConnector::new(registry.clone())))
            .with_seed_policy(wildcard())
            .with_wire_hook("recv", move |e| {
                if e.direction != entity_peer::WireDirection::Recv {
                    return;
                }
                let Ok(env) = entity_wire::decode_envelope(&e.frame_bytes) else {
                    return;
                };
                let row = entity_protocol::decode_execute_fields(&env.root.data)
                    .map(|f| (f.uri, f.operation))
                    .unwrap_or_else(|_| (String::new(), env.root.entity_type.clone()));
                seen.lock().unwrap().push(row);
            })
            .build()
            .unwrap()
    };
    let b = Arc::new(b);
    let b_pid = b.peer_id().to_string();
    let shared = b.shared();
    b.start_engines(&shared);
    let listener = MemoryListener::bind(b_pid.clone(), registry.clone()).unwrap();
    tokio::spawn(async move {
        let _ = server::run(listener, shared).await;
    });
    tokio::task::yield_now().await;

    let a_side = remote::connect_and_pool(&a.shared(), &format!("memory://{b_pid}"))
        .await
        .expect("A dials B");
    let send = |op: &'static str| {
        let b = b.clone();
        let uri = format!("entity://{a_pid}/{HOLD}");
        async move {
            b.execute_with_options(&uri, op, params(), ExecuteOptions::default())
                .await
                .expect("B's dispatch to A answers")
        }
    };

    let control = send("quick").await;
    assert_eq!(
        control.status, 200,
        "control: B reaches A over A's own dial (A listens nowhere)"
    );

    let held_call = tokio::spawn(send("hold"));
    tokio::time::timeout(DEADLINE, held.entered.recv())
        .await
        .expect("B's `hold` reached A's handler over A's dial");

    network_close(&a, &b_pid).await;

    let later = send("quick").await;
    assert_eq!(
        (later.status, code(&later.result).as_str()),
        (503, "session_closing"),
        "⛔ §4.0 step 1 on the end that dialed: A's dialer-side reader admits nothing \
         once A began closing — assert the PAIR"
    );
    assert!(
        !a_side.session_close_report().unwrap().close_sent,
        "⛔ step 2: A sent CLOSE with B's `hold` admitted and unanswered on A's own dial"
    );

    held.release.add_permits(1);
    let answered = held_call.await.unwrap();
    assert_eq!(
        answered.status, 200,
        "⛔ the request A admitted over its own dial is ANSWERED before A's CLOSE"
    );

    until("A sends CLOSE", || {
        a_side
            .session_close_report()
            .is_some_and(|r| r.close_sent || r.cut_off)
    })
    .await;
    assert_eq!(
        a_side.session_close_report(),
        Some(CLOSED),
        "⛔ the end that dialed closes by §4.0: CLOSE sent, not cut off"
    );

    let seen = seen.lock().unwrap();
    assert!(
        !seen.is_empty(),
        "control: B's hook read A's frames, so an empty match below is evidence"
    );
    assert!(
        !seen
            .iter()
            .any(|(uri, op)| op == "close" && uri.contains("system/protocol/connect")),
        "⛔ N-16: no `connect` `close` EXECUTE is sent — it is retired. B read: {seen:?}"
    );
}
