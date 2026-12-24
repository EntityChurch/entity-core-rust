//! ⛔ **An open-only dispatch begins no session, and neither does anything it
//! causes on this peer** (`SDK-OPERATIONS` §4.1.4 and §12.6, arch
//! `PROPOSAL-SDK-AN-OPEN-ONLY-EXECUTE-BEGINS-NO-SESSION-FOR-ANYTHING-IT-CAUSES-AND-NEVER-REACHES-THE-WIRE`
//! DRAFT 1, S1/S2, its rows `SDK-OPEN-ONLY-1`…`-7`). Until 0.8.4.15 this was
//! core `-I` with the NETWORK companion's rung rule; arch `-10-b` moved it to
//! the SDK tier, unchanged in behaviour. Row names below keep their `-I`-era
//! prefixes; the map to the draft's rows is in each line.
//!
//! Two in-process peers over the memory transport. A holds a durable profile
//! for B, so an unmarked dispatch from A to B dials; **a dial is a `connect`
//! through the shared registry** (`MemoryTransportRegistry::dial_count`), and
//! every row's control shows that count moving, so a zero under the mark is
//! evidence and not a dial that could not have happened anyway (§6's
//! satisfaction mode).
//!
//! - **I-1 = SDK-OPEN-ONLY-1** — a marked ROOT whose handler sub-dispatches to
//!   B with no options of its own: the sub-dispatch inherits the mark → `503
//!   no_open_connection`, no dial, no peer status written (row 6's status
//!   half). The falsifier for a peer that honours the mark only where it was set.
//! - **S1, "a handler may add it"** — an unmarked root whose handler marks its
//!   own sub-request.
//! - **SDK-OPEN-ONLY-2** — a session A dialed carries a marked dispatch, with
//!   no new dial; and one B opened to A carries it (§6.5.1b's MAY is a MUST
//!   under the mark).
//! - **SDK-OPEN-ONLY-3's root** — the mark is not on the wire: B's handler,
//!   serving A's marked dispatch, runs unmarked.
//! - **SDK-OPEN-ONLY-4** — the delivery of a marked call's own `deliver_to`
//!   result inherits it: nothing is dialed to deliver.
//! - **NETWORK's `maintain-peer`** under the mark dials nothing.
//!
//! The relay hop's row is in `relay_forwarder.rs` (it drives the forwarder
//! directly).

#![cfg(all(not(target_arch = "wasm32"), feature = "network"))]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use entity_capability::{GrantEntry, IdScope, PathScope};
use entity_crypto::{IdentityKeypair, Keypair};
use entity_entity::Entity;
use entity_handler::{ExecuteOptions, Handler, HandlerContext, HandlerError, HandlerResult};
use entity_peer::transport::{MemoryConnector, MemoryListener, MemoryTransportRegistry};
use entity_peer::{remote, server, transport_profile, Peer, PeerBuilder};

const LEG: &str = "app/leg";
const ECHO: &str = "app/echo";

/// At B: answers its params, and records whether its own context was marked.
struct Echo {
    saw_mark: Arc<AtomicBool>,
}

#[async_trait::async_trait]
impl Handler for Echo {
    async fn handle(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        if ctx.open_connection_only {
            self.saw_mark.store(true, Ordering::SeqCst);
        }
        Ok(HandlerResult::ok(ctx.params.clone()))
    }
    fn pattern(&self) -> &str {
        ECHO
    }
    fn name(&self) -> &str {
        "echo"
    }
    fn operations(&self) -> &[&str] {
        &["echo"]
    }
}

/// At A: sub-dispatches `echo` to the peer its request names, marking its own
/// sub-request only when the request says `mark`, and answers with that
/// sub-dispatch's `(status, code)`.
struct Leg;

#[async_trait::async_trait]
impl Handler for Leg {
    async fn handle(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        let req: ciborium::Value = ciborium::from_reader(ctx.params.data.as_slice()).unwrap();
        let field = |name: &str| {
            req.as_map()
                .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some(name)))
                .map(|(_, v)| v.clone())
        };
        let target = field("target").unwrap().as_text().unwrap().to_string();
        let mark = field("mark").and_then(|v| v.as_bool()).unwrap_or(false);
        let execute_fn = ctx.execute_fn.as_ref().expect("a dispatcher");
        let params =
            Entity::new("primitive/any", entity_ecf::to_ecf(&entity_ecf::text("hi"))).unwrap();
        let (status, code) = match execute_fn(
            format!("entity://{target}/{ECHO}"),
            "echo".to_string(),
            params,
            ExecuteOptions {
                open_connection_only: mark,
                ..Default::default()
            },
        )
        .await
        {
            Ok(r) => (
                u64::from(r.status),
                entity_handler::decode_error_entity(&r.result)
                    .and_then(|(c, _)| c)
                    .unwrap_or_default(),
            ),
            Err(e) => (0, e.to_string()),
        };
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("code"), entity_ecf::text(&code)),
            (
                entity_ecf::text("status"),
                entity_ecf::Value::Integer(status.into()),
            ),
        ]));
        Ok(HandlerResult::ok(
            Entity::new("app/leg/answer", data).unwrap(),
        ))
    }
    fn pattern(&self) -> &str {
        LEG
    }
    fn name(&self) -> &str {
        "leg"
    }
    fn operations(&self) -> &[&str] {
        &["call"]
    }
    /// Reaches any peer's `app/echo`, so the §1.4 outbound gate admits the
    /// sub-dispatch and the only thing left to decide is how B is reached.
    fn internal_scope(&self) -> Option<Vec<GrantEntry>> {
        Some(vec![GrantEntry {
            readable: true,
            handlers: PathScope::new(vec![ECHO.into()]),
            resources: PathScope::new(vec!["/*/*".into()]),
            operations: IdScope::new(vec!["echo".into()]),
            peers: Some(IdScope::all()),
            constraints: None,
            allowances: None,
        }])
    }
}

/// The `--debug-grants` posture: whoever connects is granted everything, so
/// B answers A's `echo` and A answers B on 4(b).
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

struct Pair {
    registry: Arc<MemoryTransportRegistry>,
    a: Peer,
    a_pid: String,
    b: Peer,
    b_pid: String,
    b_saw_mark: Arc<AtomicBool>,
}

/// A and B, each listening at `memory://{pid}`, and A holding B's profile.
async fn pair(seed: u8) -> Pair {
    let registry = MemoryTransportRegistry::new();
    let serve = |peer: &Peer| {
        let shared = peer.shared();
        peer.start_engines(&shared);
        let listener = MemoryListener::bind(peer.peer_id().to_string(), registry.clone()).unwrap();
        tokio::spawn(async move {
            let _ = server::run(listener, shared).await;
        });
    };

    let a = PeerBuilder::new()
        .identity_keypair(IdentityKeypair::Ed25519(Keypair::from_seed([seed; 32])))
        .connector(Arc::new(MemoryConnector::new(registry.clone())))
        .with_seed_policy(wildcard())
        .handler(Arc::new(Leg))
        .build()
        .expect("A builds");
    let b_saw_mark = Arc::new(AtomicBool::new(false));
    let b = PeerBuilder::new()
        .identity_keypair(IdentityKeypair::Ed25519(Keypair::from_seed(
            [seed.wrapping_add(1); 32],
        )))
        .connector(Arc::new(MemoryConnector::new(registry.clone())))
        .with_seed_policy(wildcard())
        .handler(Arc::new(Echo {
            saw_mark: b_saw_mark.clone(),
        }))
        .build()
        .expect("B builds");
    serve(&a);
    serve(&b);
    tokio::task::yield_now().await;

    let a_pid = a.peer_id().to_string();
    let b_pid = b.peer_id().to_string();
    let shared = a.shared();
    let hex = remote::load_peer_id_hex(
        &b_pid,
        shared.content_store.as_ref(),
        shared.location_index.as_ref(),
        &a_pid,
    )
    .await
    .unwrap()
    .expect("an identity-form peer id derives its hex");
    let profile = transport_profile::TcpProfileData::for_local_listener_no_clock(
        &b_pid,
        format!("memory://{b_pid}"),
    )
    .to_entity();
    a.tree()
        .put_async(
            &format!("/{a_pid}/system/peer/transport/{hex}/primary"),
            profile,
        )
        .await
        .expect("B's profile written at A");

    Pair {
        registry,
        a,
        a_pid,
        b,
        b_pid,
        b_saw_mark,
    }
}

impl Pair {
    /// A dispatches `app/leg:call` at itself, the root marked when `root_mark`,
    /// and the leg's own sub-request to B marked when `leg_mark`. Returns the
    /// sub-dispatch's `(status, code)`.
    async fn leg(&self, root_mark: bool, leg_mark: bool) -> (u64, String) {
        let params = Entity::new(
            "app/leg/request",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                (entity_ecf::text("mark"), entity_ecf::Value::Bool(leg_mark)),
                (entity_ecf::text("target"), entity_ecf::text(&self.b_pid)),
            ])),
        )
        .unwrap();
        let r = self
            .a
            .execute_with_options(
                LEG,
                "call",
                params,
                ExecuteOptions {
                    open_connection_only: root_mark,
                    ..Default::default()
                },
            )
            .await
            .expect("the leg answers");
        assert_eq!(r.status, 200, "the leg itself is local and answers");
        let v: ciborium::Value = ciborium::from_reader(r.result.data.as_slice()).unwrap();
        let field = |name: &str| {
            v.as_map()
                .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some(name)))
                .map(|(_, v)| v.clone())
                .unwrap()
        };
        (
            u64::try_from(field("status").as_integer().unwrap()).unwrap(),
            field("code").as_text().unwrap().to_string(),
        )
    }

    fn dials(&self) -> u64 {
        self.registry.dial_count()
    }

    /// Every `system/peer/status` entry A holds.
    async fn a_statuses(&self) -> Vec<String> {
        let shared = self.a.shared();
        entity_store::scan_all(
            shared.location_index.as_ref(),
            &format!("/{}/system/peer/status/", self.a_pid),
        )
        .await
        .unwrap()
        .into_iter()
        .map(|e| e.path)
        .collect()
    }
}

const REFUSED: (u64, &str) = (503, "no_open_connection");

#[tokio::test]
async fn i1_the_sub_request_of_a_marked_root_inherits_the_mark_and_dials_nothing() {
    let p = pair(0x31).await;
    let before = p.dials();

    let (status, code) = p.leg(true, false).await;
    assert_eq!(
        (status, code.as_str()),
        REFUSED,
        "⛔ the root was marked and the leg passed no options: its sub-request \
         inherits the mark (SDK-OPERATIONS §4.1.4), so with no session open it is refused — \
         assert the PAIR"
    );
    assert_eq!(p.dials(), before, "⛔ the marked sub-dispatch dialed B");
    assert!(
        p.a_statuses().await.is_empty(),
        "⛔ N3: the refusal observed nothing about B and writes no peer status"
    );
    assert!(
        p.a.shared().remote.open_session(&p.b_pid).is_none(),
        "nothing was established"
    );

    // CONTROL: the same root unmarked dials B, so the zero above is evidence.
    let (status, _) = p.leg(false, false).await;
    assert_eq!(status, 200, "control: unmarked, B is dialed and answers");
    assert_eq!(
        p.dials(),
        before + 1,
        "control: the unmarked dispatch dialed once"
    );
}

#[tokio::test]
async fn i1_a_handler_adds_the_mark_to_its_own_sub_request() {
    let p = pair(0x33).await;
    let before = p.dials();

    let (status, code) = p.leg(false, true).await;
    assert_eq!(
        (status, code.as_str()),
        REFUSED,
        "the leg marked its sub-request"
    );
    assert_eq!(
        p.dials(),
        before,
        "⛔ a sub-request the handler marked dialed B"
    );

    let (status, _) = p.leg(false, false).await;
    assert_eq!(status, 200, "control: the same sub-request unmarked dials");
    assert_eq!(p.dials(), before + 1);
}

#[tokio::test]
async fn i2_a_session_this_peer_dialed_carries_a_marked_dispatch() {
    let p = pair(0x35).await;
    let (status, _) = p.leg(false, false).await;
    assert_eq!(
        status, 200,
        "setup: the unmarked dispatch opens a session to B"
    );
    let after_dial = p.dials();

    let (status, code) = p.leg(true, false).await;
    assert_eq!(
        (status, code.as_str()),
        (200, ""),
        "⛔ SDK-OPEN-ONLY-2: the session A dialed is open, so it carries the \
         marked dispatch"
    );
    assert_eq!(p.dials(), after_dial, "no new dial over an open session");
}

#[tokio::test]
async fn net_4b_a_session_the_target_opened_carries_a_marked_dispatch() {
    let p = pair(0x37).await;
    // B dials A: the only session between them is the one A accepted.
    remote::connect_and_pool(&p.b.shared(), &format!("memory://{}", p.a_pid))
        .await
        .expect("B dials A");
    let after_b_dialed = p.dials();
    assert!(
        p.a.shared().remote.get(&p.b_pid).is_none(),
        "setup: A holds no session it dialed to B, only the one B opened"
    );

    let (status, code) = p.leg(true, false).await;
    assert_eq!(
        (status, code.as_str()),
        (200, ""),
        "⛔ SDK-OPEN-ONLY-2: a full-duplex session the target opened MUST carry a \
         marked dispatch (§4.1.4) — refusing here answers the same dispatch two ways \
         across two peers"
    );
    assert_eq!(p.dials(), after_b_dialed, "⛔ A dialed B under the mark");
}

#[tokio::test]
async fn i3_the_mark_is_not_on_the_wire() {
    let p = pair(0x39).await;
    let (status, _) = p.leg(false, false).await;
    assert_eq!(status, 200, "setup: a session A–B");
    assert!(
        !p.b_saw_mark.load(Ordering::SeqCst),
        "control: unmarked is unmarked"
    );

    let (status, _) = p.leg(true, false).await;
    assert_eq!(
        status, 200,
        "the marked dispatch is carried by the open session"
    );
    assert!(
        !p.b_saw_mark.load(Ordering::SeqCst),
        "⛔ §4.1.4: the option is never on the wire — B serves A's marked \
         dispatch in a context of its own, and the sessions B opens are B's"
    );
}

#[tokio::test]
async fn net_a_marked_maintain_peer_dials_nothing() {
    let p = pair(0x3B).await;
    let request = |mark: bool| {
        let params = Entity::new(
            entity_network::TYPE_MAINTAIN_REQUEST,
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
                entity_ecf::text("peer_id"),
                entity_ecf::text(&p.b_pid),
            )])),
        )
        .unwrap();
        p.a.execute_with_options(
            "system/network",
            "maintain-peer",
            params,
            ExecuteOptions {
                open_connection_only: mark,
                ..Default::default()
            },
        )
    };
    let before = p.dials();

    let r = request(true).await.expect("maintain-peer answers");
    let code = entity_handler::decode_error_entity(&r.result)
        .and_then(|(c, _)| c)
        .unwrap_or_default();
    assert_eq!(
        (u64::from(r.status), code.as_str()),
        REFUSED,
        "⛔ a marked maintain-peer with no open session is refused"
    );
    assert_eq!(p.dials(), before, "⛔ a marked maintain-peer dialed B");
    assert!(
        p.a_statuses().await.is_empty(),
        "⛔ N3: no peer status written"
    );

    let r = request(false).await.expect("maintain-peer answers");
    assert_eq!(r.status, 200, "control: unmarked, maintain-peer connects");
    assert_eq!(p.dials(), before + 1, "control: and that took a dial");
}

/// ⛔ **SDK-OPEN-ONLY-4: the delivery of the call's own result inherits the
/// option.** A marked root with `deliver_to` naming B's inbox-like handler: the
/// call is answered `202` locally, and its result is never delivered by a dial,
/// with no session open. Control: unmarked, the delivery dials B.
#[tokio::test]
async fn sdk_open_only_4_the_results_delivery_inherits_the_mark() {
    let p = pair(0x3d).await;
    let call = |mark: bool| {
        let params = Entity::new(
            "app/leg/request",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                (entity_ecf::text("mark"), entity_ecf::Value::Bool(false)),
                // The leg's own sub-request stays on A (no echo there: a 404
                // it reports), so only the delivery could reach B.
                (entity_ecf::text("target"), entity_ecf::text(&p.a_pid)),
            ])),
        )
        .unwrap();
        p.a.execute_with_options(
            LEG,
            "call",
            params,
            ExecuteOptions {
                open_connection_only: mark,
                deliver_to: Some(entity_handler::DeliverySpec {
                    uri: format!("entity://{}/{ECHO}", p.b_pid),
                    operation: "echo".to_string(),
                }),
                ..Default::default()
            },
        )
    };
    let before = p.dials();
    let r = call(true).await.expect("the marked call answers");
    assert_eq!(
        r.status, 202,
        "a deliver_to call is accepted, its result delivered later"
    );
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    assert_eq!(
        p.dials(),
        before,
        "⛔ the marked call's result was delivered by dialing B"
    );
    assert!(
        p.a.shared().remote.open_session(&p.b_pid).is_none(),
        "nothing was established"
    );

    // CONTROL: unmarked, the delivery dials B, so the zero above is evidence.
    let r = call(false).await.expect("the unmarked call answers");
    assert_eq!(r.status, 202);
    let mut waited = 0;
    while p.dials() == before && waited < 40 {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        waited += 1;
    }
    assert_eq!(
        p.dials(),
        before + 1,
        "control: the unmarked delivery dialed B"
    );
}
