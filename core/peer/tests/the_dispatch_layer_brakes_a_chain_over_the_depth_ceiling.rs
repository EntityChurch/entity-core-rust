//! ⛔ **CONTINUATION §3.9's depth brake is the DISPATCH LAYER's** (go `-10-e` §4,
//! arch `-10-c` ④, `-D` Am. 5 §10.2). A request whose inherited
//! `bounds.chain_depth` already exceeds the cohort ceiling
//! (`entity_handler::MAX_ADVANCEMENT_CHAIN_DEPTH`) is answered `429
//! bounds_exceeded` after authorization and before the handler runs. Until this
//! row, our only brake was the continuation's advance, so a sender that did not
//! brake was served, and go's RESUME-AUTHOR-1 read SKIP here.
//!
//! Roads (every road that hands a handler its bounds):
//! - **the wire entry**: A sends B an EXECUTE carrying the depth; B's handler
//!   must not run. Red with the brake in `dispatch_request_unsaved` deleted.
//! - **the local sub-dispatch**: a dispatch on A carrying the depth; A's handler
//!   must not run. Red with the brake in `make_execute_fn`'s local branch deleted.
//! - the wire entry's `deliver_to` arm is braked by the same statement (it sits
//!   above the split); no row drives it.
//!
//! Each row asserts the `(status, code)` pair and that the handler did not run,
//! and each has a control AT the ceiling that runs it.

#![cfg(all(not(target_arch = "wasm32"), feature = "network"))]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use entity_capability::{GrantEntry, IdScope, PathScope};
use entity_crypto::{IdentityKeypair, Keypair};
use entity_entity::Entity;
use entity_handler::{
    Bounds, ExecuteOptions, Handler, HandlerContext, HandlerError, HandlerResult,
    MAX_ADVANCEMENT_CHAIN_DEPTH,
};
use entity_peer::transport::{MemoryConnector, MemoryListener, MemoryTransportRegistry};
use entity_peer::{remote, server, transport_profile, Peer, PeerBuilder};

const ECHO: &str = "app/echo";

/// Answers its params and counts how often it ran.
struct Echo {
    ran: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl Handler for Echo {
    async fn handle(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        self.ran.fetch_add(1, Ordering::SeqCst);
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

/// The `--debug-grants` posture, so authorization passes and only the brake
/// can refuse.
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
    a: Peer,
    a_ran: Arc<AtomicUsize>,
    b_pid: String,
    b_ran: Arc<AtomicUsize>,
    _b: Peer,
}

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
    let build = |seed: u8, ran: Arc<AtomicUsize>| {
        PeerBuilder::new()
            .identity_keypair(IdentityKeypair::Ed25519(Keypair::from_seed([seed; 32])))
            .connector(Arc::new(MemoryConnector::new(registry.clone())))
            .with_seed_policy(wildcard())
            .handler(Arc::new(Echo { ran }))
            .build()
            .expect("a peer builds")
    };
    let a_ran = Arc::new(AtomicUsize::new(0));
    let b_ran = Arc::new(AtomicUsize::new(0));
    let a = build(seed, a_ran.clone());
    let b = build(seed.wrapping_add(1), b_ran.clone());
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
        a,
        a_ran,
        b_pid,
        b_ran,
        _b: b,
    }
}

/// Dispatches `echo` from A at `target` carrying `chain_depth`; the answer's
/// `(status, code)`.
async fn echo_at(a: &Peer, target: &str, chain_depth: u64) -> (u32, String) {
    let params = Entity::new("primitive/any", entity_ecf::to_ecf(&entity_ecf::text("hi"))).unwrap();
    let r = a
        .execute_with_options(
            target,
            "echo",
            params,
            ExecuteOptions {
                bounds: Some(Bounds {
                    chain_depth: Some(chain_depth),
                    chain_id: Some("depth-brake".into()),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .await
        .expect("an answer");
    let code = entity_handler::decode_error_entity(&r.result)
        .and_then(|(c, _)| c)
        .unwrap_or_default();
    (r.status, code)
}

#[tokio::test]
async fn the_wire_entry_answers_429_bounds_exceeded_and_runs_no_handler() {
    let p = pair(71).await;
    let b_echo = format!("entity://{}/{ECHO}", p.b_pid);

    // Control: AT the ceiling the chain runs.
    assert_eq!(
        echo_at(&p.a, &b_echo, MAX_ADVANCEMENT_CHAIN_DEPTH).await.0,
        200,
        "control: chain_depth at the ceiling is served"
    );
    assert_eq!(
        p.b_ran.load(Ordering::SeqCst),
        1,
        "control: B's handler ran"
    );

    assert_eq!(
        echo_at(&p.a, &b_echo, MAX_ADVANCEMENT_CHAIN_DEPTH + 1).await,
        (429, "bounds_exceeded".to_string()),
        "⛔ an inbound chain_depth over the ceiling is §3.9's 429 bounds_exceeded"
    );
    // go's RESUME-AUTHOR-1 sends 2^32.
    assert_eq!(
        echo_at(&p.a, &b_echo, 1 << 32).await,
        (429, "bounds_exceeded".to_string()),
    );
    assert_eq!(
        p.b_ran.load(Ordering::SeqCst),
        1,
        "⛔ B's handler ran for a chain over the ceiling"
    );
}

#[tokio::test]
async fn the_local_dispatch_answers_429_bounds_exceeded_and_runs_no_handler() {
    let p = pair(81).await;

    assert_eq!(
        echo_at(&p.a, ECHO, MAX_ADVANCEMENT_CHAIN_DEPTH).await.0,
        200,
        "control: chain_depth at the ceiling is served"
    );
    assert_eq!(
        p.a_ran.load(Ordering::SeqCst),
        1,
        "control: A's handler ran"
    );

    assert_eq!(
        echo_at(&p.a, ECHO, MAX_ADVANCEMENT_CHAIN_DEPTH + 1).await,
        (429, "bounds_exceeded".to_string()),
        "⛔ a local dispatch carrying a chain_depth over the ceiling runs on"
    );
    assert_eq!(
        p.a_ran.load(Ordering::SeqCst),
        1,
        "⛔ A's handler ran for a chain over the ceiling"
    );
}
