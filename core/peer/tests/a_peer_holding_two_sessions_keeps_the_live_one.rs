//! ⛔ **`K-88` (browser-rust `-14-j`, BR-14j-1 and BR-14j-2) — a peer that
//! opened two sessions to us and closed one still has a way back on the other;
//! and two explicit dials to one address in flight together are one session.**
//!
//! Measured at browser-rust's desktop: a page dialed B twice at boot (two roads,
//! one address), closed the second, and kept carrying its requests on the first
//! for twenty minutes. B's inbound registry had been one slot per peer,
//! overwritten by each registration and never cleared by a teardown, so it held
//! the closed session: every delivery back failed `503 connection_broken`, the
//! §A1 seam evicted the husk, and from then on it was `no transport profile`
//! (a page has no dialable address). A native caller that dials once cannot
//! see it, so the rows dial twice.
//!
//! The dialer here, A, listens nowhere: B reaches A only over a session A
//! opened, which is the page's position.
#![cfg(not(target_arch = "wasm32"))]

use std::sync::Arc;

use entity_capability::{GrantEntry, IdScope, PathScope};
use entity_crypto::{IdentityKeypair, Keypair};
use entity_entity::Entity;
use entity_handler::{ExecuteOptions, Handler, HandlerContext, HandlerError, HandlerResult};
use entity_peer::remote;
use entity_peer::transport::{MemoryConnector, MemoryListener, MemoryTransportRegistry};
use entity_peer::{server, Peer, PeerBuilder};

const ECHO: &str = "app/echo";
const DEADLINE: std::time::Duration = std::time::Duration::from_secs(10);

struct Echo;

#[async_trait::async_trait]
impl Handler for Echo {
    async fn handle(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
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

/// A (the dialer, no listener, serving `app/echo`) and B (listening).
async fn pair(seed: u8) -> (Peer, Arc<Peer>) {
    let registry = MemoryTransportRegistry::new();
    let a = PeerBuilder::new()
        .identity_keypair(keypair(seed))
        .connector(Arc::new(MemoryConnector::new(registry.clone())))
        .with_seed_policy(wildcard())
        .handler(Arc::new(Echo))
        .build()
        .unwrap();
    a.start_engines(&a.shared());
    let b = Arc::new(
        PeerBuilder::new()
            .identity_keypair(keypair(seed + 1))
            .connector(Arc::new(MemoryConnector::new(registry.clone())))
            .with_seed_policy(wildcard())
            .build()
            .unwrap(),
    );
    let shared = b.shared();
    b.start_engines(&shared);
    let listener = MemoryListener::bind(b.peer_id().to_string(), registry.clone()).unwrap();
    tokio::spawn(async move {
        let _ = server::run(listener, shared).await;
    });
    tokio::task::yield_now().await;
    (a, b)
}

async fn b_reaches_a(b: &Peer, a_pid: &str) -> u32 {
    let params = Entity::new("primitive/any", entity_ecf::to_ecf(&entity_ecf::text("x"))).unwrap();
    b.execute_with_options(
        &format!("entity://{a_pid}/{ECHO}"),
        "echo",
        params,
        ExecuteOptions::default(),
    )
    .await
    .map(|r| r.status)
    .unwrap_or(0)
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

/// BR-14j-1: A opens two sessions to B and closes the SECOND, the order the
/// page's boot produced. B's binding moves to the first, which still carries
/// A, and B's dispatch to A answers over it.
#[tokio::test]
async fn closing_the_newer_of_two_sessions_leaves_the_acceptor_bound_to_the_older() {
    let (a, b) = pair(0x71).await;
    let a_pid = a.peer_id().to_string();
    let b_addr = format!("memory://{}", b.peer_id());

    let first = remote::connect_and_pool(&a.shared(), &b_addr)
        .await
        .expect("A's first dial");
    until("B registers A's first session", || {
        b.shared().remote.get_inbound(&a_pid).is_some()
    })
    .await;
    let bound_to_first = b.shared().remote.get_inbound(&a_pid).unwrap();
    let second = remote::connect_and_pool(&a.shared(), &b_addr)
        .await
        .expect("A's second dial, after the first ended: its own session");
    until("B binds A's second session", || {
        !Arc::ptr_eq(
            &b.shared().remote.get_inbound(&a_pid).unwrap(),
            &bound_to_first,
        )
    })
    .await;
    let bound_to_second = b.shared().remote.get_inbound(&a_pid).unwrap();
    assert_eq!(b_reaches_a(&b, &a_pid).await, 200, "control: B reaches A");

    assert!(
        second.begin_session_close(),
        "the second session closes by §4.0"
    );
    second.drive_session_close().await;
    until(
        "⛔ B's binding leaves the session A closed (it stayed bound to it: K-88)",
        || {
            b.shared()
                .remote
                .get_inbound(&a_pid)
                .is_some_and(|bound| !Arc::ptr_eq(&bound, &bound_to_second))
        },
    )
    .await;
    assert!(
        Arc::ptr_eq(
            &b.shared().remote.get_inbound(&a_pid).unwrap(),
            &bound_to_first
        ),
        "B binds the session A still holds open"
    );
    assert_eq!(
        b_reaches_a(&b, &a_pid).await,
        200,
        "⛔ B reaches A over the session that is still open"
    );
    drop(first);
}

/// BR-14j-2: two explicit dials to one address in flight together answer ONE
/// session; a dial after it ended is its own (an explicit re-dial still
/// replaces a dead binding).
#[tokio::test]
async fn two_dials_to_one_address_in_flight_together_are_one_session() {
    let (a, b) = pair(0x73).await;
    let b_addr = format!("memory://{}", b.peer_id());
    let shared = a.shared();

    let (one, two) = tokio::join!(
        remote::connect_and_pool(&shared, &b_addr),
        remote::connect_and_pool(&shared, &b_addr)
    );
    let (one, two) = (one.expect("dial one"), two.expect("dial two"));
    assert!(
        Arc::ptr_eq(&one, &two),
        "⛔ two dials in flight together opened two sessions"
    );

    let later = remote::connect_and_pool(&shared, &b_addr)
        .await
        .expect("a later dial");
    assert!(
        !Arc::ptr_eq(&later, &one),
        "control: a dial after the first ended dials anew"
    );
}

/// K-73 at the address gate: a dial queued behind one that fails answers that
/// failure, named as such, rather than waiting out its own attempt. The
/// failure is in the HANDSHAKE (B answers as B, not the peer named), because a
/// connect with no listener fails without yielding, so nothing could queue.
#[tokio::test]
async fn a_dial_queued_behind_a_failing_one_answers_its_failure() {
    let (a, b) = pair(0x75).await;
    let shared = a.shared();
    let b_addr = format!("memory://{}", b.peer_id());
    let not_b = a.peer_id().to_string();
    let (one, two) = tokio::join!(
        remote::connect_and_pool_to(&shared, &b_addr, &not_b),
        remote::connect_and_pool_to(&shared, &b_addr, &not_b)
    );
    let errors = [one.err().expect("one fails"), two.err().expect("two fails")];
    assert_eq!(
        errors
            .iter()
            .filter(|e| e
                .to_string()
                .contains("in flight when this one began failed"))
            .count(),
        1,
        "⛔ exactly one dial ran; the other answered its failure: {errors:?}"
    );
}
