//! ⛔ **§4.7: "the proof's `peer_id` is the peer it dialed" `[MUST]`**, and
//! *"any failure ends the session with no byte"*.
//!
//! Three in-process peers over the memory transport. A holds a durable profile
//! for B whose address is **C's** listener (a stale or forged profile). A dial
//! that names B must end at C's first frame: nothing pooled, no `Ok`, and C
//! never completes a session with A, because A never sends `authenticate`.
//!
//! Until 2026-12-09 every dial called the handshake as a discovery dial
//! (`verify_responder_first_frame(.., None)`), and the pooled dialers then
//! pooled the endpoint under the peer they had ASKED for: every later dispatch
//! addressed to B, params and all, was sent to C. The check was named in a
//! comment as an untracked item (`R-DIAL-1`) and built nowhere.
//!
//! Control: the same dial with B's profile naming B's own listener succeeds,
//! and the pooled endpoint is B.

use std::sync::Arc;

use entity_capability::{GrantEntry, IdScope, PathScope};
use entity_crypto::{IdentityKeypair, Keypair};
use entity_peer::transport::{MemoryConnector, MemoryListener, MemoryTransportRegistry};
use entity_peer::{remote, server, transport_profile, Peer, PeerBuilder};

/// Whoever connects is granted everything, so nothing but the identity check
/// can stand between A and the listener it reaches.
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

fn build(seed: u8, registry: &Arc<MemoryTransportRegistry>) -> Peer {
    let peer = PeerBuilder::new()
        .identity_keypair(IdentityKeypair::Ed25519(Keypair::from_seed([seed; 32])))
        .connector(Arc::new(MemoryConnector::new(registry.clone())))
        .with_seed_policy(wildcard())
        .build()
        .expect("peer builds");
    let shared = peer.shared();
    peer.start_engines(&shared);
    let listener = MemoryListener::bind(peer.peer_id().to_string(), registry.clone()).unwrap();
    tokio::spawn(async move {
        let _ = server::run(listener, shared).await;
    });
    peer
}

/// A, B and C, with A holding a profile for B at `memory://{listener}`.
async fn three(seed: u8, b_profile_listener_is_c: bool) -> (Peer, Peer, Peer) {
    let registry = MemoryTransportRegistry::new();
    let a = build(seed, &registry);
    let b = build(seed.wrapping_add(1), &registry);
    let c = build(seed.wrapping_add(2), &registry);
    tokio::task::yield_now().await;

    let a_pid = a.peer_id().to_string();
    let b_pid = b.peer_id().to_string();
    let listener = if b_profile_listener_is_c {
        c.peer_id().to_string()
    } else {
        b_pid.clone()
    };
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
        format!("memory://{listener}"),
    )
    .to_entity();
    a.tree()
        .put_async(
            &format!("/{a_pid}/system/peer/transport/{hex}/primary"),
            profile,
        )
        .await
        .expect("B's profile written at A");
    (a, b, c)
}

async fn dial_b(a: &Peer, b_pid: &str) -> Result<String, String> {
    let shared = a.shared();
    remote::get_or_connect(
        &shared.remote,
        b_pid,
        &shared.keypair,
        shared.content_store.as_ref(),
        shared.pipeline.as_ref(),
        a.peer_id().as_str(),
        shared.connector.as_ref(),
        shared.config.home_hash_format,
        None,
    )
    .await
    .map(|endpoint| endpoint.remote_peer_id().to_string())
    .map_err(|e| e.to_string())
}

#[tokio::test]
async fn a_dial_naming_b_that_reaches_c_ends_at_cs_first_frame() {
    let (a, b, c) = three(0x61, true).await;
    let (a_pid, b_pid) = (a.peer_id().to_string(), b.peer_id().to_string());

    let dialed = dial_b(&a, &b_pid).await;
    let error = dialed.expect_err(
        "⛔ a dial naming B that reached C's listener was accepted: §4.7's \
         \"the proof's peer_id is the peer it dialed\" was not checked",
    );
    assert!(
        error.contains(&b_pid) || error.contains("dialed"),
        "the refusal names what was expected: {error}"
    );
    assert!(
        a.shared().remote.get(&b_pid).is_none(),
        "nothing is pooled under B for a connection to C"
    );
    // C never completes a session with A: A ended at C's first frame and never
    // sent `authenticate`, so C does not learn who dialed it.
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(
        c.shared().remote.get_inbound(&a_pid).is_none(),
        "C holds no session from A: A identified itself to a listener that was not B"
    );
}

#[tokio::test]
async fn control_a_dial_naming_b_that_reaches_b_is_pooled_as_b() {
    let (a, b, _c) = three(0x71, false).await;
    let b_pid = b.peer_id().to_string();
    assert_eq!(
        dial_b(&a, &b_pid).await,
        Ok(b_pid.clone()),
        "control: B's own listener answers as B"
    );
    assert!(
        a.shared().remote.get(&b_pid).is_some(),
        "control: pooled as B"
    );
}

/// The same check on the ADDRESS road: [`remote::connect_and_pool_to`] dials an
/// address that must answer as the peer it names. Its first caller (core `-D`
/// Amendment 4's `dial_address`) is withdrawn; the function stays public, so it
/// keeps a row of its own.
async fn dial_address_as_b(a: &Peer, listener: &str, b_pid: &str) -> Result<String, String> {
    remote::connect_and_pool_to(&a.shared(), &format!("memory://{listener}"), b_pid)
        .await
        .map(|endpoint| endpoint.remote_peer_id().to_string())
        .map_err(|e| e.to_string())
}

#[tokio::test]
async fn an_address_that_must_answer_as_b_and_answers_as_c_ends_at_cs_first_frame() {
    let (a, b, c) = three(0x81, false).await;
    let (a_pid, b_pid, c_pid) = (
        a.peer_id().to_string(),
        b.peer_id().to_string(),
        c.peer_id().to_string(),
    );
    dial_address_as_b(&a, &c_pid, &b_pid)
        .await
        .expect_err("⛔ an address that must answer as B answered as C and was accepted (§4.7)");
    assert!(
        a.shared().remote.get(&b_pid).is_none() && a.shared().remote.get(&c_pid).is_none(),
        "nothing is pooled, under B or C, for a connection to C"
    );
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(
        c.shared().remote.get_inbound(&a_pid).is_none(),
        "C holds no session from A"
    );
}

#[tokio::test]
async fn control_an_address_that_answers_as_b_is_pooled_as_b() {
    let (a, b, _c) = three(0x91, false).await;
    let b_pid = b.peer_id().to_string();
    assert_eq!(
        dial_address_as_b(&a, &b_pid, &b_pid).await,
        Ok(b_pid.clone()),
        "control: B's listener answers as B"
    );
    assert!(
        a.shared().remote.get(&b_pid).is_some(),
        "control: pooled as B"
    );
}
