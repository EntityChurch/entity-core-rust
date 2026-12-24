//! `PeerContext::network()` — `maintain-peer` and `release-peer` through the
//! typed wrapper, over two real in-process peers (`entity-browser-rust`
//! `B-321`). The handler's own behaviour has its rows in `extensions/network`;
//! these pin that the wrapper's params are the ones the handler reads, and that
//! its answers decode.
#![cfg(all(not(target_arch = "wasm32"), feature = "network"))]

use std::sync::Arc;
use std::time::Duration;

use entity_peer::transport::{MemoryConnector, MemoryListener, MemoryTransportRegistry};
use entity_sdk::network::{Backoff, MaintainPeer};
use entity_sdk::{PeerContext, PeerContextBuilder};

const DEADLINE: Duration = Duration::from_secs(10);

async fn within<F: std::future::Future>(what: &str, f: F) -> F::Output {
    tokio::time::timeout(DEADLINE, f)
        .await
        .unwrap_or_else(|_| panic!("{what}: timed out after {DEADLINE:?}"))
}

fn peer(dials: &Arc<MemoryTransportRegistry>) -> Arc<PeerContext> {
    let ctx = Arc::new(
        PeerContextBuilder::new()
            .generate_keypair()
            .connector(Arc::new(MemoryConnector::new(dials.clone())))
            .build()
            .expect("peer builds"),
    );
    ctx.start_engines();
    ctx
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_kept_link_is_established_and_released_through_the_wrapper() {
    let to_h = MemoryTransportRegistry::new();
    let unused = MemoryTransportRegistry::new();
    let h = peer(&unused);
    let f = peer(&to_h);
    let h_pid = h.peer_id().to_string();
    let listener = MemoryListener::bind(h_pid.clone(), to_h.clone()).expect("bind");
    let serving = h.serve(listener);
    let _h_listens = tokio::spawn(async move {
        let _ = serving.await;
    });

    let req = MaintainPeer::new(&h_pid)
        .address(format!("memory://{h_pid}"))
        .backoff(Backoff {
            min_ms: 50,
            max_ms: 200,
            strategy: None,
            max_attempts: Some(3),
            max_elapsed_ms: None,
        });
    let kept = within("maintain-peer", f.network().maintain_peer(&req))
        .await
        .expect("maintain-peer is served");
    assert_eq!(kept.peer_id, h_pid, "the answer names the peer kept");
    assert!(
        !kept.session_id.is_empty() && !kept.chain_id.is_empty(),
        "a kept link has a session and a reconnect chain: {kept:?}"
    );
    assert!(
        to_h.dial_count() >= 1,
        "maintain-peer reached H through the address the wrapper sent"
    );

    let released = within(
        "release-peer",
        f.network().release_peer(&h_pid, Some("done")),
    )
    .await
    .expect("release-peer is served");
    assert_eq!(
        released.peer_id, h_pid,
        "the wrapper's peer_id is the one the handler read"
    );
    assert!(
        !released.cleaned_up.is_empty(),
        "releasing a kept link removes its reconnect residents: {released:?}"
    );

    // Released twice: nothing is kept, so nothing is cleaned up.
    let again = within("release-peer again", f.network().release_peer(&h_pid, None))
        .await
        .expect("release-peer is served");
    assert!(again.cleaned_up.is_empty(), "{again:?}");
}

#[tokio::test]
async fn maintain_peer_refuses_an_empty_peer_id_through_the_wrapper() {
    let f = peer(&MemoryTransportRegistry::new());
    let refused = within(
        "maintain-peer",
        f.network().maintain_peer(&MaintainPeer::new("")),
    )
    .await;
    assert!(
        refused.is_err(),
        "an empty peer_id is the handler's 400, surfaced as an error: {refused:?}"
    );
}
