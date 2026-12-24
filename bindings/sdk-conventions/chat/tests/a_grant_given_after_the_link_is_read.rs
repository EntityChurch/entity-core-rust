//! ⭐ **A grant given after the link is read over it** (browser-rust `B-421`).
//!
//! B connects to A, and only then does A grant B its side of the lobby room. B's token was minted at the
//! handshake, under a policy that gave B nothing, so until `DispatchHandle::execute` renewed on a refusal
//! every catch-up B made was refused for as long as the link lived (measured 12-20 (e), three browsers:
//! the lobby defaults run after the connection that admits a peer, so a late grant is the ordinary case).
//! `the_lobby_room_travels` grants before any link and never saw it.
//!
//! **Falsified** (12-20): `execute` without the renewal ⇒ red at B's catch-up, refused.

use std::sync::Arc;

use entity_peer::transport::{Connector, MemoryConnector, MemoryListener, MemoryTransportRegistry};
use entity_peer::PeerConfig;
use entity_sdk::{PeerContext, PeerContextBuilder};
use entity_sdk_chat::lobby::{self, LOBBY_ROOM_TITLE};
use entity_sdk_chat::records::compose_signed;
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_files::share;
use entity_sdk_port::port::{DirectPeer, HostPeer};
use entity_sdk_port::write::{rewrite_awaited, Rewrite};

fn peer(seed: u8, dials: &Arc<MemoryTransportRegistry>) -> Arc<PeerContext> {
    let ctx = Arc::new(
        PeerContextBuilder::new()
            .keypair(entity_crypto::Keypair::from_seed([seed; 32]))
            .config(PeerConfig {
                debug_open_grants: false,
                ..PeerConfig::default()
            })
            .connector(Arc::new(MemoryConnector::new(dials.clone())) as Arc<dyn Connector>)
            .build()
            .expect("the peer builds"),
    );
    ctx.start_engines();
    ctx
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_grant_given_after_the_link_is_read_over_it() {
    let to_a = MemoryTransportRegistry::new();
    let a = peer(211, &MemoryTransportRegistry::new());
    let b = peer(212, &to_a);
    let (a_pid, b_pid) = (a.peer_id().to_string(), b.peer_id().to_string());

    // ── The link first: B's token is what A's policy gave B then — nothing of the room.
    let listener = MemoryListener::bind(a_pid.clone(), to_a.clone()).expect("bind");
    let serving = a.serve(listener);
    tokio::spawn(async move {
        let _ = serving.await;
    });
    assert_eq!(
        b.connect_to(&format!("memory://{a_pid}"))
            .await
            .expect("B reaches A"),
        a_pid
    );

    // ── Then A joins, writes, and grants B — the order a host's lobby default runs in.
    let d = DispatchHandle::Direct(a.clone());
    let id = lobby::join(d.clone(), &*a, LOBBY_ROOM_TITLE, 1)
        .await
        .expect("A joins");
    let mut first = None;
    for (at, entity) in compose_signed(&*a, &id, "hello from A", 10).expect("a message") {
        first.get_or_insert_with(|| at.clone());
        let wrote = rewrite_awaited(d.clone(), at.clone(), move |now| {
            now.is_none().then(|| entity.clone())
        })
        .await;
        assert!(
            !matches!(wrote, Rewrite::NotYet | Rewrite::Refused),
            "{at} is written"
        );
    }
    assert!(
        lobby::grant(
            d.clone(),
            &a_pid,
            &id,
            "Lobby room",
            std::slice::from_ref(&b_pid),
            1
        )
        .await,
        "the grant share is written"
    );
    for _ in 0..4 {
        let _ = share::reconcile::reconcile_pass(&d, &a_pid).await;
    }

    // ── B reads it over the link it already had.
    let caught = lobby::catch_up(&DispatchHandle::Direct(b.clone()), &b_pid, &a_pid, &id).await;
    eprintln!("[measure] B from A, granted after the link: {caught:?}");
    caught.expect("A answers B under the grant it gave after the link");
    assert!(
        DirectPeer::new(b.clone())
            .read(&first.unwrap())
            .entity()
            .is_some(),
        "B holds A's message"
    );
}
