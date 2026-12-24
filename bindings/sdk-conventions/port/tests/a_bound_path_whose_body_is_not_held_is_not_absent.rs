//! `DirectPeer::read_for_write`: *absent* means nothing is bound at the path, never *bound to a
//! body this store does not hold*. The store's own `read` answers `NotHeld` for both, and a
//! read-modify-write that took the second for the first would write a default over a record it
//! never read (entity-browser-rust `B-161`'s class).

use std::sync::Arc;

use entity_sdk::PeerContextBuilder;
use entity_sdk_port::port::{DirectPeer, HostPeer, WriteBase};
use entity_store::{ContentStore, MemoryContentStore};

fn record(n: u8) -> entity_entity::Entity {
    entity_entity::Entity::new(
        "app/test/record",
        entity_ecf::to_ecf(&entity_ecf::Value::Integer(n.into())),
    )
    .expect("a record")
}

#[tokio::test(flavor = "current_thread")]
async fn a_bound_path_whose_body_is_not_held_is_not_yet_and_an_unbound_one_is_absent() {
    let store = Arc::new(MemoryContentStore::new());
    let ctx = Arc::new(
        PeerContextBuilder::new()
            .generate_keypair()
            .content_store(store.clone())
            .build()
            .expect("peer"),
    );
    let me = ctx.peer_id().to_string();
    let port = DirectPeer::new(ctx.clone());

    let held = format!("/{me}/app/test/held");
    let gone = format!("/{me}/app/test/gone");
    let unbound = format!("/{me}/app/test/unbound");
    ctx.store()
        .put_async(&held, record(1))
        .await
        .expect("put held");
    let (gone_hash, _) = ctx
        .store()
        .put_async(&gone, record(2))
        .await
        .expect("put gone");
    assert!(
        store.remove(&gone_hash),
        "the body under `gone` was held and is now removed, its binding kept"
    );
    assert_eq!(
        ctx.store().bound_hash(&gone),
        Some(gone_hash),
        "the binding outlives its body"
    );

    assert!(
        matches!(port.read_for_write(&held), WriteBase::Here(_)),
        "a held record is here"
    );
    assert!(
        matches!(port.read_for_write(&unbound), WriteBase::Absent),
        "nothing bound is absent"
    );
    assert!(
        matches!(port.read_for_write(&gone), WriteBase::NotYet),
        "a binding whose body is not held is not yet, never absent: {:?}",
        port.read_for_write(&gone)
    );
}
