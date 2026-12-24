//! `HostPeer::header` (`-09-h` step 4 C1): the type and size bound at a path **without its body**.
//! A store that keeps bodies on disk answers a synchronous read of a cold one `Loading`, so a
//! header taken through `read` says *nothing here* — the shell's cold `cat` saying *not found*
//! (Godot's A10). `DirectPeer` reads the store's header.
//!
//! The store here serves loads until it is switched cold, after the peer has booted; from then on
//! it never finishes one, so every body reads `Loading`, as one on disk does after a restart. Red with `DirectPeer`'s `header` override removed (the trait default goes
//! through `read`).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use entity_hash::Hash;
use entity_sdk::body_copy::HeldRead;
use entity_sdk::PeerContextBuilder;
use entity_sdk_port::port::{DirectPeer, HostPeer};
use entity_store::{ContentStore, Header, MemoryContentStore, StoreError};

/// Holds every body; once `cold`, never finishes reading one.
struct Cold {
    inner: MemoryContentStore,
    cold: AtomicBool,
}

impl ContentStore for Cold {
    fn put(&self, e: entity_entity::Entity) -> Result<Hash, StoreError> {
        self.inner.put(e)
    }
    fn has(&self, h: &Hash) -> bool {
        self.inner.has(h)
    }
    fn header(&self, h: &Hash) -> Option<Header> {
        self.inner.header(h)
    }
    fn load<'a>(&'a self, h: &'a Hash) -> entity_store::LoadFuture<'a> {
        if self.cold.load(Ordering::SeqCst) {
            Box::pin(std::future::pending())
        } else {
            self.inner.load(h)
        }
    }
    fn remove(&self, h: &Hash) -> bool {
        self.inner.remove(h)
    }
    fn len(&self) -> usize {
        self.inner.len()
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_cold_body_has_a_header_and_an_unbound_path_has_none() {
    let store = Arc::new(Cold {
        inner: MemoryContentStore::new(),
        cold: AtomicBool::new(false),
    });
    let ctx = Arc::new(
        PeerContextBuilder::new()
            .generate_keypair()
            .content_store(store.clone())
            .build()
            .expect("peer"),
    );
    let me = ctx.peer_id().to_string();
    let port = DirectPeer::new(ctx.clone());

    let path = format!("/{me}/app/test/cold");
    let body = entity_entity::Entity::new(
        "app/test/record",
        entity_ecf::to_ecf(&entity_ecf::text("a body kept on disk")),
    )
    .expect("a record");
    let size = body.data.len() as u64;
    ctx.store().put_async(&path, body).await.expect("put");
    store.cold.store(true, Ordering::SeqCst);

    assert!(
        matches!(port.read(&path), HeldRead::Loading),
        "the rig: the body is held and cold"
    );
    let h = port
        .header(&path)
        .expect("⛔ a cold body's header was taken through read, which answers nothing yet");
    assert_eq!((h.entity_type.as_str(), h.size), ("app/test/record", size));

    assert!(
        port.header(&format!("/{me}/app/test/unbound")).is_none(),
        "nothing bound has no header"
    );
}
