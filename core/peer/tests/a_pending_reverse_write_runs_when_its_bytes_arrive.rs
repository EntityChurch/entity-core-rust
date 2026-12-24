//! ⛔ **`HFS-10` at the peer: a pending reverse write runs when its bytes arrive, and the arrival
//! is the peer's own** (HOST-FILESYSTEM §5.3; go `ROUTING-2026-12-15-h-…` G-15h-1, from go's
//! G-15f-1; arch `-15-f` R-15f-1).
//!
//! `LocalFilesHandler::bytes_held` had no caller outside its own row, so in a running peer a write
//! bound before its bytes waited for the next tree change at its path. The signal now comes on two
//! roads, each judged for the write's WRITER before it counts (a held blob is not an admitted
//! one): a hash entering the content store (the peer registers the handler as its store's put
//! observer) and a binding at `system/content/{hex}` (the reverse-write loop's own tree events).
//!
//! Every row drives a built peer: a mounted root, the owner's `system/tree:put` of a file record
//! whose bytes the peer does not hold, then the bytes arriving through `peer.content_store()` and
//! `peer.location_index()` — the store and index the peer serves from. Nothing calls `bytes_held`.
//!
//! Falsified: the peer not registering the put observer → `the_store_is_the_last_arrival` RED; the
//! loop not reading a `system/content/{hex}` binding as an arrival → `a_binding_is_the_last_arrival`
//! RED; a pending write recording nothing it waits for → both RED; the loop not running what
//! arrived → both RED; a held hash counted as admitted (R-15f-1) → `a_binding_is_the_last_arrival`
//! RED (the write stops waiting before its bindings arrive). Each run 2026-12-15, text asserted found.
//!
//! ⚠ Not rowed: a hash that arrives between reading what a write waits for and recording it
//! (`await_bytes` looks at each held one again). The window is a few instructions wide.

#![cfg(all(feature = "local-files", not(target_arch = "wasm32")))]
#![allow(clippy::disallowed_methods)]

use std::sync::Arc;
use std::time::Duration;

use ciborium::Value;
use entity_capability::ResourceTarget;
use entity_crypto::Keypair;
use entity_ecf::{cbor_map, text};
use entity_entity::Entity;
use entity_handler::HandlerContext;
use entity_hash::Hash;
use entity_peer::local_files::{FileData, OwnState, RootConfigData};
use entity_peer::{Peer, PeerBuilder};
use entity_store::{ContentStore, MemoryContentStore};
use tempfile::TempDir;

/// A payload of several chunks at the smallest chunk size, so the write waits for more than one
/// hash. `seed` keeps two payloads' chunks apart.
fn payload(seed: u64) -> Vec<u8> {
    let n = 4 * entity_types::CONTENT_MIN_CHUNK_SIZE as usize;
    let mut raw = Vec::with_capacity(n);
    let mut rng = seed;
    for _ in 0..n {
        rng = rng
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        raw.push((rng >> 24) as u8);
    }
    raw
}

/// The blob over `raw` and every entity it is made of, built where the peer cannot see them.
async fn blob_of(raw: &[u8]) -> (Hash, Vec<Entity>) {
    let scratch: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let blob = entity_content::create_blob_fastcdc(
        &scratch,
        raw,
        entity_types::CONTENT_MIN_CHUNK_SIZE as usize,
    )
    .unwrap();
    let blob_entity = scratch.load(&blob).await.unwrap().unwrap();
    let (_, chunks) = entity_content::blob_entity_chunk_hashes(&blob_entity).unwrap();
    assert!(chunks.len() >= 2, "fixture: the blob has several chunks");
    let mut all = vec![blob_entity];
    for c in chunks {
        all.push(scratch.load(&c).await.unwrap().unwrap());
    }
    (blob, all)
}

struct Rig {
    peer: Peer,
    dir: TempDir,
    _home: TempDir,
}

impl Rig {
    async fn new(seed: u8) -> Self {
        let home = tempfile::tempdir().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let peer = PeerBuilder::new()
            .keypair(Keypair::from_seed([seed; 32]))
            .own_state(OwnState::at([home.path().join(".entity/peers")]))
            .build_async()
            .await
            .unwrap();
        let shared = peer.shared();
        peer.start_engines(&shared);
        peer.local_files_handler()
            .add_root_async(
                "home",
                RootConfigData {
                    filesystem_root: dir.path().to_string_lossy().into_owned(),
                    ..Default::default()
                },
            )
            .await
            .expect("fixture: the root mounts");
        Self {
            peer,
            dir,
            _home: home,
        }
    }

    fn pid(&self) -> String {
        self.peer.peer_id().to_string()
    }

    fn tree_path(&self, file: &str) -> String {
        format!("/{}/host/filesystem/home/{file}", self.pid())
    }

    fn leaf(&self, h: &Hash) -> String {
        format!("/{}/system/content/{}", self.pid(), h.to_hex())
    }

    /// The owner binds a file record for `file` naming `blob` (§6.8 row 3: the writer is the peer
    /// itself), through the peer's own tree handler.
    async fn bind(&self, file: &str, blob: Hash, size: usize) {
        let doc = FileData {
            path: file.to_string(),
            size: size as u64,
            modified_at: None,
            content: blob,
            media_type: None,
            written: false,
        }
        .to_entity()
        .unwrap();
        let data: Value = ciborium::from_reader(doc.data.as_slice()).unwrap();
        let params = Entity::new(
            "system/tree/put-params",
            entity_ecf::to_ecf(&cbor_map! {
                "entity" => cbor_map! {
                    "type" => text(&doc.entity_type),
                    "data" => data,
                    "content_hash" => Value::Bytes(doc.content_hash.to_bytes()),
                }
            }),
        )
        .unwrap();
        let pattern = format!("/{}/system/tree", self.pid());
        let tree = self
            .peer
            .handler_registry()
            .get(&pattern)
            .expect("fixture: the peer serves system/tree");
        let ctx = HandlerContext::builder(params.clone(), params)
            .pattern(pattern)
            .operation("put")
            .request_id(format!("put-{file}"))
            .resource_target(ResourceTarget {
                targets: vec![self.tree_path(file)],
                exclude: vec![],
            })
            .peer_root(true)
            .build();
        let res = tree.handle(&ctx).await.unwrap();
        assert_eq!(res.status, 200, "fixture: the owner's tree write lands");
        assert_eq!(
            self.peer
                .location_index()
                .lookup(&self.tree_path(file))
                .await
                .unwrap(),
            Some(doc.content_hash),
            "fixture: the record is bound"
        );
    }

    /// Put `entities` into the peer's store: the store road.
    fn store(&self, entities: &[Entity]) {
        for e in entities {
            self.peer.content_store().put(e.clone()).unwrap();
        }
    }

    /// Bind each of `entities` at `system/content/{hex}`: the binding road.
    fn bind_leaves(&self, entities: &[Entity]) {
        for e in entities {
            self.peer
                .location_index()
                .set(&self.leaf(&e.content_hash), e.content_hash);
        }
    }

    fn on_disk(&self, file: &str) -> Option<Vec<u8>> {
        std::fs::read(self.dir.path().join(file)).ok()
    }

    async fn lands(&self, file: &str, want: &[u8]) -> bool {
        for _ in 0..300 {
            if self.on_disk(file).as_deref() == Some(want) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        false
    }

    /// A file whose bytes are held and bound before it is bound itself, so it lands on its own
    /// event. The loop handles events in order and runs what arrived after each one, so once a
    /// second such file lands, every earlier event and the arrivals after it were handled, and an
    /// absence on disk is an answer.
    async fn barrier(&self, n: u64) {
        for i in 0..2 {
            let raw = payload(0xBA22_1E00 + 2 * n + i);
            let (blob, all) = blob_of(&raw).await;
            self.store(&all);
            self.bind_leaves(&all);
            let name = format!("barrier-{n}-{i}.bin");
            self.bind(&name, blob, raw.len()).await;
            assert!(self.lands(&name, &raw).await, "fixture: the barrier lands");
        }
    }
}

/// The write is pending; the bindings come first, while nothing is held, so each is an arrival
/// that judges false; the store puts come last and run the write.
#[tokio::test]
async fn the_store_is_the_last_arrival() {
    let rig = Rig::new(0x10).await;
    let raw = payload(0x5EED_0010);
    let (blob, all) = blob_of(&raw).await;
    rig.bind("late.bin", blob, raw.len()).await;
    rig.barrier(0).await;
    assert_eq!(
        rig.on_disk("late.bin"),
        None,
        "fixture: nothing written before the bytes, no placeholder"
    );

    rig.bind_leaves(&all);
    rig.barrier(1).await;
    assert_eq!(
        rig.on_disk("late.bin"),
        None,
        "fixture: a binding of bytes not held runs nothing"
    );

    rig.store(&all);
    assert!(
        rig.lands("late.bin", &raw).await,
        "⛔ §5.3: the bytes entered the peer's store and the pending write never ran — the \
         store's put is not a signal at this peer (G-15f-1)"
    );
}

/// The write is pending; the bytes enter the store first, unbound, so for the writer they are held
/// and not admitted (R-15f-1); binding them in `system/content` comes last and runs the write.
#[tokio::test]
async fn a_binding_is_the_last_arrival() {
    let rig = Rig::new(0x11).await;
    let raw = payload(0x5EED_0011);
    let (blob, all) = blob_of(&raw).await;
    rig.bind("late.bin", blob, raw.len()).await;
    rig.barrier(0).await;

    rig.store(&all);
    rig.barrier(1).await;
    assert_eq!(
        rig.on_disk("late.bin"),
        None,
        "⛔ R-15f-1: bytes held and not bound in system/content are not admitted for the writer, \
         and the write ran on them"
    );

    rig.bind_leaves(&all);
    assert!(
        rig.lands("late.bin", &raw).await,
        "⛔ §5.3: the bytes were bound in system/content and the pending write never ran. Either \
         a binding there is not a signal at this peer (G-15f-1), or the earlier store puts were \
         counted as arrivals while not admitted for the writer (R-15f-1), so the write stopped \
         waiting for the hashes the bindings then named"
    );
}
