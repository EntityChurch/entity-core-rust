//! ⛔ **A reverse write whose bytes all arrive while it is being judged still runs** (§5.3, the
//! arrival roads). Found by go's bulk case at rust (one file in fifty, two edit rounds of five):
//! the admission refused because the blob was not yet bound; by the time the pending write
//! registered what it waited for, everything had arrived, so it waited for nothing and nothing
//! was left to run it. The file stayed pending until its path was written again.
//!
//! The window is forced: an index that answers the blob's `system/content` leaf *unbound* to the
//! first lookup, binding it as it answers — after the refusal, before the registration — and
//! announcing nothing, so no arrival can run the write.
//!
//! **Mutation:** `await_bytes` returning `false` when nothing is missing (the old registration) →
//! the file never reaches the disk.

#![allow(clippy::disallowed_methods)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use ciborium::Value;
use entity_entity::Entity;
use entity_handler::{HandlerContext, WriterSnapshot};
use entity_hash::Hash;
use entity_local_files::{start_reverse_write, BundleEntry, LocalFilesHandler, RootConfigData};
use entity_store::{
    ChangeType, ContentStore, ExecutionContext, IndexFuture, LocationEntry, LocationIndex,
    MemoryContentStore, MemoryLocationIndex, NotifyingLocationIndex, ScanPage, TreeChangeEvent,
    WriterAuthority,
};
use tokio::sync::broadcast;

const PEER: &str = "2KHoAk7A5JmhygZJAdBua8iRD1CnBoJRfUBHgZeXNRTeFg";
const BYTES: &[u8] = b"the bytes that arrived while the write was judged";

/// An index whose `armed` path reads unbound once, and is bound as that read answers.
struct ArrivesOnFirstLook {
    inner: MemoryLocationIndex,
    armed: Mutex<Option<(String, Hash)>>,
}

impl LocationIndex for ArrivesOnFirstLook {
    fn set(&self, path: &str, hash: Hash) {
        self.inner.set(path, hash)
    }
    fn get(&self, path: &str) -> Option<Hash> {
        let mut armed = self.armed.lock().unwrap();
        if armed.as_ref().is_some_and(|(p, _)| p == path) {
            let (p, h) = armed.take().unwrap();
            self.inner.set(&p, h);
            return None;
        }
        drop(armed);
        self.inner.get(path)
    }
    fn has(&self, path: &str) -> bool {
        self.get(path).is_some()
    }
    fn remove(&self, path: &str) -> Option<Hash> {
        self.inner.remove(path)
    }
    fn list(&self, prefix: &str) -> Vec<LocationEntry> {
        self.inner.list(prefix)
    }
    fn len_prefix(&self, prefix: &str) -> usize {
        self.inner.len_prefix(prefix)
    }
    fn lookup<'a>(&'a self, path: &'a str) -> IndexFuture<'a, Option<Hash>> {
        let answer = self.get(path);
        Box::pin(async move { Ok(answer) })
    }
    fn probe<'a>(&'a self, path: &'a str) -> IndexFuture<'a, bool> {
        let answer = self.has(path);
        Box::pin(async move { Ok(answer) })
    }
    fn scan<'a>(
        &'a self,
        prefix: &'a str,
        after: Option<&'a str>,
        limit: usize,
    ) -> IndexFuture<'a, ScanPage> {
        self.inner.scan(prefix, after, limit)
    }
}

fn leaf(h: &Hash) -> String {
    let hex: String = h.to_bytes().iter().map(|b| format!("{b:02x}")).collect();
    format!("/{PEER}/system/content/{hex}")
}

#[tokio::test]
async fn a_write_whose_bytes_arrive_while_it_is_judged_still_runs() {
    let tmp = tempfile::tempdir().unwrap();
    let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let index = Arc::new(ArrivesOnFirstLook {
        inner: MemoryLocationIndex::new(),
        armed: Mutex::new(None),
    });
    let (tx, rx) = broadcast::channel::<TreeChangeEvent>(256);
    let announce = tx.clone();
    let li = Arc::new(NotifyingLocationIndex::new(
        index.clone(),
        Arc::new(move |e| {
            let _ = announce.send(e);
        }),
    ));
    let h = Arc::new(
        LocalFilesHandler::new(
            PEER,
            cs.clone(),
            li.clone(),
            entity_local_files::OwnState::nothing_on_disk(),
        )
        .with_pipeline(li.clone()),
    );
    h.add_root_async(
        "r",
        RootConfigData {
            filesystem_root: tmp.path().to_string_lossy().into_owned(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    start_reverse_write(h.clone(), rx);

    // The bytes: held; the chunks bound; the blob's leaf bound only as the admission reads it.
    let blob = entity_content::create_blob(&cs, BYTES).unwrap();
    let (_, chunks) =
        entity_content::blob_entity_chunk_hashes(&cs.load(&blob).await.unwrap().unwrap()).unwrap();
    for c in chunks {
        index.inner.set(&leaf(&c), c);
    }
    *index.armed.lock().unwrap() = Some((leaf(&blob), blob));

    // The file, bound by the peer's own write (§6.8 row 3) and announced with its writer.
    let entry = cs
        .put(
            BundleEntry::File {
                content: blob,
                executable: false,
            }
            .to_entity()
            .unwrap(),
        )
        .unwrap();
    let path = format!("/{PEER}/host/filesystem/r/f.txt");
    index.inner.set(&path, entry);
    let execute = Entity::new(
        "system/protocol/execute",
        entity_ecf::to_ecf(&Value::Map(vec![])),
    )
    .unwrap();
    let ctx = HandlerContext::builder(execute.clone(), execute)
        .peer_root(true)
        .build();
    let _ = tx.send(TreeChangeEvent {
        path,
        hash: entry,
        previous_hash: None,
        new_hash: Some(entry),
        change_type: ChangeType::Created,
        context: Some(ExecutionContext {
            writer: Some(WriterAuthority::new(WriterSnapshot::of(&ctx, PEER))),
            ..Default::default()
        }),
    });

    let on_disk = tmp.path().join("f.txt");
    let mut landed = None;
    for _ in 0..60 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if let Ok(b) = std::fs::read(&on_disk) {
            landed = Some(b);
            break;
        }
    }
    assert!(
        index.armed.lock().unwrap().is_none(),
        "fixture: the admission read the blob's leaf, and it arrived as it was read"
    );
    assert_eq!(
        landed.as_deref(),
        Some(BYTES),
        "⛔ §5.3: the bytes arrived while the write was judged, and nothing ran it"
    );
}
