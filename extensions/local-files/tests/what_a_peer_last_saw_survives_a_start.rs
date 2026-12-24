//! ⛔ `HFS-26`'s start arm and `HFS-28` at a start (EXTENSION-HOST-FILESYSTEM Am. 15 A15-1, A15-3):
//! **what this peer last saw on its disk survives a start.** A pull bound while its events died
//! with the process meets a disk still holding the old files; with nothing kept, the start's walk
//! indexed each over the tree (the rollback A14-2 forbids), and bound again each file a missed
//! deletion left, sending the deletion back undone.
//!
//! The process is a handler: the first indexes the root and stops; the tree then moves with no
//! handler running (the pull's events lost with the process); a second handler, over the same
//! store and disk, starts.
//!
//! **Mutation:** the record kept in memory only (`keep_seen` reading nothing) → the start
//! reconciles nothing, and every missed write rolls back to the disk's old bytes.

#![allow(clippy::disallowed_methods)]

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use ciborium::Value;
use entity_capability::ResourceTarget;
use entity_entity::Entity;
use entity_handler::{Handler, HandlerContext, HandlerResult};
use entity_hash::Hash;
use entity_local_files::{BundleEntry, LocalFilesHandler, RootConfigData};
use entity_store::{
    ContentStore, LocationIndex, MemoryContentStore, MemoryLocationIndex, NotifyingLocationIndex,
};

const PEER: &str = "2KHoAk7A5JmhygZJAdBua8iRD1CnBoJRfUBHgZeXNRTeFg";
const FILES: usize = 40;
/// Pulled while down: a new version of each of these.
const WRITTEN: std::ops::Range<usize> = 0..20;
/// Deleted while down, at the sender.
const DELETED: std::ops::Range<usize> = 20..25;

fn name(i: usize) -> String {
    format!("d{}/f{i:04}.txt", i % 4)
}

fn path(rel: &str) -> String {
    format!("/{PEER}/host/filesystem/r/{rel}")
}

struct Store {
    cs: Arc<dyn ContentStore>,
    inner: Arc<MemoryLocationIndex>,
    li: Arc<NotifyingLocationIndex>,
}

impl Store {
    fn new() -> Self {
        let inner = Arc::new(MemoryLocationIndex::new());
        Store {
            cs: Arc::new(MemoryContentStore::new()),
            li: Arc::new(NotifyingLocationIndex::new(inner.clone(), Arc::new(|_| {}))),
            inner,
        }
    }

    /// A handler over this store, `root` configured as `r` — one process's life.
    async fn start(&self, root: &Path, read_only: bool) -> Arc<LocalFilesHandler> {
        let h = Arc::new(
            LocalFilesHandler::new(
                PEER,
                self.cs.clone(),
                self.li.clone(),
                entity_local_files::OwnState::nothing_on_disk(),
            )
            .with_pipeline(self.li.clone()),
        );
        h.add_root_async(
            "r",
            RootConfigData {
                filesystem_root: root.to_string_lossy().into_owned(),
                read_only,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        h
    }

    /// The file entry of `bytes`, its blob and chunks held and bound, as a pull's byte leg leaves them.
    async fn entry_of(&self, bytes: &[u8]) -> Hash {
        let blob = entity_content::create_blob(&self.cs, bytes).unwrap();
        let blob_entity = self.cs.load(&blob).await.unwrap().unwrap();
        let (_, chunks) = entity_content::blob_entity_chunk_hashes(&blob_entity).unwrap();
        for h in std::iter::once(blob).chain(chunks) {
            let hex: String = h.to_bytes().iter().map(|b| format!("{b:02x}")).collect();
            self.inner.set(&format!("/{PEER}/system/content/{hex}"), h);
        }
        let e = BundleEntry::File {
            content: blob,
            executable: false,
        };
        self.cs.put(e.to_entity().unwrap()).unwrap()
    }

    async fn pending(&self) -> Vec<String> {
        // One record per pending write, beneath the head (§5.6's split).
        let mut out = Vec::new();
        for e in self.li.list(&format!(
            "/{PEER}/system/config/host/filesystem/watch/r/disk-state/pending/"
        )) {
            let ent = self.cs.load(&e.hash).await.unwrap().unwrap();
            let v: Value = ciborium::from_reader(ent.data.as_slice()).unwrap();
            if let Some(p) = v
                .as_map()
                .unwrap()
                .iter()
                .find(|(k, _)| k.as_text() == Some("path"))
                .and_then(|(_, p)| p.as_text().map(str::to_string))
            {
                out.push(p);
            }
        }
        out
    }
}

async fn watch(h: &LocalFilesHandler, action: &str) -> HandlerResult {
    let execute = Entity::new(
        "system/protocol/execute",
        entity_ecf::to_ecf(&Value::Map(vec![])),
    )
    .unwrap();
    let params = Entity::new(
        "host/filesystem/watch-request",
        entity_ecf::to_ecf(&Value::Map(vec![(
            entity_ecf::text("action"),
            entity_ecf::text(action),
        )])),
    )
    .unwrap();
    let ctx = HandlerContext::builder(execute, params)
        .operation("watch")
        .pattern(format!("/{PEER}/host/filesystem"))
        .resource_target(ResourceTarget {
            targets: vec![format!("/{PEER}/host/filesystem/r")],
            exclude: vec![],
        })
        .build();
    h.handle(&common::literal_as(ctx, PEER)).await.unwrap()
}

fn seen_file(root: &Path) -> PathBuf {
    root.join(".entity/host-filesystem/seen")
}

/// What recovery keeps for `rel`: `{millis}-{rel with '/' as %2F}` (§5.4, A14-1).
fn recovered(root: &Path, rel: &str) -> Vec<PathBuf> {
    let suffix = format!("-{}", rel.replace('/', "%2F"));
    std::fs::read_dir(root.join(".entity/host-filesystem/recovery"))
        .map(|rd| {
            rd.flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.ends_with(&suffix))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// How a process starts its watcher: the `watch` operation, or `start_watcher` (boot, the SDK).
#[derive(Debug, Clone, Copy)]
enum Road {
    Watch,
    Boot,
}

async fn start_watching(h: &LocalFilesHandler, road: Road) {
    match road {
        Road::Watch => assert_eq!(watch(h, "start").await.status, 200, "the start"),
        Road::Boot => h.start_watcher("r", 50).await.expect("the start"),
    }
}

/// ⛔ Each road that starts a watcher (`watch` was wired, `start_watcher` was not, once).
#[tokio::test]
async fn hfs_26_start_arm_a_write_missed_while_down_is_pending_and_never_rolled_back() {
    for road in [Road::Watch, Road::Boot] {
        missed_while_down(road).await;
    }
}

async fn missed_while_down(road: Road) {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("root");
    for i in 0..FILES {
        let p = root.join(name(i));
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, format!("v1 {i}")).unwrap();
    }
    let store = Store::new();

    // The first process indexes the root, keeps what it saw, and stops.
    let first = store.start(&root, false).await;
    start_watching(&first, road).await;
    let v1: Vec<Hash> = (0..FILES)
        .map(|i| {
            store
                .li
                .get(&path(&name(i)))
                .expect("fixture: the walk bound every file")
        })
        .collect();
    let mut kept = false;
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if std::fs::read(seen_file(&root)).is_ok_and(|b| !b.is_empty()) {
            kept = true;
            break;
        }
    }
    assert!(
        kept,
        "{road:?}: A15-1: what this peer saw on its disk was never kept there"
    );
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(watch(&first, "stop").await.status, 200, "fixture: stopped");
    drop(first);

    // While down: a pull binds new versions and deletions, and their events die with the process.
    let mut v2 = Vec::new();
    for i in WRITTEN {
        let e = store.entry_of(format!("v2 {i}").as_bytes()).await;
        store.inner.set(&path(&name(i)), e);
        v2.push(e);
    }
    for i in DELETED {
        store.inner.remove(&path(&name(i)));
    }

    // The next process starts.
    let second = store.start(&root, false).await;
    start_watching(&second, road).await;

    for i in WRITTEN {
        assert_eq!(
            store.li.get(&path(&name(i))),
            Some(v2[i]),
            "⛔ {road:?}: A15-1: the start indexed the old disk file over the pulled binding at {} \
             — the incoming version rolled back (was {:?})",
            name(i),
            v1[i]
        );
        assert_eq!(
            std::fs::read_to_string(root.join(name(i))).unwrap(),
            format!("v1 {i}"),
            "a found write is admitted for nobody: never written under the owner's authority"
        );
    }
    let mut want: Vec<String> = WRITTEN
        .map(|i| format!("host/filesystem/r/{}", name(i)))
        .collect();
    want.sort();
    let mut pending = store.pending().await;
    pending.sort();
    assert_eq!(
        pending, want,
        "A14-2: every missed write is pending, and nothing else is"
    );

    for i in DELETED {
        assert_eq!(
            store.li.get(&path(&name(i))),
            None,
            "⛔ A15-3: a deletion missed while down was bound again at {}, and would go back to \
             the sender undone",
            name(i)
        );
        assert!(
            !root.join(name(i)).exists(),
            "A15-3: a missed deletion is applied as a reverse delete"
        );
        let kept = recovered(&root, &name(i));
        assert_eq!(kept.len(), 1, "A15-3: {} is kept for recovery", name(i));
        assert_eq!(
            std::fs::read_to_string(&kept[0]).unwrap(),
            format!("v1 {i}")
        );
    }
    for (i, seen) in v1.iter().enumerate().skip(DELETED.end) {
        assert_eq!(
            store.li.get(&path(&name(i))),
            Some(*seen),
            "an unmoved path stays"
        );
    }
}

/// A15-1: *"A read-only root keeps none: nothing is reverse-written there."*
#[tokio::test]
async fn a_read_only_root_keeps_no_record_of_what_was_seen() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("root");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("a.txt"), "a").unwrap();
    let store = Store::new();
    let h = store.start(&root, true).await;
    assert_eq!(watch(&h, "start").await.status, 200, "fixture: indexed");
    assert!(store.li.get(&path("a.txt")).is_some(), "fixture: bound");
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert!(
        !seen_file(&root).exists(),
        "a read-only root kept a record of what it saw"
    );
    assert!(
        !root.join(".entity").exists(),
        "a read-only root grew the host's state"
    );
}
