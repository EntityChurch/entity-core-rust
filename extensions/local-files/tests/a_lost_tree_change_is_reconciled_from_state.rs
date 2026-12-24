//! ⛔ `HFS-26` (EXTENSION-HOST-FILESYSTEM Am. 14 A14-2): **a lost tree change is reconciled from
//! state, and the write it finds is admitted for nobody.** go `-20-j` G-20j-3: a rust receiver
//! wrote 81 of a 300-file pull — the reverse write read the peer's 256-slot broadcast and
//! `continue`d past a lag, so every change the broadcast skipped was a file nobody wrote, and the
//! next rescan that re-read the disk indexed the old bytes over the new binding.
//!
//! The drop is forced as `HFS-14` forces an overflow: 300 changes are announced into an 8-slot
//! broadcast before the loop can read any. Then each file is touched (its bytes kept) so the
//! rescan re-reads it rather than trusting the stat cache, as a restart does.
//!
//! **Mutation:** the loop's `reconcile_from_state` call removed → nothing pending, and the rescan
//! binds the old bytes at every missed path (the rollback the row forbids).

#![allow(clippy::disallowed_methods)]

mod common;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use ciborium::Value;
use entity_capability::ResourceTarget;
use entity_entity::Entity;
use entity_handler::{Handler, HandlerContext, HandlerResult, WriterSnapshot};
use entity_hash::Hash;
use entity_local_files::{start_reverse_write, BundleEntry, LocalFilesHandler, RootConfigData};
use entity_store::{
    ChangeType, ContentStore, ExecutionContext, LocationIndex, MemoryContentStore,
    MemoryLocationIndex, NotifyingLocationIndex, TreeChangeEvent, WriterAuthority,
};
use tokio::sync::broadcast;

const PEER: &str = "2KHoAk7A5JmhygZJAdBua8iRD1CnBoJRfUBHgZeXNRTeFg";
const FILES: usize = 300;
const SLOTS: usize = 8;

struct Rig {
    h: Arc<LocalFilesHandler>,
    cs: Arc<dyn ContentStore>,
    inner: Arc<MemoryLocationIndex>,
    li: Arc<NotifyingLocationIndex>,
    tx: broadcast::Sender<TreeChangeEvent>,
    _tmp: tempfile::TempDir,
    root: PathBuf,
}

fn name(i: usize) -> String {
    format!("d{:02}/f{i:04}.txt", i % 10)
}

impl Rig {
    async fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        for i in 0..FILES {
            let p = root.join(name(i));
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, format!("v1 {i}")).unwrap();
        }
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let inner = Arc::new(MemoryLocationIndex::new());
        let (tx, rx) = broadcast::channel::<TreeChangeEvent>(SLOTS);
        let announce = tx.clone();
        let li = Arc::new(NotifyingLocationIndex::new(
            inner.clone(),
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
                filesystem_root: root.to_string_lossy().into_owned(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        start_reverse_write(h.clone(), rx);
        Rig {
            h,
            cs,
            inner,
            li,
            tx,
            _tmp: tmp,
            root,
        }
    }

    fn path(&self, rel: &str) -> String {
        format!("/{PEER}/host/filesystem/r/{rel}")
    }

    fn bound(&self, rel: &str) -> Option<Hash> {
        self.li.get(&self.path(rel))
    }

    /// The file entry of `bytes`, its blob and chunks held and bound in `system/content`, as the
    /// byte leg of a pull leaves them (unannounced: what is under test is the file's change).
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

    async fn watch(&self, action: &str) -> HandlerResult {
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
        self.h.handle(&common::literal_as(ctx, PEER)).await.unwrap()
    }

    /// `rel` bound to `entry` by a pull the peer made for itself (§6.8 row 3), announced — the
    /// binding with its writer, as revision's working-tree write carries one. Synchronous: no
    /// await between two of these, so the loop reads none of them until the caller yields.
    fn pulled(&self, rel: &str, entry: Hash) {
        let previous = self.inner.get(&self.path(rel));
        self.inner.set(&self.path(rel), entry);
        let execute = Entity::new(
            "system/protocol/execute",
            entity_ecf::to_ecf(&Value::Map(vec![])),
        )
        .unwrap();
        let ctx = HandlerContext::builder(execute.clone(), execute)
            .peer_root(true)
            .build();
        let _ = self.tx.send(TreeChangeEvent {
            path: self.path(rel),
            hash: entry,
            previous_hash: previous,
            new_hash: Some(entry),
            change_type: ChangeType::Modified,
            context: Some(ExecutionContext {
                writer: Some(WriterAuthority::new(WriterSnapshot::of(&ctx, PEER))),
                ..Default::default()
            }),
        });
    }

    /// §5.6's record, read off the tree: each pending path.
    async fn pending(&self) -> Vec<String> {
        let Some(h) = self.li.get(&format!(
            "/{PEER}/system/config/host/filesystem/watch/r/disk-state"
        )) else {
            return Vec::new();
        };
        let ent = self.cs.load(&h).await.unwrap().unwrap();
        let v: Value = ciborium::from_reader(ent.data.as_slice()).unwrap();
        v.as_map()
            .unwrap()
            .iter()
            .find(|(k, _)| k.as_text() == Some("pending"))
            .and_then(|(_, v)| v.as_array().cloned())
            .unwrap_or_default()
            .iter()
            .filter_map(|row| {
                row.as_map()?
                    .iter()
                    .find(|(k, _)| k.as_text() == Some("path"))
                    .and_then(|(_, p)| p.as_text().map(str::to_string))
            })
            .collect()
    }

    fn on_disk(&self, rel: &str) -> String {
        std::fs::read_to_string(self.root.join(rel)).unwrap()
    }
}

#[tokio::test]
async fn hfs_26_a_lost_tree_change_is_pending_for_nobody_and_never_rolled_back() {
    let rig = Rig::new().await;
    assert_eq!(rig.watch("start").await.status, 200, "fixture: indexed");
    assert_eq!(rig.watch("stop").await.status, 200, "fixture: stopped");
    let v1: Vec<Hash> = (0..FILES)
        .map(|i| {
            rig.bound(&name(i))
                .expect("fixture: the walk bound every file")
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(300)).await;

    // The pull: 300 new versions announced into 8 slots before the loop reads one.
    let mut v2 = Vec::with_capacity(FILES);
    for i in 0..FILES {
        v2.push(rig.entry_of(format!("v2 {i}").as_bytes()).await);
    }
    for (i, entry) in v2.iter().enumerate() {
        rig.pulled(&name(i), *entry);
    }
    let mut pending = Vec::new();
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        pending = rig.pending().await;
        let written = (0..FILES)
            .filter(|i| rig.on_disk(&name(*i)) == format!("v2 {i}"))
            .count();
        if !pending.is_empty() && pending.len() + written == FILES {
            break;
        }
    }
    let missed: Vec<usize> = (0..FILES)
        .filter(|i| rig.on_disk(&name(*i)) == format!("v1 {i}"))
        .collect();
    assert!(
        !missed.is_empty() && missed.len() < FILES,
        "fixture: the broadcast dropped some of the pull and delivered the rest ({} missed)",
        missed.len()
    );
    let mut want: Vec<String> = missed
        .iter()
        .map(|i| format!("host/filesystem/r/{}", name(*i)))
        .collect();
    want.sort();
    pending.sort();
    assert_eq!(
        pending, want,
        "A14-2: every missed write is pending (§5.6), and nothing else is"
    );

    // A restart's stat cache is empty; a touch that keeps the bytes misses it the same way.
    let later = SystemTime::now() + Duration::from_secs(5);
    for i in &missed {
        std::fs::File::options()
            .write(true)
            .open(rig.root.join(name(*i)))
            .unwrap()
            .set_modified(later)
            .unwrap();
    }
    rig.h.rescan_root("r").await.unwrap();
    for (i, entry) in v2.iter().enumerate() {
        assert_eq!(
            rig.bound(&name(i)),
            Some(*entry),
            "⛔ A14-2: the rescan indexed the old disk file over the pulled binding at {} — the \
             incoming version rolled back (was {:?})",
            name(i),
            v1[i]
        );
    }
    let i = missed[0];
    assert_eq!(
        rig.on_disk(&name(i)),
        format!("v1 {i}"),
        "⛔ a found write is admitted for nobody: never written under the owner's authority"
    );

    // It lands when its path is written again.
    let v3 = rig.entry_of(format!("v3 {i}").as_bytes()).await;
    rig.pulled(&name(i), v3);
    let mut landed = String::new();
    for _ in 0..60 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        landed = rig.on_disk(&name(i));
        if landed == format!("v3 {i}") {
            break;
        }
    }
    assert_eq!(
        landed,
        format!("v3 {i}"),
        "a later write of a missed path lands"
    );
}
