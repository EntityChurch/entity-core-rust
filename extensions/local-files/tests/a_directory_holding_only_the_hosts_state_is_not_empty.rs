//! ⛔ `HFS-25`'s A15-2 arm (EXTENSION-HOST-FILESYSTEM Am. 15 A15-2): **a directory that holds the
//! reserved directory is not empty** — never bound as an empty directory, never removed as one. A
//! `.entity/` holding nothing but `host-filesystem/` read as empty at one kernel (go, found by
//! `HFS-26` on the wire: the peer's own `seen` file made a `.entity/` at every sender), was bound
//! as an empty-directory entry, and every replica was handed a `.entity/` it never had.
//!
//! Two arms, as the row reads: the pair planted under `sub/.entity/` and nothing beside it (the
//! walk's arm); and `.entity/notes.txt` deleted from elsewhere, leaving its parent holding only the
//! host's state — the recovery copy of that very file and the `seen` record (the cleanup's arm).
//!
//! **Mutation:** the reserved directory read as absent when deciding whether its parent is empty
//! (`entry::dir_is_empty` skipping `is_own_state_entry`) → both arms red, each `.entity` bound as a
//! directory entry. ⚠ The same reading in `reverse::remove_emptied_parents` leaves the directory
//! on the disk regardless: its `remove_dir` cannot remove a directory with anything in it, so the
//! cleanup's arm goes red through the binding, not the removal.

#![allow(clippy::disallowed_methods)]

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use ciborium::Value;
use entity_capability::ResourceTarget;
use entity_entity::Entity;
use entity_handler::{Handler, HandlerContext, HandlerResult};
use entity_local_files::{start_reverse_write, LocalFilesHandler, RootConfigData};
use entity_store::{
    LocationIndex, MemoryContentStore, MemoryLocationIndex, NotifyingLocationIndex,
};
use tokio::sync::broadcast;

const PEER: &str = "2KHoAk7A5JmhygZJAdBua8iRD1CnBoJRfUBHgZeXNRTeFg";
const NESTED: &str = "sub/.entity/host-filesystem/x.txt";
const NOTES: &str = ".entity/notes.txt";

struct Rig {
    h: Arc<LocalFilesHandler>,
    li: Arc<NotifyingLocationIndex>,
    _tmp: tempfile::TempDir,
    root: PathBuf,
}

fn plant(root: &Path, rel: &str, bytes: &str) {
    let p = root.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, bytes).unwrap();
}

impl Rig {
    async fn new(planted: &[(&str, &str)]) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        for (rel, bytes) in planted {
            plant(&root, rel, bytes);
        }
        let (tx, rx) = broadcast::channel(256);
        let li = Arc::new(NotifyingLocationIndex::new(
            Arc::new(MemoryLocationIndex::new()),
            Arc::new(move |e| {
                let _ = tx.send(e);
            }),
        ));
        let h = Arc::new(
            LocalFilesHandler::new(
                PEER,
                Arc::new(MemoryContentStore::new()),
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
            li,
            _tmp: tmp,
            root,
        }
    }

    fn path(&self, rel: &str) -> String {
        format!("/{PEER}/host/filesystem/r/{rel}")
    }

    async fn watch(&self, action: &str) -> HandlerResult {
        let params = Entity::new(
            "host/filesystem/watch-request",
            entity_ecf::to_ecf(&Value::Map(vec![(
                entity_ecf::text("action"),
                entity_ecf::text(action),
            )])),
        )
        .unwrap();
        let execute = Entity::new(
            "system/protocol/execute",
            entity_ecf::to_ecf(&Value::Map(vec![])),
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

    /// Polls `done` for up to three seconds.
    async fn until(&self, mut done: impl FnMut() -> bool) -> bool {
        for _ in 0..60 {
            if done() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        done()
    }

    /// What recovery keeps for `rel`: `{millis}-{rel with '/' as %2F}` (§5.4, A14-1).
    fn recovered(&self, rel: &str) -> usize {
        let suffix = format!("-{}", rel.replace('/', "%2F"));
        std::fs::read_dir(self.root.join(".entity/host-filesystem/recovery"))
            .map(|rd| {
                rd.flatten()
                    .filter(|e| e.file_name().to_string_lossy().ends_with(&suffix))
                    .count()
            })
            .unwrap_or(0)
    }
}

impl Rig {
    /// Watching, with the peer's own `seen` record written (A15-1): what makes a `.entity/` on
    /// every writable root.
    async fn started(planted: &[(&str, &str)]) -> Self {
        let rig = Rig::new(planted).await;
        assert_eq!(rig.watch("start").await.status, 200, "fixture: enumerated");
        assert!(
            rig.until(|| rig.root.join(".entity/host-filesystem/seen").exists())
                .await,
            "fixture: the peer keeps what it saw in its own state (A15-1)"
        );
        rig
    }
}

/// The walk's arm: `sub/.entity/` holds the pair and nothing else.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hfs_25_a15_2_a_directory_holding_only_the_pair_is_never_bound_as_empty() {
    let rig = Rig::started(&[("a.txt", "a"), (NESTED, "nested")]).await;
    rig.h.rescan_root("r").await.unwrap();
    assert!(
        rig.li.get(&rig.path("a.txt")).is_some(),
        "control: a.txt is bound"
    );
    for dir in ["sub/.entity", ".entity"] {
        assert_eq!(
            rig.li.get(&rig.path(dir)),
            None,
            "⛔ A15-2: `{dir}/`, holding only the host's state, was bound as an empty directory"
        );
    }
    assert_eq!(
        std::fs::read_to_string(rig.root.join(NESTED)).unwrap(),
        "nested",
        "the planted state is neither served nor removed"
    );
    let _ = rig.watch("stop").await;
}

/// The cleanup's arm: a deletion from elsewhere empties `.entity/` of everything but the pair.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hfs_25_a15_2_a_deletion_that_leaves_only_the_pair_leaves_its_parent_in_place() {
    let rig = Rig::started(&[("a.txt", "a"), (NOTES, "notes")]).await;
    assert!(
        rig.li.get(&rig.path(NOTES)).is_some(),
        "fixture: `.entity/notes.txt` is the project's own, and bound"
    );
    rig.li.remove(&rig.path(NOTES));
    assert!(
        rig.until(|| !rig.root.join(NOTES).exists() && rig.recovered(NOTES) == 1)
            .await,
        "fixture: the deletion arrived, and its file is kept for recovery (§5.4)"
    );
    tokio::time::sleep(Duration::from_millis(600)).await; // the watcher's turn at `.entity/`
    rig.h.rescan_root("r").await.unwrap();
    assert!(
        rig.root.join(".entity/host-filesystem/seen").is_file() && rig.recovered(NOTES) == 1,
        "⛔ A15-2: the cleanup removed `.entity/` and the host's state with it"
    );
    assert_eq!(
        rig.li.get(&rig.path(".entity")),
        None,
        "⛔ A15-2: `.entity/`, left holding only the host's state, was bound as an empty directory"
    );
    let _ = rig.watch("stop").await;
}
