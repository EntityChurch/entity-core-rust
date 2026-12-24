//! ⛔ `HFS-27` (EXTENSION-HOST-FILESYSTEM Am. 14 A14-3): **one event for a directory is not
//! evidence for each file under it.** A directory renamed out of a root, or within it, is one
//! event naming none of its files; the handler reconciles the root as an enumeration would, under
//! 18.1's identity check and 18.2's hold. go `-20-j` G-20j-4: at rust the files under a directory
//! moved out stayed bound — the flush unbound the directory's own path, where nothing was bound.
//!
//! The watcher runs, so each move reaches it as `notify` delivers it.
//!
//! **Mutation:** the watcher task's `if left { rescan(..) }` removed — only the directory's own
//! path is unbound, and its files stay bound: all three rows red (row 3 because no enumeration
//! runs, so nothing is held for the owner either).

#![allow(clippy::disallowed_methods)]

mod common;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use ciborium::Value;
use entity_capability::ResourceTarget;
use entity_entity::Entity;
use entity_handler::{Handler, HandlerContext, HandlerResult};
use entity_hash::Hash;
use entity_local_files::{LocalFilesHandler, RootConfigData, WatcherConfigData};
use entity_store::{ContentStore, LocationIndex, MemoryContentStore, MemoryLocationIndex};

const PEER: &str = "2KHoAk7A5JmhygZJAdBua8iRD1CnBoJRfUBHgZeXNRTeFg";

struct Rig {
    h: Arc<LocalFilesHandler>,
    cs: Arc<dyn ContentStore>,
    li: Arc<dyn LocationIndex>,
    tmp: tempfile::TempDir,
    root: PathBuf,
}

impl Rig {
    /// A root `r` holding `keep` files under `keep/` and `moving` under `moved/`, watched.
    async fn watching(keep: usize, moving: usize) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        for (dir, n) in [("keep", keep), ("moved", moving)] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
            for i in 0..n {
                std::fs::write(
                    root.join(dir).join(format!("f{i:02}")),
                    format!("{dir} {i}"),
                )
                .unwrap();
            }
        }
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let h = Arc::new(LocalFilesHandler::new(
            PEER,
            cs.clone(),
            li.clone(),
            entity_local_files::OwnState::nothing_on_disk(),
        ));
        h.add_root_async(
            "r",
            RootConfigData {
                filesystem_root: root.to_string_lossy().into_owned(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let rig = Rig {
            h,
            cs,
            li,
            tmp,
            root,
        };
        assert_eq!(rig.watch("start").await.status, 200, "fixture: watching");
        assert_eq!(
            rig.bound_under("moved/"),
            moving,
            "fixture: the walk bound every file"
        );
        rig
    }

    fn bound_under(&self, dir: &str) -> usize {
        self.li
            .list(&format!("/{PEER}/host/filesystem/r/{dir}"))
            .len()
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

    async fn state(&self) -> WatcherConfigData {
        let h: Hash = self
            .li
            .get(&format!("/{PEER}/system/config/host/filesystem/watch/r"))
            .expect("the watcher state");
        WatcherConfigData::from_entity(&self.cs.load(&h).await.unwrap().unwrap()).unwrap()
    }

    /// Wait until `done` holds, for up to ten seconds: the debounce, then the rescan.
    async fn until(&self, done: impl Fn(&Self) -> bool) {
        for _ in 0..200 {
            if done(self) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

/// Row 1: a directory of 30 renamed out of the root — all 30 unbound, the other 70 kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hfs_27_a_directory_renamed_out_unbinds_every_file_under_it() {
    let rig = Rig::watching(70, 30).await;
    std::fs::rename(rig.root.join("moved"), rig.tmp.path().join("outside")).unwrap();
    rig.until(|r| r.bound_under("moved/") == 0).await;
    assert_eq!(
        rig.bound_under("moved/"),
        0,
        "⛔ A14-3: the files under a directory that left the root stayed bound"
    );
    assert_eq!(
        rig.bound_under("keep/"),
        70,
        "control: nothing else unbound"
    );
    let _ = rig.watch("stop").await;
}

/// Row 2: renamed within the root — bound at the new paths, unbound at the old.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hfs_27_a_directory_renamed_within_is_bound_where_it_went() {
    let rig = Rig::watching(70, 30).await;
    std::fs::rename(rig.root.join("moved"), rig.root.join("went")).unwrap();
    rig.until(|r| r.bound_under("moved/") == 0 && r.bound_under("went/") == 30)
        .await;
    assert_eq!(rig.bound_under("went/"), 30, "bound at the new paths");
    assert_eq!(
        rig.bound_under("moved/"),
        0,
        "⛔ A14-3: still bound at the old paths after the directory moved"
    );
    let _ = rig.watch("stop").await;
}

/// Row 3: a directory holding more than `max_unbind_fraction` of the root renamed out — held for
/// the owner (18.2), nothing unbound.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hfs_27_a_directory_holding_most_of_the_root_is_held() {
    let rig = Rig::watching(10, 30).await;
    std::fs::rename(rig.root.join("moved"), rig.tmp.path().join("outside")).unwrap();
    let mut state = rig.state().await;
    for _ in 0..200 {
        if state.status == "held" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        state = rig.state().await;
    }
    assert_eq!(
        state.status, "held",
        "18.2: the mass unbind waits for the owner"
    );
    assert_eq!(state.held_unbinds, Some(30));
    assert_eq!(rig.bound_under("moved/"), 30, "18.2: nothing unbound");
    let _ = rig.watch("stop").await;
}
