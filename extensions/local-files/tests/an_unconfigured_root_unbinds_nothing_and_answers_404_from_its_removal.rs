//! ⛔ `HFS-23` and `HFS-24` (EXTENSION-HOST-FILESYSTEM Amendments 11, 12 and 13; arch `-20-l`
//! A-20l-3): **an absence is evidence only against what this peer saw on its own disk**, and
//! **unconfiguring a root unbinds nothing, and the root answers `404 root_mapping_not_found` from
//! its removal** — never only after a restart (A13-2). Here a root's mapping was cached at mount
//! and dropped only when a mount was refused, so a root whose configuration was unbound while
//! the peer ran was still served, and still watched, until the next start.
//!
//! **Mutations, run:** `HFS-23` — `gone_from_disk` without its evidence test (*every bound path
//! absent from the enumeration is unbound*) → RED. `HFS-24` — the configuration's removal ignored
//! (no `drop_if_unconfigured`) → RED (`read` answers 200); the projection unbound when the root
//! is removed → RED.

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
use entity_local_files::{start_reverse_write, BundleEntry, LocalFilesHandler, RootConfigData};
use entity_store::{
    ContentStore, LocationIndex, MemoryContentStore, MemoryLocationIndex, NotifyingLocationIndex,
    TreeChangeEvent,
};
use tokio::sync::broadcast;

const PEER: &str = "2KHoAk7A5JmhygZJAdBua8iRD1CnBoJRfUBHgZeXNRTeFg";

struct Rig {
    h: Arc<LocalFilesHandler>,
    cs: Arc<dyn ContentStore>,
    li: Arc<NotifyingLocationIndex>,
    tx: broadcast::Sender<TreeChangeEvent>,
    _tmp: tempfile::TempDir,
    root: PathBuf,
}

impl Rig {
    async fn new(read_only: bool) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("a.txt"), b"seen here").unwrap();
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let (tx, rx) = broadcast::channel(1024);
        let announce = tx.clone();
        let li = Arc::new(NotifyingLocationIndex::new(
            Arc::new(MemoryLocationIndex::new()),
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
                read_only,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        start_reverse_write(h.clone(), rx);
        h.start_watcher("r", 10).await.unwrap();
        Rig {
            h,
            cs,
            li,
            tx,
            _tmp: tmp,
            root,
        }
    }

    fn path(&self, rel: &str) -> String {
        format!("/{PEER}/host/filesystem/r/{rel}")
    }

    /// A file entity of `bytes`, its blob held here, bound from elsewhere: no writer.
    fn deliver(&self, rel: &str, bytes: &[u8]) -> Hash {
        let blob = entity_content::create_blob(&self.cs, bytes).unwrap();
        let e = BundleEntry::File {
            content: blob,
            executable: false,
        };
        let h = self.cs.put(e.to_entity().unwrap()).unwrap();
        self.li.set(&self.path(rel), h);
        h
    }

    /// The `hold` the root's watcher state names, if any (§6.4).
    async fn hold(&self) -> Option<String> {
        let h = self
            .li
            .get(&format!("/{PEER}/system/config/host/filesystem/watch/r"))?;
        let e = self.cs.load(&h).await.unwrap()?;
        let v: Value = ciborium::from_reader(e.data.as_slice()).unwrap();
        v.as_map()?
            .iter()
            .find(|(k, _)| k.as_text() == Some("hold"))
            .and_then(|(_, v)| v.as_text().map(str::to_string))
    }

    async fn op(&self, op: &str, target: &str, params: Entity) -> HandlerResult {
        let execute = Entity::new(
            "system/protocol/execute",
            entity_ecf::to_ecf(&Value::Map(vec![])),
        )
        .unwrap();
        let ctx = HandlerContext::builder(execute, params)
            .operation(op)
            .pattern(format!("/{PEER}/host/filesystem"))
            .resource_target(ResourceTarget {
                targets: vec![format!("/{PEER}/host/filesystem/{target}")],
                exclude: vec![],
            })
            .build();
        self.h.handle(&common::literal_as(ctx, PEER)).await.unwrap()
    }
}

fn none() -> Entity {
    Entity::new("primitive/any", entity_ecf::to_ecf(&Value::Null)).unwrap()
}

fn pair(r: &HandlerResult) -> (u32, String) {
    let v: Value = ciborium::from_reader(r.result.data.as_slice()).unwrap();
    let code = v
        .as_map()
        .and_then(|m| {
            m.iter()
                .find(|(k, _)| k.as_text() == Some("code"))
                .and_then(|(_, c)| c.as_text().map(str::to_string))
        })
        .unwrap_or_default();
    (r.status, code)
}

async fn settle() {
    tokio::time::sleep(Duration::from_millis(200)).await;
}

/// `HFS-23` (A11-1): a read-only root holding one file; a second file is bound under it by a
/// delivery; a rescan runs. The delivery stays bound, nothing is held, and the first file is
/// still unbound once it is removed from the disk.
#[tokio::test]
async fn hfs_23_a_read_only_root_never_unbinds_a_delivery_it_never_saw() {
    let rig = Rig::new(true).await;
    settle().await;
    let seen = rig.li.get(&rig.path("a.txt"));
    assert!(
        seen.is_some(),
        "fixture: the watcher bound the file it read"
    );
    let delivered = rig.deliver("b.txt", b"never on this disk");
    settle().await;
    assert!(
        !rig.root.join("b.txt").exists(),
        "fixture: a read-only root writes no delivery (§5.2)"
    );

    rig.h.rescan_root("r").await.unwrap();
    assert_eq!(
        rig.li.get(&rig.path("b.txt")),
        Some(delivered),
        "⛔ an enumeration unbound a delivery that never reached this disk"
    );
    assert_eq!(
        rig.hold().await,
        None,
        "⛔ the delivery was counted toward a hold"
    );

    std::fs::remove_file(rig.root.join("a.txt")).unwrap();
    settle().await;
    rig.h.rescan_root("r").await.unwrap();
    assert_eq!(
        rig.li.get(&rig.path("a.txt")),
        None,
        "control: the file this peer saw on its disk, gone from it, is unbound"
    );
    assert_eq!(rig.li.get(&rig.path("b.txt")), Some(delivered));
}

/// `HFS-24` (A12-1, A13-2): a root holding one file that was read; its configuration is unbound
/// in the tree while the peer runs. The file entity stays bound, no tree change removes it,
/// every operation under the root answers `404 root_mapping_not_found` from then on, and its
/// watcher brings nothing in.
#[tokio::test]
async fn hfs_24_an_unconfigured_root_unbinds_nothing_and_answers_404_from_its_removal() {
    let rig = Rig::new(false).await;
    settle().await;
    let bound = rig.li.get(&rig.path("a.txt"));
    assert!(bound.is_some(), "fixture: the file is bound");
    assert_eq!(
        rig.op("read", "r/a.txt", none()).await.status,
        200,
        "fixture: the root is served"
    );

    let mut events = rig.tx.subscribe();
    rig.li
        .remove(&format!("/{PEER}/system/config/host/filesystem/root/r"));
    let mut answered = (0, String::new());
    for _ in 0..100 {
        answered = pair(&rig.op("read", "r/a.txt", none()).await);
        if answered.0 == 404 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        answered,
        (404, "root_mapping_not_found".into()),
        "⛔ A13-2: a root whose configuration was removed is still served"
    );

    let get_request = entity_local_files::GetRequestData {
        blob_hash: Hash::compute("t", b"blob"),
        hashes: vec![Hash::compute("t", b"chunk")],
    }
    .to_entity()
    .unwrap();
    for (op, target, params) in [
        ("read", "r/a.txt", none()),
        ("write", "r/new.txt", none()),
        ("list", "r/", none()),
        ("delete", "r/a.txt", none()),
        ("get-request", "r/a.txt", get_request),
        (
            "watch",
            "r",
            Entity::new("primitive/any", entity_ecf::to_ecf(&Value::Map(vec![]))).unwrap(),
        ),
    ] {
        assert_eq!(
            pair(&rig.op(op, target, params).await),
            (404, "root_mapping_not_found".into()),
            "every operation under the root: {op}"
        );
    }

    std::fs::write(rig.root.join("after.txt"), b"x").unwrap();
    std::fs::write(rig.root.join("a.txt"), b"changed after").unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        rig.li.get(&rig.path("after.txt")),
        None,
        "its watcher brings nothing in (A12-1)"
    );
    assert_eq!(
        rig.li.get(&rig.path("a.txt")),
        bound,
        "⛔ A12-1: the projection stays bound, unchanged"
    );
    while let Ok(e) = events.try_recv() {
        assert!(
            !(e.path.starts_with(&rig.path("")) && e.new_hash.is_none()),
            "⛔ A12-1: a tree change removed {} after the root was unconfigured",
            e.path
        );
    }
}
