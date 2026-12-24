//! ⛔ `HFS-25` at A14-1's name (EXTENSION-HOST-FILESYSTEM Am. 13 A13-1 as amended by Am. 14
//! A14-1): **a root's own state is `.entity/host-filesystem/`, and the reserved unit is the PAIR** —
//! a segment `.entity` immediately followed by `host-filesystem`, at any depth, whether or not
//! this handler wrote it. `.entity` alone is not reserved: a repository's `.entity/build.toml`
//! is its own content and syncs.
//!
//! Layout, put there on the disk and never by this peer:
//! ```text
//! a.txt                                       bound
//! .entity/build.toml                          bound (the new arm)
//! .entity/host-filesystem/recovery/planted    reserved (the planted arm)
//! sub/.entity/notes.txt                       bound
//! sub/.entity/host-filesystem/x.txt           reserved (the nested arm)
//! .host-filesystem-trash/1-old.txt            a build before A14-1's: moved into recovery
//! ```
//!
//! **Mutations, each red:** *all of `.entity` reserved* (`is_own_state` and `is_own_state_entry`
//! matching `.entity` alone) → the `build.toml` arm; *only at the root's top* (the pair matched
//! at the first two segments only, and the entry rule only where the directory is `.entity`
//! itself) → the nested arm. *Only a directory this handler wrote* has no code to mutate here:
//! nothing records what this handler wrote, so the pair is matched by name alone.

#![allow(clippy::disallowed_methods)]

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use ciborium::Value;
use entity_capability::ResourceTarget;
use entity_ecf::ValueExt;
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
const PLANTED: &str = ".entity/host-filesystem/recovery/planted";
const NESTED: &str = "sub/.entity/host-filesystem/x.txt";
const BUILD: &str = ".entity/build.toml";

struct Rig {
    h: Arc<LocalFilesHandler>,
    cs: Arc<dyn ContentStore>,
    inner: Arc<MemoryLocationIndex>,
    li: Arc<NotifyingLocationIndex>,
    tx: broadcast::Sender<TreeChangeEvent>,
    _tmp: tempfile::TempDir,
    root: PathBuf,
}

fn plant(root: &Path, rel: &str, bytes: &str) {
    let p = root.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, bytes).unwrap();
}

impl Rig {
    async fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        for (rel, bytes) in [
            ("a.txt", "a"),
            (BUILD, "[build]"),
            (PLANTED, "planted"),
            ("sub/.entity/notes.txt", "notes"),
            (NESTED, "nested"),
            (".host-filesystem-trash/1-old.txt", "old"),
        ] {
            plant(&root, rel, bytes);
        }
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let inner = Arc::new(MemoryLocationIndex::new());
        let (tx, rx) = broadcast::channel::<TreeChangeEvent>(256);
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

    fn bound(&self, rel: &str) -> bool {
        self.li.get(&self.path(rel)).is_some()
    }

    async fn op(&self, operation: &str, rel: &str, params: Entity) -> HandlerResult {
        let execute = Entity::new(
            "system/protocol/execute",
            entity_ecf::to_ecf(&Value::Map(vec![])),
        )
        .unwrap();
        let ctx = HandlerContext::builder(execute, params)
            .operation(operation)
            .pattern(format!("/{PEER}/host/filesystem"))
            .resource_target(ResourceTarget {
                targets: vec![format!("host/filesystem/r/{rel}")],
                exclude: vec![],
            })
            .build();
        self.h
            .handle(&common::literal(ctx, &self.h, PEER))
            .await
            .unwrap()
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

    /// `rel` bound to a file entry of `bytes` by the peer's own write (§6.8 row 3), its bytes
    /// held and bound in `system/content`, announced with its writer.
    async fn put(&self, rel: &str, bytes: &[u8]) {
        let blob = entity_content::create_blob(&self.cs, bytes).unwrap();
        let blob_entity = self.cs.load(&blob).await.unwrap().unwrap();
        let (_, chunks) = entity_content::blob_entity_chunk_hashes(&blob_entity).unwrap();
        for h in std::iter::once(blob).chain(chunks) {
            let hex: String = h.to_bytes().iter().map(|b| format!("{b:02x}")).collect();
            self.inner.set(&format!("/{PEER}/system/content/{hex}"), h);
        }
        let entry: Hash = self
            .cs
            .put(
                BundleEntry::File {
                    content: blob,
                    executable: false,
                }
                .to_entity()
                .unwrap(),
            )
            .unwrap();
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
            previous_hash: None,
            new_hash: Some(entry),
            change_type: ChangeType::Created,
            context: Some(ExecutionContext {
                writer: Some(WriterAuthority::new(WriterSnapshot::of(&ctx, PEER))),
                ..Default::default()
            }),
        });
    }
}

fn empty() -> Entity {
    Entity::new(
        "host/filesystem/empty",
        entity_ecf::to_ecf(&Value::Map(vec![])),
    )
    .unwrap()
}

fn listing(res: &HandlerResult) -> (Vec<String>, u64) {
    assert_eq!(res.status, 200, "fixture: the listing answers");
    let v: Value = ciborium::from_reader(res.result.data.as_slice()).unwrap();
    let names = v
        .get("children")
        .and_then(|x| x.as_array())
        .expect("children")
        .iter()
        .filter_map(|c| c.get("name").and_then(|n| n.as_text()).map(str::to_string))
        .collect();
    let total = v
        .get("total")
        .and_then(|t| t.as_integer())
        .and_then(|i| u64::try_from(i).ok())
        .expect("total");
    (names, total)
}

#[track_caller]
fn refused(res: &HandlerResult, what: &str) {
    let v: Value = ciborium::from_reader(res.result.data.as_slice()).unwrap();
    assert_eq!(
        (res.status, v.get("code").and_then(|c| c.as_text())),
        (403, Some("path_traversal_rejected")),
        "⛔ A14-1: {what} was served"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hfs_25_the_pair_is_reserved_at_any_depth_and_entity_alone_is_not() {
    let rig = Rig::new().await;
    assert_eq!(rig.watch("start").await.status, 200, "fixture: enumerated");
    for _ in 0..2 {
        assert!(rig.bound("a.txt"), "control: a.txt is bound");
        assert!(
            rig.bound(BUILD),
            "⛔ A14-1: `.entity` alone is not reserved — the project's build file is not bound"
        );
        assert!(
            rig.bound("sub/.entity/notes.txt"),
            "a nested `.entity` file is bound"
        );
        assert!(!rig.bound(PLANTED), "⛔ A14-1: the planted state was bound");
        assert!(!rig.bound(NESTED), "⛔ A14-1: the nested state was bound");
        rig.h.rescan_root("r").await.unwrap();
    }

    let (names, total) = listing(&rig.op("list", ".entity/", empty()).await);
    assert_eq!(
        (names, total),
        (vec!["build.toml".to_string()], 1),
        "⛔ A14-1: the listing of `.entity/` names or counts the state"
    );
    let (names, total) = listing(&rig.op("list", "sub/.entity/", empty()).await);
    assert_eq!(
        (names, total),
        (vec!["notes.txt".to_string()], 1),
        "⛔ A14-1: the listing of `sub/.entity/` names or counts the state"
    );
    refused(
        &rig.op("read", PLANTED, empty()).await,
        "a read of the planted state",
    );
    refused(
        &rig.op("read", NESTED, empty()).await,
        "a read of the nested state",
    );
    assert_eq!(
        rig.op("read", BUILD, empty()).await.status,
        200,
        "control: the build file reads"
    );

    // A tree put at the pair writes nothing to the disk; the same put beside it does.
    rig.put(".entity/host-filesystem/put.txt", b"put").await;
    rig.put("sub/.entity/host-filesystem/put.txt", b"put").await;
    rig.put(".entity/put.toml", b"put").await;
    let beside = rig.root.join(".entity/put.toml");
    for _ in 0..60 {
        if beside.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(beside.exists(), "control: a put beside the pair lands");
    assert!(
        !rig.root.join(".entity/host-filesystem/put.txt").exists()
            && !rig
                .root
                .join("sub/.entity/host-filesystem/put.txt")
                .exists(),
        "⛔ A14-1: the reverse write wrote into the root's own state"
    );

    // A13-1's third bullet: neither served nor removed.
    assert_eq!(std::fs::read(rig.root.join(PLANTED)).unwrap(), b"planted");
    assert_eq!(std::fs::read(rig.root.join(NESTED)).unwrap(), b"nested");
    let _ = rig.watch("stop").await;
}

/// The old location is the host's to move (A14-1): a build before A14-1's trash is in
/// `recovery/` once the root is configured, and the old name is gone.
#[tokio::test]
async fn a_trash_from_before_a14_1_is_moved_into_recovery() {
    let rig = Rig::new().await;
    assert_eq!(
        std::fs::read(rig.root.join(".entity/host-filesystem/recovery/1-old.txt")).unwrap(),
        b"old"
    );
    assert!(!rig.root.join(".host-filesystem-trash").exists());
}
