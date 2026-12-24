//! ⛔ `HFS-28` as written (EXTENSION-HOST-FILESYSTEM Am. 15 A15-3): **a deletion this peer missed
//! while running is applied as a reverse delete.** Two peers keep a root the same by `pull`; a
//! deletion of some of the files at the sender reaches the receiver's tree with its events dropped,
//! then the receiver reconciles. Each missed file is in `.entity/host-filesystem/recovery/` and
//! unbound, and no file is re-bound or sent back. `what_a_peer_last_saw_survives_a_start.rs` drives
//! the same branch at a start; this is the running road (a lag, not a restart).
//!
//! The drop is forced as `HFS-26` forces it: the deletions are announced into an 8-slot broadcast
//! with no await between them, so on this single-threaded runtime the loop reads none of them
//! until all are sent. A probe receiver subscribed beside it shows the lag happened.
//!
//! **Mutation:** a reconciler that leaves a missed deletion alone (`reverse::reconcile_root`'s
//! `seen_under` loop removed) → the dropped files stay on the disk, and the next scan binds each
//! again, which is the deletion sent back undone.

#![allow(clippy::disallowed_methods)]

mod common;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use ciborium::Value;
use entity_capability::ResourceTarget;
use entity_entity::Entity;
use entity_handler::{Handler, HandlerContext, HandlerResult};
use entity_hash::Hash;
use entity_local_files::{start_reverse_write, LocalFilesHandler, RootConfigData};
use entity_store::{
    LocationIndex, MemoryContentStore, MemoryLocationIndex, NotifyingLocationIndex, TreeChangeEvent,
};
use tokio::sync::broadcast;

const PEER: &str = "2KHoAk7A5JmhygZJAdBua8iRD1CnBoJRfUBHgZeXNRTeFg";
const FILES: usize = 300;
/// Deleted at the sender: two of every three, so no directory empties.
const DELETED: usize = 200;
const SLOTS: usize = 8;

struct Rig {
    h: Arc<LocalFilesHandler>,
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
        let (tx, rx) = broadcast::channel::<TreeChangeEvent>(SLOTS);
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
            tx,
            _tmp: tmp,
            root,
        }
    }

    fn path(&self, rel: &str) -> String {
        format!("/{PEER}/host/filesystem/r/{rel}")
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

    /// What recovery keeps for `rel`: `{millis}-{rel with '/' as %2F}` (§5.4, A14-1).
    fn recovered(&self, rel: &str) -> Vec<PathBuf> {
        let suffix = format!("-{}", rel.replace('/', "%2F"));
        std::fs::read_dir(self.root.join(".entity/host-filesystem/recovery"))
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
}

#[tokio::test]
async fn hfs_28_a_deletion_missed_while_running_is_kept_for_recovery_and_never_sent_back() {
    let rig = Rig::new().await;
    assert_eq!(rig.watch("start").await.status, 200, "fixture: indexed");
    assert_eq!(rig.watch("stop").await.status, 200, "fixture: stopped");
    let v1: Vec<Hash> = (0..FILES)
        .map(|i| {
            rig.li
                .get(&rig.path(&name(i)))
                .expect("fixture: the walk bound every file")
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(300)).await;

    // The pull's deletions: announced into 8 slots before the loop reads one.
    let deleted: Vec<usize> = (0..FILES).filter(|i| i % 3 != 0).collect();
    assert_eq!(deleted.len(), DELETED);
    let mut probe = rig.tx.subscribe();
    for i in &deleted {
        rig.li.remove(&rig.path(&name(*i)));
    }
    assert!(
        matches!(
            probe.try_recv(),
            Err(broadcast::error::TryRecvError::Lagged(_))
        ),
        "fixture: the broadcast dropped some of the deletions"
    );
    drop(probe);

    let mut left = deleted.clone();
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        left.retain(|i| rig.root.join(name(*i)).exists());
        if left.is_empty() {
            break;
        }
    }

    // A restart's stat cache is empty; a touch that keeps the bytes misses it the same way, so the
    // scan re-reads any file a deletion left rather than trusting what it ingested.
    let later = SystemTime::now() + Duration::from_secs(5);
    for i in &left {
        std::fs::File::options()
            .write(true)
            .open(rig.root.join(name(*i)))
            .unwrap()
            .set_modified(later)
            .unwrap();
    }
    rig.h.rescan_root("r").await.unwrap();

    let rebound: Vec<String> = deleted
        .iter()
        .filter(|i| rig.li.get(&rig.path(&name(**i))).is_some())
        .map(|i| name(*i))
        .collect();
    assert!(
        rebound.is_empty(),
        "⛔ A15-3: {} of {DELETED} deletions missed while running were bound again, and would go \
         back to the sender undone: {:?}",
        rebound.len(),
        &rebound[..rebound.len().min(5)]
    );
    assert!(
        left.is_empty(),
        "⛔ A15-3: {} missed deletions were left on the disk: {:?}",
        left.len(),
        left.iter().take(5).map(|i| name(*i)).collect::<Vec<_>>()
    );
    for i in &deleted {
        let kept = rig.recovered(&name(*i));
        assert_eq!(kept.len(), 1, "A15-3: {} is kept for recovery", name(*i));
        assert_eq!(
            std::fs::read_to_string(&kept[0]).unwrap(),
            format!("v1 {i}")
        );
    }
    for i in (0..FILES).filter(|i| i % 3 == 0) {
        assert_eq!(
            rig.li.get(&rig.path(&name(i))),
            Some(v1[i]),
            "an unmoved path stays"
        );
        assert_eq!(
            std::fs::read_to_string(rig.root.join(name(i))).unwrap(),
            format!("v1 {i}"),
            "an unmoved file stays"
        );
    }
}
