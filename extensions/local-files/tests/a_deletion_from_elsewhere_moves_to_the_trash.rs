//! EXTENSION-HOST-FILESYSTEM 0.4 §5.4 (`HFS-18`, `HFS-19`): a deletion that arrives from elsewhere
//! never unlinks — the file moves to the root's trash, and only when the disk holds what the tree
//! deleted; otherwise it stays, surfaced as a conflict. And §5.6/§6.4: a binding this peer never
//! saw on its own disk is no evidence of anything.

#![allow(clippy::disallowed_methods)]

mod common;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use ciborium::Value;
use entity_hash::Hash;
use entity_local_files::{start_reverse_write, BundleEntry, LocalFilesHandler, RootConfigData};
use entity_store::{
    ContentStore, LocationIndex, MemoryContentStore, MemoryLocationIndex, NotifyingLocationIndex,
};

const PEER: &str = "2KHoAk7A5JmhygZJAdBua8iRD1CnBoJRfUBHgZeXNRTeFg";
const TRASH: &str = ".entity/host-filesystem/recovery";

struct Rig {
    h: Arc<LocalFilesHandler>,
    cs: Arc<dyn ContentStore>,
    li: Arc<NotifyingLocationIndex>,
    _tmp: tempfile::TempDir,
    root: PathBuf,
}

impl Rig {
    async fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        std::fs::create_dir(&root).unwrap();
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let (tx, rx) = tokio::sync::broadcast::channel(256);
        let li = Arc::new(NotifyingLocationIndex::new(
            Arc::new(MemoryLocationIndex::new()),
            Arc::new(move |e| {
                let _ = tx.send(e);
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
            li,
            _tmp: tmp,
            root,
        }
    }

    fn path(&self, rel: &str) -> String {
        format!("/{PEER}/host/filesystem/r/{rel}")
    }

    /// The file-bundle entry of `bytes`, its blob held here.
    fn entry_of(&self, bytes: &[u8]) -> Hash {
        let blob = entity_content::create_blob(&self.cs, bytes).unwrap();
        let e = BundleEntry::File {
            content: blob,
            executable: false,
        };
        self.cs.put(e.to_entity().unwrap()).unwrap()
    }

    /// The disk holds `bytes` at `rel`, bound to `entry`; then the tree unbinds it, as sync would.
    async fn unbind_arrives(&self, rel: &str, entry: Hash) {
        self.li.set(&self.path(rel), entry);
        self.li.remove(&self.path(rel));
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    fn trashed(&self) -> Vec<Vec<u8>> {
        std::fs::read_dir(self.root.join(TRASH))
            .map(|d| {
                d.flatten()
                    .map(|e| std::fs::read(e.path()).unwrap())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The paths §5.6's record surfaces as conflicts, read off the tree.
    async fn conflicts(&self) -> Vec<String> {
        // One record per conflict, beneath the head (§5.6's split).
        let mut out = Vec::new();
        for e in self.li.list(&format!(
            "/{PEER}/system/config/host/filesystem/watch/r/disk-state/conflict/"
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

/// ⛔ `HFS-18` (§5.4): a tree unbind arriving at a root removes the file from its path and keeps
/// its bytes in the root's trash. *Control:* a disk file changed since it was bound is left in
/// place and reported as a conflict.
///
/// Falsified: `reverse_delete` unlinking (0.3's) → RED (no bytes in the trash); `disk_holds`
/// answering `true` → RED on the control.
#[tokio::test]
async fn hfs_18_a_remote_deletion_moves_the_file_to_the_trash() {
    let rig = Rig::new().await;
    std::fs::write(rig.root.join("f"), b"the bytes").unwrap();
    rig.unbind_arrives("f", rig.entry_of(b"the bytes")).await;
    assert!(!rig.root.join("f").exists(), "removed from its path");
    assert_eq!(
        rig.trashed(),
        vec![b"the bytes".to_vec()],
        "kept in the trash"
    );

    std::fs::write(rig.root.join("g"), b"a local edit").unwrap();
    rig.unbind_arrives("g", rig.entry_of(b"what was bound"))
        .await;
    assert_eq!(
        std::fs::read(rig.root.join("g")).unwrap(),
        b"a local edit",
        "control: a disk that changed since keeps its file"
    );
    assert!(
        rig.conflicts()
            .await
            .contains(&"host/filesystem/r/g".to_string()),
        "and it is reported as a conflict"
    );
}

/// ⛔ §5.4: the directories a deletion from elsewhere emptied go with it, up to the root, while the
/// tree holds nothing under them (go `-20-j` §2, `de5bb9ae`: left behind, the watcher binds each as
/// an empty directory the sender never had). *Control:* a directory still holding a bound file
/// stays, and so does the root.
///
/// Falsified: `remove_emptied_parents` not called → RED (`a/b` left on the disk).
#[tokio::test]
async fn a_remote_deletion_removes_the_directories_it_emptied() {
    let rig = Rig::new().await;
    std::fs::create_dir_all(rig.root.join("a/b")).unwrap();
    std::fs::write(rig.root.join("a/b/f"), b"f").unwrap();
    std::fs::write(rig.root.join("a/kept"), b"kept").unwrap();
    rig.li.set(&rig.path("a/kept"), rig.entry_of(b"kept"));
    rig.unbind_arrives("a/b/f", rig.entry_of(b"f")).await;
    assert!(
        !rig.root.join("a/b").exists(),
        "⛔ §5.4: the directory the deletion emptied was left on the disk"
    );
    assert!(
        rig.root.join("a/kept").exists() && rig.root.exists(),
        "control: a directory holding a bound file stays, and the root"
    );
}

/// ⛔ `HFS-19` (§5.4): a tree unbind whose `previous_hash` names an entity this peer does not hold
/// leaves the file and reports a conflict; the same with the entity held and its content
/// unreadable (its blob not held). A comparison that does not happen is never a match.
#[tokio::test]
async fn hfs_19_a_deletion_this_peer_cannot_compare_keeps_the_file() {
    let rig = Rig::new().await;
    std::fs::write(rig.root.join("unheld"), b"x").unwrap();
    rig.unbind_arrives("unheld", Hash::compute("test/nothing", &[9]))
        .await;
    std::fs::write(rig.root.join("no-blob"), b"y").unwrap();
    let entry = BundleEntry::File {
        content: Hash::compute("system/content/blob", &[7]),
        executable: false,
    };
    let held = rig.cs.put(entry.to_entity().unwrap()).unwrap();
    rig.unbind_arrives("no-blob", held).await;
    for f in ["unheld", "no-blob"] {
        assert!(rig.root.join(f).exists(), "{f}: the file stays");
        assert!(
            rig.conflicts()
                .await
                .contains(&format!("host/filesystem/r/{f}")),
            "{f}: reported as a conflict"
        );
    }
    assert!(rig.trashed().is_empty());
}

/// ⛔ §6.4/§5.6: **a binding this peer never saw on its own disk is no evidence** — a file bound
/// from elsewhere whose bytes never reached this disk is not unbound by a rescan that does not
/// find it. *Control:* one the watcher indexed and that then went is unbound.
///
/// Falsified: `gone_from_disk` without the evidence test → RED (the delivery is unbound, and the
/// unbind would travel to every replica).
#[tokio::test]
async fn a_binding_never_seen_on_this_disk_is_never_unbound_by_an_enumeration() {
    let rig = Rig::new().await;
    for f in ["a", "b", "c"] {
        std::fs::write(rig.root.join(f), f).unwrap();
    }
    rig.h.start_watcher("r", 10).await.unwrap();
    // A delivery from elsewhere: bound, with no writer, so nothing reaches this disk.
    let delivery = rig.entry_of(b"never here");
    rig.li.set(&rig.path("delivered"), delivery);
    std::fs::remove_file(rig.root.join("a")).unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    rig.h.rescan_root("r").await.unwrap();
    assert_eq!(
        rig.li.get(&rig.path("delivered")),
        Some(delivery),
        "⛔ an enumeration unbound a delivery that never reached this disk"
    );
    assert_eq!(
        rig.li.get(&rig.path("a")),
        None,
        "control: what was seen and went is unbound"
    );
}
