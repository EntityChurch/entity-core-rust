//! EXTENSION-HOST-FILESYSTEM 0.4 §6.4 and §2.5: an unbind needs positive evidence — a COMPLETED
//! enumeration of a root of the recorded identity — and a mass unbind waits for the owner.
//! `HFS-9`, `HFS-14`, `HFS-15`, `HFS-16`, `HFS-17`, `HFS-20`.
//!
//! Every rescan here is `rescan_root` with the watcher STOPPED, so no event can unbind for it:
//! what changes in the tree is the enumeration's doing alone (the way `HFS-14` forces an
//! overflow: the events are dropped).

#![allow(clippy::disallowed_methods)]

mod common;

use std::path::PathBuf;
use std::sync::Arc;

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
    _tmp: tempfile::TempDir,
    root: PathBuf,
}

impl Rig {
    /// A root `r` over `{tmp}/root`, holding `files`, mounted.
    async fn new(files: &[&str]) -> Self {
        Self::with(files, false).await
    }

    /// [`Rig::new`] over an index that announces its changes to the reverse-write loop, which
    /// runs: the road an owner's write to the watcher state takes to a running watcher.
    async fn with(files: &[&str], announcing: bool) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        std::fs::create_dir(&root).unwrap();
        for f in files {
            let p = root.join(f);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, f.as_bytes()).unwrap();
        }
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let (tx, rx) = tokio::sync::broadcast::channel(256);
        let li: Arc<dyn LocationIndex> = if announcing {
            Arc::new(entity_store::NotifyingLocationIndex::new(
                Arc::new(MemoryLocationIndex::new()),
                Arc::new(move |e| {
                    let _ = tx.send(e);
                }),
            ))
        } else {
            Arc::new(MemoryLocationIndex::new())
        };
        let h = Arc::new(LocalFilesHandler::new(
            PEER,
            cs.clone(),
            li.clone(),
            entity_local_files::OwnState::nothing_on_disk(),
        ));
        if announcing {
            entity_local_files::start_reverse_write(h.clone(), rx);
        }
        let rig = Rig {
            h,
            cs,
            li,
            _tmp: tmp,
            root,
        };
        rig.mount(&rig.h).await;
        rig
    }

    async fn mount(&self, h: &LocalFilesHandler) {
        h.add_root_async(
            "r",
            RootConfigData {
                filesystem_root: self.root.to_string_lossy().into_owned(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    }

    fn bound(&self, rel: &str) -> Option<Hash> {
        self.li.get(&format!("/{PEER}/host/filesystem/r/{rel}"))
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

    /// Start the watcher (binding what the disk holds), then stop it: from here only a rescan
    /// changes the tree.
    async fn index_then_stop(&self) {
        assert_eq!(
            self.watch("start").await.status,
            200,
            "fixture: the watch starts"
        );
        assert_eq!(self.watch("stop").await.status, 200, "fixture: and stops");
    }

    async fn state(&self) -> WatcherConfigData {
        let h = self
            .li
            .get(&format!("/{PEER}/system/config/host/filesystem/watch/r"))
            .expect("the watcher state");
        WatcherConfigData::from_entity(&self.cs.load(&h).await.unwrap().unwrap()).unwrap()
    }

    /// The owner writes the watcher state (§2.6: `confirm_hold`, `max_unbind_fraction`).
    async fn owner_writes(&self, f: impl FnOnce(&mut WatcherConfigData)) {
        let mut s = self.state().await;
        f(&mut s);
        let h = self.cs.put(s.to_entity().unwrap()).unwrap();
        self.li
            .set(&format!("/{PEER}/system/config/host/filesystem/watch/r"), h);
    }

    async fn rescan(&self) {
        self.h.rescan_root("r").await.unwrap();
    }
}

fn pair(r: &HandlerResult) -> (u32, String) {
    let v: Value = ciborium::from_reader(r.result.data.as_slice()).unwrap();
    let code = v
        .as_map()
        .and_then(|m| {
            m.iter()
                .find(|(k, _)| k.as_text() == Some("code"))
                .and_then(|(_, v)| v.as_text().map(str::to_string))
        })
        .unwrap_or_default();
    (r.status, code)
}

/// ⛔ `HFS-14` (§6.4 *a rescan reconciles both ways*, §10.2): with the events dropped, a bound file
/// deleted from the disk is unbound by the rescan; the others stay. One of three is below the
/// hold's fraction.
///
/// Falsified: `reconcile` never unbinding (0.3's rescan seeded only `Updated`) → RED.
#[tokio::test]
async fn hfs_14_a_rescan_unbinds_what_is_gone() {
    let rig = Rig::new(&["a", "b", "c"]).await;
    rig.index_then_stop().await;
    assert!(rig.bound("b").is_some(), "fixture: b bound");
    std::fs::remove_file(rig.root.join("b")).unwrap();
    rig.rescan().await;
    assert_eq!(rig.bound("b"), None, "the rescan unbound what is gone");
    assert!(rig.bound("a").is_some() && rig.bound("c").is_some());
    assert_eq!(rig.state().await.status, "active");
}

/// ⛔ `HFS-14`'s control and `HFS-17`: a rescan whose walk fails — the root made unreadable, or a
/// directory under it — unbinds nothing, not even what it enumerated before the failure, and
/// the watcher reports `"error"`. Control: readable again, the next rescan unbinds. Run as a
/// process the OS refuses (`common::as_nobody`).
///
/// Falsified: `walk` skipping an unreadable directory as if empty (0.3's `continue`) → RED on the
/// sub-directory arm.
#[tokio::test]
async fn hfs_17_a_rescan_whose_walk_fails_anywhere_unbinds_nothing() {
    if common::as_nobody("hfs_17_a_rescan_whose_walk_fails_anywhere_unbinds_nothing") {
        return;
    }
    use std::os::unix::fs::PermissionsExt;
    let mode = |p: &std::path::Path, m: u32| {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap()
    };
    let rig = Rig::new(&["a", "sub/x", "z"]).await;
    rig.index_then_stop().await;
    std::fs::remove_file(rig.root.join("a")).unwrap();

    mode(&rig.root.join("sub"), 0o000);
    assert!(
        std::fs::read_dir(rig.root.join("sub")).is_err(),
        "fixture: the OS refuses"
    );
    rig.rescan().await;
    mode(&rig.root.join("sub"), 0o755);
    assert!(
        rig.bound("a").is_some(),
        "⛔ HFS-17: a walk that failed partway unbound a"
    );
    assert_eq!(rig.state().await.status, "error");

    mode(&rig.root, 0o000);
    rig.rescan().await;
    mode(&rig.root, 0o755);
    assert!(
        rig.bound("a").is_some(),
        "⛔ HFS-14 control: an unreadable root unbound a"
    );
    assert_eq!(rig.state().await.status, "error");

    rig.rescan().await;
    assert_eq!(
        rig.bound("a"),
        None,
        "control: readable, the rescan unbinds"
    );
    assert_eq!(rig.state().await.status, "active");
}

/// ⛔ `HFS-9` (§4.5, §6.4): a watch on a root whose directory is absent reports `"error"`, never a
/// running empty folder, and unbinds nothing. *Control:* a present, readable, empty root is
/// positive evidence — counted, and (Am. 8) held for the owner, since it would unbind every file.
#[tokio::test]
async fn hfs_9_an_absent_root_is_an_error_and_an_empty_one_is_evidence() {
    let rig = Rig::new(&["a", "b"]).await;
    rig.index_then_stop().await;
    std::fs::rename(&rig.root, rig.root.with_extension("away")).unwrap();
    assert_eq!(
        pair(&rig.watch("start").await),
        (500, "io_error".to_string()),
        "an absent root does not start: §4.5's answer for a root it could not enumerate"
    );
    assert_eq!(rig.state().await.status, "error");
    rig.rescan().await;
    assert!(
        rig.bound("a").is_some() && rig.bound("b").is_some(),
        "nothing unbound"
    );

    std::fs::rename(rig.root.with_extension("away"), &rig.root).unwrap();
    for f in ["a", "b"] {
        std::fs::remove_file(rig.root.join(f)).unwrap();
    }
    rig.rescan().await;
    let s = rig.state().await;
    assert_eq!(
        (s.status.as_str(), s.held_unbinds),
        ("held", Some(2)),
        "control: an empty root is evidence, held for the owner"
    );
}

/// ⛔ `HFS-15` (§2.5, §6.4): the root's directory renamed away and an empty one made at its path —
/// a restart and a rescan unbind nothing, the watcher reports `"error"`, `root_identity_changed`,
/// and `watch` answers `409 conflict`. *Control:* the original renamed back resumes with nothing
/// unbound.
///
/// Falsified: `check_identity` answering `Same` always → RED (the empty directory reads as an
/// empty root and the rescan holds or unbinds).
#[tokio::test]
async fn hfs_15_another_directory_at_the_roots_path_is_not_the_root() {
    let rig = Rig::new(&["a", "b"]).await;
    rig.index_then_stop().await;
    let away = rig.root.with_extension("away");
    std::fs::rename(&rig.root, &away).unwrap();
    std::fs::create_dir(&rig.root).unwrap();

    rig.rescan().await;
    let s = rig.state().await;
    assert_eq!(
        (s.status.as_str(), s.error_message.as_deref()),
        ("error", Some("root_identity_changed"))
    );
    assert!(
        rig.bound("a").is_some() && rig.bound("b").is_some(),
        "a rescan unbound nothing"
    );
    assert_eq!(
        pair(&rig.watch("start").await),
        (409, "conflict".to_string()),
        "watch answers 409 conflict"
    );

    // A restart: a fresh handler over the same tree, its roots reloaded and watchers started.
    let again = Arc::new(LocalFilesHandler::new(
        PEER,
        rig.cs.clone(),
        rig.li.clone(),
        entity_local_files::OwnState::nothing_on_disk(),
    ));
    again.load_async().await.unwrap();
    assert!(
        rig.bound("a").is_some() && rig.bound("b").is_some(),
        "a restart unbound nothing"
    );
    assert_eq!(rig.state().await.status, "error");

    std::fs::remove_dir(&rig.root).unwrap();
    std::fs::rename(&away, &rig.root).unwrap();
    rig.rescan().await;
    assert_eq!(
        rig.state().await.status,
        "active",
        "control: the original resumes"
    );
    assert!(rig.bound("a").is_some() && rig.bound("b").is_some());
}

/// ⛔ `HFS-16` (§6.4): a rescan that would unbind every file of a non-empty root unbinds nothing
/// and reports `"held"`, `held_unbinds` and a `hold`. A `confirm_hold` naming anything else
/// releases nothing; one equal to it releases them and is cleared. A second hold of the same
/// count after the first was confirmed is not released by the first confirmation.
///
/// Falsified: `reconcile` without the hold → RED (unbound at once); `check_confirm` releasing on
/// any `confirm_hold` → RED on the wrong-name arm.
#[tokio::test]
async fn hfs_16_a_mass_unbind_waits_for_the_owner_to_name_the_hold() {
    let rig = Rig::new(&["a", "b"]).await;
    rig.index_then_stop().await;
    for f in ["a", "b"] {
        std::fs::remove_file(rig.root.join(f)).unwrap();
    }
    rig.rescan().await;
    let s = rig.state().await;
    let first = s.hold.clone().expect("a hold");
    assert_eq!((s.status.as_str(), s.held_unbinds), ("held", Some(2)));
    assert!(
        rig.bound("a").is_some() && rig.bound("b").is_some(),
        "nothing unbound"
    );

    rig.owner_writes(|c| c.confirm_hold = Some("not-the-hold".into()))
        .await;
    rig.rescan().await;
    assert!(
        rig.bound("a").is_some(),
        "a confirmation naming another hold releases nothing"
    );
    assert_eq!(
        rig.state().await.hold.as_deref(),
        Some(first.as_str()),
        "the same set, the same hold"
    );

    rig.owner_writes(|c| c.confirm_hold = Some(first.clone()))
        .await;
    rig.rescan().await;
    let s = rig.state().await;
    assert_eq!(
        (rig.bound("a"), rig.bound("b")),
        (None, None),
        "the owner named the hold: released"
    );
    assert_eq!(
        (s.status.as_str(), s.hold, s.confirm_hold),
        ("active", None, None)
    );

    // A second hold of the same count.
    for f in ["c", "d"] {
        std::fs::write(rig.root.join(f), f).unwrap();
    }
    rig.index_then_stop().await;
    for f in ["c", "d"] {
        std::fs::remove_file(rig.root.join(f)).unwrap();
    }
    rig.owner_writes(|c| c.confirm_hold = Some(first.clone()))
        .await;
    rig.rescan().await;
    let s = rig.state().await;
    assert!(
        s.hold.is_some() && s.hold.as_deref() != Some(first.as_str()),
        "a new hold"
    );
    assert_eq!(s.confirm_hold, None, "a new hold clears confirm_hold");
    rig.owner_writes(|c| c.confirm_hold = Some(first.clone()))
        .await;
    rig.rescan().await;
    assert!(
        rig.bound("c").is_some() && rig.bound("d").is_some(),
        "the first confirmation does not release a second hold"
    );
}

/// §6.4: the fraction is the owner's. Three of four gone is above the default 0.5 (held) and
/// below an owner's 0.9 (unbound).
#[tokio::test]
async fn the_unbind_fraction_is_the_owners() {
    for (fraction, held) in [(None, true), (Some(0.9), false)] {
        let rig = Rig::new(&["a", "b", "c", "d"]).await;
        rig.index_then_stop().await;
        rig.owner_writes(|c| c.max_unbind_fraction = fraction).await;
        for f in ["a", "b", "c"] {
            std::fs::remove_file(rig.root.join(f)).unwrap();
        }
        rig.rescan().await;
        assert_eq!(
            rig.state().await.status == "held",
            held,
            "fraction {fraction:?}"
        );
        assert_eq!(rig.bound("a").is_none(), !held, "fraction {fraction:?}");
        assert!(rig.bound("d").is_some());
    }
}

/// ⛔ `HFS-20` (§6.4, Am. 9): a held root rescanned with nothing changed keeps its `hold`, and a
/// `confirm_hold` written between the rescans releases the unbinds. *Control:* one held path
/// rebound to another entity between the rescans → a new `hold`, `confirm_hold` cleared, nothing
/// unbound.
///
/// Falsified: `hold` minting on every enumeration → RED (the confirmation names a stale hold).
#[tokio::test]
async fn hfs_20_a_rehold_keeps_its_hold_until_a_held_path_is_rebound() {
    let rig = Rig::new(&["a", "b", "c"]).await;
    rig.index_then_stop().await;
    for f in ["a", "b", "c"] {
        std::fs::remove_file(rig.root.join(f)).unwrap();
    }
    rig.rescan().await;
    let first = rig.state().await.hold.expect("held");
    rig.rescan().await;
    assert_eq!(
        rig.state().await.hold.as_deref(),
        Some(first.as_str()),
        "kept"
    );

    // Control first: rebind c to another entity, with a confirmation already written.
    rig.owner_writes(|c| c.confirm_hold = Some(first.clone()))
        .await;
    let other = rig
        .cs
        .put(Entity::new("test/other", entity_ecf::to_ecf(&Value::Map(vec![]))).unwrap())
        .unwrap();
    rig.li.set(&format!("/{PEER}/host/filesystem/r/c"), other);
    rig.rescan().await;
    let s = rig.state().await;
    assert!(
        s.hold.is_some() && s.hold.as_deref() != Some(first.as_str()),
        "a new hold"
    );
    assert_eq!(s.confirm_hold, None, "cleared");
    assert!(
        rig.bound("a").is_some() && rig.bound("b").is_some(),
        "nothing unbound"
    );

    let second = s.hold.unwrap();
    rig.rescan().await;
    rig.owner_writes(|c| c.confirm_hold = Some(second.clone()))
        .await;
    rig.rescan().await;
    assert_eq!((rig.bound("a"), rig.bound("b")), (None, None), "released");
    assert_eq!(
        rig.bound("c"),
        Some(other),
        "the rebound path was never held"
    );
}

/// ⛔ §6.4 on the OTHER road: a running watcher released by the owner's write itself, which
/// reaches it as a tree change — no rescan in between. A `confirm_hold` naming another value
/// releases nothing; naming the hold releases it.
///
/// Falsified: `RootDisk::take_held` taking the hold whatever it is named → RED on the first arm
/// (the rescan road checks the name before it asks, so only this road witnesses it).
#[tokio::test]
async fn a_running_watcher_is_released_by_the_owners_write_naming_the_hold() {
    let rig = Rig::with(&["a", "b"], true).await;
    rig.index_then_stop().await;
    for f in ["a", "b"] {
        std::fs::remove_file(rig.root.join(f)).unwrap();
    }
    rig.rescan().await;
    let hold = rig.state().await.hold.expect("held");
    assert_eq!(
        rig.watch("start").await.status,
        200,
        "fixture: watching, still held"
    );
    assert_eq!(
        rig.state().await.hold.as_deref(),
        Some(hold.as_str()),
        "the same hold"
    );

    let wait = || async {
        for _ in 0..100 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    };
    rig.owner_writes(|c| c.confirm_hold = Some("not-the-hold".into()))
        .await;
    wait().await;
    assert!(
        rig.bound("a").is_some(),
        "⛔ a confirmation naming another value released the hold"
    );

    rig.owner_writes(|c| c.confirm_hold = Some(hold.clone()))
        .await;
    for _ in 0..300 {
        if rig.bound("a").is_none() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(
        (rig.bound("a"), rig.bound("b")),
        (None, None),
        "released by the owner's write"
    );
    assert_eq!(rig.watch("stop").await.status, 200);
}

/// ⛔ §6.4: **a stopped watcher takes no event that arrives after the stop.** `stop` only signals
/// the task, which holds the notify handle, so a file removed after `stop` returns still raises an
/// event. When the task next runs, the shutdown and that event are ready together. An unbiased
/// `select!` took the event first one time in two, and the shutdown's last flush then unbound the
/// file past the hold. `a_running_watcher_is_released_by_the_owners_write_naming_the_hold` failed
/// about one run in fifty on it. Here the thread blocks while the notify thread delivers, so both are
/// ready at the first poll: sixteen files make a red run all but certain under the bug.
///
/// Falsified: the `biased;` removed from the watcher task's `select!` → RED.
#[tokio::test]
async fn an_event_after_a_stop_is_never_flushed() {
    let names: Vec<String> = (0..16).map(|i| format!("f{i:02}")).collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let rig = Rig::with(&refs, true).await;
    for n in &names {
        assert_eq!(rig.watch("start").await.status, 200, "fixture: {n}");
        assert_eq!(rig.watch("stop").await.status, 200, "fixture: {n}");
        std::fs::remove_file(rig.root.join(n)).unwrap();
        // Block, so the notify thread delivers while the stopped task cannot run.
        std::thread::sleep(std::time::Duration::from_millis(50));
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(
            rig.bound(n).is_some(),
            "⛔ {n}: an event after the stop was flushed, past the hold"
        );
    }
}
