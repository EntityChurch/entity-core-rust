//! File watcher (EXTENSION-HOST-FILESYSTEM §6): the filesystem into the tree.
//!
//! **A start enumerates the root first** (§4.5, §6.2): the identity is read again and compared
//! with the one recorded (§2.5, §6.4), then the whole root is walked. Only a walk that completed
//! starts the watcher and reports `"active"`; a root that is absent, unreadable, of another
//! identity, or whose walk failed anywhere is `"error"` with the reason, and nothing is bound or
//! unbound for it. Changes then flow through `notify` events, coalesced per §6.3 over a debounce
//! window, and an overflow is recovered by a full rescan (§10.2).
//!
//! ⛔ **An unbind needs positive evidence** (§6.4): an event's path proven gone under a readable
//! root, or a COMPLETED enumeration of a root of the recorded identity that did not find a path
//! bound under it — and then only a path whose bound entity this peer saw on its own disk
//! ([`crate::diskstate`]), with no pending reverse write the disk still matches (§5.6). An
//! enumeration that would unbind every bound file, or more than `max_unbind_fraction` of them,
//! unbinds nothing and holds the set for the owner (§6.4).
//!
//! ⭐ **What a flush binds is FILES Amendment 14's** ([`crate::entry`]): a file entry with its
//! flag, a link as written, an empty directory as `{}`, and a directory that has filled unbound
//! from `directory`. Names are bound NFC (§8.5a, [`crate::names`]).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use entity_hash::Hash;
use entity_store::{ContentStore, LocationIndex};

use crate::diskstate::{held_key, new_hold_id, Held, Identity};
use crate::entry::{bind_entry, bound_at, file_entry, Declare, Seen, SeenFile};
use crate::modes::{is_probe_name, ModeProbe};
use crate::types::{entry_floor_key, BundleEntry, WatcherConfigData};
use crate::writes::TreeWrites;
use notify::{
    event::{CreateKind, ModifyKind, RemoveKind},
    EventKind, RecommendedWatcher, RecursiveMode, Watcher as NotifyWatcher,
};
use thiserror::Error;
use tokio::sync::mpsc;

use crate::config::{file_skipped, is_own_state, is_own_state_entry, matches_exclude, RootMapping};

/// Why a watcher did not start (§4.5): each is written to the watcher state as `"error"`.
#[derive(Debug, Error)]
pub enum WatcherError {
    #[error("notify error: {0}")]
    Notify(#[from] notify::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// §6.4: another directory is at the root's path.
    #[error("root_identity_changed")]
    IdentityChanged,
    /// §4.5/§6.4: the root could not be enumerated (absent, unreadable, or a walk that failed).
    #[error("{0}")]
    Unenumerable(String, std::io::ErrorKind),
    /// §5.6: the disk-state record could not be read, or is full.
    #[error("{0}")]
    Record(String),
}

/// Coalesced filesystem event type (per §6.3 table).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FsEvent {
    Created,
    Updated,
    Deleted,
}

type Pending = Arc<Mutex<HashMap<PathBuf, FsEvent>>>;

/// What every flush of one watcher shares: where blobs are stored and bindings written and read,
/// the stat cache, and which file systems keep modes.
#[derive(Clone)]
pub(crate) struct Bridge {
    pub(crate) content_store: Arc<dyn ContentStore>,
    pub(crate) writes: TreeWrites,
    pub(crate) local_peer_id: String,
    pub(crate) stat_cache: Arc<crate::stat_cache::StatCache>,
    pub(crate) modes: Arc<ModeProbe>,
}

impl Bridge {
    fn index(&self) -> &dyn LocationIndex {
        self.writes.pipeline.as_ref()
    }

    /// §2.6 through [`update_watcher_state`], on this watcher's road.
    async fn set_state(&self, root: &str, f: impl FnOnce(&mut WatcherConfigData)) {
        if let Err(e) = update_watcher_state(
            self.content_store.as_ref(),
            self.index(),
            &self.writes,
            &self.local_peer_id,
            root,
            f,
        )
        .await
        {
            tracing::warn!(root, error = %e, "host-filesystem: the watcher state was not written");
        }
    }

    async fn state(&self, root: &str) -> WatcherConfigData {
        read_watcher_state(
            self.content_store.as_ref(),
            self.index(),
            &self.local_peer_id,
            root,
        )
        .await
        .unwrap_or_default()
    }
}

/// A root's watcher state, or the default when none is bound or it does not decode.
pub(crate) async fn read_watcher_state(
    cs: &dyn ContentStore,
    index: &dyn LocationIndex,
    peer: &str,
    root: &str,
) -> Result<WatcherConfigData, String> {
    let path = crate::handler::watcher_config_path(peer, root);
    let Some(h) = index
        .lookup(&path)
        .await
        .map_err(|e| format!("read watcher config: {e}"))?
    else {
        return Ok(WatcherConfigData::default());
    };
    Ok(
        match cs
            .load(&h)
            .await
            .map_err(|e| format!("read watcher config: {e}"))?
        {
            Some(ent) => WatcherConfigData::from_entity(&ent).unwrap_or_default(),
            None => WatcherConfigData::default(),
        },
    )
}

/// ⛔ **§2.6: rewrite `root`'s watcher state through `f`, keeping every field `f` leaves** — the
/// owner's `confirm_hold`, `max_unbind_fraction` and `debounce_ms` above all, which a status
/// write must never drop. A binding that cannot be read is `Err`, and nothing is written over it.
pub(crate) async fn update_watcher_state(
    cs: &dyn ContentStore,
    index: &dyn LocationIndex,
    writes: &TreeWrites,
    peer: &str,
    root: &str,
    f: impl FnOnce(&mut WatcherConfigData),
) -> Result<entity_entity::Entity, String> {
    let mut c = read_watcher_state(cs, index, peer, root).await?;
    f(&mut c);
    c.root_name = root.to_string();
    let entity = c.to_entity()?;
    let hash = cs
        .put(entity.clone())
        .map_err(|e| format!("store watcher config: {e}"))?;
    writes
        .bind(&crate::handler::watcher_config_path(peer, root), hash)
        .await
        .map_err(|_| "the watcher state binding was refused".to_string())?;
    Ok(entity)
}

/// What a watcher's task is asked from outside its events.
enum Nudge {
    /// §5.4: a file left in place by a deletion is bound again.
    Rebind(PathBuf),
    /// §6.4: the owner wrote the watcher state; a `confirm_hold` may name the hold.
    Confirm,
}

/// A running watcher. Holds the notify handle and a shutdown signal.
pub struct Watcher {
    _notify: Arc<Mutex<RecommendedWatcher>>,
    shutdown_tx: mpsc::Sender<()>,
    nudge_tx: mpsc::UnboundedSender<Nudge>,
}

impl Watcher {
    /// Start watching `root` (§4.5): the identity check, then a complete walk of the root, then
    /// the seed flush and a reconciliation, all before this returns; only then does the task run.
    /// Every flush — the seed flush here and the task's — goes through `bridge`'s awaited
    /// pipeline.
    pub(crate) async fn start_writes(
        root: RootMapping,
        debounce_ms: u64,
        bridge: Bridge,
    ) -> Result<Self, WatcherError> {
        root.disk.load().await.map_err(WatcherError::Record)?;
        if root.disk.check_identity(&root.fs_root).await == Identity::Changed {
            return Err(WatcherError::IdentityChanged);
        }
        if root.disk.full() {
            return Err(WatcherError::Record(
                "the disk-state record is full (§5.6): clear it to reconcile again".into(),
            ));
        }
        // §4.5/§6.4: the root is checked and enumerated before anything is watched or bound.
        let walk = walk(&root, &root.fs_root);
        if let Err((why, kind)) = &walk.complete {
            return Err(WatcherError::Unenumerable(why.clone(), *kind));
        }

        let (event_tx, mut event_rx) = mpsc::unbounded_channel::<notify::Result<notify::Event>>();
        let (shutdown_tx, mut shutdown_rx) = mpsc::channel::<()>(1);
        let (nudge_tx, mut nudge_rx) = mpsc::unbounded_channel::<Nudge>();
        let notify_watcher = Arc::new(Mutex::new(notify::recommended_watcher(move |res| {
            let _ = event_tx.send(res);
        })?));
        walk_and_watch(&notify_watcher, &root.fs_root, &root)?;

        let pending: Pending = Arc::new(Mutex::new(HashMap::new()));
        let debounce = Duration::from_millis(debounce_ms.max(1));

        // The seed: everything the walk found, flushed on the caller's road, then reconciled.
        seed(&pending, &walk, FsEvent::Created);
        // The reconciliation below is the enumeration a directory that left would ask for.
        let _ = flush_pending_async(&root, &pending, &bridge).await;
        reconcile(&root, &bridge, &walk).await;

        let root_for_task = root.clone();
        let pending_for_task = pending.clone();
        let bridge_for_task = bridge.clone();
        let notify_for_task = notify_watcher.clone();

        tokio::spawn(async move {
            let mut flush_timer: Option<tokio::time::Instant> = None;
            loop {
                let sleep_for = match flush_timer {
                    Some(deadline) => {
                        deadline.saturating_duration_since(tokio::time::Instant::now())
                    }
                    None => Duration::from_secs(3600),
                };
                // ⛔ `biased`, shutdown first (§6.4): `stop` only signals this task, which
                // still holds the notify handle, so an event can arrive after the stop. Unbiased,
                // `select!` took it before the shutdown one time in two, and the shutdown's last
                // flush unbound the file past the hold (`an_event_after_a_stop_is_never_flushed`).
                tokio::select! {
                    biased;
                    _ = shutdown_rx.recv() => {
                        // Stopping: what a directory that left asks for is the next start's walk.
                        let _ = flush_scoped(&root_for_task, &pending_for_task, &bridge_for_task).await;
                        break;
                    }
                    nudge = nudge_rx.recv() => match nudge {
                        Some(Nudge::Rebind(path)) => {
                            note(&pending_for_task, path, FsEvent::Updated);
                            flush_timer = Some(tokio::time::Instant::now() + debounce);
                        }
                        Some(Nudge::Confirm) => {
                            check_confirm(&root_for_task, &bridge_for_task).await;
                        }
                        None => {}
                    },
                    maybe_event = event_rx.recv() => {
                        match maybe_event {
                            Some(Ok(evt)) => {
                                // §10.2: an overflow loses events, so the root is walked again
                                // and reconciled both ways (§6.4).
                                if evt.need_rescan() {
                                    tracing::warn!(root = ?root_for_task.fs_root, "watcher overflow detected — rescanning root (§10.2)");
                                    let _ = flush_scoped(&root_for_task, &pending_for_task, &bridge_for_task).await;
                                    rescan(&root_for_task, &pending_for_task, &bridge_for_task).await;
                                } else {
                                    handle_notify_event(
                                        evt,
                                        &root_for_task,
                                        &pending_for_task,
                                        &notify_for_task,
                                    );
                                    flush_timer = Some(tokio::time::Instant::now() + debounce);
                                }
                            }
                            Some(Err(err)) => {
                                tracing::warn!(error = %err, "host-filesystem watcher error");
                            }
                            None => break,
                        }
                    }
                    _ = tokio::time::sleep(sleep_for), if flush_timer.is_some() => {
                        let DirectoryLeft(left) =
                            flush_scoped(&root_for_task, &pending_for_task, &bridge_for_task).await;
                        flush_timer = None;
                        if left {
                            rescan(&root_for_task, &pending_for_task, &bridge_for_task).await;
                        }
                    }
                }
            }
        });

        Ok(Watcher {
            _notify: notify_watcher,
            shutdown_tx,
            nudge_tx,
        })
    }

    pub fn stop(self) {
        // Best-effort: drop the sender, the loop wakes via channel close.
        let _ = self.shutdown_tx.try_send(());
    }

    /// §5.4: bind `fs_path` again on the next flush (a file a deletion left in place).
    pub(crate) fn rebind(&self, fs_path: PathBuf) {
        let _ = self.nudge_tx.send(Nudge::Rebind(fs_path));
    }

    /// §6.4: the owner wrote this root's watcher state; a `confirm_hold` may release the hold.
    pub(crate) fn confirm(&self) {
        let _ = self.nudge_tx.send(Nudge::Confirm);
    }
}

/// Watch `dir` and every directory below it that is not excluded — never the root's trash, and
/// never one that is the peer's own state (§8.4: a watch never reports it).
fn walk_and_watch(
    watcher: &Mutex<RecommendedWatcher>,
    dir: &Path,
    root: &RootMapping,
) -> Result<(), notify::Error> {
    if root.own_state.contains(dir) {
        return Ok(());
    }
    let mut w = watcher.lock().unwrap();
    w.watch(dir, RecursiveMode::NonRecursive)?;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if skipped_entry(root, &dir, &entry.file_name()) || root.own_state.contains(&path) {
                continue;
            }
            let file_type = match entry.file_type() {
                Ok(ft) => ft,
                Err(_) => continue,
            };
            if file_type.is_dir() && w.watch(&path, RecursiveMode::NonRecursive).is_ok() {
                stack.push(path);
            }
        }
    }
    Ok(())
}

/// A name no scan indexes: a probe file's, an excluded one, and the root's own state (A14-1).
fn skipped_entry(root: &RootMapping, dir: &Path, name: &std::ffi::OsStr) -> bool {
    let lossy = name.to_string_lossy();
    is_probe_name(&lossy)
        || matches_exclude(&lossy, &root.exclude)
        || dir
            .strip_prefix(&root.fs_root)
            .is_ok_and(|rel| is_own_state_entry(&rel.to_string_lossy(), name))
}

/// One enumeration (§6.4): every entry this root indexes at and below `from`, read off the disk.
/// ⛔ `complete` is `Ok` only if the root itself and EVERY directory under it was read — a
/// walk that fails anywhere is evidence of nothing, including what it enumerated before.
struct Walk {
    found: Vec<PathBuf>,
    complete: Result<(), (String, std::io::ErrorKind)>,
}

fn walk(root: &RootMapping, from: &Path) -> Walk {
    let mut found = Vec::new();
    // §6.4: "a root that is absent or unreadable is not an empty root" — checked first.
    match std::fs::metadata(&root.fs_root) {
        Ok(m) if m.is_dir() => {}
        Ok(_) => {
            return Walk {
                found,
                complete: Err((
                    "the root is not a directory".into(),
                    std::io::ErrorKind::NotADirectory,
                )),
            }
        }
        Err(e) => {
            return Walk {
                found,
                complete: Err((format!("the root cannot be read: {e}"), e.kind())),
            }
        }
    }
    let mut stack = vec![from.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) => {
                return Walk {
                    found,
                    complete: Err((format!("{}: {e}", dir.display()), e.kind())),
                }
            }
        };
        // §8.5a: "the file indexed first" — a directory's entries in the bytes order of their
        // names, so two walks of one disk index one entry first.
        let mut listed = Vec::new();
        for entry in entries {
            match entry {
                Ok(e) => listed.push(e),
                Err(e) => {
                    return Walk {
                        found,
                        complete: Err((format!("{}: {e}", dir.display()), e.kind())),
                    }
                }
            }
        }
        listed.sort_by_key(|e| e.file_name());
        for entry in listed {
            let path = entry.path();
            let name = entry.file_name();
            if skipped_entry(root, &dir, &name) || root.own_state.contains(&path) {
                continue;
            }
            let file_type = match entry.file_type() {
                Ok(ft) => ft,
                Err(e) => {
                    return Walk {
                        found,
                        complete: Err((format!("{}: {e}", path.display()), e.kind())),
                    }
                }
            };
            if file_type.is_dir() {
                stack.push(path.clone());
                found.push(path);
            } else if file_type.is_symlink() {
                found.push(path);
            } else if file_type.is_file() {
                if file_skipped(&name.to_string_lossy(), &root.exclude, &root.include) {
                    continue;
                }
                found.push(path);
            }
        }
    }
    Walk {
        found,
        complete: Ok(()),
    }
}

fn note(pending: &Pending, path: PathBuf, event: FsEvent) {
    let mut map = pending.lock().unwrap();
    match coalesce(map.get(&path).copied(), event) {
        Some(ev) => {
            map.insert(path, ev);
        }
        None => {
            map.remove(&path);
        }
    }
}

fn seed(pending: &Pending, walk: &Walk, event: FsEvent) {
    for path in &walk.found {
        note(pending, path.clone(), event);
    }
}

/// [`rescan`] from outside a watcher's task — §6.4's *any other* rescan, which whoever runs the
/// peer may ask for, running watcher or not.
pub(crate) async fn rescan_now(root: &RootMapping, bridge: &Bridge) -> Result<(), String> {
    root.disk.load().await?;
    let pending: Pending = Arc::new(Mutex::new(HashMap::new()));
    rescan(root, &pending, bridge).await;
    Ok(())
}

/// §10.2's overflow recovery and any other rescan: §6.4's identity check, a complete walk, the
/// flush of what it found, then the reconciliation both ways. A changed identity halts the root;
/// an incomplete walk binds what it read and unbinds nothing.
async fn rescan(root: &RootMapping, pending: &Pending, bridge: &Bridge) {
    if root.disk.check_identity(&root.fs_root).await == Identity::Changed {
        halt(root, pending, bridge).await;
        return;
    }
    let w = walk(root, &root.fs_root);
    seed(pending, &w, FsEvent::Updated);
    // A rescan is already the enumeration a directory that left asks for.
    let _ = flush_scoped(root, pending, bridge).await;
    match &w.complete {
        Ok(()) => reconcile(root, bridge, &w).await,
        Err((why, _)) => {
            tracing::warn!(root = %root.name, reason = %why, "host-filesystem: a rescan could not complete; nothing unbound (§6.4)");
            let why = why.clone();
            bridge
                .set_state(&root.name, |c| {
                    c.status = "error".into();
                    c.error_message = Some(why);
                })
                .await;
        }
    }
}

/// §6.4: another directory at the root's path — bind and unbind nothing, and say so, until the
/// owner writes the root's configuration again.
async fn halt(root: &RootMapping, pending: &Pending, bridge: &Bridge) {
    pending.lock().unwrap().clear();
    tracing::warn!(root = %root.name, "host-filesystem: the root is not the directory configured (§6.4); nothing bound or unbound");
    bridge
        .set_state(&root.name, |c| {
            c.status = "error".into();
            c.error_message = Some("root_identity_changed".into());
        })
        .await;
}

/// Every binding under the root, bare path → hash: what an enumeration is evidence against. A
/// folder's reserved paths are never a file (F-1).
async fn bound_under(root: &RootMapping, bridge: &Bridge) -> Result<Vec<(String, Hash)>, String> {
    let qualified = format!("/{}/{}", bridge.local_peer_id, root.prefix);
    let entries = entity_store::scan_all(bridge.index(), &qualified)
        .await
        .map_err(|e| format!("list the root's bindings: {e}"))?;
    Ok(entries
        .into_iter()
        .filter_map(|e| {
            let bare = entity_entity::EntityUri::strip_peer_prefix(&e.path).to_string();
            (!crate::entry::is_reserved(&bare)).then_some((bare, e.hash))
        })
        .collect())
}

/// Whether `bare`'s file is positively gone: its disk path is absent, and the entity bound there
/// is the one this peer saw on its own disk, with no pending write the disk still matches (§5.6).
fn gone_from_disk(root: &RootMapping, bare: &str, bound: Hash) -> bool {
    if root.disk.seen_as(bare) != Some(bound) {
        return false;
    }
    let Some(rel) = bare.strip_prefix(&root.prefix) else {
        return false;
    };
    let Ok(on_disk) = crate::names::disk_rel(&root.fs_root, rel, &root.disk) else {
        return false;
    };
    let absent = matches!(
        std::fs::symlink_metadata(root.fs_root.join(&on_disk)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound
    );
    absent && !pending_holds(root, bare, None)
}

/// §5.6: a pending write is recorded for `bare` and the disk still holds what the entry recorded.
fn pending_holds(root: &RootMapping, bare: &str, disk_now: Option<Hash>) -> bool {
    root.disk
        .pending_for(bare)
        .is_some_and(|p| p.disk == disk_now)
}

/// §6.4 after a COMPLETED walk of a root of the recorded identity: a bound entry the walk did not
/// find, positively gone, is unbound — unless the unbinds are many enough to hold.
async fn reconcile(root: &RootMapping, bridge: &Bridge, w: &Walk) {
    if root.disk.halted() || w.complete.is_err() {
        return;
    }
    let found: BTreeSet<String> = w.found.iter().filter_map(|p| bare_of(root, p)).collect();
    let bound = match bound_under(root, bridge).await {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!(root = %root.name, error = %e, "host-filesystem: nothing reconciled");
            return;
        }
    };
    let gone: Vec<(String, Hash)> = bound
        .iter()
        .filter(|(bare, h)| !found.contains(bare) && gone_from_disk(root, bare, *h))
        .cloned()
        .collect();
    let cfg = bridge.state(&root.name).await;
    if gone.is_empty() {
        clear_hold(root, bridge).await;
        set_active(root, bridge).await;
        return;
    }
    let fraction = cfg.unbind_fraction();
    if gone.len() == bound.len() || gone.len() as f64 > fraction * bound.len() as f64 {
        hold(root, bridge, gone, &cfg).await;
        return;
    }
    clear_hold(root, bridge).await;
    unbind_gone(root, bridge, &gone).await;
    set_active(root, bridge).await;
}

/// §6.4's hold: nothing unbound; `"held"`, the count, and an identifier this handler never wrote
/// for this watcher, with `confirm_hold` cleared. ⛔ The same set (paths each with its entity) is
/// the same hold: it keeps its identifier and any confirmation — and a confirmation already
/// written for it releases it now.
async fn hold(
    root: &RootMapping,
    bridge: &Bridge,
    gone: Vec<(String, Hash)>,
    cfg: &WatcherConfigData,
) {
    let key = held_key(&gone);
    if let Some(current) = root.disk.held() {
        if current.key == key && cfg.hold.as_deref() == Some(current.id.as_str()) {
            if cfg.confirm_hold.as_deref() == Some(current.id.as_str()) {
                check_confirm(root, bridge).await;
            }
            return;
        }
    }
    let held = Held {
        id: new_hold_id(),
        key,
        entries: gone,
    };
    let (id, n) = (held.id.clone(), held.entries.len() as u64);
    root.disk.set_held(Some(held));
    tracing::warn!(root = %root.name, unbinds = n, hold = %id, "host-filesystem: a mass unbind held for the owner (§6.4)");
    bridge
        .set_state(&root.name, |c| {
            c.status = "held".into();
            c.error_message = None;
            c.hold = Some(id);
            c.held_unbinds = Some(n);
            c.confirm_hold = None;
        })
        .await;
}

/// §6.4's release: the owner wrote `confirm_hold` equal to `hold`. It releases exactly the set
/// the owner was shown — the identity unchanged, every held path still bound to the entity it was
/// held with and still gone — else nothing, and the next enumeration holds the set as it is.
async fn check_confirm(root: &RootMapping, bridge: &Bridge) {
    let cfg = bridge.state(&root.name).await;
    let Some(confirm) = cfg.confirm_hold.clone() else {
        return;
    };
    let Some(held) = root.disk.take_held(&confirm) else {
        return;
    };
    if root.disk.check_identity(&root.fs_root).await == Identity::Changed {
        bridge
            .set_state(&root.name, |c| {
                c.status = "error".into();
                c.error_message = Some("root_identity_changed".into());
            })
            .await;
        return;
    }
    let mut still = Vec::new();
    for (bare, h) in &held.entries {
        let qualified = format!("/{}/{bare}", bridge.local_peer_id);
        let current = bridge.index().lookup(&qualified).await.ok().flatten();
        if current == Some(*h) && gone_from_disk(root, bare, *h) {
            still.push((bare.clone(), *h));
        }
    }
    if still.len() != held.entries.len() {
        tracing::warn!(root = %root.name, hold = %held.id, "host-filesystem: a hold confirmed after its set changed; nothing released (§6.4)");
        root.disk.set_held(Some(held));
        return;
    }
    unbind_gone(root, bridge, &still).await;
    tracing::info!(root = %root.name, hold = %held.id, unbound = still.len(), "host-filesystem: a hold released by the owner (§6.4)");
    bridge
        .set_state(&root.name, |c| {
            c.status = "active".into();
            c.error_message = None;
            c.hold = None;
            c.held_unbinds = None;
            c.confirm_hold = None;
        })
        .await;
}

/// Drop a hold no enumeration would unbind any more.
async fn clear_hold(root: &RootMapping, bridge: &Bridge) {
    if root.disk.held().is_none() {
        return;
    }
    root.disk.set_held(None);
    bridge
        .set_state(&root.name, |c| {
            c.hold = None;
            c.held_unbinds = None;
            c.confirm_hold = None;
        })
        .await;
}

/// `"active"`, unless held.
async fn set_active(root: &RootMapping, bridge: &Bridge) {
    bridge
        .set_state(&root.name, |c| {
            if c.status != "held" {
                c.status = "active".into();
                c.error_message = None;
            }
        })
        .await;
}

/// Unbind each, as a deletion event would (§6.4).
async fn unbind_gone(root: &RootMapping, bridge: &Bridge, gone: &[(String, Hash)]) {
    for (bare, _) in gone {
        let qualified = format!("/{}/{bare}", bridge.local_peer_id);
        match bridge.writes.unbind(&qualified).await {
            Ok(()) => {
                root.disk.forget(bare);
                if let Some(rel) = bare.strip_prefix(&root.prefix) {
                    bridge.stat_cache.forget(&root.fs_root.join(rel));
                }
            }
            Err(_) => {
                tracing::warn!(path = %qualified, "host-filesystem: a rescan's unbind was refused; the binding stays")
            }
        }
    }
}

/// The bare tree path a disk path under the root is bound at (§8.5a), or `None` for a name that
/// is not UTF-8 or a path outside the root.
fn bare_of(root: &RootMapping, fs_path: &Path) -> Option<String> {
    let rel = fs_path.strip_prefix(&root.fs_root).ok()?;
    let name = crate::names::bound_rel(rel)?;
    Some(format!("{}{}", root.prefix, name))
}

fn handle_notify_event(
    evt: notify::Event,
    root: &RootMapping,
    pending: &Pending,
    watcher: &Mutex<RecommendedWatcher>,
) {
    let event_kind = classify(&evt.kind);
    let may_be_new_dir = matches!(
        evt.kind,
        EventKind::Create(_) | EventKind::Modify(ModifyKind::Name(_))
    );
    for path in evt.paths {
        let (Some(name), Some(dir)) = (path.file_name(), path.parent()) else {
            continue;
        };
        if skipped_entry(root, dir, name)
            || root.own_state.contains(&path)
            || path
                .strip_prefix(&root.fs_root)
                .is_ok_and(|rel| is_own_state(&rel.to_string_lossy()))
        {
            continue;
        }
        let here = std::fs::symlink_metadata(&path).ok();
        let is_dir = here.as_ref().is_some_and(|m| m.is_dir());
        // The include patterns pass over FILES; a link, a directory and a
        // path already gone (whatever it was) are not theirs to filter.
        let is_file = here.as_ref().is_some_and(|m| m.is_file());
        if is_file && !crate::config::matches_include(&name.to_string_lossy(), &root.include) {
            continue;
        }
        // A directory that appeared — made here or moved in — is watched from
        // now, and what it already holds is seeded.
        if is_dir && may_be_new_dir {
            if let Err(e) = walk_and_watch(watcher, &path, root) {
                tracing::warn!(path = %path.display(), error = %e, "host-filesystem: a new directory could not be watched");
            }
            seed(pending, &walk(root, &path), FsEvent::Created);
        }
        if let Some(ev) = event_kind {
            note(pending, path, ev);
        }
    }
}

fn classify(kind: &EventKind) -> Option<FsEvent> {
    match kind {
        EventKind::Create(CreateKind::File | CreateKind::Folder | CreateKind::Any) => {
            Some(FsEvent::Created)
        }
        EventKind::Modify(ModifyKind::Data(_) | ModifyKind::Any | ModifyKind::Metadata(_)) => {
            Some(FsEvent::Updated)
        }
        EventKind::Modify(ModifyKind::Name(_)) => Some(FsEvent::Deleted),
        EventKind::Remove(RemoveKind::File | RemoveKind::Folder | RemoveKind::Any) => {
            Some(FsEvent::Deleted)
        }
        _ => None,
    }
}

/// §6.3 coalescing table. Returns `None` when the sequence collapses to
/// a no-op (e.g., created → deleted in the same window).
fn coalesce(prev: Option<FsEvent>, next: FsEvent) -> Option<FsEvent> {
    use FsEvent::*;
    Some(match (prev, next) {
        (None, ev) => ev,
        (Some(Created), Deleted) => return None,
        (Some(Created), Updated) => Created,
        (Some(Created), Created) => Created,
        (Some(Updated), Deleted) => Deleted,
        (Some(Updated), Updated) => Updated,
        (Some(Updated), Created) => Updated,
        (Some(Deleted), Created) => Updated,
        (Some(Deleted), Updated) => Updated,
        (Some(Deleted), Deleted) => Deleted,
    })
}

/// [`flush_pending_async`] on the watcher's own task, in its own write scope
/// (`entity_store::scope`). The task is a root, so nothing else opens one, and
/// unscoped a flush is visible before it is kept, one commit per binding on a
/// deferred store (`PLAN-2026-11-18-a` step 1). The seed flush in
/// [`Watcher::start_writes`] runs on its caller's road and joins that road's scope.
async fn flush_scoped(root: &RootMapping, pending: &Pending, bridge: &Bridge) -> DirectoryLeft {
    let (left, kept) = entity_store::scope::run(flush_pending_async(root, pending, bridge)).await;
    if let Err(e) = kept {
        tracing::warn!(root = ?root.fs_root, error = %e, "host-filesystem watcher: flush not kept");
    }
    left
}

/// A14-3: a flush unbound a path with bindings beneath it — a directory left the root or moved
/// within it. Its one event names none of its files, so the root is reconciled as an enumeration
/// would (18.1's identity check, 18.2's hold), never by unbinding the files one at a time.
#[must_use]
struct DirectoryLeft(bool);

/// What one flush does to the tree, decided once: the drained events, read off the disk.
enum FlushAction {
    /// The path is provably gone: unbind it, then forget its cached state.
    Unbind {
        bare: String,
        qualified: String,
        fs_path: PathBuf,
    },
    /// A file, read: bind its entry unless the entry already bound is the same
    /// (F-3), then record the post-ingest state so the next event for this
    /// path (and the reverse-write that follows from the tree-change emit)
    /// hits the stat-cache fast path.
    File {
        bare: String,
        fs_path: PathBuf,
        seen: Box<SeenFile>,
    },
    /// A link, as written; or an empty directory.
    Entry { bare: String, entry: BundleEntry },
    /// A directory with something in it: a `directory` entry bound there is
    /// redundant now, and the producer binds one only at an empty directory.
    Filled { qualified: String },
    /// §8.5a: a name that is not UTF-8, kept on the disk and not bound.
    NotUtf8(Vec<u8>),
    /// §8.5a: `other` holds `name`, which is bound for `bound`.
    Collide {
        name: String,
        bound: String,
        other: String,
    },
    /// §6.2: never bind a file it could not read; the refusal is recorded.
    Refused { bare: String, code: &'static str },
    /// §5.6: a local change raced a pending delivery: surfaced, never applied.
    Conflict { bare: String },
    /// §8.5a: an entry a collision kept and did not bind is gone from the disk.
    Leave { name: String, gone: String },
    /// §6.4: the root itself could not be read; nothing unbound, and the watcher says so.
    RootUnreadable,
    /// Plan this path again on the next pass (after the record changed).
    Again(PathBuf),
}

/// Drain `pending` and decide what each event does to the tree. Stores the
/// blobs; binds nothing.
fn plan_flush(root: &RootMapping, pending: &Pending, bridge: &Bridge) -> Vec<FlushAction> {
    let mut drained: Vec<(PathBuf, FsEvent)> = {
        let mut map = pending.lock().unwrap();
        map.drain().collect()
    };
    // §8.5a: "the file indexed first" — in the bytes order of the disk paths.
    drained.sort_by(|a, b| a.0.cmp(&b.0));
    let mut actions = Vec::new();
    if root.disk.halted() {
        return actions;
    }
    // A path's coming or going can change whether its directory is empty.
    let mut parents: BTreeSet<PathBuf> = BTreeSet::new();
    let mut planned: BTreeSet<PathBuf> = BTreeSet::new();
    let mut names = Names::default();
    for (fs_path, event) in drained {
        if let Some(parent) = fs_path.parent() {
            if parent != root.fs_root && parent.starts_with(&root.fs_root) {
                parents.insert(parent.to_path_buf());
            }
        }
        planned.insert(fs_path.clone());
        plan_one(root, &fs_path, event, bridge, &mut names, &mut actions);
    }
    for dir in parents.difference(&planned) {
        plan_one(
            root,
            dir,
            FsEvent::Updated,
            bridge,
            &mut names,
            &mut actions,
        );
    }
    actions
}

/// §8.5a within one flush: each directory's entries grouped by bound name, read once.
#[derive(Default)]
struct Names {
    by_dir: HashMap<PathBuf, BTreeMap<String, Vec<String>>>,
}

impl Names {
    /// The raw names in `dir` whose bound name is `name`, in bytes order.
    fn holders(&mut self, dir: &Path, name: &str) -> Vec<String> {
        let groups = self.by_dir.entry(dir.to_path_buf()).or_insert_with(|| {
            let mut g: BTreeMap<String, Vec<String>> = BTreeMap::new();
            if let Ok(entries) = std::fs::read_dir(dir) {
                for e in entries.flatten() {
                    let raw = e.file_name();
                    if let (Some(raw), Some(bound)) =
                        (raw.to_str(), crate::names::bound_component(&raw))
                    {
                        g.entry(bound).or_default().push(raw.to_string());
                    }
                }
            }
            for v in g.values_mut() {
                v.sort();
            }
            g
        });
        groups.get(name).cloned().unwrap_or_default()
    }
}

/// The disk-relative path of `fs_path` under the root, `/`-joined (UTF-8 by then).
fn disk_rel_of(root: &RootMapping, fs_path: &Path) -> Option<String> {
    let rel = fs_path.strip_prefix(&root.fs_root).ok()?;
    let parts: Option<Vec<&str>> = rel.components().map(|c| c.as_os_str().to_str()).collect();
    Some(parts?.join("/"))
}

fn plan_one(
    root: &RootMapping,
    fs_path: &Path,
    event: FsEvent,
    bridge: &Bridge,
    names: &mut Names,
    actions: &mut Vec<FlushAction>,
) {
    let Ok(rel) = fs_path.strip_prefix(&root.fs_root) else {
        return;
    };
    // ⛔ L-10 (§8.4): the peer's own state is never indexed nor unbound — and
    // checked HERE, above the delete branch, which returns before the resolver.
    if root.own_state.contains(fs_path) {
        return;
    }
    // ⛔ §8.5a: a name that is not UTF-8 is not bound; it is recorded.
    let Some(name) = crate::names::bound_rel(rel) else {
        actions.push(FlushAction::NotUtf8(
            rel.as_os_str().as_encoded_bytes().to_vec(),
        ));
        return;
    };
    let Some(disk_rel) = disk_rel_of(root, fs_path) else {
        return;
    };
    let bare = format!("{}{}", root.prefix, name);
    let qualified = format!("/{}/{}", bridge.local_peer_id, bare);

    // ⛔ F-1, A14-2: nothing at or below a folder's `.folder` is a file. A disk
    // entry there is a conflict, reported and never indexed: binding it would
    // replace the folder's record or a declaration.
    if crate::entry::is_reserved(&bare) {
        tracing::warn!(path = %fs_path.display(), "host-filesystem: a disk entry at its folder's reserved name; not indexed (F-1)");
        return;
    }

    // ⛔ §8.5a: two disk names, one bound name — a collision, bound for the entry indexed first
    // (the record decides once it holds one), the other kept and not bound.
    if let Some(c) = root.disk.collision(&name) {
        if c.bound != disk_rel {
            // The entry the name is bound for is gone (seen by a rescan, not an event): the
            // record lets it go, and this entry is planned again, to take the name if it is next.
            let bound_path = root.fs_root.join(&c.bound);
            if disk_says_gone(&root.fs_root, &bound_path) == Some(true) {
                actions.push(FlushAction::Leave {
                    name,
                    gone: c.bound,
                });
                actions.push(FlushAction::Again(fs_path.to_path_buf()));
                return;
            }
            let here = std::fs::symlink_metadata(fs_path).is_ok();
            if !here && disk_says_gone(&root.fs_root, fs_path) == Some(true) {
                actions.push(FlushAction::Leave {
                    name,
                    gone: disk_rel,
                });
            } else if here && !c.others.contains(&disk_rel) {
                actions.push(FlushAction::Collide {
                    name,
                    bound: c.bound,
                    other: disk_rel,
                });
            }
            return;
        }
    } else if event != FsEvent::Deleted {
        let dir = fs_path.parent().unwrap_or(&root.fs_root);
        let leaf = name.rsplit('/').next().unwrap_or(&name);
        let holders = names.holders(dir, leaf);
        if holders.len() > 1 {
            let parent_rel = disk_rel.rsplit_once('/').map(|(p, _)| p);
            let join = |raw: &str| parent_rel.map_or(raw.to_string(), |p| format!("{p}/{raw}"));
            let first = join(&holders[0]);
            for other in holders.iter().skip(1) {
                actions.push(FlushAction::Collide {
                    name: name.clone(),
                    bound: first.clone(),
                    other: join(other),
                });
            }
            if first != disk_rel {
                return;
            }
        }
    }

    // ⛔ §5.6: a pending reverse write the disk still matches is never read as a local change in
    // either direction; a disk that changed since raced the delivery and is surfaced.
    if let Some(p) = root.disk.pending_for(&bare) {
        let disk_now = disk_blob(fs_path);
        if p.disk == disk_now {
            return;
        }
        actions.push(FlushAction::Conflict { bare });
        return;
    }

    if event == FsEvent::Deleted {
        // A rename INTO the watched dir surfaces on Linux as inotify
        // IN_MOVED_TO → notify `Modify(Name(To))`, which `classify` maps to
        // `Deleted` even though the file just APPEARED. Only honor the delete
        // when the file is genuinely gone; if it still exists this was a
        // rename-into-place, ingested below as a write.
        //
        // ⛔ **An unbind needs positive evidence that the file is gone** (§6.4).
        // `!exists()` is also true for a root that is unplugged or unmounted
        // and for a path the peer may not stat (EACCES): neither present nor
        // provably gone is no change.
        match disk_says_gone(&root.fs_root, fs_path) {
            Some(true) => {
                actions.push(FlushAction::Unbind {
                    bare,
                    qualified,
                    fs_path: fs_path.to_path_buf(),
                });
                return;
            }
            Some(false) => {} // present — an arrival, ingested below.
            None => {
                tracing::warn!(
                    path = %fs_path.display(),
                    "host-filesystem: delete event on a disk view that could not be \
                     confirmed (root absent or unreadable, or the path cannot be \
                     stat'd) — nothing unbound (§6.4)"
                );
                if disk_says_gone(&root.fs_root, &root.fs_root).is_none() {
                    actions.push(FlushAction::RootUnreadable);
                }
                return;
            }
        }
    }

    // §8.3 callsite MUST: the watcher flush also routes through the resolver. notify gives
    // in-root paths by construction, but a link on a PARENT component would make every path
    // below it another place's. A link at the leaf is read as a link (A14-1), never followed.
    let resolved = match crate::config::resolve_disk_path_to_leaf(root, &disk_rel) {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(path = %fs_path.display(), error = %e, "watcher flush rejected by path defense");
            return;
        }
    };

    // L7 stat-cache fast path: if the cache says the bytes and mode on disk
    // haven't changed since we last ingested this file, skip the rechunk —
    // and the binding is still the disk's, which is the evidence §6.4 reads.
    if let Ok(md) = std::fs::symlink_metadata(&resolved) {
        if md.is_file() {
            if let crate::stat_cache::ProbeResult::Hit(_) = bridge.stat_cache.probe(&resolved, &md)
            {
                return;
            }
        }
    }
    match crate::entry::see(root, &resolved, &bridge.content_store, &bridge.modes) {
        Ok(Some(Seen::File(seen))) => actions.push(FlushAction::File {
            bare,
            fs_path: resolved,
            seen,
        }),
        Ok(Some(Seen::Link(target))) => actions.push(FlushAction::Entry {
            bare,
            entry: BundleEntry::Link { target },
        }),
        Ok(Some(Seen::EmptyDir)) => actions.push(FlushAction::Entry {
            bare,
            entry: BundleEntry::Directory,
        }),
        Ok(Some(Seen::Dir)) => actions.push(FlushAction::Filled { qualified }),
        Ok(None) => {}
        // ⛔ §6.2: never bind a file it could not read — recorded, not skipped as if absent.
        Err(e) => {
            tracing::warn!(path = %resolved.display(), error = %e, "host-filesystem: not indexed, the file could not be read (§6.2)");
            actions.push(FlushAction::Refused {
                bare,
                code: e.refusal("file_not_found").code,
            });
        }
    }
}

/// The blob of `fs_path`'s bytes at the default chunking, or `None` when nothing is there: what
/// §5.6 records of the disk beside a pending write.
pub(crate) fn disk_blob(fs_path: &Path) -> Option<Hash> {
    let raw = std::fs::read(fs_path).ok()?;
    entity_content::blob_hash_of(
        &raw,
        entity_types::CONTENT_CHUNKING_FASTCDC,
        entity_content::CANONICAL_CHUNK_SIZE as u64,
    )
    .ok()
}

/// One flush through `bridge.writes`, awaited. ⛔ **A write that did not land
/// changes no cached state**: the stat-cache is what lets the next event skip
/// a re-ingest, so recording a bind the tree never took would make the file
/// invisible to every later flush. It is logged and left for the next event
/// to retry.
async fn flush_pending_async(
    root: &RootMapping,
    pending: &Pending,
    bridge: &Bridge,
) -> DirectoryLeft {
    let writes = &bridge.writes;
    let mut directory_left = false;
    let cs = bridge.content_store.as_ref();
    let pid = bridge.local_peer_id.as_str();
    let mut full = false;
    let mut unreadable = false;
    // A pass can queue more (a collision's next holder takes its name): at most three passes.
    for _ in 0..3 {
        let actions = plan_flush(root, pending, bridge);
        if actions.is_empty() {
            break;
        }
        for action in actions {
            match action {
                FlushAction::Unbind {
                    bare,
                    qualified,
                    fs_path,
                } => {
                    // A14-3: bindings beneath the path — it was a directory.
                    if writes
                        .pipeline
                        .scan(&format!("{qualified}/"), None, 1)
                        .await
                        .is_ok_and(|page| !page.entries.is_empty())
                    {
                        directory_left = true;
                    }
                    // Nothing bound, nothing to unbind (a directory that was never
                    // empty, a file the include patterns passed over).
                    if let Ok(None) = writes.pipeline.lookup(&qualified).await {
                        bridge.stat_cache.forget(&fs_path);
                        continue;
                    }
                    match writes.unbind(&qualified).await {
                        Ok(()) => {
                            bridge.stat_cache.forget(&fs_path);
                            root.disk.forget(&bare);
                        }
                        Err(_) => {
                            tracing::warn!(path = %qualified, "host-filesystem watcher: unbind refused; the binding stays")
                        }
                    }
                    // §8.5a: the entry a collision's name was bound for is gone — the next takes it.
                    if let (Some(name), Some(gone)) =
                        (bare.strip_prefix(&root.prefix), disk_rel_of(root, &fs_path))
                    {
                        if root.disk.collision(name).is_some() {
                            if let Some(next) = root.disk.leave(name, &gone).await {
                                note(pending, root.fs_root.join(next), FsEvent::Updated);
                            }
                        }
                    }
                }
                FlushAction::File {
                    bare,
                    fs_path,
                    seen,
                } => {
                    let qualified = format!("/{pid}/{bare}");
                    let (current, bound) = match bound_at(writes.pipeline.as_ref(), cs, &qualified)
                        .await
                    {
                        Ok(v) => v,
                        Err(e) => {
                            tracing::warn!(path = %qualified, error = %e, "host-filesystem watcher: the bound entry could not be read; the next event retries");
                            continue;
                        }
                    };
                    let entry = file_entry(&seen, bound.as_ref(), &bare);
                    let BundleEntry::File { executable, .. } = entry else {
                        continue;
                    };
                    let declare = Declare::over(
                        bound.as_ref(),
                        Declare {
                            media_type: None,
                            modified_at: seen.modified_at,
                        },
                    );
                    let entry_hash = entry.to_entity().ok().map(|e| e.content_hash);
                    match bind_entry(
                        writes,
                        cs,
                        pid,
                        &bare,
                        current,
                        &entry,
                        seen.floor_key(executable),
                        declare,
                    )
                    .await
                    {
                        Ok(_) => {
                            bridge
                                .stat_cache
                                .record(&fs_path, &seen.metadata, seen.content);
                            if let Some(h) = entry_hash {
                                root.disk.saw(&bare, h);
                            }
                        }
                        Err(e) => {
                            tracing::warn!(path = %qualified, error = ?e, "host-filesystem watcher: bind refused; the next event retries")
                        }
                    }
                }
                FlushAction::Entry { bare, entry } => {
                    let qualified = format!("/{pid}/{bare}");
                    let current = match writes.pipeline.lookup(&qualified).await {
                        Ok(c) => c,
                        Err(e) => {
                            tracing::warn!(path = %qualified, error = %e, "host-filesystem watcher: the binding could not be read");
                            continue;
                        }
                    };
                    let key = entry_floor_key(&entry);
                    let entry_hash = entry.to_entity().ok().map(|e| e.content_hash);
                    match bind_entry(
                        writes,
                        cs,
                        pid,
                        &bare,
                        current,
                        &entry,
                        key,
                        Declare::default(),
                    )
                    .await
                    {
                        Ok(_) => {
                            if let Some(h) = entry_hash {
                                root.disk.saw(&bare, h);
                            }
                        }
                        Err(e) => {
                            tracing::warn!(path = %qualified, error = ?e, "host-filesystem watcher: bind refused; the next event retries")
                        }
                    }
                }
                FlushAction::Filled { qualified } => {
                    let Ok((Some(_), Some(bound))) =
                        bound_at(writes.pipeline.as_ref(), cs, &qualified).await
                    else {
                        continue;
                    };
                    if bound == crate::entry::BoundFile::Entry(BundleEntry::Directory)
                        && writes.unbind(&qualified).await.is_err()
                    {
                        tracing::warn!(path = %qualified, "host-filesystem watcher: unbind refused; the binding stays");
                    }
                }
                FlushAction::NotUtf8(bytes) => match root.disk.refuse_not_utf8(&bytes).await {
                    Ok(true) => {
                        tracing::warn!(root = %root.name, name = %String::from_utf8_lossy(&bytes), "host-filesystem: not bound, the name is not UTF-8 (§8.5a)")
                    }
                    Ok(false) => {}
                    Err(_) => full = true,
                },
                FlushAction::Collide { name, bound, other } => {
                    match root.disk.collide(&name, &bound, &other).await {
                        Ok(true) => {
                            tracing::warn!(root = %root.name, %name, %bound, %other, "host-filesystem: a name collision; the other entry is kept on the disk and not bound (§8.5a)")
                        }
                        Ok(false) => {}
                        Err(_) => full = true,
                    }
                }
                FlushAction::Refused { bare, code } => root.disk.record_refusal(&bare, code).await,
                FlushAction::Conflict { bare } => {
                    tracing::warn!(path = %bare, "host-filesystem: a local change raced a pending delivery; both kept, neither applied (§5.6)");
                    if root.disk.record_conflict(&bare).await.is_err() {
                        full = true;
                    }
                }
                FlushAction::Leave { name, gone } => {
                    root.disk.leave(&name, &gone).await;
                }
                FlushAction::RootUnreadable => unreadable = true,
                FlushAction::Again(path) => note(pending, path, FsEvent::Updated),
            }
        }
        if pending.lock().unwrap().is_empty() {
            break;
        }
    }
    if unreadable {
        bridge
            .set_state(&root.name, |c| {
                c.status = "error".into();
                c.error_message = Some("the root cannot be read (§6.4)".into());
            })
            .await;
    }
    // ⛔ §5.6: a full record never evicts; the root stops reconciling and says so.
    if full || root.disk.full() {
        bridge
            .set_state(&root.name, |c| {
                c.status = "error".into();
                c.error_message = Some(
                    "the disk-state record is full (§5.6): clear it to reconcile again".into(),
                );
            })
            .await;
    }
    DirectoryLeft(directory_left)
}

/// What the disk says about `path` under `root`, with positive evidence only
/// (§6.4): `Some(true)` — the root is present and
/// readable and the path is not found; `Some(false)` — the path is there;
/// `None` — the view could not be completed (an absent or unreadable root, or
/// any error but *not found* on the path), which is never evidence of a delete.
pub(crate) fn disk_says_gone(root: &std::path::Path, path: &std::path::Path) -> Option<bool> {
    let root_ok =
        std::fs::metadata(root).is_ok_and(|m| m.is_dir()) && std::fs::read_dir(root).is_ok();
    if !root_ok {
        return None;
    }
    match std::fs::symlink_metadata(path) {
        Ok(_) => Some(false),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(true),
        Err(_) => None,
    }
}

#[cfg(test)]
mod tests {
    // Rows plant and read fixtures through the index's synchronous primitives
    // (`LocationIndex::{get, set, list, ...}`), which step 5 keeps.
    #![allow(clippy::disallowed_methods)]
    use super::{disk_says_gone, flush_pending_async, Bridge, FsEvent};
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    fn bridge(
        cs: Arc<dyn entity_store::ContentStore>,
        pipeline: Arc<dyn entity_store::WritePipeline>,
        pid: &str,
        cache: Arc<crate::stat_cache::StatCache>,
    ) -> Bridge {
        Bridge {
            content_store: cs,
            writes: crate::writes::TreeWrites { pipeline },
            local_peer_id: pid.to_string(),
            stat_cache: cache,
            modes: Arc::new(crate::modes::ModeProbe::new()),
        }
    }

    /// ⛔ **The watcher's task flushes in its own write scope**
    /// (`PLAN-2026-11-18-a` step 1). Driven through [`super::Watcher::start_writes`]
    /// over the awaited pipeline, on an empty root, so the seed flush writes nothing and every binding
    /// comes from the spawned loop. Unscoped, each was visible before it was
    /// kept.
    #[tokio::test]
    async fn the_watcher_task_binds_only_inside_a_write_scope() {
        let dir = tempfile::tempdir().unwrap();
        let pid = "2KE7KzyoN21YiJyRe2ys7KidHQ4AEo3kjHpvEtHr3LgZsT";
        let probe = Arc::new(entity_store::testing::ScopeProbe::new());
        let mapping = crate::config::RootMapping {
            name: "scoped".into(),
            prefix: "host/filesystem/scoped/".into(),
            fs_root: dir.path().canonicalize().unwrap(),
            read_only: false,
            exclude: vec![],
            include: vec![],
            publish_descriptors: false,
            own_state: crate::OwnState::nothing_on_disk(),
            disk: Default::default(),
        };
        let watcher = super::Watcher::start_writes(
            mapping,
            10,
            bridge(
                Arc::new(entity_store::MemoryContentStore::new()),
                Arc::new(entity_store::Unhooked::new(probe.clone())),
                pid,
                Arc::new(crate::stat_cache::StatCache::new()),
            ),
        )
        .await
        .unwrap();
        // A start writes only this root's watcher state and disk-state record (§4.5, §2.5), on
        // its caller's road: an empty root seeds no file.
        let started = probe.writes();
        assert!(
            started
                .iter()
                .all(|(p, _)| p.contains("/system/config/host/filesystem/watch/scoped")),
            "an empty root seeds nothing: {started:?}"
        );
        let unscoped_at_start = probe.unscoped();

        std::fs::write(dir.path().join("f"), b"x").unwrap();
        let file = |w: &Vec<(String, Option<u64>)>| {
            w.iter()
                .any(|(p, _)| p.ends_with("/host/filesystem/scoped/f"))
        };
        for _ in 0..500 {
            if file(&probe.writes()) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        watcher.stop();
        assert!(
            file(&probe.writes()),
            "the watcher never flushed the new file"
        );
        assert_eq!(
            probe.unscoped(),
            unscoped_at_start,
            "a watcher flush bound outside any scope"
        );
    }

    /// ⛔ **A14-1 and F-3 on the watcher's road.** A flush binds a file-bundle
    /// entry — the canonical blob, no time, no media type; a second flush of
    /// the same bytes, under a new disk time and a COLD stat cache (so the
    /// fast path cannot answer for it, as after a restart or a reverse
    /// write's racy miss), rebinds nothing. Control: changed bytes rebind.
    #[tokio::test]
    async fn a_flush_of_the_bytes_already_bound_rebinds_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let pid = "2KE7KzyoN21YiJyRe2ys7KidHQ4AEo3kjHpvEtHr3LgZsT";
        let cs: Arc<dyn entity_store::ContentStore> =
            Arc::new(entity_store::MemoryContentStore::new());
        let li: Arc<dyn entity_store::LocationIndex> =
            Arc::new(entity_store::MemoryLocationIndex::new());
        let pipeline: Arc<dyn entity_store::WritePipeline> =
            Arc::new(entity_store::Unhooked::new(li.clone()));
        let mapping = crate::config::RootMapping {
            name: "l2".into(),
            prefix: "host/filesystem/l2/".into(),
            fs_root: root.clone(),
            read_only: false,
            exclude: vec![],
            include: vec![],
            publish_descriptors: false,
            own_state: crate::OwnState::nothing_on_disk(),
            disk: Default::default(),
        };
        let file = root.join("notes.md");
        let qualified = format!("/{pid}/host/filesystem/l2/notes.md");
        let flush = async || {
            let pending = Arc::new(Mutex::new(HashMap::from([(
                file.clone(),
                FsEvent::Updated,
            )])));
            let cold = Arc::new(crate::stat_cache::StatCache::new());
            let b = bridge(cs.clone(), pipeline.clone(), pid, cold);
            let _ = flush_pending_async(&mapping, &pending, &b).await;
            li.get(&qualified).expect("the flush bound the file")
        };
        let set_mtime = |secs: u64| {
            std::fs::File::options()
                .write(true)
                .open(&file)
                .unwrap()
                .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs))
                .unwrap();
        };

        std::fs::write(&file, b"# the same bytes\n").unwrap();
        set_mtime(1_700_000_000);
        let first = flush().await;
        let record = cs.load(&first).await.unwrap().unwrap();
        let decoded = crate::types::BundleEntry::from_entity(&record)
            .expect("A14-1: the flush bound a file-bundle entry");
        let canonical = entity_content::blob_hash_of(
            b"# the same bytes\n",
            entity_types::CONTENT_CHUNKING_FASTCDC,
            1 << 20,
        )
        .unwrap();
        assert_eq!(
            decoded,
            crate::types::BundleEntry::File {
                content: canonical,
                executable: false
            },
            "the entry is the canonical blob and the flag, and nothing a disk observed"
        );

        set_mtime(1_700_000_100);
        assert_eq!(
            flush().await,
            first,
            "L-2: a flush of unchanged bytes rebound the path"
        );

        std::fs::write(&file, b"# changed bytes\n").unwrap();
        assert_ne!(
            flush().await,
            first,
            "control: a flush of changed bytes rebinds"
        );
    }

    /// The call site (A-57): a `Deleted` event flushed while the root is
    /// unplugged leaves the binding; the same event under the present root,
    /// with the file really gone, unbinds it (control).
    #[tokio::test]
    async fn the_watcher_flush_unbinds_only_what_the_disk_shows_gone() {
        let dir = std::env::temp_dir().join(format!("lf-a57-flush-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pid = "2KE7KzyoN21YiJyRe2ys7KidHQ4AEo3kjHpvEtHr3LgZsT";
        let cs: Arc<dyn entity_store::ContentStore> =
            Arc::new(entity_store::MemoryContentStore::new());
        let li: Arc<dyn entity_store::LocationIndex> =
            Arc::new(entity_store::MemoryLocationIndex::new());
        let stat = Arc::new(crate::stat_cache::StatCache::new());
        let qualified = format!("/{pid}/host/filesystem/a57/f");
        let pipeline: Arc<dyn entity_store::WritePipeline> =
            Arc::new(entity_store::Unhooked::new(li.clone()));
        let flush = async |root: &std::path::Path| {
            li.set(&qualified, entity_hash::Hash::compute("t", b"f"));
            let mapping = crate::config::RootMapping {
                name: "a57".into(),
                prefix: "host/filesystem/a57/".into(),
                fs_root: root.to_path_buf(),
                read_only: false,
                exclude: vec![],
                include: vec![],
                publish_descriptors: false,
                own_state: crate::OwnState::nothing_on_disk(),
                disk: Default::default(),
            };
            let pending = Arc::new(Mutex::new(HashMap::from([(
                root.join("f"),
                FsEvent::Deleted,
            )])));
            let b = bridge(cs.clone(), pipeline.clone(), pid, stat.clone());
            let _ = flush_pending_async(&mapping, &pending, &b).await;
            li.get(&qualified).is_some()
        };
        assert!(
            flush(&dir.join("unplugged")).await,
            "an absent root unbinds nothing"
        );
        assert!(
            !flush(&dir).await,
            "control: a readable root with the file gone unbinds it"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// §6.4 (was A-57 / `LF-ABSENT-ROOT`): a delete is unbound only on positive evidence.
    /// Present → not gone; absent under a readable root → gone; an absent root, or a path that
    /// cannot be stat'd (EACCES), → no evidence. `!exists()` answered "gone" to all three of the
    /// last. ⛔ The EACCES arm needs a process the OS refuses: as root (`make test`) this row
    /// re-runs itself as uid 65534, and fails rather than skip if it cannot — it used to skip
    /// that arm whenever privileged, so it never ran in the gate.
    #[test]
    fn a_delete_is_believed_only_on_a_view_the_host_obtained() {
        #[cfg(unix)]
        if as_nobody("watcher::tests::a_delete_is_believed_only_on_a_view_the_host_obtained") {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("sub/f"), b"x").unwrap();

        assert_eq!(
            disk_says_gone(&dir, &dir.join("sub/f")),
            Some(false),
            "present"
        );
        assert_eq!(
            disk_says_gone(&dir, &dir.join("sub/g")),
            Some(true),
            "gone, root readable"
        );
        assert_eq!(
            disk_says_gone(&dir.join("unplugged"), &dir.join("unplugged/f")),
            None,
            "an absent root is not an empty root"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.join("sub"), std::fs::Permissions::from_mode(0o000))
                .unwrap();
            let refused = std::fs::symlink_metadata(dir.join("sub/f")).is_err();
            let unreadable = disk_says_gone(&dir, &dir.join("sub/f"));
            std::fs::set_permissions(dir.join("sub"), std::fs::Permissions::from_mode(0o755))
                .unwrap();
            assert!(refused, "fixture: this process must be one the OS refuses");
            assert_eq!(unreadable, None, "EACCES is not evidence of a delete");
        }
    }

    /// When root, run the one lib row `row` again as uid 65534 and take its verdict.
    #[cfg(unix)]
    fn as_nobody(row: &str) -> bool {
        const AS_NOBODY: &str = "ENTITY_TEST_AS_NOBODY";
        if unsafe { libc::geteuid() } != 0 || std::env::var_os(AS_NOBODY).is_some() {
            return false;
        }
        use std::os::unix::process::CommandExt;
        let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
        cmd.args([row, "--exact", "--test-threads=1"])
            .env(AS_NOBODY, "1")
            .env("TMPDIR", "/tmp");
        unsafe {
            cmd.pre_exec(|| {
                if libc::setgroups(0, std::ptr::null()) != 0
                    || libc::setgid(65534) != 0
                    || libc::setuid(65534) != 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let out = cmd.output().expect("re-run as uid 65534");
        assert!(
            out.status.success() && String::from_utf8_lossy(&out.stdout).contains("1 passed"),
            "the unprivileged run of {row} failed or ran nothing:\n{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        true
    }

    /// The watcher task over a real pipeline whose inner index is `inner`,
    /// on `dir`, with `cache`; the file it then writes, and that file's path.
    async fn watch_and_write(
        inner: Arc<dyn entity_store::LocationIndex>,
        dir: &std::path::Path,
        cache: Arc<crate::stat_cache::StatCache>,
    ) -> (super::Watcher, std::path::PathBuf) {
        let pid = "2KE7KzyoN21YiJyRe2ys7KidHQ4AEo3kjHpvEtHr3LgZsT";
        let pipeline = Arc::new(entity_store::NotifyingLocationIndex::new(
            inner,
            Arc::new(|_| {}),
        ));
        let mapping = crate::config::RootMapping {
            name: "piped".into(),
            prefix: "host/filesystem/piped/".into(),
            fs_root: dir.canonicalize().unwrap(),
            read_only: false,
            exclude: vec![],
            include: vec![],
            publish_descriptors: false,
            own_state: crate::OwnState::nothing_on_disk(),
            disk: Default::default(),
        };
        let watcher = super::Watcher::start_writes(
            mapping,
            10,
            bridge(
                Arc::new(entity_store::MemoryContentStore::new()),
                pipeline,
                pid,
                cache,
            ),
        )
        .await
        .unwrap();
        let file = dir.canonicalize().unwrap().join("f");
        std::fs::write(&file, b"x").unwrap();
        (watcher, file)
    }

    fn cached(cache: &crate::stat_cache::StatCache, file: &std::path::Path) -> bool {
        let md = std::fs::symlink_metadata(file).unwrap();
        matches!(
            cache.probe(file, &md),
            crate::stat_cache::ProbeResult::Hit(_)
        )
    }

    /// ⛔ **A flush whose bind is refused records nothing in the stat-cache**
    /// — recorded, the next event for the unchanged file would hit the fast
    /// path and the file would never be bound. Through the watcher's task
    /// over a real pipeline, with a control that the same flush over a
    /// readable index does record.
    ///
    /// **Mutation:** in `flush_pending_async`, record the stat-cache entry
    /// whatever the bind answered; the refused file reads as cached and this
    /// goes red.
    #[tokio::test]
    async fn a_refused_watcher_bind_leaves_the_file_uncached_for_the_next_event() {
        let pid = "2KE7KzyoN21YiJyRe2ys7KidHQ4AEo3kjHpvEtHr3LgZsT";

        let control_dir = tempfile::tempdir().unwrap();
        let control_cache = Arc::new(crate::stat_cache::StatCache::new());
        let (w, file) = watch_and_write(
            Arc::new(entity_store::MemoryLocationIndex::new()),
            control_dir.path(),
            control_cache.clone(),
        )
        .await;
        let mut recorded = false;
        for _ in 0..300 {
            if cached(&control_cache, &file) {
                recorded = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        w.stop();
        assert!(recorded, "control: a landed bind records the file");

        let dir = tempfile::tempdir().unwrap();
        let cache = Arc::new(crate::stat_cache::StatCache::new());
        let (w, file) = watch_and_write(
            Arc::new(entity_store::testing::UnreadableUnder::new(format!(
                "/{pid}/host/filesystem/piped/"
            ))),
            dir.path(),
            cache.clone(),
        )
        .await;
        for _ in 0..60 {
            assert!(
                !cached(&cache, &file),
                "a bind the pipeline refused was recorded as ingested"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        w.stop();
    }
}
