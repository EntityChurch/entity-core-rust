//! Filesystem watcher (DOMAIN-LOCAL-FILES §6).
//!
//! On startup the watcher performs an initial scan of the watched
//! filesystem root and produces a `fsCreated` event for every file, link
//! and directory found — without this seed, only post-mount edits would
//! reach the tree. Future filesystem changes flow through `notify`-emitted
//! events. All events are coalesced through a debounce window (default
//! 2000 ms) per §6.3 before flushing to the tree.
//!
//! ⭐ **What a flush binds is FILES Amendment 14's** ([`crate::entry`]): a file
//! entry with its flag, a link as written, an empty directory as `{}`, and a
//! directory that has filled unbound from `directory`. A directory created
//! under the root is watched from its first event, and what it already holds is
//! seeded, so a directory moved in is indexed like one created.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use entity_store::ContentStore;

use crate::entry::{bind_entry, bound_at, file_entry, Declare, Seen, SeenFile};
use crate::modes::{is_probe_name, ModeProbe};
use crate::types::{entry_floor_key, BundleEntry};
use crate::writes::TreeWrites;
use notify::{
    event::{CreateKind, ModifyKind, RemoveKind},
    EventKind, RecommendedWatcher, RecursiveMode, Watcher as NotifyWatcher,
};
use thiserror::Error;
use tokio::sync::mpsc;

use crate::config::{file_skipped, matches_exclude, RootMapping};

#[derive(Debug, Error)]
pub enum WatcherError {
    #[error("notify error: {0}")]
    Notify(#[from] notify::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Coalesced filesystem event type (per §6.3 table).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FsEvent {
    Created,
    Updated,
    Deleted,
}

type Pending = Arc<Mutex<HashMap<PathBuf, FsEvent>>>;

/// What every flush of one watcher shares: where blobs are stored and
/// bindings written, the stat cache, and which file systems keep modes.
#[derive(Clone)]
pub(crate) struct Bridge {
    pub(crate) content_store: Arc<dyn ContentStore>,
    pub(crate) writes: TreeWrites,
    pub(crate) local_peer_id: String,
    pub(crate) stat_cache: Arc<crate::stat_cache::StatCache>,
    pub(crate) modes: Arc<ModeProbe>,
}

/// A running watcher. Holds the notify handle and a shutdown signal.
pub struct Watcher {
    _notify: Arc<Mutex<RecommendedWatcher>>,
    shutdown_tx: mpsc::Sender<()>,
}

impl Watcher {
    /// Start watching `root`. The async event loop runs as a tokio task;
    /// when this `Watcher` is dropped or `stop()` is called the loop exits.
    /// Every flush — the seed flush here and the task's — goes through
    /// `bridge`'s awaited pipeline.
    pub(crate) async fn start_writes(
        root: RootMapping,
        debounce_ms: u64,
        bridge: Bridge,
    ) -> Result<Self, WatcherError> {
        let (event_tx, mut event_rx) = mpsc::unbounded_channel::<notify::Result<notify::Event>>();
        let (shutdown_tx, mut shutdown_rx) = mpsc::channel::<()>(1);

        let event_tx_for_cb = event_tx.clone();
        let notify_watcher = Arc::new(Mutex::new(notify::recommended_watcher(move |res| {
            let _ = event_tx_for_cb.send(res);
        })?));

        // Walk the root and add each subdirectory as a watch target,
        // skipping excluded directories entirely so we never produce
        // events under a pruned subtree.
        if root.fs_root.exists() {
            walk_and_watch(&notify_watcher, &root.fs_root, &root)?;
        }

        let pending: Pending = Arc::new(Mutex::new(HashMap::new()));
        let debounce = Duration::from_millis(debounce_ms.max(1));

        // Initial scan: seed `Created` events for everything already there.
        // Without this, pre-existing content stays invisible to the tree
        // until it is touched externally.
        scan_into(&root, &root.fs_root, &pending, FsEvent::Created);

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
                tokio::select! {
                    _ = shutdown_rx.recv() => {
                        flush_scoped(&root_for_task, &pending_for_task, &bridge_for_task).await;
                        break;
                    }
                    maybe_event = event_rx.recv() => {
                        match maybe_event {
                            Some(Ok(evt)) => {
                                // v1.3 §10.2 L9 — overflow recovery.
                                // notify v6 surfaces inotify
                                // IN_Q_OVERFLOW (and the macOS / Windows
                                // equivalents) as an EventKind::Other
                                // with Flag::Rescan. When the kernel
                                // queue overflows, intervening events
                                // are LOST — there is no recovery via
                                // the event stream itself. We must do a
                                // full rescan of the watched root and
                                // seed Updated events; the stat-cache
                                // (L7) makes the rescan cheap. Without
                                // recovery, on-disk edits during the
                                // overflow window stay invisible to the
                                // tree until something else touches the
                                // path — a sync-correctness regression.
                                if evt.need_rescan() {
                                    tracing::warn!(
                                        root = ?root_for_task.fs_root,
                                        "watcher overflow detected — rescanning root (v1.3 §10.2 L9)"
                                    );
                                    let seeded = scan_into(
                                        &root_for_task,
                                        &root_for_task.fs_root,
                                        &pending_for_task,
                                        FsEvent::Updated,
                                    );
                                    tracing::info!(seeded, "watcher rescan complete");
                                } else {
                                    handle_notify_event(
                                        evt,
                                        &root_for_task,
                                        &pending_for_task,
                                        &notify_for_task,
                                    );
                                }
                                flush_timer = Some(tokio::time::Instant::now() + debounce);
                            }
                            Some(Err(err)) => {
                                tracing::warn!(error = %err, "local-files watcher error");
                            }
                            None => break,
                        }
                    }
                    _ = tokio::time::sleep(sleep_for), if flush_timer.is_some() => {
                        flush_scoped(&root_for_task, &pending_for_task, &bridge_for_task).await;
                        flush_timer = None;
                    }
                }
            }
        });

        // Seed-induced state: if the initial scan produced pending entries,
        // flush them before returning, through the awaited writes on the
        // caller's road (it joins that road's write scope).
        let seeded = !pending.lock().unwrap().is_empty();
        if seeded {
            flush_pending_async(&root, &pending, &bridge).await;
        }

        Ok(Watcher {
            _notify: notify_watcher,
            shutdown_tx,
        })
    }

    pub fn stop(self) {
        // Best-effort: drop the sender, the loop wakes via channel close.
        let _ = self.shutdown_tx.try_send(());
    }
}

/// Watch `dir` and every directory below it that is not excluded — and never
/// one that is the peer's own state (L-10, §11c: a watch never reports it).
fn walk_and_watch(
    watcher: &Mutex<RecommendedWatcher>,
    dir: &Path,
    root: &RootMapping,
) -> Result<(), notify::Error> {
    let exclude = &root.exclude;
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
            let name = entry.file_name().to_string_lossy().to_string();
            if matches_exclude(&name, exclude) || root.own_state.contains(&path) {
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

/// Seed `event` for everything at and below `from` this root indexes — a file
/// the include patterns pass, a link, a directory (so an empty one is bound) —
/// coalesced per §6.3 with what is pending. Returns how many were seeded.
///
/// The seed (`Created`) and the overflow rescan (`Updated`; v1.3 §10.2 L9:
/// with the L7 stat-cache the common case is one stat per file) share it, and
/// so does a directory that appears under the root.
fn scan_into(root: &RootMapping, from: &Path, pending: &Pending, event: FsEvent) -> usize {
    let mut seeded = 0usize;
    let mut stack = vec![from.to_path_buf()];
    let mut seed = |path: PathBuf| {
        let mut map = pending.lock().unwrap();
        if let Some(ev) = coalesce(map.get(&path).copied(), event) {
            map.insert(path, ev);
            seeded += 1;
        }
    };
    while let Some(dir) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if is_probe_name(&name)
                || matches_exclude(&name, &root.exclude)
                || root.own_state.contains(&path)
            {
                continue;
            }
            let file_type = match entry.file_type() {
                Ok(ft) => ft,
                Err(_) => continue,
            };
            if file_type.is_dir() {
                stack.push(path.clone());
                seed(path);
            } else if file_type.is_symlink() {
                seed(path);
            } else if file_type.is_file() {
                if file_skipped(&name, &root.exclude, &root.include) {
                    continue;
                }
                seed(path);
            }
        }
    }
    seeded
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
        let name = match path.file_name().and_then(|s| s.to_str()) {
            Some(n) => n.to_string(),
            None => continue,
        };
        if is_probe_name(&name)
            || matches_exclude(&name, &root.exclude)
            || root.own_state.contains(&path)
        {
            continue;
        }
        let here = std::fs::symlink_metadata(&path).ok();
        let is_dir = here.as_ref().is_some_and(|m| m.is_dir());
        // The include patterns pass over FILES; a link, a directory and a
        // path already gone (whatever it was) are not theirs to filter.
        let is_file = here.as_ref().is_some_and(|m| m.is_file());
        if is_file && !crate::config::matches_include(&name, &root.include) {
            continue;
        }
        // A directory that appeared — made here or moved in — is watched from
        // now, and what it already holds is seeded.
        if is_dir && may_be_new_dir {
            if let Err(e) = walk_and_watch(watcher, &path, root) {
                tracing::warn!(path = %path.display(), error = %e, "local-files: a new directory could not be watched");
            }
            scan_into(root, &path, pending, FsEvent::Created);
        }

        let mut map = pending.lock().unwrap();
        let new_event = match event_kind {
            Some(ev) => coalesce(map.get(&path).copied(), ev),
            None => continue,
        };
        match new_event {
            Some(ev) => {
                map.insert(path, ev);
            }
            None => {
                map.remove(&path);
            }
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
async fn flush_scoped(root: &RootMapping, pending: &Pending, bridge: &Bridge) {
    let ((), kept) = entity_store::scope::run(flush_pending_async(root, pending, bridge)).await;
    if let Err(e) = kept {
        tracing::warn!(root = ?root.fs_root, error = %e, "local-files watcher: flush not kept");
    }
}

/// What one flush does to the tree, decided once for both appliers: the
/// drained events, read off the disk, as binds and unbinds.
enum FlushAction {
    /// The path is provably gone: unbind it, then forget its cached state.
    Unbind { qualified: String, fs_path: PathBuf },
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
}

/// Drain `pending` and decide what each event does to the tree. Stores the
/// blobs; binds nothing.
fn plan_flush(root: &RootMapping, pending: &Pending, bridge: &Bridge) -> Vec<FlushAction> {
    let drained: Vec<(PathBuf, FsEvent)> = {
        let mut map = pending.lock().unwrap();
        map.drain().collect()
    };
    // A path's coming or going can change whether its directory is empty.
    let mut parents: BTreeSet<PathBuf> = BTreeSet::new();
    let mut planned: BTreeSet<PathBuf> = BTreeSet::new();
    let mut actions = Vec::new();
    for (fs_path, event) in drained {
        if let Some(parent) = fs_path.parent() {
            if parent != root.fs_root && parent.starts_with(&root.fs_root) {
                parents.insert(parent.to_path_buf());
            }
        }
        planned.insert(fs_path.clone());
        plan_one(root, &fs_path, event, bridge, &mut actions);
    }
    for dir in parents.difference(&planned) {
        plan_one(root, dir, FsEvent::Updated, bridge, &mut actions);
    }
    actions
}

fn plan_one(
    root: &RootMapping,
    fs_path: &Path,
    event: FsEvent,
    bridge: &Bridge,
    actions: &mut Vec<FlushAction>,
) {
    let relative = match fs_path.strip_prefix(&root.fs_root) {
        Ok(p) => p.to_string_lossy().to_string(),
        Err(_) => return,
    };
    // ⛔ L-10 (§11c): the peer's own state is never indexed nor unbound — and
    // checked HERE, above the delete branch, which returns before the resolver.
    if root.own_state.contains(fs_path) {
        return;
    }
    // Tree paths use `/`; normalize Windows-style backslashes if any.
    let relative = relative.replace('\\', "/");
    let bare = format!("{}{}", root.prefix, relative);
    let qualified = format!("/{}/{}", bridge.local_peer_id, bare);

    // ⛔ F-1, A14-2: nothing at or below a folder's `.folder` is a file. A disk
    // entry there is a conflict, reported and never indexed: binding it would
    // replace the folder's record or a declaration.
    if crate::entry::is_reserved(&bare) {
        tracing::warn!(path = %fs_path.display(), "local-files: a disk entry at its folder's reserved name; not indexed (F-1)");
        return;
    }

    if event == FsEvent::Deleted {
        // A rename INTO the watched dir surfaces on Linux as inotify
        // IN_MOVED_TO → notify `Modify(Name(To))`, which `classify` maps to
        // `Deleted` even though the file just APPEARED. The handler writes
        // every file via `atomic_write` (temp file + rename into place), so
        // honoring such a "delete" blindly makes the handler's own writes
        // self-destruct one debounce window later — the "upload vanishes"
        // bug (a cross-peer write lands, then the watcher deletes it). Only
        // honor the delete when the file is genuinely gone; if it still
        // exists this was a rename-into-place (or an unrelated concurrent
        // recreate), so fall through and ingest it as a write instead.
        //
        // ⛔ **An unbind needs positive evidence that the file is gone**
        // (DOMAIN-LOCAL-FILES v1.6 DRAFT 4 §8, L-3 / A-57). `!exists()` is
        // also true for a root that is unplugged or unmounted and for a
        // path the peer may not stat (EACCES): a drive pulled mid-session
        // surfaced as a delete per file and unbound the folder, and the
        // deletion synced on. Neither present nor provably gone: no change.
        match disk_says_gone(&root.fs_root, fs_path) {
            Some(true) => {
                actions.push(FlushAction::Unbind {
                    qualified,
                    fs_path: fs_path.to_path_buf(),
                });
                return;
            }
            Some(false) => {} // present — an arrival, ingested below.
            None => {
                tracing::warn!(
                    path = %fs_path.display(),
                    "local-files: delete event on a disk view that could not be \
                     confirmed (root absent or unreadable, or the path cannot be \
                     stat'd) — nothing unbound (A-57)"
                );
                return;
            }
        }
    }

    // v1.3 §8.3 callsite MUST: watcher flush also routes through the
    // resolver. notify gives us in-root paths by construction, but a link on
    // a PARENT component would make every path below it another place's. A
    // link at the leaf is read as a link (A14-1), never followed.
    let resolved = match crate::config::resolve_fs_path_relative_to_leaf(root, &relative) {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(path = %fs_path.display(), error = %e, "watcher flush rejected by path defense");
            return;
        }
    };

    // L7 stat-cache fast path: if the cache says the bytes and mode on disk
    // haven't changed since we last ingested this file, skip the rechunk
    // entirely. This is the load-bearing optimization for sync-driven loops
    // — reverse-write writes the file, the watcher fires for our own write,
    // the cache hits, we skip the re-ingest.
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
        Err(e) => {
            tracing::warn!(path = %resolved.display(), error = %e, "local-files: not indexed (§3.2 report)");
        }
    }
}

/// One flush through `bridge.writes`, awaited. ⛔ **A write that did not land
/// changes no cached state**: the stat-cache is what lets the next event skip
/// a re-ingest, so recording a bind the tree never took would make the file
/// invisible to every later flush. It is logged and left for the next event
/// to retry.
async fn flush_pending_async(root: &RootMapping, pending: &Pending, bridge: &Bridge) {
    let writes = &bridge.writes;
    let cs = bridge.content_store.as_ref();
    let pid = bridge.local_peer_id.as_str();
    for action in plan_flush(root, pending, bridge) {
        match action {
            FlushAction::Unbind { qualified, fs_path } => {
                // Nothing bound, nothing to unbind (a directory that was never
                // empty, a file the include patterns passed over).
                if let Ok(None) = writes.pipeline.lookup(&qualified).await {
                    bridge.stat_cache.forget(&fs_path);
                    continue;
                }
                match writes.unbind(&qualified).await {
                    Ok(()) => bridge.stat_cache.forget(&fs_path),
                    Err(_) => {
                        tracing::warn!(path = %qualified, "local-files watcher: unbind refused; the binding stays")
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
                        tracing::warn!(path = %qualified, error = %e, "local-files watcher: the bound entry could not be read; the next event retries");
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
                    Ok(_) => bridge
                        .stat_cache
                        .record(&fs_path, &seen.metadata, seen.content),
                    Err(e) => {
                        tracing::warn!(path = %qualified, error = ?e, "local-files watcher: bind refused; the next event retries")
                    }
                }
            }
            FlushAction::Entry { bare, entry } => {
                let qualified = format!("/{pid}/{bare}");
                let current = match writes.pipeline.lookup(&qualified).await {
                    Ok(c) => c,
                    Err(e) => {
                        tracing::warn!(path = %qualified, error = %e, "local-files watcher: the binding could not be read");
                        continue;
                    }
                };
                let key = entry_floor_key(&entry);
                if let Err(e) = bind_entry(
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
                    tracing::warn!(path = %qualified, error = ?e, "local-files watcher: bind refused; the next event retries");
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
                    tracing::warn!(path = %qualified, "local-files watcher: unbind refused; the binding stays");
                }
            }
        }
    }
}

/// What the disk says about `path` under `root`, with positive evidence only
/// (DOMAIN-LOCAL-FILES §8, L-3): `Some(true)` — the root is present and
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
            prefix: "local/files/scoped/".into(),
            fs_root: dir.path().canonicalize().unwrap(),
            read_only: false,
            exclude: vec![],
            include: vec![],
            publish_descriptors: false,
            own_state: crate::OwnState::nothing_on_disk(),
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
        assert!(probe.writes().is_empty(), "an empty root seeds nothing");

        std::fs::write(dir.path().join("f"), b"x").unwrap();
        for _ in 0..500 {
            if !probe.writes().is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        watcher.stop();
        assert!(
            !probe.writes().is_empty(),
            "the watcher never flushed the new file"
        );
        assert_eq!(
            probe.unscoped(),
            Vec::<String>::new(),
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
            prefix: "local/files/l2/".into(),
            fs_root: root.clone(),
            read_only: false,
            exclude: vec![],
            include: vec![],
            publish_descriptors: false,
            own_state: crate::OwnState::nothing_on_disk(),
        };
        let file = root.join("notes.md");
        let qualified = format!("/{pid}/local/files/l2/notes.md");
        let flush = async || {
            let pending = Arc::new(Mutex::new(HashMap::from([(
                file.clone(),
                FsEvent::Updated,
            )])));
            let cold = Arc::new(crate::stat_cache::StatCache::new());
            let b = bridge(cs.clone(), pipeline.clone(), pid, cold);
            flush_pending_async(&mapping, &pending, &b).await;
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
        let qualified = format!("/{pid}/local/files/a57/f");
        let pipeline: Arc<dyn entity_store::WritePipeline> =
            Arc::new(entity_store::Unhooked::new(li.clone()));
        let flush = async |root: &std::path::Path| {
            li.set(&qualified, entity_hash::Hash::compute("t", b"f"));
            let mapping = crate::config::RootMapping {
                name: "a57".into(),
                prefix: "local/files/a57/".into(),
                fs_root: root.to_path_buf(),
                read_only: false,
                exclude: vec![],
                include: vec![],
                publish_descriptors: false,
                own_state: crate::OwnState::nothing_on_disk(),
            };
            let pending = Arc::new(Mutex::new(HashMap::from([(
                root.join("f"),
                FsEvent::Deleted,
            )])));
            let b = bridge(cs.clone(), pipeline.clone(), pid, stat.clone());
            flush_pending_async(&mapping, &pending, &b).await;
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

    /// A-57 / `LF-ABSENT-ROOT` (DOMAIN-LOCAL-FILES §8, L-3): a delete is
    /// unbound only on positive evidence. Present → not gone; absent under a
    /// readable root → gone; an absent root, or a path that cannot be stat'd,
    /// → no evidence. `!exists()` answered "gone" to all three of the last.
    #[test]
    fn a_delete_is_believed_only_on_a_view_the_host_obtained() {
        let dir = std::env::temp_dir().join(format!("lf-a57-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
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
            let unreadable = disk_says_gone(&dir, &dir.join("sub/f"));
            std::fs::set_permissions(dir.join("sub"), std::fs::Permissions::from_mode(0o755))
                .unwrap();
            // Root runs ignore modes; only a refused stat can be asserted.
            if std::fs::symlink_metadata(dir.join("sub/f")).is_ok() && unreadable == Some(false) {
                // running privileged: the stat succeeded, nothing to assert
            } else {
                assert_eq!(unreadable, None, "EACCES is not evidence of a delete");
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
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
            prefix: "local/files/piped/".into(),
            fs_root: dir.canonicalize().unwrap(),
            read_only: false,
            exclude: vec![],
            include: vec![],
            publish_descriptors: false,
            own_state: crate::OwnState::nothing_on_disk(),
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
                "/{pid}/local/files/piped/"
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
