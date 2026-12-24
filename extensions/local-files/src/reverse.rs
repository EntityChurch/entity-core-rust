//! Reverse write (EXTENSION-HOST-FILESYSTEM §5): the tree onto the disk.
//!
//! Tree → filesystem, as a consumer of the peer's tree-change broadcast (`TreeChangeEvent`).
//! The §10.1 MUST pins observable behavior (reverse-write fires for tree changes within
//! configured root prefixes), not subscription wiring — the global-event-stream filter form
//! satisfies it per §5.1's flexibility note. The blob-hash circuit breaker (§5.5) prevents the
//! watcher→tree→reverse-write→watcher loop.
//!
//! ⛔ **A write that cannot land now is pending, never dropped** (§5.3, §5.6): bytes not held yet,
//! or a refusal by the filesystem, records the path in the root's disk-state record with what the
//! disk held then. It runs again on the next notification for the path, when the root's watcher
//! starts, and when what it waits for arrives — an event, never a poll, and never in a loop.
//!
//! ⛔ **The arrival is the peer's own, on two roads** (go G-15f-1; arch `-15-f` R-15f-1): a hash
//! entering the content store ([`LocalFilesHandler::content_stored`], which the peer registers as
//! the store's put observer) and a binding at `system/content/{hex}` (this loop's own tree events).
//! Each is judged for the waiting write's WRITER before it counts, since a held blob is not an
//! admitted one, and the write runs once nothing it waits for is missing. A write restored after a
//! restart has no writer and waits for nothing: it lands when its path is written again (A10-4 as
//! corrected). [`LocalFilesHandler::bytes_held`] stays, for a fetcher that knows the path.
//!
//! ⛔ **A deletion that arrives from elsewhere never unlinks** (§5.4): the file moves to the root's
//! trash, and only when the disk holds what the tree deleted; otherwise it stays, as a conflict.

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use entity_content::{
    blob_chunk_size, blob_chunking, blob_hash_of, reassemble_async, reassemble_stream_async,
};
use entity_entity::EntityUri;
use entity_hash::Hash;
use entity_store::{ChangeType, TreeChangeEvent};
use tokio::sync::{broadcast, mpsc};

use crate::config::{RootMapping, RECOVERY_DIR};
use crate::handler::LocalFilesHandler;
use crate::types::BundleEntry;

const RECENT_WRITE_WINDOW: Duration = Duration::from_secs(5);
use crate::entry::STREAMING_THRESHOLD;

/// How long a trashed file is kept by default (§5.4: bounded, the owner's to configure).
pub const DEFAULT_TRASH_RETENTION: Duration = Duration::from_secs(30 * 24 * 3600);

/// How many tree changes wait for the reverse write while it writes. A14-2's SHOULD: sized so an
/// ordinary pull does not drop (a pull binds about two per file). A mitigation only — a drop is
/// detected and reconciled from state, and correctness never rests on this number.
pub const REVERSE_WRITE_QUEUE: usize = 16_384;

/// ⭐ **A14-2's sink: the reverse write's own queue, filled where the tree change is emitted.** A
/// pull binds hundreds of paths in one burst, synchronously, so a subscriber TASK reading the
/// peer's broadcast is outrun however deep its own queue is (go `61a2b5ad`; ours lost 237 of a
/// 300-file pull through a 256-slot broadcast). The emit path calls [`ReverseWriteSink::deliver`]
/// for each change, which never blocks: a full queue is flagged and reconciled from state. Inert
/// until [`start_reverse_write_on`] starts the loop, as a subscription taken there would be.
#[derive(Clone, Default)]
pub struct ReverseWriteSink(Arc<SinkInner>);

#[derive(Default)]
struct SinkInner {
    queue: std::sync::OnceLock<mpsc::Sender<TreeChangeEvent>>,
    dropped: Arc<AtomicBool>,
    /// Wakes the loop on a drop, so the reconcile runs even when no later change follows it.
    woken: Arc<tokio::sync::Notify>,
    /// [`ReverseWriteSink::lose_modified`]'s count still to lose.
    lose_modified: std::sync::atomic::AtomicUsize,
}

impl ReverseWriteSink {
    /// **TEST FAULT INJECTION** (`HFS-26`, `HFS-28` on the wire; go's `-files-event-drop-modified`):
    /// the next `n` changes that MODIFY a binding under `host/filesystem/` are lost before the
    /// queue, each reported as a drop, as a full queue reports one. Creates and everything else
    /// pass, so a baseline of new files lands and an edit pull after it loses `n` files. `0`
    /// loses none. Never set outside a test.
    pub fn lose_modified(&self, n: usize) {
        self.0.lose_modified.store(n, Ordering::SeqCst);
    }

    /// One tree change, in emit order. Never blocks; a change that does not fit is a drop.
    pub fn deliver(&self, evt: &TreeChangeEvent) {
        if evt.change_type == entity_store::ChangeType::Modified
            && EntityUri::strip_peer_prefix(&evt.path).starts_with("host/filesystem/")
            && self
                .0
                .lose_modified
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok()
        {
            self.note_dropped();
            return;
        }
        if let Some(queue) = self.0.queue.get() {
            if queue.try_send(evt.clone()).is_err() {
                self.note_dropped();
            }
        }
    }

    fn note_dropped(&self) {
        self.0.dropped.store(true, Ordering::SeqCst);
        self.0.woken.notify_one();
    }
}

impl std::fmt::Debug for ReverseWriteSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReverseWriteSink").finish_non_exhaustive()
    }
}

/// Start the reverse-write loop over `sink`: from here, what the emit path delivers is written
/// to the disk. A second start over the same sink does nothing.
pub fn start_reverse_write_on(handler: Arc<LocalFilesHandler>, sink: &ReverseWriteSink) {
    let (queue, queued) = mpsc::channel(REVERSE_WRITE_QUEUE);
    if sink.0.queue.set(queue).is_err() {
        return;
    }
    let dropped = sink.0.dropped.clone();
    let woken = sink.0.woken.clone();
    let tracker = Arc::new(ReverseTracker::default());
    tokio::spawn(async move {
        reverse_write_loop(handler, queued, dropped, woken, tracker).await;
    });
}

/// Wire the reverse-write loop over a broadcast of tree changes: [`start_reverse_write_on`],
/// fed by a task reading `events`. A lag is a drop. ⚠ A burst larger than the broadcast outruns
/// that task: a peer wires [`ReverseWriteSink::deliver`] into its emit path instead.
pub fn start_reverse_write(
    handler: Arc<LocalFilesHandler>,
    events: broadcast::Receiver<TreeChangeEvent>,
) {
    let sink = ReverseWriteSink::default();
    start_reverse_write_on(handler, &sink);
    tokio::spawn(forward(events, sink));
}

/// The broadcast into the sink. ⛔ **A change lost on the way is flagged, never skipped
/// silently** (A14-2): the loop reconciles from state.
async fn forward(mut events: broadcast::Receiver<TreeChangeEvent>, sink: ReverseWriteSink) {
    loop {
        match events.recv().await {
            Ok(evt) => sink.deliver(&evt),
            Err(broadcast::error::RecvError::Lagged(_)) => sink.note_dropped(),
            Err(broadcast::error::RecvError::Closed) => break,
        }
    }
}

async fn reverse_write_loop(
    handler: Arc<LocalFilesHandler>,
    mut queued: mpsc::Receiver<TreeChangeEvent>,
    dropped: Arc<AtomicBool>,
    woken: Arc<tokio::sync::Notify>,
    tracker: Arc<ReverseTracker>,
) {
    loop {
        tokio::select! {
            received = queued.recv() => match received {
                Some(evt) => {
                    if let Err(e) = process_event(&handler, &evt, &tracker).await {
                        tracing::trace!(error = %e, path = %evt.path, "reverse write skipped");
                    }
                }
                None => break,
            },
            _ = handler.disks.arrival() => {}
            _ = woken.notified() => {}
        }
        // Here, between events, so a write an arrival runs is ordered with the tree's changes.
        run_arrived(&handler).await;
        // A14-2: once what was delivered is written, what was not is found from state. A drop
        // wakes this loop (`woken`), so this is reached after it even when no later change is
        // queued — a lost change that ends a burst is still reconciled.
        if queued.is_empty() && dropped.swap(false, Ordering::SeqCst) {
            tracing::warn!(
                "reverse write: tree changes were lost on the way; reconciling every root from state (A14-2)"
            );
            reconcile_from_state(&handler).await;
        }
    }
}

/// ⛔ **A14-2: a lost tree change is reconciled from state, and the write it finds is admitted
/// for nobody.** Per writable root, each binding is compared with what this peer last saw on its
/// disk ([`crate::diskstate`]'s evidence):
///
/// - the disk already holds the binding: seen, nothing to write;
/// - the tree changed and the disk holds what was last seen there, or nothing: **a missed
///   incoming write**, pending with no writer (§5.6), so no rescan indexes the old file over it.
///   It lands when the path is written again. ⛔ Never under the owner's authority;
/// - both changed: a conflict, both kept;
/// - a path never seen, with a file there: the watcher's, as before.
///
/// A path seen and no longer bound is a missed deletion, and runs §5.4's reverse delete, which
/// moves a file only when the disk holds what was seen.
pub(crate) async fn reconcile_from_state(handler: &LocalFilesHandler) {
    // A lost change may be a root's configuration leaving the tree (A13-2).
    let names: Vec<String> = handler.roots.read().unwrap().keys().cloned().collect();
    for name in names {
        handler.drop_if_unconfigured(&name).await;
    }
    let roots: Vec<RootMapping> = handler.roots.read().unwrap().values().cloned().collect();
    for root in roots.iter().filter(|r| !r.read_only) {
        if let Err(e) = reconcile_root(handler, root).await {
            tracing::warn!(root = %root.name, error = %e, "reverse write: the root was not reconciled after a lost tree change (A14-2)");
        }
    }
}

/// ⛔ **A15-1: a start reconciles from what this peer last saw on its disk** (A14-2 *"at every
/// start"*). A pull bound while its events died with the process meets a disk still holding the
/// old file, and the start's seed flush would index it over the tree. So, before the watcher's
/// walk binds anything, and only once the root is the directory recorded (§6.4): read the kept
/// evidence and reconcile as a lost tree change is. A root with no record yet reconciles nothing
/// (no evidence is no change), and a read-only root keeps none.
pub(crate) async fn reconcile_at_start(handler: &LocalFilesHandler, root: &RootMapping) {
    if root.read_only {
        return;
    }
    if let Err(e) = root.disk.load().await {
        tracing::warn!(root = %root.name, error = %e, "reverse write: the record was not read; the start reconciles nothing (A15-1)");
        return;
    }
    if root.disk.check_identity(&root.fs_root).await != crate::diskstate::Identity::Same {
        return;
    }
    if !root.disk.keep_seen(&root.fs_root, &root.prefix) {
        return;
    }
    if let Err(e) = reconcile_root(handler, root).await {
        tracing::warn!(root = %root.name, error = %e, "reverse write: the root was not reconciled at its start (A15-1)");
    }
}

async fn reconcile_root(handler: &LocalFilesHandler, root: &RootMapping) -> Result<(), String> {
    root.disk.load().await?;
    let qualified = handler.qualified(&root.prefix);
    let bound: HashMap<String, Hash> =
        entity_store::scan_all(handler.location_index.as_ref(), &qualified)
            .await
            .map_err(|e| format!("list the root's bindings: {e}"))?
            .into_iter()
            .map(|e| (EntityUri::strip_peer_prefix(&e.path).to_string(), e.hash))
            .filter(|(bare, _)| !crate::entry::is_reserved(bare))
            .collect();
    let mut missed = 0usize;
    for (bare, entity) in &bound {
        let seen = root.disk.seen_as(bare);
        if seen == Some(*entity)
            || root
                .disk
                .pending_for(bare)
                .is_some_and(|p| p.entity == *entity)
        {
            continue;
        }
        let Some(rel) = bare.strip_prefix(&root.prefix) else {
            continue;
        };
        let Ok(fs_path) = crate::config::resolve_fs_path_relative_to_leaf(root, rel) else {
            continue;
        };
        let on_disk = std::fs::symlink_metadata(&fs_path).ok();
        if let Some(md) = &on_disk {
            if disk_holds(handler, &fs_path, md, *entity).await {
                root.disk.saw(bare, *entity);
                continue;
            }
        }
        let unchanged = match (seen, &on_disk) {
            (_, None) => true,
            (Some(s), Some(md)) => disk_holds(handler, &fs_path, md, s).await,
            (None, Some(_)) => continue,
        };
        if !unchanged {
            if root.disk.record_conflict(bare).await.is_err() {
                record_full(handler, root).await;
                return Ok(());
            }
            continue;
        }
        let disk = crate::watcher::disk_blob(&fs_path);
        if root
            .disk
            .record_pending(bare, *entity, disk, None)
            .await
            .is_err()
        {
            record_full(handler, root).await;
            return Ok(());
        }
        missed += 1;
    }
    for (bare, s) in root.disk.seen_under(&root.prefix) {
        if !bound.contains_key(&bare) {
            reverse_delete(handler, root, &bare, Some(s)).await?;
        }
    }
    if missed > 0 {
        tracing::warn!(root = %root.name, missed, "reverse write: incoming writes were missed; each is pending with no writer and lands when its path is written again (A14-2)");
    }
    Ok(())
}

/// §5.3: each arrived hash, judged for the writer of every pending write waiting for it; a write
/// with nothing left to wait for runs again.
async fn run_arrived(handler: &LocalFilesHandler) {
    let arrived = handler.disks.take_arrived();
    if arrived.is_empty() {
        return;
    }
    let roots: Vec<RootMapping> = handler.roots.read().unwrap().values().cloned().collect();
    let mut ready = std::collections::BTreeSet::new();
    for h in arrived {
        for root in &roots {
            for bare in root.disk.awaiting(&h) {
                let Some(writer) = root.disk.writer_for(&bare) else {
                    continue;
                };
                if crate::operations::held_for_writer(handler, &writer, h).await
                    && root.disk.arrived(&bare, &h)
                {
                    ready.insert((root.name.clone(), bare));
                }
            }
        }
    }
    for (name, bare) in ready {
        if let Some(root) = roots.iter().find(|r| r.name == name) {
            retry_one(handler, root, &bare).await;
        }
    }
}

async fn process_event(
    handler: &LocalFilesHandler,
    evt: &TreeChangeEvent,
    tracker: &ReverseTracker,
) -> Result<(), String> {
    // Only react to changes inside the local peer's namespace.
    let bare = EntityUri::strip_peer_prefix(&evt.path);
    // ⛔ §6.4: the owner writing a root's watcher state may name its hold in `confirm_hold`.
    if let Some(root) = bare.strip_prefix(crate::handler::WATCH_PREFIX) {
        if !root.contains('/') {
            if let Some(w) = handler.watchers.read().unwrap().get(root) {
                w.confirm();
            }
        }
        return Ok(());
    }
    // ⛔ A13-2: a root whose configuration is unbound is served no longer.
    if let Some(name) = bare.strip_prefix(crate::handler::ROOT_CONFIG_PREFIX) {
        if evt.new_hash.is_none() && !name.is_empty() && !name.contains('/') {
            handler.drop_if_unconfigured(name).await;
        }
        return Ok(());
    }
    if let Some(hex) = bare.strip_prefix("system/content/") {
        // §5.3's second road: a binding here is the admission's second arm.
        if let Some(h) = content_leaf_hash(hex) {
            handler.disks.note_arrived(h);
        }
        return Ok(());
    }
    if bare.starts_with("system/") {
        return Ok(());
    }
    let root = match handler.find_root_mapping(bare) {
        Some(r) => r,
        None => return Ok(()),
    };
    if root.read_only {
        return Ok(());
    }
    // ⛔ Only the echo of a binding this loop itself just wrote is skipped —
    // the same path AND the same hash. A different binding at that path within
    // the window is a new change (a second edit, a flag-only change) and is
    // written; skipping every event at the path for the window lost it. The
    // §5.5 circuit breaker below stops a loop either way.
    if tracker.is_recently_written(bare, evt.hash) {
        return Ok(());
    }

    // ⛔ A folder's reservation is never written to a disk (F-1, A14-2): its
    // record and its declarations are the folder's, not files.
    if crate::entry::is_reserved(bare) {
        return Ok(());
    }
    root.disk.load().await?;
    // §5.6: a pending entry clears when the tree path changes again, or is unbound.
    if let Some(p) = root.disk.pending_for(bare) {
        if evt.change_type == ChangeType::Deleted || p.entity != evt.hash {
            root.disk.clear_pending(bare).await;
        }
    }
    match evt.change_type {
        ChangeType::Deleted => reverse_delete(handler, &root, bare, evt.previous_hash).await,
        ChangeType::Created | ChangeType::Modified => {
            let writer = evt
                .context
                .as_ref()
                .and_then(|c| c.writer.as_ref())
                .and_then(|w| w.get::<entity_handler::WriterSnapshot>());
            reverse_write_one(handler, &root, bare, evt.hash, writer.cloned(), tracker).await
        }
    }
}

/// §5.3 for one binding: `bare` is bound to `entity`, placed by `writer`. Records what happened
/// in the root's disk state: the evidence (§6.4) when the disk holds it, a pending entry when it
/// cannot yet, and the refusal when the filesystem refused it.
async fn reverse_write_one(
    handler: &LocalFilesHandler,
    root: &RootMapping,
    bare: &str,
    entity: Hash,
    writer: Option<entity_handler::WriterSnapshot>,
    tracker: &ReverseTracker,
) -> Result<(), String> {
    reverse_write_attempt(handler, root, bare, entity, writer, tracker, true).await
}

/// [`reverse_write_one`]; `again` allows the one immediate re-run [`await_bytes`] can ask for.
async fn reverse_write_attempt(
    handler: &LocalFilesHandler,
    root: &RootMapping,
    bare: &str,
    entity: Hash,
    writer: Option<entity_handler::WriterSnapshot>,
    tracker: &ReverseTracker,
    again: bool,
) -> Result<(), String> {
    let relative = bare
        .strip_prefix(&root.prefix)
        .ok_or_else(|| "prefix mismatch".to_string())?;
    // §8.3 callsite MUST: reverse-write and reverse-delete route through the resolver, applying
    // every defense — and §8.5a's name mapping, so a bound name reaches the file the disk holds
    // under another form, never a second file beside it. A link at the LEAF is admitted (A14-1):
    // this road reads it as a link, replaces it or unlinks it, and never follows it.
    let fs_path = match crate::config::resolve_fs_path_relative_to_leaf(root, relative) {
        Ok(p) => p,
        Err(crate::config::PathRefusal::Collision(_)) => {
            // §8.5a: neither file is overwritten; the name stays bound for the first.
            tracing::warn!(path = %bare, "reverse write: the disk cannot hold this name apart from another entry; nothing written (§8.5a)");
            root.disk.record_refusal(bare, "conflict").await;
            return Ok(());
        }
        Err(e) => {
            tracing::warn!(path = %bare, error = %e, "reverse write rejected by path defense");
            return Ok(());
        }
    };
    let ent = match handler.content_store.load(&entity).await {
        Ok(Some(e)) => e,
        Ok(None) => return Ok(()),
        Err(e) => return Err(format!("the file entity could not be read: {e}")),
    };
    // A14-1's entries, and a record from before it (`app/files/file`,
    // v1.5's `local/files/file`), so a stored or pulled one still
    // reaches the disk. Any other type is not a file (F-8).
    let Some(bound) = crate::entry::read_bound(&ent) else {
        return Ok(());
    };
    // ⛔ **No writer, nothing written**, for every kind (§16.1): a
    // binding no request placed never reaches the disk here.
    let Some(writer) = writer else {
        tracing::debug!(path = %bare, "reverse write: no writer, nothing admitted (§16.1)");
        return Ok(());
    };
    let mark = Mark {
        tracker,
        path: bare,
        hash: entity,
    };
    let content = match &bound {
        crate::entry::BoundFile::Entry(BundleEntry::File { content, .. })
        | crate::entry::BoundFile::Legacy { content, .. } => Some(*content),
        crate::entry::BoundFile::Entry(_) => None,
    };
    let wrote = match bound {
        crate::entry::BoundFile::Entry(BundleEntry::Link { target }) => {
            settled(write_link(handler, &fs_path, &target, &mark))
        }
        crate::entry::BoundFile::Entry(BundleEntry::Directory) => {
            settled(write_directory(handler, &fs_path, &mark))
        }
        crate::entry::BoundFile::Entry(BundleEntry::File {
            content,
            executable,
        }) => {
            reverse_write_file(handler, &fs_path, content, Some(executable), &writer, &mark).await?
        }
        crate::entry::BoundFile::Legacy { content, .. } => {
            reverse_write_file(handler, &fs_path, content, None, &writer, &mark).await?
        }
    };
    match wrote {
        Wrote::Written | Wrote::AlreadyThere => {
            root.disk.saw(bare, entity);
            root.disk.clear_pending(bare).await;
        }
        Wrote::Waiting => {
            let disk = crate::watcher::disk_blob(&fs_path);
            if root
                .disk
                .record_pending(bare, entity, disk, Some(writer.clone()))
                .await
                .is_err()
            {
                record_full(handler, root).await;
            } else if let Some(blob) = content {
                if await_bytes(handler, root, bare, entity, &writer, blob).await && again {
                    // Everything it waited for arrived while it was judged: no arrival is left
                    // to run it, so it runs now, once.
                    return Box::pin(reverse_write_attempt(
                        handler,
                        root,
                        bare,
                        entity,
                        Some(writer),
                        tracker,
                        false,
                    ))
                    .await;
                }
            }
        }
        Wrote::Refused(code, why) => {
            tracing::warn!(path = %bare, code, reason = %why, "reverse write refused by the filesystem; pending, recorded (§5.3)");
            let disk = crate::watcher::disk_blob(&fs_path);
            if root
                .disk
                .record_pending(bare, entity, disk, Some(writer))
                .await
                .is_err()
            {
                record_full(handler, root).await;
            }
            root.disk.record_refusal(bare, code).await;
        }
    }
    Ok(())
}

/// The hash a `system/content/{hex}` leaf names: the hex of its full wire form. `None` for
/// anything else under `system/content/` (a descriptor, a malformed segment).
fn content_leaf_hash(hex: &str) -> Option<Hash> {
    if hex.is_empty() || !hex.len().is_multiple_of(2) || !hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    let bytes = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
        .collect::<Option<Vec<u8>>>()?;
    Hash::from_bytes(&bytes).ok()
}

/// §5.3: what `bare`'s pending write waits for, so its arrival runs it. A hash that arrived while
/// this was being read has already signalled, so each one held now is looked at again.
///
/// ⛔ **`true`: nothing is missing any more, and the blob is admitted for the writer now** — every
/// hash arrived between the admission that refused and this registration, so no arrival is left
/// to run the write (a lost wakeup: one file in fifty stayed pending in go's bulk case, at rust).
/// The caller runs it again. A write still refused here (a blob that lists nothing readable)
/// waits for its path to be written again.
async fn await_bytes(
    handler: &LocalFilesHandler,
    root: &RootMapping,
    bare: &str,
    entity: Hash,
    writer: &entity_handler::WriterSnapshot,
    blob: Hash,
) -> bool {
    let waits = crate::operations::awaited_by_write(handler, writer, blob).await;
    root.disk.await_hashes(bare, entity, &waits);
    if waits.is_empty() {
        return crate::operations::admit_content_blob(
            handler,
            crate::operations::Admitted::Writer(writer),
            blob,
        )
        .await
        .is_ok();
    }
    for h in waits {
        if handler.content_store.has(&h) {
            handler.disks.note_arrived(h);
        }
    }
    false
}

/// A link or directory write's result, as a [`Wrote`].
fn settled(r: Result<(), String>) -> Wrote {
    match r {
        Ok(()) => Wrote::Written,
        Err(why) => Wrote::Refused("io_error", why),
    }
}

/// §5.6: the record is full; the root stops reconciling and its watcher says so.
async fn record_full(handler: &LocalFilesHandler, root: &RootMapping) {
    let _ = handler
        .update_watcher_state(&root.name, |c| {
            c.status = "error".into();
            c.error_message =
                Some("the disk-state record is full (§5.6): clear it to reconcile again".into());
        })
        .await;
}

/// §5.3: run `root_name`'s pending reverse writes again — when its watcher starts. A path bound
/// to something else since clears its entry; one with no writer this session stays pending.
pub(crate) async fn retry_pending(handler: &LocalFilesHandler, root_name: &str) {
    let Some(root) = handler.roots.read().unwrap().get(root_name).cloned() else {
        return;
    };
    if root.disk.load().await.is_err() {
        return;
    }
    for (bare, _) in root.disk.pending() {
        retry_one(handler, &root, &bare).await;
    }
}

/// One pending write, again.
async fn retry_one(handler: &LocalFilesHandler, root: &RootMapping, bare: &str) {
    let Some(p) = root.disk.pending_for(bare) else {
        return;
    };
    let current = handler
        .location_index
        .lookup(&handler.qualified(bare))
        .await
        .ok()
        .flatten();
    if current != Some(p.entity) {
        root.disk.clear_pending(bare).await;
        return;
    }
    let writer = root.disk.writer_for(bare);
    let tracker = ReverseTracker::default();
    if let Err(e) = reverse_write_one(handler, root, bare, p.entity, writer, &tracker).await {
        tracing::warn!(path = %bare, error = %e, "reverse write retry failed");
    }
}

impl LocalFilesHandler {
    /// ⛔ **§5.3's signal from the store: `hash` was just stored.** The peer registers this as its
    /// content store's put observer, so it runs inside a put: it only notes the hash, and the
    /// reverse-write loop judges and runs what waited for it. A hash nothing waits for costs a
    /// lookup per root.
    pub fn content_stored(&self, hash: Hash) {
        self.disks.note_arrived(hash);
    }

    /// ⛔ **§5.3's signal: the bytes of the file bound at `qualified_path` are all held now.**
    /// Whatever fetches a file's bytes for a path under a root calls this once the file's chunks
    /// are all in the content store, and a reverse write pending for that path runs. Local, with
    /// no wire form; an event, never a poll. A path with nothing pending does nothing.
    pub async fn bytes_held(&self, qualified_path: &str) {
        let bare = EntityUri::strip_peer_prefix(qualified_path);
        let Some(root) = self.find_root_mapping(bare) else {
            return;
        };
        if root.disk.load().await.is_err() {
            return;
        }
        retry_one(self, &root, bare).await;
    }
}

/// §5.4's reverse delete: the file moves to the root's trash, and only when the disk holds what
/// the tree deleted — compared with the entity at the event's `previous_hash` as §5.3's loop
/// prevention compares, under that entity's own chunking. ⛔ A comparison that does not happen
/// (no `previous_hash`, an entity not held, content unreadable) is never a match: the file stays,
/// is surfaced as a conflict, and the watcher binds it again.
async fn reverse_delete(
    handler: &LocalFilesHandler,
    root: &RootMapping,
    bare: &str,
    previous: Option<Hash>,
) -> Result<(), String> {
    let relative = bare
        .strip_prefix(&root.prefix)
        .ok_or_else(|| "prefix mismatch".to_string())?;
    let fs_path = match crate::config::resolve_fs_path_relative_to_leaf(root, relative) {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(path = %bare, error = %e, "reverse delete rejected by path defense");
            return Ok(());
        }
    };
    let Ok(on_disk) = std::fs::symlink_metadata(&fs_path) else {
        // Nothing there (or nothing this peer may see): nothing to move.
        root.disk.forget(bare);
        return Ok(());
    };
    let holds = match previous {
        Some(prev) => disk_holds(handler, &fs_path, &on_disk, prev).await,
        None => false,
    };
    if !holds {
        tracing::warn!(path = %bare, "reverse delete: the disk does not hold what the tree deleted, or it could not be compared; the file stays, a conflict (§5.4)");
        if root.disk.record_conflict(bare).await.is_err() {
            record_full(handler, root).await;
        }
        // "The watcher binds it again."
        if let Some(w) = handler.watchers.read().unwrap().get(&root.name) {
            w.rebind(fs_path);
        }
        return Ok(());
    }
    match move_to_trash(root, &fs_path, relative, handler.trash_retention) {
        Ok(()) => {
            handler.stat_cache.forget(&fs_path);
            root.disk.forget(bare);
            remove_emptied_parents(handler, root, &fs_path).await;
            Ok(())
        }
        Err(e) => {
            let code = crate::operations::FsRefusal::of(&e, "io_error", "trash").code;
            root.disk.record_refusal(bare, code).await;
            Err(format!("move to trash: {e}"))
        }
    }
}

/// §5.4: the directories a deletion from elsewhere emptied go with it, up to the root — each only
/// while it is empty on the disk and the tree holds nothing at or under it. Left behind, the
/// watcher binds each as an empty directory the sender never had, and sends it back (go
/// `de5bb9ae`). A directory the tree still holds, or one with anything left in it, stays.
async fn remove_emptied_parents(handler: &LocalFilesHandler, root: &RootMapping, fs_path: &Path) {
    let mut dir = fs_path.parent();
    while let Some(d) = dir {
        if d == root.fs_root || !d.starts_with(&root.fs_root) {
            return;
        }
        let Some(rel) = d
            .strip_prefix(&root.fs_root)
            .ok()
            .and_then(|r| r.to_str())
            .map(|r| r.replace(std::path::MAIN_SEPARATOR, "/"))
        else {
            return;
        };
        let qualified = handler.qualified(&format!("{}{rel}", root.prefix));
        let held = match handler.location_index.lookup(&qualified).await {
            Ok(None) => handler
                .location_index
                .scan(&format!("{qualified}/"), None, 1)
                .await
                .map(|page| !page.entries.is_empty())
                .unwrap_or(true),
            _ => true,
        };
        if held || std::fs::read_dir(d).map_or(true, |mut e| e.next().is_some()) {
            return;
        }
        if std::fs::remove_dir(d).is_err() {
            return;
        }
        dir = d.parent();
    }
}

/// Whether the disk at `fs_path` holds the entity `previous` the tree held there.
async fn disk_holds(
    handler: &LocalFilesHandler,
    fs_path: &Path,
    on_disk: &std::fs::Metadata,
    previous: Hash,
) -> bool {
    let Ok(Some(deleted)) = handler.content_store.load(&previous).await else {
        return false;
    };
    match crate::entry::read_bound(&deleted) {
        Some(crate::entry::BoundFile::Entry(BundleEntry::File { content, .. }))
        | Some(crate::entry::BoundFile::Legacy { content, .. }) => {
            if !on_disk.is_file() {
                return false;
            }
            let Ok(Some(blob)) = handler.content_store.load(&content).await else {
                return false;
            };
            current_disk_blob_hash(fs_path, &blob).is_ok_and(|h| h == content)
        }
        Some(crate::entry::BoundFile::Entry(BundleEntry::Link { target })) => {
            on_disk.file_type().is_symlink() && link_bytes(fs_path).as_deref() == Some(&target[..])
        }
        Some(crate::entry::BoundFile::Entry(BundleEntry::Directory)) => {
            on_disk.is_dir() && std::fs::read_dir(fs_path).is_ok_and(|mut d| d.next().is_none())
        }
        None => false,
    }
}

/// Move `fs_path` into the root's trash (§5.4), never unlink it. The trash keeps each file under
/// the time and its path, and drops what is older than `retention` first.
fn move_to_trash(
    root: &RootMapping,
    fs_path: &Path,
    relative: &str,
    retention: Duration,
) -> std::io::Result<()> {
    let trash = root.fs_root.join(RECOVERY_DIR);
    std::fs::create_dir_all(&trash)?;
    prune_trash(&trash, retention);
    let millis = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let name = format!(
        "{millis}-{}",
        relative.trim_end_matches('/').replace('/', "%2F")
    );
    std::fs::rename(fs_path, trash.join(name))
}

fn prune_trash(trash: &Path, retention: Duration) {
    let Ok(entries) = std::fs::read_dir(trash) else {
        return;
    };
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    for e in entries.flatten() {
        // When it was trashed is in its name: a rename keeps the file's own times.
        let trashed = e
            .file_name()
            .to_str()
            .and_then(|n| n.split_once('-'))
            .and_then(|(t, _)| t.parse::<u128>().ok());
        let old = trashed.is_some_and(|t| now.saturating_sub(t) > retention.as_millis());
        if old {
            let p = e.path();
            let _ = if p.is_dir() {
                std::fs::remove_dir_all(&p)
            } else {
                std::fs::remove_file(&p)
            };
        }
    }
}

/// A14-1: a link entry is written as a link to exactly its target's bytes —
/// never resolved, never followed — replacing whatever file or link is there
/// (a directory in the way is reported and left). An identical link writes
/// nothing.
fn write_link(
    handler: &LocalFilesHandler,
    fs_path: &std::path::Path,
    target: &[u8],
    mark: &Mark<'_>,
) -> Result<(), String> {
    match std::fs::symlink_metadata(fs_path) {
        Ok(md) if md.is_dir() => {
            return Err("a directory is where the link goes; nothing written".into())
        }
        Ok(md) if md.file_type().is_symlink() && link_bytes(fs_path).as_deref() == Some(target) => {
            return Ok(())
        }
        _ => {}
    }
    if let Some(parent) = fs_path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("mkdir: {e}"))?;
    }
    crate::atomic::replace_with_link(fs_path, target).map_err(|e| format!("link: {e}"))?;
    mark.written();
    handler.stat_cache.forget(fs_path);
    Ok(())
}

#[cfg(unix)]
fn link_bytes(fs_path: &std::path::Path) -> Option<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt;
    std::fs::read_link(fs_path)
        .ok()
        .map(|t| t.as_os_str().as_bytes().to_vec())
}

#[cfg(not(unix))]
fn link_bytes(_fs_path: &std::path::Path) -> Option<Vec<u8>> {
    None
}

/// A14-1: an empty-directory entry makes the directory, replacing a file or a
/// link at its path. A directory already there is left as it is.
fn write_directory(
    handler: &LocalFilesHandler,
    fs_path: &std::path::Path,
    mark: &Mark<'_>,
) -> Result<(), String> {
    match std::fs::symlink_metadata(fs_path) {
        Ok(md) if md.is_dir() => return Ok(()),
        Ok(_) => std::fs::remove_file(fs_path).map_err(|e| format!("unlink: {e}"))?,
        Err(_) => {}
    }
    std::fs::create_dir_all(fs_path).map_err(|e| format!("mkdir: {e}"))?;
    mark.written();
    handler.stat_cache.forget(fs_path);
    Ok(())
}

/// ⛔ `Err` when the file entity or its blob is held and could not be read —
/// never *not arrived yet*: the loop logs the skip.
///
/// ⛔ **The writer chose the hash, so the blob is admitted for the WRITER,
/// never by being held** (binding-admission Amendment 4 §16.1, A-67 §15.5's
/// rule by another road): the blob and every chunk it lists must be supplied
/// in the tree write that placed the binding, or bound in `system/content`
/// and gettable there by its principal — [`admit_content_blob`], the
/// content-mode `write`'s own predicate. Otherwise nothing is written and the
/// file waits for its bytes. **No writer admits nothing**: a binding no
/// request placed (bootstrap, a hook's own write) never reaches the disk here.
///
/// ⚠ Not built: §16.1's own-record arm (a chunk this handler's record for a
/// path in the same root references). Without it, copying a synced file to
/// another path in the root needs the blob supplied or bound.
///
/// [`admit_content_blob`]: crate::operations::admit_content_blob
#[allow(clippy::too_many_arguments)]
async fn reverse_write_file(
    handler: &LocalFilesHandler,
    fs_path: &std::path::Path,
    content: Hash,
    executable: Option<bool>,
    writer: &entity_handler::WriterSnapshot,
    mark: &Mark<'_>,
) -> Result<Wrote, String> {
    if let Err(refused) = crate::operations::admit_content_blob(
        handler,
        crate::operations::Admitted::Writer(writer),
        content,
    )
    .await
    {
        if refused.status == entity_handler::STATUS_INTERNAL_ERROR {
            return Err(format!(
                "the blob's admission could not be read (status {})",
                refused.status
            ));
        }
        tracing::debug!(
            path = %mark.path,
            status = refused.status,
            "reverse write: the blob is not admitted for its writer; pending (§16.1, §5.3)"
        );
        return Ok(Wrote::Waiting);
    }

    // v1.3 Amendment 3 §5.3 + §5.5 MUST — fetch the incoming blob entity
    // EARLY: the circuit-breaker recompute chunks at ITS parameters, never
    // this peer's default, or mixed-default peers rewrite identical content.
    let incoming_blob = match handler.content_store.load(&content).await {
        Ok(Some(b)) => b,
        Ok(None) => return Ok(Wrote::Waiting), // §5.3: pending until the bytes arrive.
        Err(e) => return Err(format!("the incoming blob could not be read: {e}")),
    };

    // §5.5 circuit breaker — if the on-disk content already matches the
    // incoming blob hash, the write is a no-op.
    //
    // Fast path: consult the L7 stat-cache first. A cached blob_hash
    // matching the incoming hash skips the rechunk entirely — replaces
    // the full file read + FastCDC scan with a single stat call. This
    // is the hot-path optimization the spec text calls out as
    // performance-critical for sync-driven deployments under edit
    // churn. The recently-written tracker is still in place as a
    // belt-and-suspenders short-circuit ahead of even the cache probe.
    // ⛔ What is at the path decides what the breaker may read. A directory
    // cannot be replaced by a file: reported, nothing written. A link is never
    // read through (A14-1): it differs, and the rename below replaces the link
    // itself.
    let on_disk = std::fs::symlink_metadata(fs_path).ok();
    if on_disk.as_ref().is_some_and(|md| md.is_dir()) {
        return Ok(Wrote::Refused(
            "io_error",
            "a directory is where the file goes; nothing written".into(),
        ));
    }
    // A14-3: the entry is content AND flag. Where the file system keeps modes,
    // a disk whose owner-execute bit differs from the entry's is a change, and
    // the file is written again with the flag — a flag-only change reaches the
    // disk. A record with no flag (`executable: None`) keeps the disk's mode.
    let flag_differs = match (&on_disk, executable) {
        (Some(md), Some(flag)) if md.is_file() => {
            flag != disk_owner_execute(md)
                && fs_path
                    .parent()
                    .is_some_and(|dir| handler.modes.keeps_modes(dir))
        }
        _ => false,
    };
    if let Some(md) = on_disk.filter(|md| md.is_file() && !flag_differs) {
        let probed = handler.stat_cache.probe(fs_path, &md);
        // ⛔ **A cached hash that differs settles *differs* only when it was
        // chunked the way the incoming blob was** (C4). The cache holds a blob
        // of the disk's bytes under whatever chunking made it — the local
        // default after a `write`, the bound blob's after an unchanged read —
        // and the same bytes under fixed chunking are another hash. Taking
        // that for a change rewrote the file (go's CS-6, red here).
        let settled_differs = match probed {
            crate::stat_cache::ProbeResult::Hit(cached) if cached != content => {
                let declared = blob_chunking(&incoming_blob)
                    .and_then(|c| blob_chunk_size(&incoming_blob).map(|s| (c, s)));
                declared.ok()
                    == Some(
                        crate::bound::chunking_of(handler.content_store.as_ref(), &cached).await,
                    )
            }
            _ => false,
        };
        match probed {
            crate::stat_cache::ProbeResult::Hit(cached) if cached == content => {
                // Cached blob matches incoming — no work to do, skip
                // the rechunk + reassemble path entirely.
                return Ok(Wrote::AlreadyThere);
            }
            crate::stat_cache::ProbeResult::Hit(_) if settled_differs => {
                // The same chunking, another blob: definitely a write.
                // Fall through to reassemble + write; the new hash will
                // be cached after the write.
            }
            crate::stat_cache::ProbeResult::Hit(_)
            | crate::stat_cache::ProbeResult::Miss
            | crate::stat_cache::ProbeResult::RacyMiss => {
                // Fall back to the rechunk circuit breaker, at the incoming
                // blob's own parameters. ⛔ Any failure is *differs* and the
                // write goes ahead (C3).
                if let Ok(current_hash) = current_disk_blob_hash(fs_path, &incoming_blob) {
                    if current_hash == content {
                        // Cache the result for next time so we hit fast.
                        handler.stat_cache.record(fs_path, &md, current_hash);
                        return Ok(Wrote::AlreadyThere);
                    }
                }
            }
        }
    }

    // L4 SHOULD: stream reassembly + write for blobs above the 64 MiB
    // threshold. Pulls one chunk at a time from the store and writes
    // through atomic_write_stream, keeping resident memory at one
    // chunk-payload instead of materializing the full blob. The
    // recently-written tracker still serializes the per-path
    // window-suppression.
    if let Some(parent) = fs_path.parent() {
        if let Err(e) = std::fs::create_dir_all(parent) {
            return Ok(refused_by(&e, "mkdir"));
        }
    }
    let total_size = match entity_content::blob_entity_chunk_hashes(&incoming_blob) {
        Ok((total, _)) => total,
        Err(e) => return Err(format!("the incoming blob: {e}")),
    };
    if total_size >= STREAMING_THRESHOLD {
        let (mut file, tmp_path) = match crate::atomic::open_stream_tmp(fs_path) {
            Ok(v) => v,
            Err(e) => return Ok(refused_by(&e, "write (stream)")),
        };
        let filled = reassemble_stream_async(&handler.content_store, &content, &mut file)
            .await
            .map(|_| ())
            .map_err(|e| std::io::Error::other(e.to_string()));
        if let Err(e) =
            crate::atomic::finish_stream_tmp_flagged(fs_path, file, &tmp_path, filled, executable)
        {
            return Ok(refused_by(&e, "write (stream)"));
        }
    } else {
        // §5.3: bytes this peer does not hold yet are pending, never a placeholder.
        let bytes = match reassemble_async(&handler.content_store, &content).await {
            Ok(b) => b,
            Err(entity_content::VerifyError::Unreadable(h, why)) => {
                return Err(format!("chunk {h} is held and could not be read: {why}"))
            }
            Err(_) => return Ok(Wrote::Waiting),
        };
        if let Err(e) = crate::atomic::atomic_write_flagged(fs_path, &bytes, executable) {
            return Ok(refused_by(&e, "write"));
        }
    }
    mark.written();
    // Update the stat-cache with the post-write state: the next reverse
    // event for this path hits the cache fast-path. Stat after the
    // rename so dev/ino/mtime match what subsequent probes will see.
    if let Ok(md) = std::fs::symlink_metadata(fs_path) {
        handler.stat_cache.record(fs_path, &md, content);
    }
    Ok(Wrote::Written)
}

/// What a reverse write did (§5.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Wrote {
    /// The disk now holds the entry.
    Written,
    /// The disk already held it (§5.5's circuit breaker).
    AlreadyThere,
    /// The bytes are not here yet, or not admitted for the writer yet: pending (§5.3).
    Waiting,
    /// The filesystem refused it: pending, and the refusal recorded (§5.3, §5.6).
    Refused(&'static str, String),
}

/// §4.0's code for a disk write the OS refused.
fn refused_by(e: &std::io::Error, what: &str) -> Wrote {
    let r = crate::operations::FsRefusal::of(e, "io_error", what);
    Wrote::Refused(r.code, r.message)
}

/// §3.1: the owner-execute bit of a regular file's fresh stat.
#[cfg(unix)]
fn disk_owner_execute(md: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    md.permissions().mode() & 0o100 != 0
}

#[cfg(not(unix))]
fn disk_owner_execute(_md: &std::fs::Metadata) -> bool {
    false
}

/// Recompute the on-disk file's blob hash for the §5.5 circuit breaker, at
/// the **incoming blob's** `chunking` and `chunk_size` (v1.3 Amendment 3; the
/// chunk-size proposal's C4 — this used FastCDC whatever `chunking` said).
///
/// ⛔ **An `Err` is *differs*, and the caller writes** (C3): the parameters
/// are the blob author's claim, and a value this peer cannot chunk at — a
/// size outside the chunker's domain (C1), an unknown `chunking`, a missing
/// field — must never drop the person's write. Nothing is stored: the
/// recompute hashes, so a remote blob naming a one-byte size cannot make this
/// peer persist a chunk per byte of the local file.
fn current_disk_blob_hash(
    fs_path: &std::path::Path,
    incoming_blob: &entity_entity::Entity,
) -> Result<Hash, String> {
    let chunking = blob_chunking(incoming_blob).map_err(|e| format!("chunking: {e}"))?;
    let chunk_size = blob_chunk_size(incoming_blob).map_err(|e| format!("chunk_size: {e}"))?;
    let raw = std::fs::read(fs_path).map_err(|e| format!("read: {e}"))?;
    blob_hash_of(&raw, chunking, chunk_size).map_err(|e| format!("blob: {e}"))
}

/// The binding one event is about, and where to record that it was written.
struct Mark<'a> {
    tracker: &'a ReverseTracker,
    path: &'a str,
    hash: Hash,
}

impl Mark<'_> {
    fn written(&self) {
        self.tracker.mark_written(self.path, self.hash);
    }
}

#[derive(Default)]
struct ReverseTracker {
    written: Mutex<HashMap<String, (Hash, Instant)>>,
}

impl ReverseTracker {
    fn mark_written(&self, path: &str, hash: Hash) {
        self.written
            .lock()
            .unwrap()
            .insert(path.to_string(), (hash, Instant::now()));
    }

    /// Whether `hash` at `path` is the binding this loop wrote within the window.
    fn is_recently_written(&self, path: &str, hash: Hash) -> bool {
        let mut map = self.written.lock().unwrap();
        if let Some((wrote, when)) = map.get(path) {
            if when.elapsed() <= RECENT_WRITE_WINDOW {
                return *wrote == hash;
            }
            map.remove(path);
        }
        false
    }
}
