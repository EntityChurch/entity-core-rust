//! Reverse write (DOMAIN-LOCAL-FILES §5).
//!
//! Tree → filesystem. Implemented as a consumer of the peer's tree-change
//! broadcast (`TreeChangeEvent`). The §10.1 MUST pins observable behavior
//! (reverse-write fires for tree changes within configured root prefixes),
//! not subscription wiring — the global-event-stream filter form satisfies
//! the MUST per §5.1's flexibility note. The blob-hash circuit breaker
//! (§5.5) prevents the watcher→tree→reverse-write→watcher loop.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use entity_content::{
    blob_chunk_size, blob_chunking, blob_hash_of, reassemble_async, reassemble_stream_async,
};
use entity_entity::EntityUri;
use entity_hash::Hash;
use entity_store::{ChangeType, TreeChangeEvent};
use tokio::sync::broadcast;

use crate::handler::LocalFilesHandler;
use crate::types::BundleEntry;

const RECENT_WRITE_WINDOW: Duration = Duration::from_secs(5);
use crate::entry::STREAMING_THRESHOLD;

/// Wire the reverse-write loop. Subscribes to `events`, filters down to
/// changes inside configured root prefixes owned by this peer, and
/// writes the corresponding file to disk.
pub fn start_reverse_write(
    handler: Arc<LocalFilesHandler>,
    events: broadcast::Receiver<TreeChangeEvent>,
) {
    let tracker = Arc::new(ReverseTracker::default());
    tokio::spawn(async move {
        reverse_write_loop(handler, events, tracker).await;
    });
}

async fn reverse_write_loop(
    handler: Arc<LocalFilesHandler>,
    mut events: broadcast::Receiver<TreeChangeEvent>,
    tracker: Arc<ReverseTracker>,
) {
    loop {
        match events.recv().await {
            Ok(evt) => {
                if let Err(e) = process_event(&handler, &evt, &tracker).await {
                    tracing::trace!(error = %e, path = %evt.path, "reverse write skipped");
                }
            }
            Err(broadcast::error::RecvError::Lagged(_)) => continue,
            Err(broadcast::error::RecvError::Closed) => break,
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
    let mark = Mark {
        tracker,
        path: bare,
        hash: evt.hash,
    };

    // ⛔ A folder's reservation is never written to a disk (F-1, A14-2): its
    // record and its declarations are the folder's, not files.
    if crate::entry::is_reserved(bare) {
        return Ok(());
    }

    let relative = bare
        .strip_prefix(&root.prefix)
        .ok_or_else(|| "prefix mismatch".to_string())?;

    // v1.3 §8.3 callsite MUST: reverse-write and reverse-delete route
    // through resolve_fs_path_relative, applying both parent-traversal
    // and leaf-symlink defenses. Go's L5 audit (commit `ba21372`) found
    // these paths bypassing the resolver entirely — Rust had the same
    // bug. Reverse-write is the more critical defense surface (input is
    // incoming sync content, not a local user action).
    //
    // A link at the LEAF is admitted (A14-1): this road reads it as a link,
    // replaces it or unlinks it, and never follows it. A link on a parent
    // component is refused as before.
    let fs_path = match crate::config::resolve_fs_path_relative_to_leaf(&root, relative) {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(path = %evt.path, error = %e, "reverse write rejected by path defense");
            return Ok(());
        }
    };

    match evt.change_type {
        ChangeType::Deleted => {
            // Reverse-delete also goes through the resolver. NotFound is
            // benign here — sync may have produced a delete for a path
            // we don't have on disk. A link is unlinked, never followed; a
            // directory goes only if it is empty (an unbound `directory`
            // entry whose directory has since filled stays).
            let removed = match std::fs::symlink_metadata(&fs_path) {
                Ok(md) if md.is_dir() => std::fs::remove_dir(&fs_path),
                Ok(_) => std::fs::remove_file(&fs_path),
                Err(e) => Err(e),
            };
            match removed {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) if e.kind() == std::io::ErrorKind::DirectoryNotEmpty => {}
                Err(e) => {
                    tracing::warn!(path = %fs_path.display(), error = %e, "reverse delete failed");
                }
            }
            handler.stat_cache.forget(&fs_path);
            Ok(())
        }
        ChangeType::Created | ChangeType::Modified => {
            let writer = evt
                .context
                .as_ref()
                .and_then(|c| c.writer.as_ref())
                .and_then(|w| w.get::<entity_handler::WriterSnapshot>());
            let entity = match handler.content_store.load(&evt.hash).await {
                Ok(Some(e)) => e,
                Ok(None) => return Ok(()),
                Err(e) => return Err(format!("the file entity could not be read: {e}")),
            };
            // A14-1's entries, and a record from before it (`app/files/file`,
            // v1.5's `local/files/file`), so a stored or pulled one still
            // reaches the disk. Any other type is not a file (F-8).
            let Some(bound) = crate::entry::read_bound(&entity) else {
                return Ok(());
            };
            // ⛔ **No writer, nothing written**, for every kind (§16.1): a
            // binding no request placed never reaches the disk here.
            let Some(writer) = writer else {
                tracing::debug!(path = %bare, "reverse write: no writer, nothing admitted (§16.1)");
                return Ok(());
            };
            match bound {
                crate::entry::BoundFile::Entry(BundleEntry::Link { target }) => {
                    write_link(handler, &fs_path, &target, &mark)
                }
                crate::entry::BoundFile::Entry(BundleEntry::Directory) => {
                    write_directory(handler, &fs_path, &mark)
                }
                crate::entry::BoundFile::Entry(BundleEntry::File {
                    content,
                    executable,
                }) => {
                    reverse_write_file(handler, &fs_path, content, Some(executable), writer, &mark)
                        .await
                }
                crate::entry::BoundFile::Legacy { content, .. } => {
                    reverse_write_file(handler, &fs_path, content, None, writer, &mark).await
                }
            }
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
) -> Result<(), String> {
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
            "reverse write: the blob is not admitted for its writer; nothing written (§16.1)"
        );
        return Ok(());
    }

    // v1.3 Amendment 3 §5.3 + §5.5 MUST — fetch the incoming blob entity
    // EARLY: the circuit-breaker recompute chunks at ITS parameters, never
    // this peer's default, or mixed-default peers rewrite identical content.
    let incoming_blob = match handler.content_store.load(&content).await {
        Ok(Some(b)) => b,
        Ok(None) => return Ok(()), // Blob not yet arrived; await next sync delivery.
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
        return Err("a directory is where the file goes; nothing written".into());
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
                return Ok(());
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
                        return Ok(());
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
        std::fs::create_dir_all(parent).map_err(|e| format!("mkdir: {e}"))?;
    }
    let total_size = match entity_content::blob_entity_chunk_hashes(&incoming_blob) {
        Ok((total, _)) => total,
        Err(e) => return Err(format!("the incoming blob: {e}")),
    };
    if total_size >= STREAMING_THRESHOLD {
        let (mut file, tmp_path) =
            crate::atomic::open_stream_tmp(fs_path).map_err(|e| format!("write (stream): {e}"))?;
        let filled = reassemble_stream_async(&handler.content_store, &content, &mut file)
            .await
            .map(|_| ())
            .map_err(|e| std::io::Error::other(e.to_string()));
        crate::atomic::finish_stream_tmp_flagged(fs_path, file, &tmp_path, filled, executable)
            .map_err(|e| format!("write (stream): {e}"))?;
    } else {
        let bytes = reassemble_async(&handler.content_store, &content)
            .await
            .map_err(|e| format!("reassemble: {e}"))?;
        crate::atomic::atomic_write_flagged(fs_path, &bytes, executable)
            .map_err(|e| format!("write: {e}"))?;
    }
    mark.written();
    // Update the stat-cache with the post-write state: the next reverse
    // event for this path hits the cache fast-path. Stat after the
    // rename so dev/ino/mtime match what subsequent probes will see.
    if let Ok(md) = std::fs::symlink_metadata(fs_path) {
        handler.stat_cache.record(fs_path, &md, content);
    }
    Ok(())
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

// keep PathBuf in use (silences lint when only fs::Path is otherwise used)
#[allow(dead_code)]
fn _path_buf_used(_p: PathBuf) {}
