//! Op handlers — read, write, list, delete, watch
//! (DOMAIN-LOCAL-FILES v1.2 §4).

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::time::UNIX_EPOCH;

use entity_content::{
    blob_chunk_hashes_async, create_blob, reassemble_async, reassemble_stream_async,
};
use entity_entity::Entity;
use entity_handler::{HandlerContext, HandlerResult};
use entity_hash::Hash;
use entity_types::CONTENT_MIN_CHUNK_SIZE;

use crate::config::{matches_exclude, matches_include, resolve_fs_path};
use crate::handler::{bad_request, forbidden, not_found, resource_bare_path, LocalFilesHandler};
use crate::types::{
    DeletedData, DirectoryData, DirectoryEntryData, FileData, ListRequestData, WatchRequestData,
    WriteRequestData, LIST_DEFAULT_LIMIT, LIST_MAX_LIMIT,
};

// L4 streaming-vs-buffered cutoff (DOMAIN-LOCAL-FILES v1.3 §4.3 / §5.3,
// RECOMMENDED 64 MiB): above it the chunker and reassembler stream.
use crate::entry::STREAMING_THRESHOLD;

// ---------------------------------------------------------------------------
// read (§4.1)
// ---------------------------------------------------------------------------

pub(crate) async fn handle_read(h: &LocalFilesHandler, ctx: &HandlerContext) -> HandlerResult {
    let tree_path = match resource_bare_path(ctx, &h.local_peer_id) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let root = match h.find_root_mapping(&tree_path) {
        Some(r) => r,
        None => {
            return not_found(
                "root_mapping_not_found",
                &format!("no root mapping for {tree_path}"),
            )
        }
    };
    let (fs_path, relative) = match resolve_fs_path(&root, &tree_path) {
        Ok(v) => v,
        Err(e) => return path_refused(&e),
    };

    if crate::entry::is_reserved(&tree_path) {
        return reserved(&tree_path);
    }

    // v1.3 C-2 — blocking fs + CPU chunker offloaded to tokio's
    // blocking pool so the async worker isn't pinned for the read +
    // FastCDC pass. For a 1 GB file this is the difference between
    // "this worker is unavailable for ~1 second" and "this worker
    // stays available; the heavy work runs on a blocking thread."
    // L4: the producer streams a file above the threshold.
    let cs = h.content_store.clone();
    let modes = h.modes.clone();
    let fs_path_for_blocking = fs_path.clone();
    // ⛔ §4.0: `404 file_not_found` only where the OS said ENOENT/ENOTDIR; a refusal is
    // `403 filesystem_refused`, from the stat or from the read itself; the rest `500 io_error`.
    let seen = tokio::task::spawn_blocking(move || -> Result<crate::entry::SeenFile, FsRefusal> {
        let metadata = std::fs::symlink_metadata(&fs_path_for_blocking)
            .map_err(|e| FsRefusal::of(&e, "file_not_found", "stat"))?;
        if metadata.is_dir() {
            return Err(FsRefusal::new(
                400,
                "use_list_for_directories",
                "use list operation for directories",
            ));
        }
        crate::entry::see_file(&fs_path_for_blocking, metadata, &cs, &modes)
            .map_err(|e| e.refusal("file_not_found"))
    })
    .await;

    let seen = match seen {
        Ok(Ok(v)) => v,
        Ok(Err(refusal)) => return refusal.answer(),
        Err(e) => return io_error(&format!("blocking task: {e}")),
    };
    let (blob_hash, raw_len) = (seen.content, seen.size);

    let media_type = guess_media_type(&relative);
    // The RESULT keeps v1.5's `local/files/file`; the path binds A14-1's entry.
    let file_data = FileData {
        path: relative,
        size: raw_len,
        modified_at: seen.modified_at,
        content: blob_hash,
        media_type,
        written: false,
    };
    let file_entity = match file_data.to_entity() {
        Ok(e) => e,
        Err(e) => return bad_request("internal_error", &format!("create file entity: {e}")),
    };
    // A14-1: the entry; A14-7: the disk's time beside a new one, once. Nobody
    // declared a media type for bytes read off a disk.
    let declare = crate::entry::Declare {
        media_type: None,
        modified_at: seen.modified_at,
    };
    if let Err(refused) = bind_seen_file(h, &tree_path, &seen, declare).await {
        return refused;
    }
    // Descriptor publication — gated per-root (§2.5) and only when the
    // media-type is known (§4.1). Publishes a `system/content/descriptor`
    // at the canonical dual-level path per CONTENT v3.5 §5.3. Auxiliary to
    // the read result, so a storage hiccup here is logged, not fatal to the
    // read (the file entity + included blob are already persisted).
    if root.publish_descriptors {
        if let Some(media_type) = file_data.media_type.as_deref() {
            if let Err(e) = publish_descriptor(h, blob_hash, media_type).await {
                tracing::warn!("descriptor publish failed for {tree_path}: {e}");
            }
        }
    }
    // Cache the post-read state — subsequent reverse-write / watcher
    // events for this path hit the L7 fast-path.
    h.stat_cache.record(&fs_path, &seen.metadata, blob_hash);

    let included = match build_included(h, blob_hash, raw_len).await {
        Ok(map) => map,
        Err(refused) => return *refused,
    };

    HandlerResult::ok_with_included(file_entity, included)
}

// ---------------------------------------------------------------------------
// write (§4.3)
// ---------------------------------------------------------------------------

pub(crate) async fn handle_write(h: &LocalFilesHandler, ctx: &HandlerContext) -> HandlerResult {
    let tree_path = match resource_bare_path(ctx, &h.local_peer_id) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let root = match h.find_root_mapping(&tree_path) {
        Some(r) => r,
        None => {
            return not_found(
                "root_mapping_not_found",
                &format!("no root mapping for {tree_path}"),
            )
        }
    };
    if root.read_only {
        return forbidden("read_only_root", "root mapping is read-only");
    }
    if crate::entry::is_reserved(&tree_path) {
        return reserved(&tree_path);
    }
    let (fs_path, relative) = match resolve_fs_path(&root, &tree_path) {
        Ok(v) => v,
        Err(e) => return path_refused(&e),
    };

    let params = match WriteRequestData::from_params(&ctx.params) {
        Ok(p) => p,
        Err(e) => return bad_request("invalid_params", &format!("decode: {e}")),
    };
    // §3.2 presence rule: "exactly one of bytes / content MUST be present".
    // Present, not non-empty — an empty `bytes` is the canonical empty-file
    // write. Filed back to architecture as a spec pseudocode bug: §4.3 line
    // 407's `len(params.bytes) > 0` rejects valid empty-file writes.
    // ⛔ v1.4: the discriminator is the CODE (`EXTENSION-CONTENT` Appendix A's,
    // Appendix A's table here), never a label in the message under
    // `invalid_params` — a caller cannot branch on an optional message.
    let has_bytes = params.bytes.is_some();
    let has_content = params.content.is_some();
    match (has_bytes, has_content) {
        (true, true) => {
            return bad_request(
                "ambiguous_input",
                "exactly one of bytes / content must be set, and both were",
            )
        }
        (false, false) => {
            return bad_request(
                "missing_input",
                "exactly one of bytes / content must be set, and neither was",
            )
        }
        _ => {}
    }

    // ⛔ A-67 §15.5: a content-mode `write` reassembles a blob the caller NAMES,
    // so the blob and every chunk it lists are admitted by core `-L` before
    // anything is read for the disk, persisted, or written. Held admits
    // nothing.
    if let Some(bh) = params.content {
        if let Err(refused) = admit_content_blob(h, Admitted::Request(ctx), bh).await {
            return refused;
        }
    }

    // v1.3 C-2 — chunking + reassembly + disk write run in spawn_blocking.
    // The bytes-mode and content-mode branches have different CPU
    // profiles (bytes: chunk new content; content: pull chunks from
    // store + concat), but both end with a synchronous disk write that
    // must not block the async runtime.
    let cs = h.content_store.clone();
    let fs_path_for_blocking = fs_path.clone();
    let create_dirs = params.create_dirs;
    let mut bytes = params.bytes.clone();
    let content_hash = params.content;

    // ⛔ K-59: a content-mode write below the streaming threshold reads its blob
    // HERE, where a read can wait and fail, not in the blocking closure, where
    // a held and unreadable chunk was `400 internal_error` ("decode blob"). A
    // chunk the store holds and cannot read is `500 storage_error`. Above the
    // threshold the blob is streamed to disk from the blocking writer (native
    // only), through the same awaited reads; every other outcome is the
    // closure's, as before.
    let mut preloaded = false;
    if bytes.is_none() {
        if let Some(bh) = content_hash {
            let unreadable = |hash: entity_hash::Hash, why: String| {
                entity_handler::HandlerResult::error(
                    entity_handler::STATUS_INTERNAL_ERROR,
                    entity_handler::error_entity(
                        "storage_error",
                        &format!("content {hash} is held and could not be read: {why}"),
                    ),
                )
            };
            match entity_content::blob_chunk_hashes_async(&cs, &bh).await {
                Ok((total, _)) if total < STREAMING_THRESHOLD => {
                    match entity_content::reassemble_async(&cs, &bh).await {
                        Ok(raw) => {
                            bytes = Some(raw);
                            preloaded = true;
                        }
                        Err(entity_content::VerifyError::Unreadable(hash, why)) => {
                            return unreadable(hash, why)
                        }
                        // R1: a held chunk of another length than its size
                        // places bytes wrongly; nothing is written.
                        Err(e @ entity_content::VerifyError::ChunkSizeMismatch { .. }) => {
                            return bad_request(
                                "invalid_params",
                                &format!("content cannot be written as named: {e}"),
                            )
                        }
                        Err(_) => {}
                    }
                }
                Err(entity_content::VerifyError::Unreadable(hash, why)) => {
                    return unreadable(hash, why)
                }
                _ => {}
            }
        }
    }

    // The blocking closure reads through the awaited reassembler too, driven on
    // this runtime: native only, where a blocking thread may `block_on`.
    let rt = tokio::runtime::Handle::current();
    let result =
        tokio::task::spawn_blocking(move || -> Result<(entity_hash::Hash, u64), FsRefusal> {
            if let (true, Some(raw), Some(bh)) = (preloaded, bytes.as_ref(), content_hash) {
                // Content-mode, read above: the blob is held as it is.
                write_bytes_to_disk(&fs_path_for_blocking, raw, create_dirs)?;
                return Ok((bh, raw.len() as u64));
            }
            if let Some(raw) = bytes {
                // Bytes-mode: caller already materialized the payload in
                // memory (bounded by transport frame max per spec L1, ~16
                // MiB default). No streaming benefit on chunker side; the
                // disk write goes through atomic_write either way.
                let bh = create_blob(&cs, &raw).map_err(|e| {
                    FsRefusal::new(400, "internal_error", format!("build blob: {e}"))
                })?;
                write_bytes_to_disk(&fs_path_for_blocking, &raw, create_dirs)?;
                let len = raw.len() as u64;
                Ok((bh, len))
            } else {
                let bh = content_hash.unwrap();
                if !cs.has(&bh) {
                    return Err(FsRefusal::new(
                        404,
                        "content_not_found",
                        "blob not found in content store",
                    ));
                }
                // Decode total_size from the blob manifest WITHOUT
                // materializing chunks — pays one blob-decode upfront to
                // route between streaming and buffered reassembly.
                let (total_size, _chunk_hashes) = rt
                    .block_on(blob_chunk_hashes_async(&cs, &bh))
                    .map_err(|e| {
                        FsRefusal::new(400, "internal_error", format!("decode blob: {e}"))
                    })?;
                // L4: stream reassembly + write for blobs above the
                // threshold. The streaming reassembler pulls one chunk at
                // a time and writes through, never materializing the full
                // payload. Combined with atomic_write_stream (below), the
                // dedup-mode write path stays bounded at one-chunk-resident
                // for arbitrarily large files.
                if total_size >= STREAMING_THRESHOLD {
                    if create_dirs {
                        if let Some(parent) = fs_path_for_blocking.parent() {
                            std::fs::create_dir_all(parent)
                                .map_err(|e| FsRefusal::of(&e, "file_not_found", "mkdir"))?;
                        }
                    }
                    crate::atomic::atomic_write_stream(&fs_path_for_blocking, |w| {
                        rt.block_on(reassemble_stream_async(&cs, &bh, w))
                            .map(|_| ())
                            .map_err(|e| std::io::Error::other(e.to_string()))
                    })
                    .map_err(|e| FsRefusal::of(&e, "file_not_found", "write (stream)"))?;
                } else {
                    let raw = rt.block_on(reassemble_async(&cs, &bh)).map_err(|e| {
                        FsRefusal::new(400, "internal_error", format!("reassemble: {e}"))
                    })?;
                    write_bytes_to_disk(&fs_path_for_blocking, &raw, create_dirs)?;
                }
                Ok((bh, total_size))
            }
        })
        .await;
    let (blob_hash, raw_bytes_len) = match result {
        Ok(Ok(v)) => v,
        Ok(Err(refusal)) => return refusal.answer(),
        Err(e) => return io_error(&format!("blocking task: {e}")),
    };

    // ⭐ The entry is produced from the disk as written, by the producer every
    // road shares: its CANONICAL blob (W6: a content-mode blob chunked
    // otherwise is re-chunked, and the RESULT still names the blob the caller
    // named, §4.3), and its flag — the mode the replacing write kept, read by a
    // fresh stat where the file system keeps modes, else the bound entry's
    // (a `write` is a source that keeps no mode, A14-1).
    let cs = h.content_store.clone();
    let modes = h.modes.clone();
    let fs_path_for_blocking = fs_path.clone();
    let seen = tokio::task::spawn_blocking(move || {
        let metadata = fs::symlink_metadata(&fs_path_for_blocking)
            .map_err(|e| crate::entry::SeeError::io("stat", e))?;
        crate::entry::see_file(&fs_path_for_blocking, metadata, &cs, &modes)
    })
    .await;
    let seen = match seen {
        Ok(Ok(seen)) => seen,
        Ok(Err(e)) => return e.refusal("file_not_found").answer(),
        Err(e) => return io_error(&format!("blocking task: {e}")),
    };
    let (size, modified_at) = (seen.size, seen.modified_at);
    let _ = raw_bytes_len;
    // An empty `media_type` declares nothing.
    let declared = params.media_type.clone().filter(|m| !m.is_empty());
    let file_data = FileData {
        path: relative.clone(),
        size,
        modified_at,
        content: blob_hash,
        media_type: declared.clone().or_else(|| guess_media_type(&relative)),
        written: true,
    };
    let file_entity = match file_data.to_entity() {
        Ok(e) => e,
        Err(e) => return bad_request("internal_error", &format!("create file entity: {e}")),
    };
    // A14-2: the writer's declaration — its media type, and the time of this
    // write — beside a new entry, once; F-3: a save of the entry already bound
    // binds nothing.
    let declare = crate::entry::Declare {
        media_type: declared,
        modified_at,
    };
    if let Err(refused) = bind_seen_file(h, &tree_path, &seen, declare).await {
        return refused;
    }
    // L7 cache update: record the post-write state so the watcher
    // event we're about to fire for our own write hits the cache
    // fast-path instead of triggering a redundant rechunk.
    h.stat_cache.record(&fs_path, &seen.metadata, seen.content);

    let included = match build_included(h, blob_hash, size).await {
        Ok(map) => map,
        Err(refused) => return *refused,
    };

    HandlerResult::ok_with_included(file_entity, included)
}

// ---------------------------------------------------------------------------
// list (§4.2)
// ---------------------------------------------------------------------------

pub(crate) async fn handle_list(h: &LocalFilesHandler, ctx: &HandlerContext) -> HandlerResult {
    let mut tree_path = match crate::handler::resource_listing_path(ctx, &h.local_peer_id) {
        Ok(p) => p,
        Err(r) => return r,
    };
    // Normalize: ensure trailing slash so resolve gives an empty relative for
    // root listings ("host/filesystem/shared/" → "").
    if !tree_path.ends_with('/') {
        tree_path.push('/');
    }
    let root = match h.find_root_mapping(&tree_path) {
        Some(r) => r,
        None => {
            return not_found(
                "root_mapping_not_found",
                &format!("no root mapping for {tree_path}"),
            )
        }
    };
    let (fs_path, relative) = match resolve_fs_path(&root, &tree_path) {
        Ok(v) => v,
        Err(e) => return path_refused(&e),
    };
    // §3.4: params MAY be absent — the first page at the default limit.
    let page = match ListRequestData::from_params(&ctx.params) {
        Ok(p) => p,
        Err(e) => return bad_request("invalid_params", &format!("list-request: {e}")),
    };
    let limit = match page.limit.unwrap_or(LIST_DEFAULT_LIMIT) {
        0 => return bad_request("invalid_params", "limit must be at least 1"),
        l => l.min(LIST_MAX_LIMIT) as usize,
    };
    // v1.3 C-2 — read_dir + per-entry stat run in spawn_blocking.
    // Directory enumeration on a huge dir + per-entry metadata calls
    // add up; offloading keeps the async worker free.
    let fs_path_for_blocking = fs_path.clone();
    let tree_path_for_blocking = tree_path.clone();
    let exclude = root.exclude.clone();
    let include = root.include.clone();
    let own_state = root.own_state.clone();
    // The listed directory, disk-relative: what A14-1's pair is read against.
    let dir_rel = fs_path
        .strip_prefix(&root.fs_root)
        .map(|r| r.to_string_lossy().into_owned())
        .unwrap_or_default();
    let listing =
        tokio::task::spawn_blocking(move || -> Result<Vec<DirectoryEntryData>, FsRefusal> {
            let read_dir = std::fs::read_dir(&fs_path_for_blocking)
                .map_err(|e| FsRefusal::of(&e, "directory_not_found", "readdir"))?;
            let mut children: Vec<DirectoryEntryData> = Vec::new();
            // §8.5a: a name is listed as bound — NFC — and once: two disk names with one NFC
            // form are one name, listed for the entry indexed first (bytes order). A name that
            // is not UTF-8 is not bound, so not listed.
            let mut listed: Vec<std::fs::DirEntry> = read_dir.flatten().collect();
            listed.sort_by_key(|e| e.file_name());
            let mut seen_names = std::collections::BTreeSet::new();
            for entry in listed {
                let raw = entry.file_name();
                // A14-1/§8.4: the root's own state, at any depth, is never listed.
                if crate::config::is_own_state_entry(&dir_rel, &raw) {
                    continue;
                }
                let Some(name) = crate::names::bound_component(&raw) else {
                    continue;
                };
                if crate::modes::is_probe_name(&name) || !seen_names.insert(name.clone()) {
                    continue;
                }
                // ⛔ §8.4: a listing omits what is on the exclusion list, and `total` does not
                // count it.
                if matches_exclude(&name, &exclude) || own_state.contains(&entry.path()) {
                    continue;
                }
                let file_type = match entry.file_type() {
                    Ok(ft) => ft,
                    Err(_) => continue,
                };
                let is_dir = file_type.is_dir();
                if !is_dir && !matches_include(&name, &include) {
                    continue;
                }
                let metadata = entry.metadata().ok();
                let size = metadata.as_ref().filter(|_| !is_dir).map(|m| m.len());
                let modified_at = metadata.as_ref().and_then(file_mtime_ms);
                let entry_type = if is_dir {
                    "directory"
                } else if file_type.is_symlink() {
                    "symlink"
                } else {
                    "file"
                };
                children.push(DirectoryEntryData {
                    name: name.clone(),
                    entity_path: format!("{tree_path_for_blocking}{name}"),
                    entry_type: entry_type.to_string(),
                    size,
                    modified_at,
                });
            }
            Ok(children)
        })
        .await;
    let admitted = match listing {
        Ok(Ok(c)) => c,
        Ok(Err(refusal)) => return refusal.answer(),
        Err(e) => return io_error(&format!("blocking task: {e}")),
    };
    let (children, total, cursor) = page_of(admitted, page.cursor.as_deref(), limit);

    let dir_data = DirectoryData {
        path: relative,
        children,
        total: Some(total),
        cursor,
        modified_at: None,
    };
    let dir_entity = match dir_data.to_entity() {
        Ok(e) => e,
        Err(e) => return bad_request("internal_error", &format!("create directory entity: {e}")),
    };
    HandlerResult::ok(dir_entity)
}

/// ⛔ **§4.2's page**, as normative as the bytes on the wire: the admitted entries ascending by
/// the UTF-8 bytes of the name (a `str`'s own order), those strictly after `cursor`, at most
/// `limit` of them; `total` counts every admitted entry, and the cursor — the last name returned —
/// is present iff entries remain. A cursor is compared, never resolved, so one naming an entry
/// since gone still pages.
fn page_of(
    mut admitted: Vec<DirectoryEntryData>,
    cursor: Option<&str>,
    limit: usize,
) -> (Vec<DirectoryEntryData>, u64, Option<String>) {
    admitted.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
    let total = admitted.len() as u64;
    let mut after: Vec<DirectoryEntryData> = admitted
        .into_iter()
        .filter(|c| cursor.is_none_or(|k| c.name.as_bytes() > k.as_bytes()))
        .collect();
    let more = after.len() > limit;
    after.truncate(limit);
    let next = more.then(|| after.last().map(|c| c.name.clone())).flatten();
    (after, total, next)
}

/// ⛔ **§4.0: what the operating system said, as this extension answers it.** *Absent* is the OS
/// saying no such file (`ENOENT`, `ENOTDIR`) and nothing else: `404 {absent}`. A refusal of an
/// access the grant covered (permission denied, operation not permitted, a read-only file system)
/// is `403 filesystem_refused`, never `404` and never `read_only_root`. Everything else is
/// `500 io_error`.
#[derive(Debug, Clone)]
pub(crate) struct FsRefusal {
    pub(crate) status: u32,
    pub(crate) code: &'static str,
    pub(crate) message: String,
}

impl FsRefusal {
    pub(crate) fn of(e: &std::io::Error, absent: &'static str, what: &str) -> Self {
        use std::io::ErrorKind::*;
        let (status, code) = match e.kind() {
            NotFound | NotADirectory => (entity_handler::STATUS_NOT_FOUND, absent),
            PermissionDenied | ReadOnlyFilesystem => {
                (entity_handler::STATUS_FORBIDDEN, "filesystem_refused")
            }
            _ => (entity_handler::STATUS_INTERNAL_ERROR, "io_error"),
        };
        FsRefusal {
            status,
            code,
            message: format!("{what}: {e}"),
        }
    }

    /// A failure that is not the operating system's, with its own pair.
    pub(crate) fn new(status: u32, code: &'static str, message: impl Into<String>) -> Self {
        FsRefusal {
            status,
            code,
            message: message.into(),
        }
    }

    pub(crate) fn answer(&self) -> HandlerResult {
        HandlerResult::error(
            self.status,
            entity_handler::error_entity(self.code, &self.message),
        )
    }
}

/// A tree path that did not resolve under its root, answered: an escape (§8.3, §8.4) is
/// `403 path_traversal_rejected`; the OS refusing the walk is §4.0's. The walk resolves on
/// absence, so it never answers `404` itself.
pub(crate) fn path_refused(e: &crate::config::PathRefusal) -> HandlerResult {
    match e {
        crate::config::PathRefusal::Escape(m) => forbidden("path_traversal_rejected", m),
        crate::config::PathRefusal::Fs(err) => {
            FsRefusal::of(err, "file_not_found", "path").answer()
        }
        // §8.5a (go `-14-j` readings 1 and 2, concurred).
        crate::config::PathRefusal::NotNfc => bad_request("malformed_resource", &e.to_string()),
        crate::config::PathRefusal::Collision(_) => HandlerResult::error(
            entity_handler::STATUS_CONFLICT,
            entity_handler::error_entity("conflict", &e.to_string()),
        ),
    }
}

/// `500 io_error` (§4.0): a failure that is neither absence nor a refusal.
pub(crate) fn io_error(message: &str) -> HandlerResult {
    HandlerResult::error(
        entity_handler::STATUS_INTERNAL_ERROR,
        entity_handler::error_entity("io_error", message),
    )
}

// ---------------------------------------------------------------------------
// delete (§4.4)
// ---------------------------------------------------------------------------

pub(crate) async fn handle_delete(h: &LocalFilesHandler, ctx: &HandlerContext) -> HandlerResult {
    let tree_path = match resource_bare_path(ctx, &h.local_peer_id) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let root = match h.find_root_mapping(&tree_path) {
        Some(r) => r,
        None => {
            return not_found(
                "root_mapping_not_found",
                &format!("no root mapping for {tree_path}"),
            )
        }
    };
    if root.read_only {
        return forbidden("read_only_root", "root mapping is read-only");
    }
    if crate::entry::is_reserved(&tree_path) {
        return reserved(&tree_path);
    }
    let (fs_path, relative) = match resolve_fs_path(&root, &tree_path) {
        Ok(v) => v,
        Err(e) => return path_refused(&e),
    };

    // Single call: collapse exists()→remove_file TOCTOU. Absent (§4.0: ENOENT, ENOTDIR) is
    // existed=false; a refusal is 403 filesystem_refused, the rest 500 io_error.
    let existed = match fs::remove_file(&fs_path) {
        Ok(()) => true,
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            false
        }
        Err(e) => return FsRefusal::of(&e, "file_not_found", "delete").answer(),
    };
    let qualified = h.qualified(&tree_path);
    // ⛔ An unbind that did not land is not a delete: the file is gone from
    // disk, its binding is not, and the answer says so with the pair.
    if let Err(cascade) = h.writes().unbind(&qualified).await {
        return crate::writes::refused(&cascade, "host/filesystem delete: the unbind");
    }

    let deleted = DeletedData {
        path: relative,
        existed,
    };
    let entity = match deleted.to_entity() {
        Ok(e) => e,
        Err(e) => return bad_request("internal_error", &format!("create deleted entity: {e}")),
    };
    HandlerResult::ok(entity)
}

// ---------------------------------------------------------------------------
// watch (§4.5)
// ---------------------------------------------------------------------------

pub(crate) async fn handle_watch(h: &LocalFilesHandler, ctx: &HandlerContext) -> HandlerResult {
    // ⛔ §4.5: the RESOURCE names the root, `host/filesystem/{root}`, resolved by §4.0 — so a
    // grant admits `watch` on the roots its `resources` covers, as for every other operation.
    // Anything but exactly one root's path is `400 invalid_request`.
    let target = match resource_bare_path(ctx, &h.local_peer_id) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let root_name = match target
        .strip_prefix(crate::types::HANDLER_PATTERN)
        .and_then(|r| r.strip_prefix('/'))
    {
        Some(rest) if !rest.is_empty() && !rest.contains('/') => rest.to_string(),
        _ => return bad_request("invalid_request", "watch names exactly one root"),
    };
    let params = match WatchRequestData::from_params(&ctx.params) {
        Ok(p) => p,
        Err(e) => return bad_request("invalid_params", &format!("decode: {e}")),
    };
    let action = params.action.as_deref().unwrap_or("start");

    {
        let roots = h.roots.read().unwrap();
        if !roots.contains_key(&root_name) {
            return not_found(
                "root_mapping_not_found",
                &format!("no root mapping named: {root_name}"),
            );
        }
    }

    if action == "stop" {
        let removed = h.watchers.write().unwrap().remove(&root_name);
        match removed {
            Some(w) => w.stop(),
            None => {
                return not_found(
                    "watcher_not_found",
                    &format!("no active watcher for: {root_name}"),
                )
            }
        }
        return watcher_state_answer(
            h.update_watcher_state(&root_name, |c| {
                c.status = "stopped".into();
                c.error_message = None;
            })
            .await,
        );
    }

    let debounce_ms = params.debounce_ms.unwrap_or(2000);
    let root = match h.roots.read().unwrap().get(&root_name).cloned() {
        Some(r) => r,
        None => {
            return not_found(
                "root_mapping_not_found",
                &format!("no root mapping named: {root_name}"),
            )
        }
    };
    // The watcher outlives this request: its flushes are the handler's own
    // code, under its own grant (core -C Am. 8 §14).
    let watcher_result =
        crate::watcher::Watcher::start_writes(root, debounce_ms, h.watcher_bridge()).await;
    let watcher = match watcher_result {
        Ok(w) => w,
        Err(e) => {
            // ⛔ §4.5: a watch reports what it observed — `"error"` with the reason, and the
            // answer §4.0 gives the failure: another directory at the root's path is
            // `409 conflict` (§6.4), the OS refusing the walk `403 filesystem_refused`, the rest
            // `500 io_error`.
            let err_msg = e.to_string();
            let _ = h
                .update_watcher_state(&root_name, |c| {
                    c.status = "error".into();
                    c.error_message = Some(err_msg.clone());
                })
                .await;
            return match e {
                crate::watcher::WatcherError::IdentityChanged => HandlerResult::error(
                    entity_handler::STATUS_CONFLICT,
                    entity_handler::error_entity("conflict", "root_identity_changed"),
                ),
                // §4.5 has two answers for a root it could not enumerate: the OS refused, or
                // anything else — an absent root included, which is not `404` here.
                crate::watcher::WatcherError::Unenumerable(why, kind) => match kind {
                    std::io::ErrorKind::PermissionDenied
                    | std::io::ErrorKind::ReadOnlyFilesystem => {
                        forbidden("filesystem_refused", &format!("watch: {why}"))
                    }
                    _ => io_error(&format!("watch: {why}")),
                },
                other => io_error(&format!("start watcher: {other}")),
            };
        }
    };
    {
        let mut ws = h.watchers.write().unwrap();
        if let Some(old) = ws.remove(&root_name) {
            old.stop();
        }
        ws.insert(root_name.clone(), watcher);
    }

    // §4.5: `"active"` only after the walk completed — and `"held"` when the start's own
    // reconciliation held a mass unbind (§6.4), which this never overwrites.
    let answer = watcher_state_answer(
        h.update_watcher_state(&root_name, |c| {
            if c.status != "held" {
                c.status = "active".into();
                c.error_message = None;
            }
            c.debounce_ms = Some(debounce_ms);
        })
        .await,
    );
    // §5.3: a refused or waiting reverse write is retried when the root's watcher starts.
    crate::reverse::retry_pending(h, &root_name).await;
    answer
}

/// `watch`'s answer: the watcher configuration as written, or the write's failure.
fn watcher_state_answer(written: Result<Entity, String>) -> HandlerResult {
    match written {
        Ok(entity) => HandlerResult::ok(entity),
        Err(e) => HandlerResult::error(
            entity_handler::STATUS_INTERNAL_ERROR,
            entity_handler::error_entity("io_error", &format!("watcher state: {e}")),
        ),
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// The content namespace a content-mode `write` admits from: `system/content`,
/// the one this handler's own grant names (go's G-22a-4 reading of A-67
/// §15.5's `{namespace}`; the request names none).
/// Whose admission [`admit_content_blob`] judges: the live request's, or
/// the writer of a tree binding, judged after it (binding-admission §16.1).
#[derive(Clone, Copy)]
pub(crate) enum Admitted<'a> {
    Request(&'a HandlerContext),
    Writer(&'a entity_handler::WriterSnapshot),
}

impl<'a> Admitted<'a> {
    fn supplied(self, h: &Hash) -> Option<&'a Entity> {
        match self {
            Admitted::Request(ctx) => ctx.supplied(h),
            Admitted::Writer(writer) => writer.supplied(h),
        }
    }
}

fn content_namespace(h: &LocalFilesHandler) -> String {
    format!("/{}/system/content", h.local_peer_id)
}

/// ⛔ **One hash, as [`admit_content_blob`] judges each of its hashes for a tree write's
/// `writer`, and held**: supplied in the write, or bound in `system/content` and gettable there by
/// the writer and in the store. What a pending reverse write waits for is every hash this is
/// `false` for (HOST-FILESYSTEM §5.3, R-15f-1: held alone is not admitted). A binding that cannot
/// be read is `false`: the write keeps waiting, and the full admission that runs it reports it.
pub(crate) async fn held_for_writer(
    h: &LocalFilesHandler,
    writer: &entity_handler::WriterSnapshot,
    hash: Hash,
) -> bool {
    if writer.supplied(&hash).is_some() {
        return true;
    }
    let bound = entity_content::admit_content_leaf_for_writer(
        writer,
        Some(h.location_index.as_ref()),
        &h.local_peer_id,
        &content_namespace(h),
        &hash,
        Some(&entity_content::content_serve_bound()),
    )
    .await;
    matches!(bound, Ok(entity_content::Admission::Bound)) && h.content_store.has(&hash)
}

/// What a reverse write of the file whose content is `blob` waits for, for `writer`: the blob
/// itself while it is not [`held_for_writer`] (its chunk list is not known until it is), else each
/// listed chunk that is not. Empty when nothing is missing, or the blob lists nothing readable:
/// then no arrival can run the write, and it waits for its path to be written again.
pub(crate) async fn awaited_by_write(
    h: &LocalFilesHandler,
    writer: &entity_handler::WriterSnapshot,
    blob: Hash,
) -> Vec<Hash> {
    if !held_for_writer(h, writer, blob).await {
        return vec![blob];
    }
    let blob_entity = match writer.supplied(&blob) {
        Some(e) => e.clone(),
        None => match h.content_store.load(&blob).await {
            Ok(Some(e)) => e,
            _ => return vec![blob],
        },
    };
    let Ok((_, chunks)) = entity_content::blob_entity_chunk_hashes(&blob_entity) else {
        return Vec::new();
    };
    let mut seen = std::collections::HashSet::new();
    let mut waits = Vec::new();
    for chunk in chunks {
        if seen.insert(chunk) && !held_for_writer(h, writer, chunk).await {
            waits.push(chunk);
        }
    }
    waits
}

/// ⛔ **A-67 §15.5 at DOMAIN-LOCAL-FILES §4.3 content mode: the blob `blob`
/// names, and every chunk it lists, is admitted only by core `-L` Amendment 5
/// item 3** — never by this peer holding it, since the store holds blobs for
/// every principal at once and a `write` would otherwise copy any of them into
/// a file the caller can read.
///
/// Each hash admits when it is:
/// - **supplied** in this request's `included`, under the hash the peer
///   computes ([`HandlerContext::supplied`]); or
/// - **bound and readable** in `system/content`: bound at
///   `{namespace}/{hex(H)}` with the principal's `get` of that leaf passing
///   in `system/content`'s frame, under `system/content`'s serve bound —
///   [`entity_content::admit_content_leaf`], the same function CONTENT's own
///   `get` calls.
///
/// A chunk rides on nothing: a chunk hash is what the blob's AUTHOR wrote,
/// so it admits by the same two arms and never by being listed in an admitted
/// blob (`-L` Amendment 5 item 4).
///
/// Anything else is **`404 content_not_found`**, the answer for a blob not
/// held, so the refusal says nothing about what this peer holds (L2). A
/// SUPPLIED entity of the wrong type — a blob that is not a
/// `system/content/blob`, a listed chunk that is not a `system/content/chunk`
/// — is **`400 invalid_params`**: the caller sent the bytes, so naming the
/// type discloses nothing (A-67 §15.6); named and not supplied, a wrong type is
/// the not-held answer. **Every refusal is decided before anything persists**;
/// only once every hash is admitted is each supplied entity stored, so the
/// reassembly that follows reads exactly the admitted hashes.
///
/// ⛔ A bound hash the store holds and cannot read stays `500 storage_error`
/// (K-59), never `404`.
pub(crate) async fn admit_content_blob(
    h: &LocalFilesHandler,
    who: Admitted<'_>,
    blob: Hash,
) -> Result<(), HandlerResult> {
    use entity_content::Admission;
    use entity_types::{TYPE_CONTENT_BLOB, TYPE_CONTENT_CHUNK};

    let namespace = content_namespace(h);
    let ceiling = entity_content::content_serve_bound();
    let not_held = || not_found("content_not_found", "blob not found in content store");
    let wrong_type = |what: &str| bad_request("invalid_params", what);
    let unreadable = |hash: &Hash, why: String| {
        HandlerResult::error(
            entity_handler::STATUS_INTERNAL_ERROR,
            entity_handler::error_entity(
                "storage_error",
                &format!("content {hash} is held and could not be read: {why}"),
            ),
        )
    };
    let bound = |hash: Hash| {
        let namespace = namespace.clone();
        let ceiling = ceiling.clone();
        async move {
            let index = Some(h.location_index.as_ref());
            match who {
                Admitted::Request(ctx) => {
                    entity_content::admit_content_leaf(
                        ctx,
                        index,
                        &h.local_peer_id,
                        &namespace,
                        &hash,
                        Some(&ceiling),
                    )
                    .await
                }
                Admitted::Writer(writer) => {
                    entity_content::admit_content_leaf_for_writer(
                        writer,
                        index,
                        &h.local_peer_id,
                        &namespace,
                        &hash,
                        Some(&ceiling),
                    )
                    .await
                }
            }
            .map(|a| a == Admission::Bound)
        }
    };

    let mut to_persist: Vec<Entity> = Vec::new();
    let blob_entity = if let Some(supplied) = who.supplied(&blob) {
        if supplied.entity_type != TYPE_CONTENT_BLOB {
            return Err(wrong_type("content does not name a system/content/blob"));
        }
        if let Err(e) = entity_content::blob_entity_chunk_hashes(supplied) {
            if !matches!(e, entity_content::VerifyError::MalformedBlob(_)) {
                return Err(wrong_type("content does not name a system/content/blob"));
            }
        }
        to_persist.push(supplied.clone());
        supplied.clone()
    } else {
        if !bound(blob).await? {
            return Err(not_held());
        }
        match h.content_store.load(&blob).await {
            Ok(Some(e)) if e.entity_type == TYPE_CONTENT_BLOB => e,
            Ok(_) => return Err(not_held()),
            Err(e) => return Err(unreadable(&blob, e.to_string())),
        }
    };
    // ⛔ CONTENT v3.9 §2.1 (R1): a malformed blob (`sizes` absent, not one per
    // chunk, a zero, a wrong sum) is not used for reassembly. Refused before
    // anything persists, supplied or held alike: the caller named content that
    // cannot be written as named, and naming a held blob's shape discloses
    // nothing a caller admitted to read it could not see.
    let chunks = match entity_content::blob_entity_chunk_sizes(&blob_entity) {
        Ok(chunks) => chunks,
        Err(entity_content::VerifyError::MalformedBlob(why)) => {
            return Err(bad_request(
                "invalid_params",
                &format!("content names a malformed blob: {why}"),
            ))
        }
        Err(_) => return Err(not_held()),
    };
    for (index, (chunk, size)) in chunks.into_iter().enumerate() {
        if let Some(supplied) = who.supplied(&chunk) {
            if supplied.entity_type != TYPE_CONTENT_CHUNK {
                return Err(wrong_type("a listed chunk is not a system/content/chunk"));
            }
            // R1: a supplied chunk is the length the blob's sizes name, judged
            // before it persists. A held chunk is judged by the reassembly.
            if entity_content::chunk_payload_size(supplied) != Some(size) {
                return Err(bad_request(
                    "invalid_params",
                    &format!("listed chunk {index} is not the length the blob's sizes name"),
                ));
            }
            to_persist.push(supplied.clone());
            continue;
        }
        if !bound(chunk).await? {
            return Err(not_held());
        }
        match h.content_store.header(&chunk) {
            Some(header) if header.entity_type == TYPE_CONTENT_CHUNK => {}
            _ => return Err(not_held()),
        }
    }
    for entity in to_persist {
        h.content_store.put(entity).map_err(|e| {
            entity_handler::store_refusal_result(&e, "host/filesystem: storing supplied content")
        })?;
    }
    Ok(())
}

/// Bind the entry for the file `seen` at `bare_tree_path` (A14-1), through
/// [`crate::entry::bind_entry`]: the flag from the fresh stat or the bound
/// entry, nothing bound for an unchanged entry (F-3), and `declare` beside a
/// new one (A14-2, A14-7). `Err` is the answer: a store failure as before
/// (`storage_error`), a binding that did not land as its refusal's own pair.
async fn bind_seen_file(
    h: &LocalFilesHandler,
    bare_tree_path: &str,
    seen: &crate::entry::SeenFile,
    declare: crate::entry::Declare,
) -> Result<(), HandlerResult> {
    let qualified = h.qualified(bare_tree_path);
    let (current, bound) = crate::entry::bound_at(
        h.location_index.as_ref(),
        h.content_store.as_ref(),
        &qualified,
    )
    .await
    .map_err(|e| entity_handler::store_refusal_result(&e, "host/filesystem: the bound entry"))?;
    let entry = crate::entry::file_entry(seen, bound.as_ref(), bare_tree_path);
    let crate::types::BundleEntry::File { executable, .. } = entry else {
        unreachable!("file_entry builds a file entry")
    };
    let declare = crate::entry::Declare::over(bound.as_ref(), declare);
    crate::entry::bind_entry(
        &h.writes(),
        h.content_store.as_ref(),
        &h.local_peer_id,
        bare_tree_path,
        current,
        &entry,
        seen.floor_key(executable),
        declare,
    )
    .await
    .map(|_| ())
    .map_err(|e| match e {
        crate::entry::BindError::Build(e) => {
            bad_request("internal_error", &format!("create file entry: {e}"))
        }
        crate::entry::BindError::Store(e) => {
            bad_request("storage_error", &format!("store entity: {e}"))
        }
        crate::entry::BindError::Refused(cascade) => {
            crate::writes::refused(&cascade, "host/filesystem: the binding")
        }
    })
}

/// ⛔ **Nothing at or below `files/{id}/.folder` is a file** (F-1, A14-2): a
/// `read` would bind the disk's file over the folder's record, a `write` or
/// `delete` would replace or unbind it. Refused with §3.3's default code: the
/// request names a path no file can have.
fn reserved(bare_tree_path: &str) -> HandlerResult {
    bad_request(
        "invalid_params",
        &format!("{bare_tree_path} is reserved by its folder (APP-CONVENTION-FILES F-1, A14-2): never a file"),
    )
}

/// Publish a `system/content/descriptor` over `blob_hash` per CONTENT
/// v3.5 §2.4 / §5.3 (DOMAIN-LOCAL-FILES §4.1 `publish_descriptor`). The
/// descriptor body carries `content = blob_hash`; it is bound at the
/// canonical dual-level path
/// `/{local_peer}/system/content/descriptor/{B_hex}/{D_hex}` where `B_hex`
/// is the blob hash and `D_hex` the descriptor's own content hash. The
/// path embeds the blob hash that the body also carries — CONTENT §5.3's
/// MUST integrity check gates the consumer side against path corruption.
async fn publish_descriptor(
    h: &LocalFilesHandler,
    blob_hash: Hash,
    media_type: &str,
) -> Result<(), String> {
    use ciborium::Value;
    use entity_ecf::{text, to_ecf};

    let data = to_ecf(&Value::Map(vec![
        (text("content"), crate::types::hash_to_record(&blob_hash)),
        (text("media_type"), text(media_type)),
    ]));
    let descriptor = Entity::new(entity_types::TYPE_CONTENT_DESCRIPTOR, data)
        .map_err(|e| format!("create descriptor entity: {e}"))?;
    let d_hash = h
        .content_store
        .put(descriptor)
        .map_err(|e| format!("store descriptor entity: {e}"))?;
    let path = format!(
        "/{}/system/content/descriptor/{}/{}",
        h.local_peer_id,
        blob_hash.to_hex(),
        d_hash.to_hex()
    );
    h.writes()
        .bind(&path, d_hash)
        .await
        .map_err(|_| format!("the descriptor binding at {path} did not land"))
}

/// §4.3's write of `data` to `fs_path`, atomically; §4.0's answer when the disk does not take it.
/// A parent that does not exist (no `create_dirs`) is `404 file_not_found`: the OS said ENOENT.
fn write_bytes_to_disk(fs_path: &Path, data: &[u8], create_dirs: bool) -> Result<(), FsRefusal> {
    if create_dirs {
        if let Some(parent) = fs_path.parent() {
            fs::create_dir_all(parent).map_err(|e| FsRefusal::of(&e, "file_not_found", "mkdir"))?;
        }
    }
    crate::atomic::atomic_write(fs_path, data)
        .map_err(|e| FsRefusal::of(&e, "file_not_found", "write"))
}

fn file_mtime_ms(metadata: &fs::Metadata) -> Option<u64> {
    metadata
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as u64)
}

fn guess_media_type(relative_path: &str) -> Option<String> {
    let path = Path::new(relative_path);
    mime_guess::from_path(path)
        .first()
        .map(|m| m.essence_str().to_string())
}

/// Build the `included` map for a read/write response per §4.3:
/// always include the blob; include chunks too when `total_size ≤
/// MIN_CHUNK_SIZE` (64 KiB).
///
/// ⛔ `Err` is the refusal: a blob or chunk this peer HOLDS and could not
/// read is `500 storage_error` / `507` (core §3.3), never `400` and never a
/// chunk silently left out of a result that promises it.
async fn build_included(
    h: &LocalFilesHandler,
    blob_hash: Hash,
    total_size: u64,
) -> Result<HashMap<Hash, Entity>, Box<HandlerResult>> {
    let refused = |e: &entity_store::StoreError| {
        Box::new(entity_handler::store_refusal_result(
            e,
            "host/filesystem: the file's blob",
        ))
    };
    let mut included: HashMap<Hash, Entity> = HashMap::new();
    let blob = match h.content_store.load(&blob_hash).await {
        Ok(Some(b)) => b,
        Ok(None) => {
            return Err(Box::new(bad_request(
                "internal_error",
                "blob missing from store after put",
            )))
        }
        Err(e) => return Err(refused(&e)),
    };
    included.insert(blob_hash, blob);
    if total_size <= CONTENT_MIN_CHUNK_SIZE {
        let (_size, chunk_hashes) =
            match blob_chunk_hashes_async(&h.content_store, &blob_hash).await {
                Ok(v) => v,
                Err(entity_content::VerifyError::Unreadable(hash, why)) => {
                    return Err(Box::new(HandlerResult::error(
                        entity_handler::STATUS_INTERNAL_ERROR,
                        entity_handler::error_entity(
                            "storage_error",
                            &format!("host/filesystem: the file's blob {hash}: {why}"),
                        ),
                    )))
                }
                Err(e) => {
                    return Err(Box::new(bad_request(
                        "internal_error",
                        &format!("decode blob chunks: {e}"),
                    )))
                }
            };
        for ch in chunk_hashes {
            match h.content_store.load(&ch).await {
                Ok(Some(ent)) => {
                    included.insert(ch, ent);
                }
                Ok(None) => {}
                Err(e) => return Err(refused(&e)),
            }
        }
    }
    Ok(included)
}
