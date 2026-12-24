//! FILE-BUNDLE (`PROPOSAL-APP-CONVENTION-SOFTWARE-TREE`) for a run: an `out` lifted into a bundle
//! and named (§2.2, §3's first row), held by its name (§2.3), and a held bundle presented on an
//! `in` mount by RUNNER 12.1's table.
//!
//! ⛔ **The name is derive-to-meet, so it is computed in the FLOOR format** (§2.2): every hash under
//! it — chunk, blob, entry, trie node — is SHA-256. This module computes them in the home format
//! (`Entity::new`, the chunker, the trie) and **refuses** wherever one is not SHA-256, rather than
//! naming a bundle in another format. A non-floor-home peer would re-derive the closure at the
//! floor and store none of it (§2.2); that road is not built here and says so by refusing.
//!
//! What every function checks before it acts, and how (§2.1): W1–W2 are the [`BundleEntry`] type
//! (its decoder refuses another type, key, `null` and `executable: false`); W3–W5 are
//! [`check_well_formed`]; W6 is the declared pair everywhere, and the chunk list re-derived from
//! the held bytes where a party *holds* the bundle ([`hold`]).

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use entity_content::{
    blob_chunk_size, blob_chunking, blob_entity_chunk_hashes, blob_entity_chunk_sizes,
    FastCdcChunker, CANONICAL_CHUNK_SIZE,
};
use entity_entity::{is_safe_path_segment, Entity};
use entity_hash::Hash;
use entity_local_files::BundleEntry;
use entity_sdk::PeerContext;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// A bundle as the bindings its name is computed over (§2.2), relative path → entry. A one-file
/// bundle has the single key `""`.
#[derive(Debug, Clone)]
pub struct Bundle {
    /// The bundle name: derivation 1, the floor format (§2.2).
    pub name: Hash,
    pub entries: BTreeMap<String, BundleEntry>,
    /// §3.2's report, per path: what was dropped, refused or lowered. Empty: lossless.
    pub report: Vec<String>,
}

impl Bundle {
    pub fn is_single(&self) -> bool {
        self.entries.len() == 1 && self.entries.contains_key("")
    }
}

/// `app/file-bundle/held/entry/{name_hex}` (§2.3), absolute under `peer_id`.
pub fn held_entry_path(peer_id: &str, name: &Hash) -> String {
    format!("/{peer_id}/app/file-bundle/held/entry/{}", name.to_hex())
}

/// `app/file-bundle/held/tree/{name_hex}/` (§2.3), absolute under `peer_id`, with the slash.
pub fn held_tree_prefix(peer_id: &str, name: &Hash) -> String {
    format!("/{peer_id}/app/file-bundle/held/tree/{}/", name.to_hex())
}

/// W6's declared pair (§2): `chunking: 1` (FastCDC/NC2) at the 1 MiB target.
const CANONICAL_CHUNKING: u64 = 1;
/// `system/content/chunk`, the one type a blob's chunk list names (EXTENSION-CONTENT §1.2).
const TYPE_CONTENT_CHUNK: &str = "system/content/chunk";
/// How much a lift reads per call. The chunker cuts a chunk only once it holds its window, so this
/// sizes the read, never the chunk.
const READ_BYTES: usize = 1 << 20;

/// RUNNER 12.1: every time stamp is one second after the Unix epoch.
fn presented_time() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1)
}

/// RUNNER 12.1's mode for a file entry: `0555` with the flag, `0444` without.
fn presented_file_mode(executable: bool) -> u32 {
    if executable {
        0o555
    } else {
        0o444
    }
}

/// RUNNER 12.1's mode for every directory, bound empty or inferred.
const PRESENTED_DIR_MODE: u32 = 0o555;

/// Lift the directory a run wrote into a bundle: stores each file's canonical blob, names it.
///
/// §3's first row: bytes from the files, `executable` from a fresh stat by §3.1 (the owner-execute
/// bit) on a file system probed to keep modes, each link as written (never followed), each empty
/// directory below the root as `directory`. A device, FIFO or socket, a name that is not UTF-8 or
/// that §1.4 does not admit, is refused and reported (§3.2), and the lift proceeds without it.
pub async fn lift_dir(ctx: &PeerContext, dir: &Path) -> Result<Bundle, String> {
    let root = tokio::fs::symlink_metadata(dir)
        .await
        .map_err(|e| format!("bundle: {}: {e}", dir.display()))?;
    if !root.file_type().is_dir() {
        // A link at the root is not followed (§2), and a file is `lift_file`'s.
        return Err(format!(
            "bundle: {}: not a directory (a link here is not followed)",
            dir.display()
        ));
    }
    let mut report = Vec::new();
    let modes = probe_modes(dir, &mut report);

    let mut entries: BTreeMap<String, BundleEntry> = BTreeMap::new();
    let mut dirs: Vec<String> = Vec::new();
    let mut pending: Vec<(PathBuf, String)> = vec![(dir.to_path_buf(), String::new())];
    while let Some((abs, rel)) = pending.pop() {
        let mut listing = tokio::fs::read_dir(&abs)
            .await
            .map_err(|e| format!("bundle: {}: {e}", abs.display()))?;
        while let Some(child) = listing
            .next_entry()
            .await
            .map_err(|e| format!("bundle: {}: {e}", abs.display()))?
        {
            let segment = child.file_name();
            let Some(segment) = segment.to_str() else {
                report.push(format!(
                    "{}: refused: a name that is not UTF-8 (§2, ENTITY-CORE-PROTOCOL §1.4)",
                    join_rel(&rel, &segment.to_string_lossy())
                ));
                continue;
            };
            let child_rel = join_rel(&rel, segment);
            if !is_safe_path_segment(segment) {
                report.push(format!(
                    "{child_rel}: refused: a name §1.4 does not admit (W5)"
                ));
                continue;
            }
            let child_abs = child.path();
            let meta = tokio::fs::symlink_metadata(&child_abs)
                .await
                .map_err(|e| format!("bundle: {}: {e}", child_abs.display()))?;
            let kind = meta.file_type();
            if kind.is_symlink() {
                entries.insert(child_rel, link_entry(&child_abs).await?);
            } else if kind.is_dir() {
                dirs.push(child_rel.clone());
                pending.push((child_abs, child_rel));
            } else if kind.is_file() {
                let entry =
                    file_entry(ctx, &child_abs, &meta, modes, &child_rel, &mut report).await?;
                entries.insert(child_rel, entry);
            } else {
                report.push(format!(
                    "{child_rel}: refused: {} (§3.2)",
                    special_kind(&kind)
                ));
            }
        }
    }
    // An empty directory below the root is `directory` (§2): empty in the bundle, so one whose
    // every child was refused is one too. Deepest first, so a parent of an empty directory sees
    // the `directory` bound below it.
    dirs.sort_unstable_by(|a, b| b.cmp(a));
    for d in dirs {
        let below = format!("{d}/");
        let occupied = entries
            .range(below.clone()..)
            .next()
            .is_some_and(|(k, _)| k.starts_with(&below));
        if !occupied {
            entries.insert(d, BundleEntry::Directory);
        }
    }

    let (name, nodes) = name_of(&entries)?;
    // §2.3 holds by binding entries and committing; the nodes are stored here as well, so the
    // name's trie is held from the moment it is computed.
    for node in nodes {
        put_floor(ctx, node, "a trie node").await?;
    }
    Ok(Bundle {
        name,
        entries,
        report,
    })
}

/// Lift one file (an `out` with `is: "file"`): the bundle is that file's entry.
///
/// §2.2's second case: the name is the entry's hash. A link is lifted as a link (a one-link
/// bundle, never followed); anything else is refused.
pub async fn lift_file(ctx: &PeerContext, file: &Path) -> Result<Bundle, String> {
    let meta = tokio::fs::symlink_metadata(file)
        .await
        .map_err(|e| format!("bundle: {}: {e}", file.display()))?;
    let kind = meta.file_type();
    let mut report = Vec::new();
    let entry = if kind.is_symlink() {
        link_entry(file).await?
    } else if kind.is_file() {
        let parent = file
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let modes = probe_modes(parent, &mut report);
        file_entry(ctx, file, &meta, modes, "", &mut report).await?
    } else {
        return Err(format!(
            "bundle: {}: refused: {} (§3.2)",
            file.display(),
            special_kind(&kind)
        ));
    };
    let entries = BTreeMap::from([(String::new(), entry)]);
    let (name, _) = name_of(&entries)?;
    Ok(Bundle {
        name,
        entries,
        report,
    })
}

/// Hold a bundle by its name (§2.3) on this peer.
///
/// Checks W1–W6 first and refuses a bundle that fails any (§2.1: a holder checks W6, the chunk
/// list re-derived from the bytes it holds), and refuses a `name` that is not the one its entries
/// compute. A one-file or one-link bundle binds its entry at [`held_entry_path`]; any other binds
/// its entries under [`held_tree_prefix`] — exactly them, so a binding left there that is not the
/// bundle's is removed — and commits that prefix as a version (`system/revision:commit`), which
/// is parentless because the prefix is the name's alone.
pub async fn hold(ctx: &PeerContext, bundle: &Bundle) -> Result<(), String> {
    let (name, nodes) = name_of(&bundle.entries)?;
    if name != bundle.name {
        return Err(format!(
            "bundle: refused: the entries name {}, not {} (§2.2)",
            name.to_hex(),
            bundle.name.to_hex()
        ));
    }
    let mut failures = Vec::new();
    for (rel, entry) in &bundle.entries {
        if let BundleEntry::File { content, .. } = entry {
            if let Err(e) = check_w6(ctx, content, true).await {
                failures.push(format!("{}: {e}", shown(rel)));
            }
        }
    }
    if !failures.is_empty() {
        return Err(format!("bundle: refused (W6): {}", failures.join("; ")));
    }

    let peer_id = ctx.peer_id().to_string();
    if bundle.is_single() {
        let entity = entry_entity(&bundle.entries[""])?;
        ctx.store()
            .put_async(&held_entry_path(&peer_id, &name), entity)
            .await
            .map_err(|e| format!("bundle: the held entry was not bound: {e}"))?;
        return Ok(());
    }

    for node in nodes {
        put_floor(ctx, node, "a trie node").await?;
    }
    let prefix = held_tree_prefix(&peer_id, &name);
    let mut want: BTreeMap<String, Entity> = BTreeMap::new();
    for (rel, entry) in &bundle.entries {
        if redundant(&bundle.entries, rel, entry) {
            continue; // never held (§2.3: "without redundant `directory` entries")
        }
        want.insert(format!("{prefix}{rel}"), entry_entity(entry)?);
    }
    let bound = ctx.store().list(&prefix);
    for stale in bound.iter().filter(|b| !want.contains_key(&b.path)) {
        ctx.store()
            .remove_async(&stale.path)
            .await
            .map_err(|e| format!("bundle: {}: not unbound: {e}", stale.path))?;
    }
    for (path, entity) in want {
        if ctx.store().bound_hash(&path) == Some(entity.content_hash) {
            continue;
        }
        ctx.store()
            .put_async(&path, entity)
            .await
            .map_err(|e| format!("bundle: {path}: not bound: {e}"))?;
    }
    // §2.3: "that prefix is committed as a version with no parent". The prefix is keyed by the
    // name, so its first commit has no parent, and a second over the same bindings is the same
    // root, which REVISION §6.2 answers with the existing version rather than a child of it.
    let committed = ctx
        .revision()
        .commit(prefix.clone())
        .await
        .map_err(|e| format!("bundle: {prefix}: not committed: {e}"))?;
    if committed.root != name {
        return Err(format!(
            "bundle: {prefix}: the committed trie's root is {}, not the name {} (§2.3: on a \
             SHA-256-home peer the held trie's root is the name)",
            committed.root.to_hex(),
            name.to_hex()
        ));
    }
    Ok(())
}

/// The bundle this peer holds under `name`, read from its held prefix; `None` when not held.
///
/// Nothing stored is trusted: every entry is decoded (W1–W2), the set is checked (W3–W5) and the
/// name is recomputed from it, and a held bundle whose entries do not compute `name` is refused.
/// W6's declared pair is reported per path, not refused (a reader is not a namer). The empty
/// bundle is held by everyone: its closure is the one empty-root node.
pub async fn read_held(ctx: &PeerContext, name: &Hash) -> Result<Option<Bundle>, String> {
    let peer_id = ctx.peer_id().to_string();
    let entry_path = held_entry_path(&peer_id, name);
    let held_entry = ctx
        .store()
        .load(&entry_path)
        .await
        .map_err(|e| format!("bundle: {entry_path}: unreadable: {e}"))?;
    let mut entries: BTreeMap<String, BundleEntry> = BTreeMap::new();
    if let Some(entity) = held_entry {
        let entry = BundleEntry::from_entity(&entity)
            .map_err(|e| format!("bundle: {entry_path}: refused: {e}"))?;
        entries.insert(String::new(), entry);
    } else {
        let prefix = held_tree_prefix(&peer_id, name);
        let bound = ctx.store().list(&prefix).len();
        let held = ctx
            .store()
            .list_entities_async(&prefix)
            .await
            .map_err(|e| format!("bundle: {prefix}: unreadable: {e}"))?;
        // `list` may answer short on a cold index and never long, so only fewer bodies than
        // bindings is a hole.
        if held.len() < bound {
            return Err(format!(
                "bundle: {prefix}: {} of {bound} bindings have no body here; the held bundle is \
                 incomplete",
                bound - held.len()
            ));
        }
        if held.is_empty() && *name != empty_name()? {
            return Ok(None);
        }
        for (path, entity) in held {
            let rel = path
                .strip_prefix(&prefix)
                .ok_or_else(|| format!("bundle: {path}: listed outside {prefix}"))?
                .to_string();
            let entry = BundleEntry::from_entity(&entity)
                .map_err(|e| format!("bundle: {path}: refused: {e}"))?;
            entries.insert(rel, entry);
        }
        // A redundant `directory` is never raised (§2.2).
        let redundant_keys: Vec<String> = entries
            .iter()
            .filter(|(k, e)| redundant(&entries, k, e))
            .map(|(k, _)| k.clone())
            .collect();
        for k in redundant_keys {
            entries.remove(&k);
        }
    }
    let (computed, _) = name_of(&entries)?;
    if computed != *name {
        return Err(format!(
            "bundle: refused: what is held under {} names {} (§2.2)",
            name.to_hex(),
            computed.to_hex()
        ));
    }
    let mut report = Vec::new();
    for (rel, entry) in &entries {
        if let BundleEntry::File { content, .. } = entry {
            if let Err(e) = check_w6(ctx, content, false).await {
                report.push(format!("{}: {e}", shown(rel)));
            }
        }
    }
    Ok(Some(Bundle {
        name: *name,
        entries,
        report,
    }))
}

/// Present a held bundle at `dest` by RUNNER 12.1's table. Returns what could not be presented
/// (each line a path and why): non-empty makes the run `hermetic: false` with `presented` unset.
///
/// A one-file or one-link bundle is presented AT `dest`; any other bundle is presented as the
/// directory `dest` (created, or an existing empty directory that is not a link). Files are `0444`
/// or `0555`, directories `0555` (set after their children are written), links are links whose
/// target is the entry's bytes, and every file and directory time is 1 s after the epoch. Nothing
/// is written through a link (§5). Owner and group are the runner's to map, not this function's.
///
/// ⚠ A link's own times are not set: that needs `lutimes`/`utimensat(AT_SYMLINK_NOFOLLOW)`, which
/// `std` does not expose and `libc` is not a dependency of this crate. Each link is therefore
/// returned as not presented.
pub async fn materialize(
    ctx: &PeerContext,
    bundle: &Bundle,
    dest: &Path,
) -> Result<Vec<String>, String> {
    let (name, _) = name_of(&bundle.entries)?;
    if name != bundle.name {
        return Err(format!(
            "bundle: refused: the entries name {}, not {} (§2.2)",
            name.to_hex(),
            bundle.name.to_hex()
        ));
    }
    let mut not_presented = Vec::new();
    // §2.1: a materializing party reports each W6 failure per path and proceeds.
    for (rel, entry) in &bundle.entries {
        if let BundleEntry::File { content, .. } = entry {
            if let Err(e) = check_w6(ctx, content, false).await {
                not_presented.push(format!("{}: {e}", shown(rel)));
            }
        }
    }

    if bundle.is_single() {
        if let Some(parent) = dest.parent().filter(|p| !p.as_os_str().is_empty()) {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|e| format!("bundle: {}: {e}", parent.display()))?;
        }
        present_entry(ctx, &bundle.entries[""], dest, "", &mut not_presented).await?;
        return Ok(not_presented);
    }

    prepare_root(dest).await?;
    let mut dirs: BTreeSet<PathBuf> = BTreeSet::from([dest.to_path_buf()]);
    for (rel, entry) in &bundle.entries {
        if redundant(&bundle.entries, rel, entry) {
            continue; // the directory is inferred from what is below it, and written as such
        }
        let target = dest.join(rel);
        // Every ancestor is a directory this call created: W3 keeps every entry off a file's or a
        // link's path, so no ancestor can be a link, and `create_dir` never follows one.
        let mut at = dest.to_path_buf();
        let segments: Vec<&str> = rel.split('/').collect();
        for segment in &segments[..segments.len() - 1] {
            at.push(segment);
            if dirs.insert(at.clone()) {
                create_dir_here(&at, &mut not_presented, rel).await?;
            }
        }
        if matches!(entry, BundleEntry::Directory) {
            dirs.insert(target.clone());
        }
        present_entry(ctx, entry, &target, rel, &mut not_presented).await?;
    }
    // Deepest first: a directory's mode and times are set after everything inside it is written.
    let mut ordered: Vec<PathBuf> = dirs.into_iter().collect();
    ordered.sort_by_key(|p| std::cmp::Reverse(p.components().count()));
    for d in ordered {
        seal_dir(&d).await?;
    }
    Ok(not_presented)
}

/// Store `bytes` as one canonical `system/content/blob` (the run's log, §3.6) and return its hash.
pub async fn store_blob(ctx: &PeerContext, bytes: &[u8]) -> Result<Hash, String> {
    store_canonical(ctx, bytes, "a blob").await
}

// ---------------------------------------------------------------------------------------------
// The name (§2.2) and the checks (§2.1) — `entity-sdk-file-bundle`, so the page links them too
// ---------------------------------------------------------------------------------------------

pub use entity_sdk_file_bundle::{
    check_well_formed, empty_name, entry_entity, floor, name_of, redundant,
};

/// W6 for the blob `content`: the declared pair always, and with `rederive` the chunk list
/// FastCDC yields from the held bytes (§2.1, a party that holds the bytes). `Err` names the rule.
async fn check_w6(ctx: &PeerContext, content: &Hash, rederive: bool) -> Result<(), String> {
    let blob = load_blob(ctx, content).await?;
    let chunking = blob_chunking(&blob).map_err(|e| format!("W6 {e}"))?;
    let chunk_size = blob_chunk_size(&blob).map_err(|e| format!("W6 {e}"))?;
    if chunking != CANONICAL_CHUNKING || chunk_size != CANONICAL_CHUNK_SIZE as u64 {
        return Err(format!(
            "W6 the blob declares chunking {chunking} at {chunk_size}, not the canonical 1 at {}",
            CANONICAL_CHUNK_SIZE
        ));
    }
    if !rederive {
        return Ok(());
    }
    let mut chunker = FastCdcChunker::canonical();
    for (chunk, size) in blob_entity_chunk_sizes(&blob).map_err(|e| format!("W6 {e}"))? {
        chunker.push(&load_chunk_payload(ctx, &chunk, size).await?);
        while chunker
            .next_chunk(false)
            .map_err(|e| format!("W6 {e}"))?
            .is_some()
        {}
    }
    while chunker
        .next_chunk(true)
        .map_err(|e| format!("W6 {e}"))?
        .is_some()
    {}
    let rederived = chunker.blob().map_err(|e| format!("W6 {e}"))?.content_hash;
    if rederived != *content {
        return Err(format!(
            "W6 the chunk list is not the one FastCDC yields from these bytes (that blob is {})",
            rederived.to_hex()
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Producing (§3) and storing
// ---------------------------------------------------------------------------------------------

/// The `link` entry for the link at `path`: its target as bytes, read, never followed (§2).
async fn link_entry(path: &Path) -> Result<BundleEntry, String> {
    let target = tokio::fs::read_link(path)
        .await
        .map_err(|e| format!("bundle: {}: {e}", path.display()))?;
    Ok(BundleEntry::Link {
        target: target.into_os_string().into_vec(),
    })
}

/// The `file` entry for the regular file at `path` (lstat'd as `listed`): its canonical blob
/// stored, and `executable` from the owner-execute bit of a fresh stat (§3.1) where the file system
/// keeps modes. The stat is the open file's, and it must be the file that was listed — a path
/// swapped for a link between the listing and the open is refused, never followed.
async fn file_entry(
    ctx: &PeerContext,
    path: &Path,
    listed: &std::fs::Metadata,
    modes: Modes,
    rel: &str,
    report: &mut Vec<String>,
) -> Result<BundleEntry, String> {
    let file = tokio::fs::File::open(path)
        .await
        .map_err(|e| format!("bundle: {}: {e}", path.display()))?;
    let fresh = file
        .metadata()
        .await
        .map_err(|e| format!("bundle: {}: {e}", path.display()))?;
    if fresh.dev() != listed.dev() || fresh.ino() != listed.ino() || !fresh.file_type().is_file() {
        return Err(format!(
            "bundle: {}: changed between listing and reading (a link is never followed)",
            path.display()
        ));
    }
    let mode = fresh.mode();
    let owner_exec = mode & 0o100 != 0;
    let executable = match modes {
        Modes::Kept | Modes::Unprobed => owner_exec,
        Modes::NotKept => {
            // §3's second row with no parent bundle: not set, and reported *flag unknown* (O2).
            report.push(format!(
                "{}: flag unknown: the file system keeps no mode and there is no parent bundle",
                shown(rel)
            ));
            false
        }
    };
    if modes != Modes::NotKept {
        if mode & 0o7000 != 0 {
            report.push(format!(
                "{}: dropped: setuid/setgid/sticky bits {:o} (§3.2)",
                shown(rel),
                mode & 0o7000
            ));
        }
        // §3.1's case: an execute bit that is not the owner's, on a file the owner cannot
        // execute. A builder testing "any execute bit" reads it the other way.
        if !owner_exec && mode & 0o011 != 0 {
            report.push(format!(
                "{}: dropped: group/other execute bits of mode {:o}; only owner-execute is kept \
                 (§3.1)",
                shown(rel),
                mode & 0o777
            ));
        }
    }
    let content = store_canonical(ctx, file, &path.display().to_string()).await?;
    Ok(BundleEntry::File {
        content,
        executable,
    })
}

/// The canonical blob (W6) of what `reader` yields, every chunk and the blob stored in this peer
/// and refused unless in the floor format. Streams: memory is one chunker window plus one read.
async fn store_canonical<R: tokio::io::AsyncRead + Unpin>(
    ctx: &PeerContext,
    mut reader: R,
    what: &str,
) -> Result<Hash, String> {
    let mut chunker = FastCdcChunker::canonical();
    let mut buf = vec![0u8; READ_BYTES];
    loop {
        let n = reader
            .read(&mut buf)
            .await
            .map_err(|e| format!("bundle: {what}: {e}"))?;
        if n == 0 {
            break;
        }
        chunker.push(&buf[..n]);
        while let Some(chunk) = chunker
            .next_chunk(false)
            .map_err(|e| format!("bundle: {what}: {e}"))?
        {
            put_floor(ctx, chunk, "a chunk").await?;
        }
    }
    while let Some(chunk) = chunker
        .next_chunk(true)
        .map_err(|e| format!("bundle: {what}: {e}"))?
    {
        put_floor(ctx, chunk, "a chunk").await?;
    }
    let blob = chunker.blob().map_err(|e| format!("bundle: {what}: {e}"))?;
    put_floor(ctx, blob, "a blob").await
}

/// Store `entity` as content this peer keeps, refused unless its hash is the floor format. An
/// entity already held is not written again.
async fn put_floor(ctx: &PeerContext, entity: Entity, what: &str) -> Result<Hash, String> {
    let hash = floor(&entity.content_hash, what)?;
    if ctx.store().has_content(&hash) {
        return Ok(hash);
    }
    let stored = ctx
        .store()
        .put_content_async(entity)
        .await
        .map_err(|e| format!("bundle: {what} was not stored: {e}"))?;
    if stored != hash {
        return Err(format!(
            "bundle: {what} was stored as {}, not {}",
            stored.to_hex(),
            hash.to_hex()
        ));
    }
    Ok(hash)
}

/// Whether the file system under a directory keeps modes (§3's first row): git's `core.fileMode`
/// probe — create a file, set the owner-execute bit, re-read it, clear it, re-read it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Modes {
    Kept,
    NotKept,
    /// The probe could not run (a read-only directory, say): modes are read from the stat and the
    /// report says they were not probed.
    Unprobed,
}

fn probe_modes(dir: &Path, report: &mut Vec<String>) -> Modes {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let probe = dir.join(format!(
        ".entity-bundle-mode-probe-{}-{nanos}",
        std::process::id()
    ));
    let answer = (|| -> std::io::Result<bool> {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&probe)?;
        let kept = (|| -> std::io::Result<bool> {
            std::fs::set_permissions(&probe, std::fs::Permissions::from_mode(0o744))?;
            let set = std::fs::symlink_metadata(&probe)?.mode() & 0o100 != 0;
            std::fs::set_permissions(&probe, std::fs::Permissions::from_mode(0o644))?;
            let cleared = std::fs::symlink_metadata(&probe)?.mode() & 0o100 == 0;
            Ok(set && cleared)
        })();
        let removed = std::fs::remove_file(&probe);
        let kept = kept?;
        removed?;
        Ok(kept)
    })();
    match answer {
        Ok(true) => Modes::Kept,
        Ok(false) => Modes::NotKept,
        Err(e) => {
            report.push(format!(
                "{}: modes not probed ({e}); executable read from the stat",
                dir.display()
            ));
            Modes::Unprobed
        }
    }
}

fn special_kind(kind: &std::fs::FileType) -> &'static str {
    if kind.is_fifo() {
        "a FIFO"
    } else if kind.is_socket() {
        "a socket"
    } else if kind.is_block_device() {
        "a block device"
    } else if kind.is_char_device() {
        "a character device"
    } else {
        "not a file, a link or a directory"
    }
}

fn join_rel(rel: &str, segment: &str) -> String {
    if rel.is_empty() {
        segment.to_string()
    } else {
        format!("{rel}/{segment}")
    }
}

/// A relative path as a report line names it: the root of a one-file bundle is `(root)`.
fn shown(rel: &str) -> &str {
    if rel.is_empty() {
        "(root)"
    } else {
        rel
    }
}

// ---------------------------------------------------------------------------------------------
// Reading blobs back
// ---------------------------------------------------------------------------------------------

/// The blob entity `hash`, from this peer's store, checked to be the bytes `hash` names.
async fn load_blob(ctx: &PeerContext, hash: &Hash) -> Result<Entity, String> {
    let blob = ctx
        .store()
        .load_by_hash(hash)
        .await
        .map_err(|e| format!("the blob {} is unreadable: {e}", hash.to_hex()))?
        .ok_or_else(|| format!("the blob {} is not held", hash.to_hex()))?;
    checked(&blob, hash)?;
    Ok(blob)
}

/// The payload of chunk `hash`, checked to be the bytes `hash` names and `size` long.
///
/// Reassembly is written here rather than through `entity_content::reassemble_stream_async`, which
/// reads an `Arc<dyn ContentStore>`: the SDK does not hand out the peer's store (without
/// `kernel-access`), and a view over it would be a new production `ContentStore`, which
/// `core/store`'s closed set refuses. The checks are the same: each chunk is the hash its blob
/// names, of the size the blob records, and the total is the blob's `total_size`.
async fn load_chunk_payload(ctx: &PeerContext, hash: &Hash, size: u64) -> Result<Vec<u8>, String> {
    let chunk = ctx
        .store()
        .load_by_hash(hash)
        .await
        .map_err(|e| format!("the chunk {} is unreadable: {e}", hash.to_hex()))?
        .ok_or_else(|| format!("the chunk {} is not held", hash.to_hex()))?;
    checked(&chunk, hash)?;
    if chunk.entity_type != TYPE_CONTENT_CHUNK {
        return Err(format!(
            "the chunk {} is a {}, not a chunk",
            hash.to_hex(),
            chunk.entity_type
        ));
    }
    let value: ciborium::Value = ciborium::from_reader(chunk.data.as_slice())
        .map_err(|e| format!("the chunk {} does not decode: {e}", hash.to_hex()))?;
    let payload = value
        .as_map()
        .and_then(|m| {
            m.iter()
                .find(|(k, _)| k.as_text() == Some("payload"))
                .and_then(|(_, v)| v.as_bytes().cloned())
        })
        .ok_or_else(|| format!("the chunk {} has no payload", hash.to_hex()))?;
    if payload.len() as u64 != size {
        return Err(format!(
            "the chunk {} is {} bytes, its blob says {size}",
            hash.to_hex(),
            payload.len()
        ));
    }
    Ok(payload)
}

/// `entity` is what `hash` names: recomputed in `hash`'s own format, never read off the entity.
fn checked(entity: &Entity, hash: &Hash) -> Result<(), String> {
    let recomputed = Hash::compute_format(&entity.entity_type, &entity.data, hash.format_code())
        .map_err(|e| format!("{}: {e}", hash.to_hex()))?;
    if recomputed != *hash {
        return Err(format!(
            "the store answered {} with other bytes",
            hash.to_hex()
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Presenting (RUNNER 12.1, FILE-BUNDLE §5)
// ---------------------------------------------------------------------------------------------

/// `dest` as the root of a directory bundle: created, or an existing empty real directory.
async fn prepare_root(dest: &Path) -> Result<(), String> {
    match tokio::fs::symlink_metadata(dest).await {
        Ok(meta) => {
            if !meta.file_type().is_dir() {
                return Err(format!(
                    "bundle: {}: exists and is not a directory (a link is never written through)",
                    dest.display()
                ));
            }
            let mut listing = tokio::fs::read_dir(dest)
                .await
                .map_err(|e| format!("bundle: {}: {e}", dest.display()))?;
            if listing
                .next_entry()
                .await
                .map_err(|e| format!("bundle: {}: {e}", dest.display()))?
                .is_some()
            {
                return Err(format!("bundle: {}: is not empty", dest.display()));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => tokio::fs::create_dir_all(dest)
            .await
            .map_err(|e| format!("bundle: {}: {e}", dest.display())),
        Err(e) => Err(format!("bundle: {}: {e}", dest.display())),
    }
}

/// `create_dir` at `at`, a name collision reported rather than written over (§5).
async fn create_dir_here(
    at: &Path,
    not_presented: &mut Vec<String>,
    rel: &str,
) -> Result<(), String> {
    match tokio::fs::create_dir(at).await {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            collision(at, not_presented, rel);
            Ok(())
        }
        Err(e) => Err(format!("bundle: {}: {e}", at.display())),
    }
}

/// A path this call is about to create already exists. Every path is created once, so on a fresh
/// root that is the file system folding two names into one (case, normalization): reported, never
/// written over (§5). An existing real directory at a directory's path is the same directory.
fn collision(at: &Path, not_presented: &mut Vec<String>, rel: &str) {
    not_presented.push(format!(
        "{}: not presented: a name collision on this file system ({})",
        shown(rel),
        at.display()
    ));
}

/// Write one entry at `target`: a file through its blob with its 12.1 mode and times, a link as a
/// link, an empty directory as one (sealed later, with every directory).
async fn present_entry(
    ctx: &PeerContext,
    entry: &BundleEntry,
    target: &Path,
    rel: &str,
    not_presented: &mut Vec<String>,
) -> Result<(), String> {
    match entry {
        BundleEntry::Directory => create_dir_here(target, not_presented, rel).await,
        BundleEntry::Link { target: bytes } => {
            if bytes.is_empty() || bytes.contains(&0) {
                not_presented.push(format!(
                    "{}: not presented: a link target this file system cannot hold",
                    shown(rel)
                ));
                return Ok(());
            }
            match tokio::fs::symlink(OsStr::from_bytes(bytes), target).await {
                Ok(()) => {
                    not_presented.push(format!(
                        "{}: link times not set (no lutimes here; RUNNER 12.1)",
                        shown(rel)
                    ));
                    Ok(())
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    collision(target, not_presented, rel);
                    Ok(())
                }
                Err(e) => Err(format!("bundle: {}: {e}", target.display())),
            }
        }
        BundleEntry::File {
            content,
            executable,
        } => {
            // `create_new` is O_EXCL: it never opens, and so never writes through, a link.
            let mut file = match tokio::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(target)
                .await
            {
                Ok(f) => f,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    collision(target, not_presented, rel);
                    return Ok(());
                }
                Err(e) => return Err(format!("bundle: {}: {e}", target.display())),
            };
            let blob = load_blob(ctx, content)
                .await
                .map_err(|e| format!("bundle: {}: {e}", shown(rel)))?;
            let (total, _) = blob_entity_chunk_hashes(&blob)
                .map_err(|e| format!("bundle: {}: {e}", shown(rel)))?;
            let mut written: u64 = 0;
            for (chunk, size) in blob_entity_chunk_sizes(&blob)
                .map_err(|e| format!("bundle: {}: {e}", shown(rel)))?
            {
                let payload = load_chunk_payload(ctx, &chunk, size)
                    .await
                    .map_err(|e| format!("bundle: {}: {e}", shown(rel)))?;
                file.write_all(&payload)
                    .await
                    .map_err(|e| format!("bundle: {}: {e}", target.display()))?;
                written += size;
            }
            if written != total {
                return Err(format!(
                    "bundle: {}: the blob's chunks hold {written} bytes, its total_size is {total}",
                    shown(rel)
                ));
            }
            file.flush()
                .await
                .map_err(|e| format!("bundle: {}: {e}", target.display()))?;
            let file = file.into_std().await;
            let mode = presented_file_mode(*executable);
            let at = target.to_path_buf();
            tokio::task::spawn_blocking(move || -> std::io::Result<()> {
                file.set_permissions(std::fs::Permissions::from_mode(mode))?;
                file.set_times(
                    std::fs::FileTimes::new()
                        .set_accessed(presented_time())
                        .set_modified(presented_time()),
                )
            })
            .await
            .map_err(|e| format!("bundle: {}: {e}", at.display()))?
            .map_err(|e| format!("bundle: {}: {e}", at.display()))
        }
    }
}

/// A directory's 12.1 mode and times, once everything in it is written.
async fn seal_dir(dir: &Path) -> Result<(), String> {
    let at = dir.to_path_buf();
    tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        // Not a link: every directory here was created by this call, and a link is never followed.
        if !std::fs::symlink_metadata(&at)?.file_type().is_dir() {
            return Err(std::io::Error::other("not a directory"));
        }
        let handle = std::fs::File::open(&at)?;
        handle.set_permissions(std::fs::Permissions::from_mode(PRESENTED_DIR_MODE))?;
        handle.set_times(
            std::fs::FileTimes::new()
                .set_accessed(presented_time())
                .set_modified(presented_time()),
        )
    })
    .await
    .map_err(|e| format!("bundle: {}: {e}", dir.display()))?
    .map_err(|e| format!("bundle: {}: {e}", dir.display()))
}
