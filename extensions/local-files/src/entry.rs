//! FILES Amendment 14 at the disk (A14-6's third row; `APP-CONVENTION-FILE-BUNDLE`
//! §3's first two rows): what a path on a mount IS, as a file-bundle entry, and
//! the one way an entry is bound.
//!
//! ⛔ **Every road that binds from the disk goes through here** — the watcher's
//! seed, its events and its rescan, and the handler's `read` and `write`:
//! [`see`] reads the path without following a link, [`file_entry`] takes the
//! flag, and [`bind_entry`] compares the WHOLE entry (F-3 as A14-3 reads it) and
//! writes the declaration beside a new one (A14-2, A14-7).
//!
//! - A file is `{content, ? executable: true}`: `content` the **canonical** blob
//!   of its bytes, whoever chunked a bound one otherwise (W6's repair is a
//!   write); `executable` the owner-execute bit from a fresh stat on a file
//!   system that keeps modes ([`crate::modes`]), else the bound entry's flag.
//! - A link is its target's bytes as written, read with `readlink`, never
//!   followed. An empty directory is `{}`; a directory with anything this root
//!   indexes below it is inferred and bound as nothing.
//! - A device, FIFO or socket is refused and reported (§3.2), never bound.

use std::fs::Metadata;
use std::path::Path;
use std::sync::Arc;
use std::time::UNIX_EPOCH;

use entity_content::{create_blob, create_blob_stream};
use entity_entity::Entity;
use entity_hash::Hash;
use entity_store::{CascadeResult, ContentStore, LocationIndex, StoreError};

use crate::config::{matches_exclude, matches_include, RootMapping};
use crate::modes::{is_probe_name, ModeProbe};
#[allow(deprecated)]
use crate::types::AppFileData;
use crate::types::{
    declared_prefix, floor_hex, folder_of, is_folder_reserved, BundleEntry, DeclarationData,
    FileData, TYPE_APP_FILE, TYPE_BUNDLE_DIRECTORY, TYPE_BUNDLE_FILE, TYPE_BUNDLE_LINK, TYPE_FILE,
    TYPE_FILE_DECLARATION,
};
use crate::writes::TreeWrites;

/// L4's streaming cutoff (DOMAIN-LOCAL-FILES v1.3 §4.3, RECOMMENDED 64 MiB).
pub(crate) const STREAMING_THRESHOLD: u64 = 64 * 1024 * 1024;

/// What a path on the disk is, read without following a link.
pub(crate) enum Seen {
    File(Box<SeenFile>),
    /// A link's target, as bytes.
    Link(Vec<u8>),
    /// A directory with nothing below it that this root indexes.
    EmptyDir,
    /// A directory with something below it: inferred, bound as nothing.
    Dir,
}

/// A regular file, read.
pub(crate) struct SeenFile {
    /// The canonical blob of the bytes, stored (W6).
    pub(crate) content: Hash,
    /// That blob at the floor format, stored nowhere: `content` itself on a
    /// floor home. What A14-2's `{entry_hex}` is computed over.
    pub(crate) floor_content: Hash,
    pub(crate) size: u64,
    /// The owner-execute bit from this fresh stat, on a file system that keeps
    /// modes; `None` on one that does not, where the bound entry decides.
    pub(crate) executable: Option<bool>,
    /// The disk's time, ms since epoch: the writer's, at first index (A14-7).
    pub(crate) modified_at: Option<u64>,
    pub(crate) metadata: Metadata,
}

impl SeenFile {
    /// The entry's `{entry_hex}`: the floor hash of the entry built over the
    /// floor blob (derive-to-meet, A14-2).
    pub(crate) fn floor_key(&self, executable: bool) -> Option<String> {
        let floor = BundleEntry::File {
            content: self.floor_content,
            executable,
        };
        floor_hex(floor.entity_type(), &floor.data()).ok()
    }
}

/// What `fs_path` is, read now (blocking). `Ok(None)` when nothing is there.
/// `Err` is the refusal for the report: a path that could not be read, or one
/// that is not a file, a link or a directory.
pub(crate) fn see(
    root: &RootMapping,
    fs_path: &Path,
    cs: &Arc<dyn ContentStore>,
    modes: &ModeProbe,
) -> Result<Option<Seen>, SeeError> {
    let metadata = match std::fs::symlink_metadata(fs_path) {
        Ok(m) => m,
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            return Ok(None)
        }
        Err(e) => return Err(SeeError::io("stat", e)),
    };
    let kind = metadata.file_type();
    if kind.is_symlink() {
        return link_target(fs_path)
            .map(|t| Some(Seen::Link(t)))
            .map_err(SeeError::Other);
    }
    if kind.is_dir() {
        return Ok(Some(if dir_is_empty(root, fs_path) {
            Seen::EmptyDir
        } else {
            Seen::Dir
        }));
    }
    if !kind.is_file() {
        return Err(SeeError::Other(
            "a device, FIFO or socket: refused, never bound (§3.2)".into(),
        ));
    }
    see_file(fs_path, metadata, cs, modes).map(|f| Some(Seen::File(Box::new(f))))
}

/// A regular file at `fs_path`, whose fresh stat is `metadata` (blocking): its
/// canonical blob stored, its flag where the file system keeps modes.
pub(crate) fn see_file(
    fs_path: &Path,
    metadata: Metadata,
    cs: &Arc<dyn ContentStore>,
    modes: &ModeProbe,
) -> Result<SeenFile, SeeError> {
    let size = metadata.len();
    let content = if size >= STREAMING_THRESHOLD {
        let file = std::fs::File::open(fs_path).map_err(|e| SeeError::io("open", e))?;
        create_blob_stream(cs, std::io::BufReader::with_capacity(1 << 20, file))
            .map_err(|e| SeeError::Other(format!("build blob (stream): {e}")))?
    } else {
        let raw = std::fs::read(fs_path).map_err(|e| SeeError::io("read", e))?;
        create_blob(cs, &raw).map_err(|e| SeeError::Other(format!("build blob: {e}")))?
    };
    let floor_content = floor_blob(fs_path, content)?;
    Ok(SeenFile {
        content,
        floor_content,
        size,
        executable: owner_execute(fs_path, &metadata, modes),
        modified_at: mtime_ms(&metadata),
        metadata,
    })
}

/// The canonical blob of the file's bytes at the floor format. On a floor home
/// that is `content`; on another, the bytes are chunked again and hashed at the
/// floor, storing nothing (`APP-CONVENTION-FILE-BUNDLE` §2.2).
fn floor_blob(fs_path: &Path, content: Hash) -> Result<Hash, SeeError> {
    let floor = entity_hash::HASH_ALGORITHM_SHA256;
    if content.format_code() == floor {
        return Ok(content);
    }
    let raw = std::fs::read(fs_path).map_err(|e| SeeError::io("read", e))?;
    entity_content::blob_hash_in_format(
        &raw,
        entity_types::CONTENT_CHUNKING_FASTCDC,
        entity_content::CANONICAL_CHUNK_SIZE as u64,
        floor,
    )
    .map_err(|e| SeeError::Other(format!("floor blob: {e}")))
}

/// Why a file could not be seen. ⛔ **The OS's error keeps its kind** (§4.0): a refusal is
/// `403 filesystem_refused` and absence `404`, which a string cannot tell apart.
#[derive(Debug)]
pub(crate) enum SeeError {
    /// The operating system's answer to `what`.
    Io(&'static str, std::io::Error),
    /// Anything else (the content store, the chunker).
    Other(String),
}

impl SeeError {
    pub(crate) fn io(what: &'static str, e: std::io::Error) -> Self {
        SeeError::Io(what, e)
    }

    /// §4.0's answer, with `absent` the operation's own not-found code.
    pub(crate) fn refusal(&self, absent: &'static str) -> crate::operations::FsRefusal {
        match self {
            SeeError::Io(what, e) => crate::operations::FsRefusal::of(e, absent, what),
            SeeError::Other(m) => crate::operations::FsRefusal::new(
                entity_handler::STATUS_INTERNAL_ERROR,
                "io_error",
                m.clone(),
            ),
        }
    }
}

impl std::fmt::Display for SeeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SeeError::Io(what, e) => write!(f, "{what}: {e}"),
            SeeError::Other(m) => f.write_str(m),
        }
    }
}

/// §3.1: `executable` iff the owner-execute bit is set — read only where the
/// file system keeps modes.
#[cfg(unix)]
fn owner_execute(fs_path: &Path, metadata: &Metadata, modes: &ModeProbe) -> Option<bool> {
    use std::os::unix::fs::PermissionsExt;
    let dir = fs_path.parent()?;
    modes
        .keeps_modes(dir)
        .then(|| metadata.permissions().mode() & 0o100 != 0)
}

#[cfg(not(unix))]
fn owner_execute(_fs_path: &Path, _metadata: &Metadata, _modes: &ModeProbe) -> Option<bool> {
    None
}

/// A link's target as the file system holds it: `readlink`, never followed.
#[cfg(unix)]
fn link_target(fs_path: &Path) -> Result<Vec<u8>, String> {
    use std::os::unix::ffi::OsStrExt;
    std::fs::read_link(fs_path)
        .map(|t| t.as_os_str().as_bytes().to_vec())
        .map_err(|e| format!("readlink: {e}"))
}

#[cfg(not(unix))]
fn link_target(_fs_path: &Path) -> Result<Vec<u8>, String> {
    Err("a link, on a host that cannot read its target as bytes: refused (§3.2)".into())
}

/// Whether `dir` holds nothing this root would index: every entry excluded, a
/// file the include patterns pass over, or a probe's own. An unreadable
/// directory is not empty, so nothing is bound for it.
fn dir_is_empty(root: &RootMapping, dir: &Path) -> bool {
    if dir == root.fs_root {
        return false; // W4: never a `directory` at the root.
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    for entry in entries {
        let Ok(entry) = entry else { return false };
        let name = entry.file_name().to_string_lossy().to_string();
        if is_probe_name(&name)
            || matches_exclude(&name, &root.exclude)
            || root.own_state.contains(&entry.path())
        {
            continue;
        }
        let is_file = entry.file_type().is_ok_and(|t| t.is_file());
        if is_file && !matches_include(&name, &root.include) {
            continue;
        }
        return false;
    }
    true
}

pub(crate) fn mtime_ms(metadata: &Metadata) -> Option<u64> {
    metadata
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as u64)
}

/// What is bound at a path, read in every generation this bridge has met:
/// a file-bundle entry, or a record from before Amendment 14 (`app/files/file`,
/// v1.5's `local/files/file`), which stored and pulled trees still hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BoundFile {
    Entry(BundleEntry),
    /// A pre-Amendment-14 record: its blob, and the declarations it carried
    /// inside it (migrated beside the entry it becomes).
    Legacy {
        content: Hash,
        media_type: Option<String>,
        modified_at: Option<u64>,
    },
}

impl BoundFile {
    /// The blob a bound file names, if it is a file.
    pub(crate) fn content(&self) -> Option<Hash> {
        match self {
            BoundFile::Entry(BundleEntry::File { content, .. })
            | BoundFile::Legacy { content, .. } => Some(*content),
            _ => None,
        }
    }
}

/// Read a bound entity (F-8: the type first). `None` for any other type, one
/// that fails W2, or a record naming the zero hash.
#[allow(deprecated)]
pub(crate) fn read_bound(e: &Entity) -> Option<BoundFile> {
    let bound = match e.entity_type.as_str() {
        TYPE_BUNDLE_FILE | TYPE_BUNDLE_LINK | TYPE_BUNDLE_DIRECTORY => {
            BoundFile::Entry(BundleEntry::from_entity(e).ok()?)
        }
        TYPE_APP_FILE => {
            let d = AppFileData::from_entity(e).ok()?;
            BoundFile::Legacy {
                content: d.content,
                media_type: d.media_type,
                modified_at: d.modified_at,
            }
        }
        // v1.5's `media_type` was an extension guess, never a declaration
        // (F-2), so only the time migrates.
        TYPE_FILE => {
            let d = FileData::from_entity(e).ok()?;
            BoundFile::Legacy {
                content: d.content,
                media_type: None,
                modified_at: d.modified_at,
            }
        }
        _ => return None,
    };
    match bound.content() {
        Some(c) if c.is_zero() => None,
        _ => Some(bound),
    }
}

/// The hash bound at `qualified`, and what it reads as. A store that holds the
/// binding and not the entity reads as a binding with no file.
pub(crate) async fn bound_at(
    index: &dyn LocationIndex,
    cs: &dyn ContentStore,
    qualified: &str,
) -> Result<(Option<Hash>, Option<BoundFile>), StoreError> {
    let Some(hash) = index.lookup(qualified).await? else {
        return Ok((None, None));
    };
    let file = cs.load(&hash).await?.as_ref().and_then(read_bound);
    Ok((Some(hash), file))
}

/// The file entry for `seen` over what is bound: the flag from the fresh stat
/// where the file system keeps modes, else from the bound file entry — whether
/// or not the content changed (§3's second row). A new path on a modeless file
/// system is *flag unknown*, bound without it, and reported.
pub(crate) fn file_entry(seen: &SeenFile, bound: Option<&BoundFile>, path: &str) -> BundleEntry {
    let executable = seen.executable.unwrap_or_else(|| match bound {
        Some(BoundFile::Entry(BundleEntry::File { executable, .. })) => *executable,
        _ => {
            tracing::debug!(
                path,
                "host-filesystem: flag unknown (a file system that keeps no modes, nothing bound)"
            );
            false
        }
    });
    BundleEntry::File {
        content: seen.content,
        executable,
    }
}

/// What the bridge declares beside an entry it binds (A14-2): the disk's time,
/// or what a writer declared, or what a migrated record carried.
#[derive(Debug, Clone, Default)]
pub(crate) struct Declare {
    pub(crate) media_type: Option<String>,
    pub(crate) modified_at: Option<u64>,
}

impl Declare {
    /// The declaration a file bound over `bound` carries: a migrated record's
    /// own where it had any, else `fresh`.
    pub(crate) fn over(bound: Option<&BoundFile>, fresh: Declare) -> Declare {
        match bound {
            Some(BoundFile::Legacy {
                media_type,
                modified_at,
                ..
            }) if media_type.is_some() || modified_at.is_some() => Declare {
                media_type: fresh.media_type.or_else(|| media_type.clone()),
                modified_at: modified_at.or(fresh.modified_at),
            },
            _ => fresh,
        }
    }
}

/// Why an entry was not bound.
#[derive(Debug)]
pub(crate) enum BindError {
    Build(String),
    Store(StoreError),
    Refused(CascadeResult),
}

/// ⛔ **F-3 as A14-3 reads it: an unchanged ENTRY is not a write.** The entry is
/// compared whole — content and flag — as its hash against `current`, the hash
/// bound at `qualified`, so a flag-only change IS a write and a re-save of the
/// same bytes is not. `Ok(true)` when it was bound.
///
/// A newly bound entry gets its declaration beside it ([`declare_beside`]).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn bind_entry(
    writes: &TreeWrites,
    cs: &dyn ContentStore,
    local_peer_id: &str,
    bare_path: &str,
    current: Option<Hash>,
    entry: &BundleEntry,
    floor_key: Option<String>,
    declare: Declare,
) -> Result<bool, BindError> {
    let entity = entry.to_entity().map_err(BindError::Build)?;
    if current == Some(entity.content_hash) {
        return Ok(false);
    }
    let hash = cs.put(entity).map_err(BindError::Store)?;
    let qualified = format!("/{local_peer_id}/{bare_path}");
    writes
        .bind(&qualified, hash)
        .await
        .map_err(BindError::Refused)?;
    declare_beside(writes, cs, local_peer_id, bare_path, floor_key, declare).await;
    Ok(true)
}

/// A14-2, as A14-7 reads it for the bridge: **once per entry it binds**, and
/// **only under `files/{id}/`** — outside a person's folder the declaration has
/// no home and is not written. Keyed `{entry_hex}/{declaration_hex}`, both
/// floor. An entry that already has a declaration gets none (A14-3, F-3).
/// Nothing to declare writes nothing. A failure is logged: the entry landed.
async fn declare_beside(
    writes: &TreeWrites,
    cs: &dyn ContentStore,
    local_peer_id: &str,
    bare_path: &str,
    floor_key: Option<String>,
    declare: Declare,
) {
    let Some((folder, rel)) = folder_of(bare_path) else {
        return;
    };
    if is_folder_reserved(rel) || (declare.media_type.is_none() && declare.modified_at.is_none()) {
        return;
    }
    let Some(entry_hex) = floor_key else {
        tracing::warn!(
            path = bare_path,
            "host-filesystem: no floor key for the entry; no declaration"
        );
        return;
    };
    let prefix = format!("/{local_peer_id}/{}", declared_prefix(folder, &entry_hex));
    match writes.pipeline.scan(&prefix, None, 1).await {
        Ok(page) if !page.entries.is_empty() => return,
        Ok(_) => {}
        Err(e) => {
            tracing::warn!(path = bare_path, error = %e, "host-filesystem: the declarations could not be read; none written");
            return;
        }
    }
    let declaration = DeclarationData {
        media_type: declare.media_type,
        modified_at: declare.modified_at,
    };
    let written = async {
        let entity = declaration.to_entity()?;
        let key = floor_hex(TYPE_FILE_DECLARATION, &entity.data)?;
        let hash = cs.put(entity).map_err(|e| e.to_string())?;
        writes
            .bind(&format!("{prefix}{key}"), hash)
            .await
            .map_err(|_| "the binding was refused".to_string())
    };
    if let Err(e) = written.await {
        tracing::warn!(path = bare_path, error = %e, "host-filesystem: the declaration was not written");
    }
}

/// Whether `bare_path` is reserved by the folder it is in (F-1, A14-2): never a
/// file, never indexed, never written to a disk.
pub(crate) fn is_reserved(bare_path: &str) -> bool {
    folder_of(bare_path).is_some_and(|(_, rel)| is_folder_reserved(rel))
}
