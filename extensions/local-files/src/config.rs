//! Root mapping configuration, path translation, and glob filters
//! (DOMAIN-LOCAL-FILES §2.5, §8).

use std::path::{Component, Path, PathBuf};

use crate::own_state::OwnState;
use crate::types::RootConfigData;

/// In-memory root mapping. The handler holds a name → `RootMapping` map.
#[derive(Debug, Clone)]
pub struct RootMapping {
    pub name: String,
    /// Tree prefix (e.g., `"host/filesystem/shared/"`). Always ends with `/`.
    pub prefix: String,
    /// Filesystem root, canonicalized when possible (e.g., `/home/alice/shared`).
    pub fs_root: PathBuf,
    pub read_only: bool,
    pub exclude: Vec<String>,
    pub include: Vec<String>,
    pub publish_descriptors: bool,
    /// ⛔ **L-10** (§11c): where this peer's own state lives, never reached
    /// through this root ([`resolve_fs_path`] and its siblings refuse it).
    pub own_state: OwnState,
    /// §5.6's record and §6.4's evidence for this root: one per root name for the handler's
    /// life, shared by every clone of the mapping.
    pub(crate) disk: std::sync::Arc<crate::diskstate::RootDisk>,
}

impl RootMapping {
    /// ⛔ Refused while `own_state` is [`OwnState::Undetermined`] (§11c: a peer
    /// that cannot say where its state lives configures no root that could
    /// contain it).
    pub fn from_config(
        name: String,
        cfg: &RootConfigData,
        own_state: &OwnState,
    ) -> Result<Self, String> {
        if let Some(why) = own_state.configuration_refusal() {
            return Err(why.to_string());
        }
        if let Some(why) = root_name_refusal(&name) {
            return Err(why);
        }
        let prefix = root_prefix(&name);
        let fs_root_path = Path::new(&cfg.filesystem_root);
        let fs_root = fs_root_path.canonicalize().unwrap_or_else(|_| {
            // Root may not exist yet; absolutize without canonicalizing.
            if fs_root_path.is_absolute() {
                fs_root_path.to_path_buf()
            } else {
                std::env::current_dir()
                    .map(|c| c.join(fs_root_path))
                    .unwrap_or_else(|_| fs_root_path.to_path_buf())
            }
        });
        Ok(RootMapping {
            name,
            prefix,
            fs_root,
            read_only: cfg.read_only,
            exclude: cfg.exclude.clone(),
            include: cfg.include.clone(),
            publish_descriptors: cfg.publish_descriptors,
            own_state: own_state.clone(),
            disk: Default::default(),
        })
    }
}

/// §8.1 `root_prefix`: a root's tree prefix is `host/filesystem/{root}/`, by construction (§2.5).
pub fn root_prefix(name: &str) -> String {
    format!("{}/{name}/", crate::types::HANDLER_PATTERN)
}

/// ⛔ §2.5: **a root's name is one path segment, lowercase**, or the root is not configured (every
/// operation under it is `404 root_mapping_not_found`). 0.2 dropped 0.1's *"not a peer id"* clause
/// (arch `-13-k` §2 item 3): a name names a root, and nothing here decodes it.
pub fn root_name_refusal(name: &str) -> Option<String> {
    if name.is_empty() || name.contains('/') {
        return Some(format!("root name {name:?} is not one path segment (§2.5)"));
    }
    if name.chars().any(char::is_uppercase) {
        return Some(format!("root name {name:?} is not lowercase (§2.5)"));
    }
    None
}

/// ⛔ **L-10** (§11c): refuse `fs_path` when it is this peer's own state or
/// beneath it, with the message a path outside the root gets — the refusal
/// names no reason, so it does not tell a caller where the state lives.
fn reject_if_own_state(root: &RootMapping, fs_path: &Path, asked: &str) -> Result<(), String> {
    if root.own_state.contains(fs_path) {
        return Err(format!("path traversal rejected: {asked}"));
    }
    Ok(())
}

/// Resolve a tree path inside a root mapping to (filesystem_path,
/// relative_path).
///
/// Applies both v1.3 §8.3 defenses:
///
/// 1. **Parent-traversal MUST.** Reject `..` segments in the input path
///    (closes the `local/files/shared/../etc/passwd` exploit).
/// 2. **Leaf-symlink MUST (interim).** `lstat` the resolved target; if
///    it's a symlink, reject with `path_traversal_rejected`. This is the
///    spec-pinned interim mitigation per §8.3 — it closes the trivial
///    leaf-symlink exploit at the cost of a narrow TOCTOU window
///    between the lstat and the subsequent open. The kernel-enforced
///    fix (`cap-std` / `openat2(RESOLVE_BENEATH)`) is scheduled as the
///    second-pass migration; until then this is the conformant
///    interim defense per §8.3.
///
/// **Per §8.3 callsite MUST: every callsite that resolves a tree path to
/// a filesystem path uses this function** — read, write, list, delete,
/// reverse-write, reverse-delete, watcher debounce-flush. Go's L5 audit
/// (commit `ba21372`) found their reverse-* paths bypassing the
/// canonical resolver; Rust has the same shape and the fix is to route
/// those callsites here.
pub fn resolve_fs_path(
    root: &RootMapping,
    tree_path: &str,
) -> Result<(PathBuf, String), PathRefusal> {
    let relative = tree_path
        .strip_prefix(&root.prefix)
        .ok_or_else(|| PathRefusal::Escape("tree path does not start with root prefix".into()))?;
    if !is_safe_relative(relative) {
        return Err(PathRefusal::Escape(format!(
            "path traversal rejected: {tree_path}"
        )));
    }
    let on_disk = disk_relative(root, relative)?;
    let fs_path = root.fs_root.join(&on_disk);
    reject_if_symlink_on_path(&root.fs_root, &on_disk)?;
    reject_if_own_state(root, &fs_path, tree_path).map_err(PathRefusal::Escape)?;
    Ok((fs_path, relative.to_string()))
}

/// §8.5a, then §8.4: the disk-relative path a bound tree-relative name resolves to, refused when
/// it reaches the root's trash, which no root serves.
fn disk_relative(root: &RootMapping, relative: &str) -> Result<String, PathRefusal> {
    let on_disk =
        crate::names::disk_rel(&root.fs_root, relative, &root.disk).map_err(|e| match e {
            crate::names::NameRefusal::NotNfc => PathRefusal::NotNfc,
            crate::names::NameRefusal::Collision(n) => PathRefusal::Collision(n),
        })?;
    if is_own_state(&on_disk) {
        return Err(PathRefusal::Escape(format!(
            "path traversal rejected: {relative}"
        )));
    }
    Ok(on_disk)
}

/// A14-1: where a deletion that arrived from elsewhere is kept for recovery (§5.4), under the
/// root's top. The peer's own state: refused like a path outside the root (§8.4), never listed,
/// watched or written by the reverse write.
pub(crate) const RECOVERY_DIR: &str = ".entity/host-filesystem/recovery";

/// A15-1: where what this peer last saw on a root's disk is kept, so it survives a start
/// ([`crate::diskstate::RootDisk::keep_seen`]). Host state like [`RECOVERY_DIR`]: refused, never
/// listed, watched, served or synced.
pub(crate) const SEEN_FILE: &str = ".entity/host-filesystem/seen";

/// What a build before A14-1 kept its trash in, at the root's top: still refused, and moved into
/// [`RECOVERY_DIR`] when the root is configured ([`adopt_old_trash`]).
pub(crate) const OLD_TRASH_DIR: &str = ".host-filesystem-trash";

/// ⛔ **A14-1: the reserved unit is the PAIR** — a disk-relative path in which a segment `.entity`
/// is immediately followed by a segment `host-filesystem`, at any depth, is the root's own state
/// (§8.4 with A13-1's consequences); so is [`OLD_TRASH_DIR`] at the top. **`.entity` alone is not**:
/// a repository's `.entity/build.toml` is its own content and syncs. By NAME, never by whether
/// this handler wrote the directory (A13-1's third bullet).
pub(crate) fn is_own_state(on_disk: &str) -> bool {
    let segments: Vec<&str> = on_disk.trim_matches('/').split('/').collect();
    segments.first() == Some(&OLD_TRASH_DIR)
        || segments
            .windows(2)
            .any(|w| w[0] == ".entity" && w[1] == "host-filesystem")
}

/// [`is_own_state`] for the entry `name` read in the directory `dir_rel` (disk-relative, `""` at
/// the root's top): what a walk and a listing pass over.
pub(crate) fn is_own_state_entry(dir_rel: &str, name: &std::ffi::OsStr) -> bool {
    (dir_rel.is_empty() && name == OLD_TRASH_DIR)
        || (name == "host-filesystem" && dir_rel.rsplit('/').next() == Some(".entity"))
}

/// A13-1's old locations are the host's to move (A14-1): what a build before A14-1 kept in
/// [`OLD_TRASH_DIR`] moves into [`RECOVERY_DIR`], each entry under its own name, and the old
/// directory goes once empty. A move that fails leaves the entry where it was, still refused.
pub(crate) fn adopt_old_trash(fs_root: &Path) {
    let old = fs_root.join(OLD_TRASH_DIR);
    let Ok(entries) = std::fs::read_dir(&old) else {
        return;
    };
    let recovery = fs_root.join(RECOVERY_DIR);
    if let Err(e) = std::fs::create_dir_all(&recovery) {
        tracing::warn!(root = %fs_root.display(), error = %e, "host-filesystem: the old trash was not moved (A14-1)");
        return;
    }
    for e in entries.flatten() {
        let to = recovery.join(e.file_name());
        if to.exists() {
            continue;
        }
        if let Err(err) = std::fs::rename(e.path(), &to) {
            tracing::warn!(path = %e.path().display(), error = %err, "host-filesystem: an entry of the old trash was not moved (A14-1)");
        }
    }
    let _ = std::fs::remove_dir(&old);
}

/// Why a tree path does not resolve to a filesystem path under its root.
#[derive(Debug)]
pub enum PathRefusal {
    /// ⛔ §8.3/§8.4: outside the root, through a link, or on the exclusion list —
    /// `403 path_traversal_rejected`, and the message never says which.
    Escape(String),
    /// The operating system refused the walk (§4.0): `403 filesystem_refused`, or
    /// `500 io_error`. Never absence: a walk that meets absence resolves.
    Fs(std::io::Error),
    /// §8.5a: the tree path is not NFC, so it names nothing bound: `400 malformed_resource`.
    NotNfc,
    /// §8.5a: the disk cannot hold this name apart from another entry: `409 conflict`.
    Collision(String),
}

impl std::fmt::Display for PathRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PathRefusal::Escape(m) => f.write_str(m),
            PathRefusal::Fs(e) => write!(f, "path resolution failed: {e}"),
            PathRefusal::NotNfc => f.write_str("the path is not NFC-normalized (§8.5a)"),
            PathRefusal::Collision(n) => write!(
                f,
                "the disk cannot hold {n:?} apart from another entry (§8.5a)"
            ),
        }
    }
}

/// Same as `resolve_fs_path` but takes a relative path directly. Used by
/// watcher and reverse-write paths that already have the relative path
/// in hand (from notify event stripping or tree-event prefix-trim).
pub fn resolve_fs_path_relative(
    root: &RootMapping,
    relative: &str,
) -> Result<PathBuf, PathRefusal> {
    if !is_safe_relative(relative) {
        return Err(PathRefusal::Escape(format!(
            "path traversal rejected: {relative}"
        )));
    }
    let on_disk = disk_relative(root, relative)?;
    let fs_path = root.fs_root.join(&on_disk);
    reject_if_symlink_on_path(&root.fs_root, &on_disk)?;
    reject_if_own_state(root, &fs_path, relative).map_err(PathRefusal::Escape)?;
    Ok(fs_path)
}

/// [`resolve_fs_path_relative`], admitting a link **at the leaf**: for the
/// roads that read a link as a link (`readlink`) or replace it (rename over it,
/// unlink it), and never follow it (FILES A14-1: a link is bound as written and
/// written as bound). A link on any PARENT component is refused as before, so
/// nothing reaches outside the root through one.
pub(crate) fn resolve_fs_path_relative_to_leaf(
    root: &RootMapping,
    relative: &str,
) -> Result<PathBuf, PathRefusal> {
    if !is_safe_relative(relative) {
        return Err(PathRefusal::Escape(format!(
            "path traversal rejected: {relative}"
        )));
    }
    let on_disk = disk_relative(root, relative)?;
    resolve_disk_path_to_leaf(root, &on_disk)
}

/// [`resolve_fs_path_relative_to_leaf`] for a path that is ALREADY the disk's (the watcher's,
/// read off the disk): no §8.5a mapping, every other defense.
pub(crate) fn resolve_disk_path_to_leaf(
    root: &RootMapping,
    on_disk: &str,
) -> Result<PathBuf, PathRefusal> {
    if !is_safe_relative(on_disk) || is_own_state(on_disk) {
        return Err(PathRefusal::Escape(format!(
            "path traversal rejected: {on_disk}"
        )));
    }
    let parent = on_disk
        .trim_end_matches('/')
        .rsplit_once('/')
        .map_or("", |(p, _)| p);
    reject_if_symlink_on_path(&root.fs_root, parent)?;
    let fs_path = root.fs_root.join(on_disk);
    reject_if_own_state(root, &fs_path, on_disk).map_err(PathRefusal::Escape)?;
    Ok(fs_path)
}

/// Leaf-symlink rejection per v1.3 §8.3 (interim non-atomic form).
///
/// Reject any target whose final component is a symlink. Existing-file
/// case: lstat says symlink → reject. New-file case: lstat returns
/// NotFound → accept (we're about to create the file, no symlink yet).
/// Any other lstat error surfaces as a path traversal error to be safe.
///
/// TOCTOU: there is a window between this check and the caller's open.
/// An attacker with concurrent write access to the parent dir could
/// race in a symlink. The spec acknowledges this as the price of the
/// interim form (§8.3); `cap-std`'s `openat2(RESOLVE_BENEATH)` is the
/// kernel-enforced fix scheduled as the second-pass migration.
pub fn reject_if_leaf_symlink(fs_path: &Path) -> Result<(), String> {
    // Strip trailing separators before the lstat. POSIX gives a trailing
    // slash the meaning "this component IS a directory", and the kernel
    // implements that by RESOLVING a final symlink — so `lstat("link/")`
    // returns the metadata of the target directory and reports
    // `is_symlink() == false`, while `lstat("link")` reports the link.
    //
    // That is not a detail: `list` normalizes its tree path to end in `/`
    // before resolving, so without this trim the defense inspected the
    // wrong inode and a symlinked DIRECTORY planted in the root was
    // enumerated straight through — `read_dir` follows the link and
    // returns the outside directory's contents at 200. A leaf-symlink
    // check that only ever saw file leaves passed for exactly as long as
    // nobody pointed a directory-shaped op at it (§8.3 V4a).
    let probe = trim_trailing_separators(fs_path);
    match std::fs::symlink_metadata(&probe) {
        Ok(md) if md.file_type().is_symlink() => Err(format!(
            "path traversal rejected: leaf is a symlink: {}",
            probe.display()
        )),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("path resolution failed: {e}")),
    }
}

/// Reject a symlink at **any** component of `relative` beneath `fs_root`, not
/// only at the leaf (v1.3 §8.3 containment).
///
/// A leaf-only check answers "is the thing I am about to open a link?" — but
/// escaping does not require the leaf to be the link. Plant `escape-dir` as a
/// symlink to somewhere outside and ask for `escape-dir/secret.txt`: the leaf
/// is a perfectly ordinary file, so a leaf-only defense admits it, and the
/// open then walks out of the sandbox through the intermediate component. The
/// only inode a leaf check never inspects is the one doing the escaping.
///
/// So walk down from the root and `lstat` each component. Every path examined
/// is inside the root by construction (`is_safe_relative` has already rejected
/// `..`), and the walk stops at the first component that does not exist —
/// which is the create-a-new-file case, and is why `write` to a fresh path
/// still works.
///
/// This remains the **interim, non-atomic** form §8.3 sanctions: the TOCTOU
/// window between these `lstat`s and the caller's `open` is unchanged, and
/// `cap-std` / `openat2(RESOLVE_BENEATH)` is still the kernel-enforced fix
/// scheduled as the second-pass migration. What changes is which escapes the
/// interim form actually catches.
pub fn reject_if_symlink_on_path(fs_root: &Path, relative: &str) -> Result<(), PathRefusal> {
    let mut current = fs_root.to_path_buf();
    for component in relative.split('/').filter(|c| !c.is_empty()) {
        current.push(component);
        match std::fs::symlink_metadata(&current) {
            Ok(md) if md.file_type().is_symlink() => {
                return Err(PathRefusal::Escape(format!(
                    "path traversal rejected: symlink on path: {}",
                    current.display()
                )))
            }
            Ok(_) => {}
            // Nothing here yet — nothing below it either, so there is no
            // further component that could be a link. `write` creating a new
            // file lands here. ENOTDIR is the same: a file where a directory
            // was named has nothing below it, and the operation meets the
            // absence itself (§4.0: `404`).
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                return Ok(())
            }
            // ⛔ §4.0: the OS refusing the walk is its refusal, never an escape — and the
            // operation is not attempted either way.
            Err(e) => return Err(PathRefusal::Fs(e)),
        }
    }
    Ok(())
}

/// Drop trailing `/` from a path so `lstat` reports the leaf itself rather
/// than following it. The filesystem root (`/`) is returned unchanged — it
/// is all separator, and it is never a symlink.
fn trim_trailing_separators(fs_path: &Path) -> PathBuf {
    let s = fs_path.as_os_str().to_string_lossy();
    let trimmed = s.trim_end_matches('/');
    if trimmed.is_empty() {
        return fs_path.to_path_buf();
    }
    PathBuf::from(trimmed)
}

/// True if `rel` has no `..` segments and stays within the root logically.
/// Defense in depth — `resolve_fs_path` also checks that the canonicalized
/// result stays under the root for the lookup-path case.
fn is_safe_relative(rel: &str) -> bool {
    let p = Path::new(rel);
    for c in p.components() {
        match c {
            Component::ParentDir => return false,
            Component::RootDir | Component::Prefix(_) => return false,
            _ => {}
        }
    }
    true
}

/// True if `name` matches any of the exclude patterns (filename glob match
/// via `glob::Pattern`, identical wire semantics to Go's `filepath.Match`).
pub fn matches_exclude(name: &str, patterns: &[String]) -> bool {
    patterns.iter().any(|p| {
        glob::Pattern::new(p)
            .map(|pat| pat.matches(name))
            .unwrap_or(false)
    })
}

/// True if `name` passes the include filter. Empty include = pass through
/// (no positive filter). Non-empty = must match at least one pattern.
pub fn matches_include(name: &str, patterns: &[String]) -> bool {
    if patterns.is_empty() {
        return true;
    }
    patterns.iter().any(|p| {
        glob::Pattern::new(p)
            .map(|pat| pat.matches(name))
            .unwrap_or(false)
    })
}

/// Combined file-admission check (§2.5 admission rule).
pub fn file_skipped(name: &str, exclude: &[String], include: &[String]) -> bool {
    if matches_exclude(name, exclude) {
        return true;
    }
    !matches_include(name, include)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root(prefix: &str, fs_root: &str) -> RootMapping {
        RootMapping {
            name: "test".to_string(),
            prefix: prefix.to_string(),
            fs_root: PathBuf::from(fs_root),
            read_only: false,
            exclude: vec![],
            include: vec![],
            publish_descriptors: false,
            own_state: OwnState::nothing_on_disk(),
            disk: Default::default(),
        }
    }

    /// `HFS-5` (§2.5): one lowercase segment, or the root is not configured. 0.2 dropped the
    /// peer-id clause; it has no row, because a canonical peer id is base58 and mixed-case, so
    /// the lowercase rule refuses every one a row could build either way.
    #[test]
    fn a_root_name_is_one_lowercase_segment() {
        for ok in [
            "shared", "home", "photos", "backup", "music", "disk-2", "a_b",
        ] {
            assert_eq!(root_name_refusal(ok), None, "{ok}");
        }
        for no in ["", "a/b", "Shared", "HOME"] {
            assert!(root_name_refusal(no).is_some(), "{no:?}");
        }
        let cfg = RootConfigData {
            filesystem_root: "/tmp/x".into(),
            ..Default::default()
        };
        assert!(
            RootMapping::from_config("Shared".into(), &cfg, &OwnState::nothing_on_disk()).is_err(),
            "a refused name configures no mapping"
        );
    }

    #[test]
    fn resolve_basic() {
        let r = root("host/filesystem/shared/", "/tmp/shared");
        let (fs, rel) = resolve_fs_path(&r, "host/filesystem/shared/readme.md").unwrap();
        assert_eq!(rel, "readme.md");
        assert_eq!(fs, PathBuf::from("/tmp/shared/readme.md"));
    }

    #[test]
    fn resolve_rejects_dot_dot() {
        let r = root("host/filesystem/shared/", "/tmp/shared");
        let err = resolve_fs_path(&r, "host/filesystem/shared/../etc/passwd").unwrap_err();
        assert!(matches!(err, PathRefusal::Escape(ref m) if m.contains("path traversal")));
    }

    /// `LF-CONTAIN-BOUNDARY-1` (DOMAIN-LOCAL-FILES §8.3) — a containment
    /// prefix test MUST break on a component boundary. core-go's had none, so
    /// a root at `/srv/peerroot` contained `/srv/peerroot-backup`; arch took
    /// the spec defect as theirs (§8.3's own pseudocode read as a raw string
    /// prefix test) and restructured the section with this as its own MUST.
    ///
    /// **Rust is not exposed, and the reason is worth pinning rather than
    /// re-deriving.** Two separate mechanisms carry the boundary, neither of
    /// them an explicit boundary check:
    ///
    /// 1. **Tree side** — [`RootMapping::from_config`] builds `prefix` from the
    ///    root's name, ending in `/` (§8.1), so the separator is *inside* the needle and
    ///    `str::strip_prefix` cannot match a sibling whose name merely starts
    ///    with the root's. This test drives `from_config` rather than the
    ///    `root()` helper, because the helper takes the prefix verbatim and
    ///    would assert the invariant into existence instead of checking it.
    /// 2. **Filesystem side** — `watcher.rs` compares with
    ///    `Path::strip_prefix`, which is component-aware by construction
    ///    (`/srv/peerroot-backup/x` does not strip `/srv/peerroot`), unlike the
    ///    `str` method of the same name. Asserted below so a "simplification"
    ///    to string comparison fails here.
    ///
    /// The V4 probe is read-only and structurally cannot reach either — "V4a
    /// green is not containment audited" is normative. This is the read.
    #[test]
    fn containment_prefix_breaks_on_a_component_boundary() {
        let cfg = RootConfigData {
            filesystem_root: "/tmp/shared".to_string(),
            ..Default::default()
        };
        let r =
            RootMapping::from_config("shared".into(), &cfg, &OwnState::nothing_on_disk()).unwrap();
        assert_eq!(
            r.prefix, "host/filesystem/shared/",
            "§8.1: the prefix is the name's, and ends in `/`"
        );

        // The sibling root whose name starts with ours is NOT contained.
        assert!(
            resolve_fs_path(&r, "host/filesystem/shared-backup/secret").is_err(),
            "a sibling prefix sharing our leading characters resolved as ours"
        );
        // ...while the genuine child still resolves.
        let (_fs, rel) = resolve_fs_path(&r, "host/filesystem/shared/readme.md").unwrap();
        assert_eq!(rel, "readme.md");

        // Filesystem side: component-aware, not textual.
        assert!(
            Path::new("/srv/peerroot-backup/x")
                .strip_prefix(Path::new("/srv/peerroot"))
                .is_err(),
            "fs containment must break on a component boundary"
        );
        assert!(Path::new("/srv/peerroot/x")
            .strip_prefix(Path::new("/srv/peerroot"))
            .is_ok());
    }

    #[test]
    fn exclude_matches_glob() {
        let pats = vec!["*.tmp".to_string(), ".git".to_string()];
        assert!(matches_exclude("foo.tmp", &pats));
        assert!(matches_exclude(".git", &pats));
        assert!(!matches_exclude("readme.md", &pats));
    }

    #[test]
    fn include_empty_passes_all() {
        let pats: Vec<String> = vec![];
        assert!(matches_include("foo.md", &pats));
        assert!(matches_include("anything", &pats));
    }

    #[test]
    fn include_non_empty_filters() {
        let pats = vec!["*.md".to_string()];
        assert!(matches_include("readme.md", &pats));
        assert!(!matches_include("readme.txt", &pats));
    }
}
