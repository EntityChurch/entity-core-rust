//! §8.5a names `[MUST]`, both directions.
//!
//! - **disk → tree** ([`bound_rel`]): each component of a disk-relative path, NFC-normalized. A
//!   component that is not UTF-8 is not bound (the caller records it). The watcher binds under
//!   this name and `list` answers it.
//! - **tree → disk** ([`disk_rel`]): per component, the entry the disk holds under the bound
//!   name — its exact bytes where they are there, else the entry in that directory whose NFC form
//!   is the name (a disk that stored the bytes it was given in another form, or normalizes on
//!   write), else the name itself (a new entry). A collision's name resolves to the entry it is
//!   bound for (the record decides, [`crate::diskstate::RootDisk::collision`]).
//!
//! ⛔ A tree path that is not NFC names nothing this handler binds, and resolving it would serve a
//! disk entry under a second name: `400 malformed_resource` (go `-14-j` reading 1, which we
//! concur with; §8.5a names no code). A name the disk cannot hold apart from another entry — a
//! case-insensitive disk answering for an entry of another name — is `409 conflict` (reading 2).

use std::collections::HashMap;
use std::ffi::OsStr;
use std::path::Path;
use std::sync::{Mutex, OnceLock};

use unicode_normalization::{is_nfc, UnicodeNormalization};

use crate::diskstate::RootDisk;

/// The name a disk entry is bound under: NFC; `None` when it is not UTF-8.
pub(crate) fn bound_component(name: &OsStr) -> Option<String> {
    name.to_str().map(|s| s.nfc().collect())
}

/// The tree-relative name (`/`-joined, NFC per component) a disk-relative path is bound under;
/// `None` when any component is not UTF-8.
pub(crate) fn bound_rel(disk_rel: &Path) -> Option<String> {
    let mut parts = Vec::new();
    for c in disk_rel.components() {
        match c {
            std::path::Component::Normal(n) => parts.push(bound_component(n)?),
            _ => continue,
        }
    }
    Some(parts.join("/"))
}

/// Whether every component of a tree-relative name is NFC.
pub(crate) fn is_nfc_rel(rel: &str) -> bool {
    is_nfc(rel)
}

/// Why a bound name resolves to no disk entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NameRefusal {
    /// The tree path is not NFC: `400 malformed_resource`.
    NotNfc,
    /// The disk answers for this name with an entry of another name: `409 conflict`.
    Collision(String),
}

/// The disk-relative path (`/`-joined) a bound tree-relative name resolves to under `fs_root`.
pub(crate) fn disk_rel(
    fs_root: &Path,
    tree_rel: &str,
    disk: &RootDisk,
) -> Result<String, NameRefusal> {
    if !is_nfc_rel(tree_rel) {
        return Err(NameRefusal::NotNfc);
    }
    let parts: Vec<&str> = tree_rel.split('/').filter(|c| !c.is_empty()).collect();
    let trailing = tree_rel.ends_with('/');
    let mut out: Vec<String> = Vec::with_capacity(parts.len());
    for (i, c) in parts.iter().enumerate() {
        if cfg!(windows) && !windows_holds(c) {
            return Err(NameRefusal::Collision(c.to_string()));
        }
        let name = parts[..=i].join("/");
        if let Some(col) = disk.collision(&name) {
            out = col.bound.split('/').map(str::to_string).collect();
            continue;
        }
        let dir = out.iter().fold(fs_root.to_path_buf(), |p, s| p.join(s));
        out.push(component_on_disk(&dir, c)?);
    }
    let mut rel = out.join("/");
    if trailing && !rel.is_empty() {
        rel.push('/');
    }
    Ok(rel)
}

/// ⚠ Whether a Windows disk holds `c` as an entry of that name and only that name. Win32 strips a
/// trailing dot or space (`a.` is `a`), reads `\` as a separator (`a\b` is `a/b`) and `:` as a stream
/// (`a:s` is a stream of `a`), and answers a device for `CON`, `NUL`, `COM1`… whatever follows the
/// first dot: each binds a second name for another entry, or for none. So on Windows a tree name
/// holding one is §8.5a's *cannot hold apart* (`409 conflict`). A character the OS refuses itself
/// (`<>"|?*`, a control) is the OS's refusal (§4.0).
pub(crate) fn windows_holds(c: &str) -> bool {
    if c == "." {
        return true;
    }
    if c.contains(['\\', ':']) || c.ends_with(['.', ' ']) {
        return false;
    }
    let stem = c.split('.').next().unwrap_or(c).trim_end_matches(' ');
    let up = stem.to_ascii_uppercase();
    let device = matches!(
        up.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || ["COM", "LPT"].iter().any(|p| {
        up.strip_prefix(p).is_some_and(|n| {
            let mut ch = n.chars();
            matches!(
                (ch.next(), ch.next()),
                (Some('0'..='9' | '¹' | '²' | '³'), None)
            )
        })
    });
    !device
}

/// One component: the exact bytes where the disk holds them, else the entry whose NFC form is
/// `c`, else `c` (a new entry).
fn component_on_disk(dir: &Path, c: &str) -> Result<String, NameRefusal> {
    match std::fs::symlink_metadata(dir.join(c)) {
        Ok(_) if !folds_names(dir) => Ok(c.to_string()),
        // A disk that folds names answers for an entry whose name differs: the entry is `c`'s
        // only if its name is `c` in some normal form.
        Ok(_) => entry_named(dir, c).ok_or_else(|| NameRefusal::Collision(c.to_string())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Ok(entry_named(dir, c).unwrap_or_else(|| c.to_string()))
        }
        // The operation meets the error itself (§4.0).
        Err(_) => Ok(c.to_string()),
    }
}

/// The entry in `dir` whose NFC form is `c`, preferring `c`'s own bytes.
fn entry_named(dir: &Path, c: &str) -> Option<String> {
    let mut found = None;
    for e in std::fs::read_dir(dir).ok()?.flatten() {
        let n = e.file_name();
        let Some(n) = n.to_str() else { continue };
        if n == c {
            return Some(n.to_string());
        }
        if found.is_none() && n.nfc().eq(c.chars()) {
            found = Some(n.to_string());
        }
    }
    found
}

/// The prefix every fold probe's name starts with; no scan indexes it.
pub(crate) const FOLD_PROBE_PREFIX: &str = ".entity-fold-probe-";

/// Whether the file system holding `dir` answers a lookup for a name under another name's entry
/// (case-insensitive): probed once per device by making a lower-case name and looking it up
/// upper-case. A probe that cannot run answers *yes*, so the caller reads the directory itself.
fn folds_names(dir: &Path) -> bool {
    static SEEN: OnceLock<Mutex<HashMap<u64, bool>>> = OnceLock::new();
    let Some(dev) = device_of(dir) else {
        return true;
    };
    let seen = SEEN.get_or_init(Default::default);
    if let Some(f) = seen.lock().unwrap().get(&dev) {
        return *f;
    }
    let token: u64 = rand::random();
    let lower = dir.join(format!("{FOLD_PROBE_PREFIX}{token:x}-a"));
    let upper = dir.join(format!("{}{token:X}-A", FOLD_PROBE_PREFIX.to_uppercase()));
    let folds = match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&lower)
    {
        Ok(_) => {
            let f = std::fs::symlink_metadata(&upper).is_ok();
            let _ = std::fs::remove_file(&lower);
            f
        }
        Err(_) => return true,
    };
    seen.lock().unwrap().insert(dev, folds);
    folds
}

#[cfg(unix)]
fn device_of(dir: &Path) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(dir).ok().map(|m| m.dev())
}

#[cfg(not(unix))]
fn device_of(_dir: &Path) -> Option<u64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    const NFC_E: &str = "\u{e9}"; // é, one code point
    const NFD_E: &str = "e\u{301}"; // é, e + combining acute

    #[test]
    fn a_disk_name_is_bound_nfc_and_a_name_that_is_not_utf8_is_not_bound() {
        assert_eq!(
            bound_rel(&PathBuf::from(format!("a/{NFD_E}"))).as_deref(),
            Some(format!("a/{NFC_E}").as_str())
        );
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            let bad = OsStr::from_bytes(b"x\xff");
            assert_eq!(bound_rel(Path::new(bad)), None);
        }
    }

    /// ⛔ tree → disk: a name the disk holds in another form resolves to that entry, never to a
    /// new file beside it; a name not on the disk is itself; a path that is not NFC is refused.
    #[test]
    fn a_bound_name_reaches_the_entry_the_disk_holds_in_another_form() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir(d.path().join(NFD_E)).unwrap();
        std::fs::write(d.path().join(NFD_E).join("f"), b"x").unwrap();
        let disk = RootDisk::default();
        assert_eq!(
            disk_rel(d.path(), &format!("{NFC_E}/f"), &disk),
            Ok(format!("{NFD_E}/f"))
        );
        assert_eq!(disk_rel(d.path(), "new/g", &disk), Ok("new/g".into()));
        assert_eq!(
            disk_rel(d.path(), &format!("{NFD_E}/f"), &disk),
            Err(NameRefusal::NotNfc)
        );
    }

    /// ⚠ The Windows rule, read on every host (it is applied only on Windows): each name Win32 maps
    /// to another entry or to a device is refused, and a name it holds as itself is not.
    #[test]
    fn a_name_windows_maps_to_another_entry_or_a_device_is_not_held_there() {
        for refused in [
            "a.",
            "a ",
            "a.txt.",
            "a\\b",
            "a:s",
            "a.txt:x",
            "CON",
            "con",
            "Nul.txt",
            "aux.tar.gz",
            "COM1",
            "lpt9.log",
            "COM\u{b9}",
            "CONIN$",
            "PRN ",
        ] {
            assert!(
                !windows_holds(refused),
                "{refused:?} is not held as itself on Windows"
            );
        }
        for held in [
            ".", "a", "a.txt", ".hidden", "CONSOLE", "COM", "COM10", "LPT", "nul_", "x.CON", "a b",
        ] {
            assert!(windows_holds(held), "{held:?} is held as itself on Windows");
        }
    }
}
