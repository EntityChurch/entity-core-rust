//! Whether a file system keeps modes (`APP-CONVENTION-FILE-BUNDLE` §3's first
//! row, FILES A14-4 Q2, A14-7).
//!
//! ⛔ **`executable` is read from a fresh stat only on a file system this
//! bridge has probed and found to keep modes** — git's `core.fileMode` probe:
//! set the owner-execute bit on a file of our own, read it back, clear it, read
//! it back. A file system that does not (FAT, many network and sync mounts) is a
//! source that keeps no mode, and the flag comes from the bound entry. **A mount
//! the probe cannot write — a read-only one — keeps no modes** (A14-7).
//!
//! The unit is the file system (`st_dev`), probed once in the first directory
//! asked about on it, and remembered for the handler's life. ⚠ The probe file is
//! created in that directory, so a watcher on it sees it come and go; every
//! scan skips [`is_probe_name`].

use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;

/// The name every probe file starts with.
const PROBE_PREFIX: &str = ".entity-mode-probe-";

/// Whether `name` is a probe file's, which no scan indexes.
pub(crate) fn is_probe_name(name: &str) -> bool {
    name.starts_with(PROBE_PREFIX) || name.starts_with(crate::names::FOLD_PROBE_PREFIX)
}

/// Which file systems keep modes, as this bridge found them.
#[derive(Debug, Default)]
pub struct ModeProbe {
    /// Set by [`ModeProbe::fixed`]: every file system answers this.
    fixed: Option<bool>,
    seen: Mutex<HashMap<u64, bool>>,
}

impl ModeProbe {
    /// Probe each file system the first time a directory on it is asked about.
    pub fn new() -> Self {
        Self::default()
    }

    /// Every file system answers `keeps_modes`, unprobed: for a deployment that
    /// knows its mounts, and a host with no modes to read.
    pub fn fixed(keeps_modes: bool) -> Self {
        ModeProbe {
            fixed: Some(keeps_modes),
            seen: Mutex::new(HashMap::new()),
        }
    }

    /// Whether the file system holding the directory `dir` keeps modes.
    /// Anything that stops the probe answers *no*: a flag is then taken from
    /// the bound entry, never cleared by a bit nobody could read.
    pub fn keeps_modes(&self, dir: &Path) -> bool {
        if let Some(fixed) = self.fixed {
            return fixed;
        }
        probe_cached(&self.seen, dir)
    }
}

#[cfg(unix)]
fn probe_cached(seen: &Mutex<HashMap<u64, bool>>, dir: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(md) = std::fs::metadata(dir) else {
        return false;
    };
    if let Some(known) = seen.lock().unwrap().get(&md.dev()) {
        return *known;
    }
    let keeps = probe(dir);
    seen.lock().unwrap().insert(md.dev(), keeps);
    keeps
}

#[cfg(not(unix))]
fn probe_cached(_seen: &Mutex<HashMap<u64, bool>>, _dir: &Path) -> bool {
    false
}

/// Set the owner-execute bit on a file of our own and read it back, then clear
/// it and read it back (git's `core.fileMode` probe). Only both answers is
/// *keeps modes*.
#[cfg(unix)]
fn probe(dir: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let path = dir.join(format!("{PROBE_PREFIX}{}-{nanos}", std::process::id()));
    if std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .is_err()
    {
        return false;
    }
    let reads_back = |mode: u32| {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).is_ok()
            && std::fs::symlink_metadata(&path)
                .is_ok_and(|m| m.permissions().mode() & 0o100 == mode & 0o100)
    };
    let keeps = reads_back(0o744) && reads_back(0o644);
    let _ = std::fs::remove_file(&path);
    keeps
}
