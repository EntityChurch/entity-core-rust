//! Atomic-write SHOULD per DOMAIN-LOCAL-FILES v1.3 §4.3 / §5.3.
//!
//! Pattern: sibling temp file in the same directory → fsync(file) →
//! close → rename → **fsync(parent_dir)** on POSIX. On POSIX `rename(2)`
//! within the same directory is atomic for the namespace mutation, but
//! the directory-entry update lives in the page cache until the parent
//! inode is flushed. Without the parent fsync, a power loss within the
//! kernel writeback window can drop the rename even though the temp
//! file is durable (see v1.3 spec §4.3 + LWN Articles/457667/).
//!
//! ext4 with `data=ordered` makes a partial implicit ordering guarantee
//! for rename-over-existing-file (closes the post-2009 zero-length-file
//! fiasco) — but only for that subcase, and only on ext4. xfs/btrfs/zfs
//! make no such guarantee. The parent fsync is portable.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;

/// Write `data` to `target` via sibling-temp + fsync + rename + parent fsync.
///
/// ⛔ **A replacing write keeps the file's mode** (FILES A14-4 Q2): the temp
/// file takes the mode of the regular file it replaces before the rename, or a
/// mounted device's next fresh stat would clear the executable flag.
pub fn atomic_write(target: &Path, data: &[u8]) -> std::io::Result<()> {
    atomic_write_flagged(target, data, None)
}

/// [`atomic_write`], with the owner-execute bit set or cleared where
/// `executable` says (a reverse write applying an entry's flag), and the
/// replaced file's mode kept where it is `None`.
pub(crate) fn atomic_write_flagged(
    target: &Path,
    data: &[u8],
    executable: Option<bool>,
) -> std::io::Result<()> {
    let dir = target.parent().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "target has no parent")
    })?;
    let basename = target.file_name().and_then(|s| s.to_str()).unwrap_or("tmp");

    // Pick a unique sibling name; uniqueness is best-effort via pid+counter.
    // Collisions retry once.
    let mut tmp_path = dir.join(format!(".{basename}.{}.tmp", random_suffix()));
    let file_result = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path);
    let mut file = match file_result {
        Ok(f) => f,
        Err(_) => {
            tmp_path = dir.join(format!(".{basename}.{}.tmp", random_suffix()));
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)?
        }
    };

    let write_result = (|| -> std::io::Result<()> {
        file.write_all(data)?;
        carry_mode(target, &file, executable)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_result {
        drop(file);
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    drop(file);

    if let Err(e) = std::fs::rename(&tmp_path, target) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }

    // POSIX: fsync the parent directory so the rename's directory-entry
    // update is durable, not merely queued. Windows MoveFileEx provides
    // equivalent semantics without this step — `File::open(dir).sync_all`
    // on Windows is a no-op for directories (handled by the OS), so this
    // is portable to call uniformly. Best-effort: a failure to open the
    // parent is logged-via-error-return but does not invalidate the
    // already-successful rename.
    fsync_parent(dir)?;
    Ok(())
}

#[cfg(unix)]
fn fsync_parent(dir: &Path) -> std::io::Result<()> {
    let f = File::open(dir)?;
    f.sync_all()
}

#[cfg(not(unix))]
fn fsync_parent(_dir: &Path) -> std::io::Result<()> {
    // Windows: MoveFileEx (under std::fs::rename on Windows) handles
    // directory-entry durability without an explicit parent fsync step.
    // Other targets (WASI etc.): conservative no-op.
    Ok(())
}

/// Streaming atomic write — for payloads that don't fit comfortably in
/// memory. `fill` is a closure that writes the content into the temp
/// file (called once). The atomic + fsync + rename + parent-fsync
/// sequence is identical to `atomic_write`; only the body-write phase
/// differs (closure vs &[u8]).
///
/// Used by the L4 streaming reverse-write path and content-mode write
/// for blobs above the 64 MiB threshold.
pub fn atomic_write_stream<F>(target: &Path, fill: F) -> std::io::Result<()>
where
    F: FnOnce(&mut std::fs::File) -> std::io::Result<()>,
{
    let (mut file, tmp_path) = open_stream_tmp(target)?;
    let filled = fill(&mut file);
    finish_stream_tmp(target, file, &tmp_path, filled)
}

/// [`atomic_write_stream`]'s first half, for a caller whose fill awaits (the
/// awaited reassembler): the temp file beside `target`, and its path. Hand
/// both, with the fill's result, to [`finish_stream_tmp`].
pub fn open_stream_tmp(target: &Path) -> std::io::Result<(std::fs::File, std::path::PathBuf)> {
    let dir = target.parent().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "target has no parent")
    })?;
    let basename = target.file_name().and_then(|s| s.to_str()).unwrap_or("tmp");

    let mut tmp_path = dir.join(format!(".{basename}.{}.tmp", random_suffix()));
    let file_result = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path);
    let file = match file_result {
        Ok(f) => f,
        Err(_) => {
            tmp_path = dir.join(format!(".{basename}.{}.tmp", random_suffix()));
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)?
        }
    };
    Ok((file, tmp_path))
}

/// [`atomic_write_stream`]'s second half: on a fill that failed, the temp file
/// is removed and `target` is untouched; otherwise fsync, rename, parent fsync.
pub fn finish_stream_tmp(
    target: &Path,
    file: std::fs::File,
    tmp_path: &Path,
    filled: std::io::Result<()>,
) -> std::io::Result<()> {
    finish_stream_tmp_flagged(target, file, tmp_path, filled, None)
}

/// [`finish_stream_tmp`] with [`atomic_write_flagged`]'s `executable`.
pub(crate) fn finish_stream_tmp_flagged(
    target: &Path,
    file: std::fs::File,
    tmp_path: &Path,
    filled: std::io::Result<()>,
    executable: Option<bool>,
) -> std::io::Result<()> {
    let write_result = filled
        .and_then(|()| carry_mode(target, &file, executable))
        .and_then(|()| file.sync_all());
    if let Err(e) = write_result {
        drop(file);
        let _ = std::fs::remove_file(tmp_path);
        return Err(e);
    }
    drop(file);

    if let Err(e) = std::fs::rename(tmp_path, target) {
        let _ = std::fs::remove_file(tmp_path);
        return Err(e);
    }
    let dir = target.parent().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "target has no parent")
    })?;
    fsync_parent(dir)?;
    Ok(())
}

/// Make `target` a link to exactly `link_target`'s bytes (FILES A14-1), by a
/// sibling link renamed over whatever file or link is there, then a parent
/// fsync. The target is never resolved: a dangling link, one outside the root
/// and one to a directory are each written as given.
#[cfg(unix)]
pub(crate) fn replace_with_link(target: &Path, link_target: &[u8]) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let dir = target.parent().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "target has no parent")
    })?;
    let basename = target.file_name().and_then(|s| s.to_str()).unwrap_or("tmp");
    let tmp_path = dir.join(format!(".{basename}.{}.tmp", random_suffix()));
    std::os::unix::fs::symlink(std::ffi::OsStr::from_bytes(link_target), &tmp_path)?;
    if let Err(e) = std::fs::rename(&tmp_path, target) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    fsync_parent(dir)
}

#[cfg(not(unix))]
pub(crate) fn replace_with_link(_target: &Path, _link_target: &[u8]) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "a link cannot be written as bytes on this host",
    ))
}

/// Give the temp file `tmp` the mode it must have once renamed over `target`:
/// the replaced regular file's (a link or nothing there: the temp's own), with
/// the owner-execute bit applied where `executable` names it. Set on the open
/// handle (`fchmod`), so nothing is followed. §3.1: the flag is the owner bit;
/// setting it adds execute wherever read is granted, as `chmod +x` under a
/// umask does, and clearing it clears every execute bit.
#[cfg(unix)]
fn carry_mode(target: &Path, tmp: &File, executable: Option<bool>) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let base = match std::fs::symlink_metadata(target) {
        Ok(m) if m.is_file() => m.permissions().mode(),
        _ => tmp.metadata()?.permissions().mode(),
    } & 0o7777;
    let mode = match executable {
        Some(true) => base | 0o100 | ((base & 0o044) >> 2),
        Some(false) => base & !0o111,
        None => base,
    };
    tmp.set_permissions(std::fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
fn carry_mode(_target: &Path, _tmp: &File, _executable: Option<bool>) -> std::io::Result<()> {
    Ok(())
}

fn random_suffix() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    // Mix in pid to reduce collision risk across processes.
    nanos ^ (std::process::id() as u64)
}
