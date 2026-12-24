//! The file-system calls a bundle and a run's scratch make that differ by host. On unix: modes, a
//! link's target as bytes, a file's identity as device and inode. Windows keeps no mode bit a bundle
//! reads (§3's second row: `probe_modes` answers *not kept*), holds no FIFO or device in a directory,
//! and has no unprivileged link: each answer below is the one that keeps a bundle well-formed there.

use std::fs::{File, FileType, Metadata};
use std::path::{Path, PathBuf};

/// A file's mode bits as the file system holds them. Windows: only "read-only" is held, so a file
/// reads `0o444` or `0o644` and never has an execute bit.
pub(crate) fn mode_of(md: &Metadata) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        md.mode()
    }
    #[cfg(not(unix))]
    {
        if md.permissions().readonly() {
            0o444
        } else {
            0o644
        }
    }
}

/// Set `path`'s mode. Windows: a mode without the owner-write bit is "read-only", any other is not.
pub(crate) fn set_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
    }
    #[cfg(not(unix))]
    {
        let mut p = std::fs::metadata(path)?.permissions();
        p.set_readonly(mode & 0o200 == 0);
        std::fs::set_permissions(path, p)
    }
}

/// [`set_mode`], awaited.
pub(crate) async fn set_mode_async(path: &Path, mode: u32) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).await
    }
    #[cfg(not(unix))]
    {
        let mut p = tokio::fs::metadata(path).await?.permissions();
        p.set_readonly(mode & 0o200 == 0);
        tokio::fs::set_permissions(path, p).await
    }
}

/// [`set_mode`] on an open file.
pub(crate) fn set_file_mode(file: &File, mode: u32) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(mode))
    }
    #[cfg(not(unix))]
    {
        let mut p = file.metadata()?.permissions();
        p.set_readonly(mode & 0o200 == 0);
        file.set_permissions(p)
    }
}

/// Whether `fresh` (the open file's stat) is the file `listed` was taken of. Unix: the same device
/// and inode. ⚠ Windows: std reads no stable file index, so the same size and modification time —
/// a weaker identity, and `File::open` follows a link there, so a swap to a link is not seen.
pub(crate) fn same_file(fresh: &Metadata, listed: &Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        fresh.dev() == listed.dev() && fresh.ino() == listed.ino()
    }
    #[cfg(not(unix))]
    {
        fresh.len() == listed.len() && fresh.modified().ok() == listed.modified().ok()
    }
}

/// A link's target as bytes, as read. Windows: its UTF-8, or refused when it has none.
pub(crate) fn link_target_bytes(target: PathBuf) -> Result<Vec<u8>, String> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        Ok(target.into_os_string().into_vec())
    }
    #[cfg(not(unix))]
    {
        target
            .into_os_string()
            .into_string()
            .map(String::into_bytes)
            .map_err(|t| format!("a link target that is not UTF-8: {t:?}"))
    }
}

/// What a directory entry that is no file, link or directory is, for the report.
pub(crate) fn special_kind(kind: &FileType) -> &'static str {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        if kind.is_fifo() {
            return "a FIFO";
        } else if kind.is_socket() {
            return "a socket";
        } else if kind.is_block_device() {
            return "a block device";
        } else if kind.is_char_device() {
            return "a character device";
        }
    }
    #[cfg(not(unix))]
    let _ = kind;
    "not a file, a link or a directory"
}

/// Make a link at `at` whose target is `bytes`. `Ok(false)` where this host makes none (Windows: a
/// link needs a privilege an ordinary account lacks), so the caller reports it *not presented*.
pub(crate) async fn make_link(bytes: &[u8], at: &Path) -> std::io::Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        tokio::fs::symlink(std::ffi::OsStr::from_bytes(bytes), at)
            .await
            .map(|()| true)
    }
    #[cfg(not(unix))]
    {
        let _ = (bytes, at);
        Ok(false)
    }
}
