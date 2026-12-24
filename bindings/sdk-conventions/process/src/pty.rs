//! A pseudo-terminal (§1: *"the pseudo-terminal device that makes an interactive program behave as it
//! does at a keyboard"*). The master stays with the bridge, non-blocking, read and written through
//! tokio's `AsyncFd`; the slave becomes the child's standard streams and its controlling terminal, in a
//! session of its own. Opened with `posix_openpt`, so no library beyond libc is linked.

use std::ffi::CStr;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use tokio::io::unix::AsyncFd;

/// The bridge's end of a terminal.
pub(crate) struct Master {
    fd: AsyncFd<OwnedFd>,
    /// One write at a time: a caller's input and the bridge's answer to a question (Am. 11 22.3) are
    /// each written whole, ordered by arrival (15.4), never interleaved part by part.
    writing: tokio::sync::Mutex<()>,
}

/// Open a terminal pair sized `cols` × `rows`. Returns the master and the slave, which the child takes.
pub(crate) fn open(cols: u16, rows: u16) -> io::Result<(Master, OwnedFd)> {
    // SAFETY: plain libc calls on descriptors this function owns; every return is checked, and each
    // descriptor is wrapped in an `OwnedFd` as soon as it exists, so none leaks on an error path.
    unsafe {
        let m = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC);
        if m < 0 {
            return Err(io::Error::last_os_error());
        }
        let master = OwnedFd::from_raw_fd(m);
        if libc::grantpt(m) != 0 || libc::unlockpt(m) != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut name = [0 as libc::c_char; 128];
        if libc::ptsname_r(m, name.as_mut_ptr(), name.len()) != 0 {
            return Err(io::Error::last_os_error());
        }
        let s = libc::open(
            CStr::from_ptr(name.as_ptr()).as_ptr(),
            libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
        );
        if s < 0 {
            return Err(io::Error::last_os_error());
        }
        let slave = OwnedFd::from_raw_fd(s);
        set_size(m, cols, rows)?;
        let flags = libc::fcntl(m, libc::F_GETFL);
        if flags < 0 || libc::fcntl(m, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((
            Master {
                // SAFETY: `master` is an `OwnedFd` moved into the `AsyncFd`, so its descriptor stays
                // open and names the same file description, and `as_raw_fd` returns it, until the
                // `AsyncFd` drops it (`register`'s contract; tokio-rs/tokio#8587).
                fd: AsyncFd::register(master)?,
                writing: tokio::sync::Mutex::new(()),
            },
            slave,
        ))
    }
}

fn set_size(fd: RawFd, cols: u16, rows: u16) -> io::Result<()> {
    let ws = libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: `TIOCSWINSZ` reads one `winsize` from the pointer, which lives for the call.
    if unsafe { libc::ioctl(fd, libc::TIOCSWINSZ, &ws) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// In the child, before `exec`: a session of its own (so its group is the session, and a hangup of
/// the terminal reaches all of it), with the terminal on fd 0 as its controlling terminal.
///
/// # Safety
/// Runs between `fork` and `exec`: only async-signal-safe calls (`setsid`, `ioctl`).
pub(crate) unsafe fn become_session_leader() -> io::Result<()> {
    if libc::setsid() < 0 {
        return Err(io::Error::last_os_error());
    }
    if libc::ioctl(0, libc::TIOCSCTTY as _, 0) != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

impl Master {
    /// §5.1 `resize`: the kernel tells the terminal's foreground job (`SIGWINCH`).
    pub(crate) fn resize(&self, cols: u16, rows: u16) -> io::Result<()> {
        set_size(self.fd.get_ref().as_raw_fd(), cols, rows)
    }

    /// Read what the terminal wrote. `Ok(0)` is the end: every holder of the slave has closed it
    /// (Linux reports that as `EIO`).
    pub(crate) async fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let mut guard = self.fd.readable().await?;
            // SAFETY: `read(2)` into a buffer we own, at most its length.
            match guard.try_io(|fd| {
                let n = unsafe {
                    libc::read(fd.get_ref().as_raw_fd(), buf.as_mut_ptr().cast(), buf.len())
                };
                if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            }) {
                Ok(Err(e)) if e.raw_os_error() == Some(libc::EIO) => return Ok(0),
                Ok(r) => return r,
                Err(_would_block) => continue,
            }
        }
    }

    /// Write all of `bytes` to the terminal, as typed (§5.3: end-of-file at a terminal is a byte).
    pub(crate) async fn write_all(&self, mut bytes: &[u8]) -> io::Result<()> {
        let _one = self.writing.lock().await;
        while !bytes.is_empty() {
            let mut guard = self.fd.writable().await?;
            // SAFETY: `write(2)` from a slice we hold, at most its length.
            match guard.try_io(|fd| {
                let n = unsafe {
                    libc::write(fd.get_ref().as_raw_fd(), bytes.as_ptr().cast(), bytes.len())
                };
                if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            }) {
                Ok(Ok(n)) => bytes = &bytes[n..],
                Ok(Err(e)) => return Err(e),
                Err(_would_block) => continue,
            }
        }
        Ok(())
    }
}
