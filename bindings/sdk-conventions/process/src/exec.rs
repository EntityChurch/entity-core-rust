//! Starting a host process and reading what it writes (§4.3, §4.4, §5.2, §5.4). No policy here: the
//! bridge decides what may start, and this starts it exactly as asked.

use std::collections::BTreeMap;
#[cfg(unix)]
use std::os::unix::process::ExitStatusExt;
use std::process::{ExitStatus, Stdio};
use std::sync::Arc;

use tokio::io::AsyncReadExt;
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::{mpsc, oneshot};

use crate::pty::{self, Master};
use crate::records::{Terminal, CHANNEL_TERMINAL};

/// The most one read takes: a segment is never larger, so it is always inline (§5.2).
pub(crate) const READ_BYTES: usize = 16 * 1024;

/// §4.4: what a process is given from the host account besides the variables its request names.
#[cfg(unix)]
const FROM_THE_HOST_ACCOUNT: &[&str] = &["PATH", "HOME", "USER", "LANG"];
/// ⚠ Windows: §4.4's four, and the names the host account has for two of them (`USERPROFILE`,
/// `USERNAME`), and `SYSTEMROOT`, without which a Windows program cannot reach the network or load
/// most system libraries. Names there are case-blind (`Path`). `SPEC-AMBIGUITIES.md`.
#[cfg(not(unix))]
const FROM_THE_HOST_ACCOUNT: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LANG",
    "USERPROFILE",
    "USERNAME",
    "SYSTEMROOT",
];

/// Whether the host account's variable `k` is one §4.4 gives a process.
fn from_the_host_account(k: &std::ffi::OsStr) -> bool {
    FROM_THE_HOST_ACCOUNT.iter().any(|h| {
        if cfg!(unix) {
            k == *h
        } else {
            k.to_str().is_some_and(|k| k.eq_ignore_ascii_case(h))
        }
    })
}

/// What to start, common to `run` and `spawn`.
pub(crate) struct Spec<'a> {
    pub program: &'a str,
    pub args: &'a [String],
    pub cwd: Option<&'a str>,
    pub env: &'a BTreeMap<String, String>,
    pub terminal: Option<&'a Terminal>,
    /// Pipes only: whether standard input is a pipe the caller writes (`spawn`) or closed (`run`).
    pub stdin: bool,
}

/// What a process's reader hands the bridge, in the order it happened (§5.2, Am. 11 22.2).
#[derive(Debug)]
pub(crate) enum Out {
    /// A read, on its channel.
    Bytes(&'static str, Vec<u8>),
    /// A terminal's reader applied a new size: what it reads next was written at it.
    Resized(u16, u16),
}

/// A `resize` for a terminal's reader: the size, and where it answers whether the size changed.
pub(crate) type Resize = (u16, u16, oneshot::Sender<std::io::Result<bool>>);

/// A started process: the child, its group, how input reaches it, and its output as it arrives.
pub(crate) struct Started {
    pub child: Child,
    /// The process group the program leads (§5.4: a timeout, a signal and a hangup reach all of it).
    pub pgid: u32,
    pub stdin: Option<ChildStdin>,
    pub master: Option<Arc<Master>>,
    /// Each read, in the order read, and a terminal's resizes among them; closes when every source has
    /// ended.
    pub output: mpsc::Receiver<Out>,
    /// A terminal's: its reader applies a size, so the `resize` item falls between the reads (22.2).
    pub resize: Option<mpsc::Sender<Resize>>,
    /// A terminal's reader, which holds the master: stopped when the process has ended.
    pub reader: Option<tokio::task::JoinHandle<()>>,
}

/// Start `spec`: `program` executed directly with `args` as its argument vector (§4.3, no shell), a
/// cleared environment holding only §4.4's four, the request's own and `TERM` for a terminal, in `cwd`
/// or the host account's home. With pipes the program leads **its own process group**; with a terminal
/// it leads **its own session**, the terminal its controlling one. Either way its group is everything
/// it starts that stays in it.
pub(crate) fn start(spec: &Spec<'_>) -> std::io::Result<Started> {
    let mut cmd = Command::new(spec.program);
    cmd.args(spec.args)
        .env_clear()
        // The host account's four as a host program should get them: under an AppImage, `PATH`
        // without the bundle's entries (`entity_sdk::host_env`; browser-rust `CR-17b-1`).
        .envs(
            entity_sdk::host_env::host_environment()
                .into_iter()
                .filter(|(k, _)| from_the_host_account(k)),
        )
        .envs(spec.env)
        .current_dir(start_dir(spec.cwd))
        .kill_on_drop(true);
    let master: Option<Arc<Master>> = match spec.terminal {
        None => {
            cmd.stdin(if spec.stdin {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
            lead_a_group(&mut cmd);
            None
        }
        // ⚠ No pseudo-terminal on this host: refused at the start, `403 os_refused` (15.6).
        #[cfg(not(unix))]
        Some(_) => return Err(pty::unsupported()),
        #[cfg(unix)]
        Some(t) => {
            let (master, slave) = pty::open(t.cols, t.rows)?;
            cmd.env("TERM", &t.term)
                .stdin(Stdio::from(slave.try_clone()?))
                .stdout(Stdio::from(slave.try_clone()?))
                .stderr(Stdio::from(slave));
            // SAFETY: the closure makes only async-signal-safe calls (`setsid`, `ioctl`).
            unsafe {
                cmd.pre_exec(|| pty::become_session_leader());
            }
            Some(Arc::new(master))
        }
    };
    let mut child = cmd.spawn()?;
    // The parent's copies of the slave were moved into `cmd`, which drops with it below: the master
    // reads its end when the last process holding the slave closes it.
    drop(cmd);
    let pgid = child.id().unwrap_or(0);
    let (tx, output) = mpsc::channel(64);
    let (mut reader, mut resize) = (None, None);
    if let (Some(m), Some(t)) = (&master, spec.terminal) {
        let (resize_tx, resize_rx) = mpsc::channel(8);
        resize = Some(resize_tx);
        reader = Some(tokio::spawn(read_terminal(
            m.clone(),
            (t.cols, t.rows),
            resize_rx,
            tx,
        )));
    } else {
        if let Some(out) = child.stdout.take() {
            tokio::spawn(read_into(out, "stdout", tx.clone()));
        }
        if let Some(err) = child.stderr.take() {
            tokio::spawn(read_into(err, "stderr", tx));
        }
    }
    let stdin = child.stdin.take();
    Ok(Started {
        child,
        pgid,
        stdin,
        master,
        output,
        resize,
        reader,
    })
}

/// The program leads its own process group (§5.4: a timeout, a signal and a hangup reach all of it).
/// Windows: a new console process group, so a console interrupt aimed at the peer is not its.
fn lead_a_group(cmd: &mut Command) {
    #[cfg(unix)]
    cmd.process_group(0);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NEW_PROCESS_GROUP);
}

#[cfg(windows)]
const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

/// Where a process starts: the request's `cwd`, else the host account's `HOME` (§4.4 gives `HOME`;
/// the peer's own working directory is the peer's, often its state, and §4.4's reason reaches it), else
/// `/`. Never inherited from the peer. Windows: `HOME` is rarely set, so `USERPROFILE` after it.
pub(crate) fn start_dir(cwd: Option<&str>) -> std::path::PathBuf {
    let home = |name: &str| std::env::var_os(name).filter(|h| !h.is_empty());
    match cwd {
        Some(c) => c.into(),
        None => home("HOME")
            .or_else(|| {
                if cfg!(unix) {
                    None
                } else {
                    home("USERPROFILE")
                }
            })
            .map(Into::into)
            .unwrap_or_else(|| "/".into()),
    }
}

/// One pipe, drained as it fills — both pipes **concurrently** (§5.2: a program that fills its error
/// pipe first still completes), each read sent in the order read.
async fn read_into<R: AsyncReadExt + Unpin>(
    mut pipe: R,
    channel: &'static str,
    tx: mpsc::Sender<Out>,
) {
    let mut buf = vec![0u8; READ_BYTES];
    loop {
        match pipe.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                if tx
                    .send(Out::Bytes(channel, buf[..n].to_vec()))
                    .await
                    .is_err()
                {
                    return;
                }
            }
        }
    }
}

/// A terminal's one channel (§5.2), and its size. ⛔ **The reader applies a resize, between two reads**
/// (Am. 11 22.2): a byte read before the size changed precedes the `resize` item and one read after
/// follows it, which no other task can promise — bytes already read wait in the channel. A size equal
/// to the one in effect is applied to nothing and logs nothing.
async fn read_terminal(
    master: Arc<Master>,
    mut size: (u16, u16),
    mut resizes: mpsc::Receiver<Resize>,
    tx: mpsc::Sender<Out>,
) {
    let mut buf = vec![0u8; READ_BYTES];
    loop {
        tokio::select! {
            // A read dropped for a resize took nothing: `Master::read` consumes only on success.
            got = master.read(&mut buf) => match got {
                Ok(0) | Err(_) => return,
                Ok(n) => {
                    if tx.send(Out::Bytes(CHANNEL_TERMINAL, buf[..n].to_vec())).await.is_err() {
                        return;
                    }
                }
            },
            Some((cols, rows, answer)) = resizes.recv() => {
                if (cols, rows) == size {
                    let _ = answer.send(Ok(false));
                    continue;
                }
                match master.resize(cols, rows) {
                    Ok(()) => {
                        size = (cols, rows);
                        let logged = tx.send(Out::Resized(cols, rows)).await.is_ok();
                        let _ = answer.send(Ok(true));
                        if !logged {
                            return;
                        }
                    }
                    Err(e) => {
                        let _ = answer.send(Err(e));
                    }
                }
            }
        }
    }
}

/// Send `signal` to the whole process group `pgid` (the program leads it).
#[cfg(unix)]
pub(crate) fn signal_group(pgid: u32, signal: i32) {
    let Ok(pgid) = i32::try_from(pgid) else {
        return;
    };
    if pgid <= 1 {
        return;
    }
    // SAFETY: `kill(2)` takes plain integers and touches no memory of ours; a negative pid names
    // the process group, and `pgid > 1` keeps it from ever naming "every process" (-1).
    unsafe {
        libc::kill(-pgid, signal);
    }
}

/// ⚠ Windows has no signal to send a group: an ending signal (`terminate`, `hangup`, `kill`) ends the
/// program and every process it started (`taskkill /T /F`), so the grace a `terminate` gives is
/// none. `interrupt` reaches nothing: a console interrupt is the byte a terminal sends, and this host
/// has no terminal.
#[cfg(not(unix))]
pub(crate) fn signal_group(pgid: u32, signal: i32) {
    if pgid == 0 || signal == crate::records::SIGINT {
        return;
    }
    let taskkill = std::env::var_os("SYSTEMROOT")
        .map(|r| {
            std::path::PathBuf::from(r)
                .join("System32")
                .join("taskkill.exe")
        })
        .unwrap_or_else(|| "taskkill.exe".into());
    let ended = std::process::Command::new(taskkill)
        .args(["/T", "/F", "/PID", &pgid.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    if let Err(e) = ended {
        tracing::warn!(pgid, error = %e, "host/process: taskkill did not start");
    }
}

/// What the OS reported (§4.5: the end fields are written from it).
pub(crate) struct Ended {
    pub exit_code: Option<i64>,
    pub signal: Option<String>,
}

pub(crate) fn ended_of(status: ExitStatus) -> Ended {
    Ended {
        exit_code: status.code().map(i64::from),
        #[cfg(unix)]
        signal: status.signal().map(signal_name),
        // Windows reports an exit code, never a signal.
        #[cfg(not(unix))]
        signal: None,
    }
}

/// A signal by meaning where §5.1 names one, else by number.
#[cfg(unix)]
fn signal_name(n: i32) -> String {
    crate::records::SIGNALS
        .iter()
        .find(|(_, s)| *s == n)
        .map(|(name, _)| name.to_string())
        .unwrap_or_else(|| format!("signal-{n}"))
}
