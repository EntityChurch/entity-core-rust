//! Starting a host process and reading what it writes (§4.3, §4.4, §5.2, §5.4). No policy here: the
//! bridge decides what may start, and this starts it exactly as asked.

use std::collections::BTreeMap;
use std::os::unix::process::ExitStatusExt;
use std::process::{ExitStatus, Stdio};
use std::sync::Arc;

use tokio::io::AsyncReadExt;
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::mpsc;

use crate::pty::{self, Master};
use crate::records::{Terminal, CHANNEL_TERMINAL};

/// The most one read takes: a segment is never larger, so it is always inline (§5.2).
pub(crate) const READ_BYTES: usize = 16 * 1024;

/// §4.4: what a process is given from the host account besides the variables its request names.
const FROM_THE_HOST_ACCOUNT: [&str; 4] = ["PATH", "HOME", "USER", "LANG"];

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

/// A started process: the child, its group, how input reaches it, and its output as it arrives.
pub(crate) struct Started {
    pub child: Child,
    /// The process group the program leads (§5.4: a timeout, a signal and a hangup reach all of it).
    pub pgid: u32,
    pub stdin: Option<ChildStdin>,
    pub master: Option<Arc<Master>>,
    /// Each read, in the order read; closes when every source has ended.
    pub output: mpsc::Receiver<(&'static str, Vec<u8>)>,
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
                .filter(|(k, _)| FROM_THE_HOST_ACCOUNT.iter().any(|h| k == h)),
        )
        .envs(spec.env)
        .current_dir(start_dir(spec.cwd))
        .kill_on_drop(true);
    let master = match spec.terminal {
        None => {
            cmd.stdin(if spec.stdin {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0);
            None
        }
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
    let mut reader = None;
    if let Some(m) = &master {
        reader = Some(tokio::spawn(read_terminal(m.clone(), tx)));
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
        reader,
    })
}

/// Where a process starts: the request's `cwd`, else the host account's `HOME` (§4.4 gives `HOME`;
/// the peer's own working directory is the peer's, often its state, and §4.4's reason reaches it), else
/// `/`. Never inherited from the peer.
pub(crate) fn start_dir(cwd: Option<&str>) -> std::path::PathBuf {
    match cwd {
        Some(c) => c.into(),
        None => std::env::var_os("HOME")
            .filter(|h| !h.is_empty())
            .map(Into::into)
            .unwrap_or_else(|| "/".into()),
    }
}

/// One pipe, drained as it fills — both pipes **concurrently** (§5.2: a program that fills its error
/// pipe first still completes), each read sent in the order read.
async fn read_into<R: AsyncReadExt + Unpin>(
    mut pipe: R,
    channel: &'static str,
    tx: mpsc::Sender<(&'static str, Vec<u8>)>,
) {
    let mut buf = vec![0u8; READ_BYTES];
    loop {
        match pipe.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                if tx.send((channel, buf[..n].to_vec())).await.is_err() {
                    return;
                }
            }
        }
    }
}

/// A terminal's one channel (§5.2).
async fn read_terminal(master: Arc<Master>, tx: mpsc::Sender<(&'static str, Vec<u8>)>) {
    let mut buf = vec![0u8; READ_BYTES];
    loop {
        match master.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                if tx
                    .send((CHANNEL_TERMINAL, buf[..n].to_vec()))
                    .await
                    .is_err()
                {
                    return;
                }
            }
        }
    }
}

/// Send `signal` to the whole process group `pgid` (the program leads it).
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

/// What the OS reported (§4.5: the end fields are written from it).
pub(crate) struct Ended {
    pub exit_code: Option<i64>,
    pub signal: Option<String>,
}

pub(crate) fn ended_of(status: ExitStatus) -> Ended {
    Ended {
        exit_code: status.code().map(i64::from),
        signal: status.signal().map(signal_name),
    }
}

/// A signal by meaning where §5.1 names one, else by number.
fn signal_name(n: i32) -> String {
    crate::records::SIGNALS
        .iter()
        .find(|(_, s)| *s == n)
        .map(|(name, _)| name.to_string())
        .unwrap_or_else(|| format!("signal-{n}"))
}
