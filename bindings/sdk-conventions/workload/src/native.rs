//! ⭐ **RUNNER §3's native runner: a stack the host runs as itself** (`native-stack`), the environment
//! `{ native: "<platform>" }`. A build's image step runs here: **the image is built by the container
//! engine the host already runs builds on** (BUILD-FILE D3e, *a `native` environment may run it*), so
//! no builder image is pulled and nobody's builder is rebuilt.
//!
//! **What it runs.** `command[0]` the program, the rest its arguments, never through a shell it does
//! not name, in a fresh working directory under the run's scratch. Each mount is that directory's
//! `at` (relative, RUNNER §3), linked to the host side the supervisor laid out: an `in` read-only as
//! presented, an `out` the empty directory or file the supervisor lifts after. The environment is the
//! host's own ([`entity_sdk::host_env::host_environment`]: an AppImage's `LD_LIBRARY_PATH` removed)
//! with the stack's `env` over it, so the engine finds its socket and storage as it does for the host.
//!
//! **What it claims, and does not.** ⛔ **Nothing is isolated**: the command acts as the host account,
//! reaches the network whether or not the description asked, and may read any path the account can.
//! Every run records `sandbox: false`, `hermetic: false` and an isolation of three `false`s (RUNNER
//! §3's *RN-6*). Who may run one is the grant's to say (`allowances.payload_kinds` naming
//! `native-stack`, WL-1); a host that does not want it installs no native driver.
//!
//! **The limit and a cancel** end the whole process group, so an engine the command started ends with
//! it. Unix only: on another platform [`NativeDriver::describe`] refuses, and nothing is offered.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use crate::driver::{Cancel, Described, Driver, EndedBy, RunEnd, RunSpec};
use crate::records::{
    host_target, Environment, Isolation, Mount, MountDir, RunnerRecord, Stack, ENV_NATIVE,
};

/// The probe's one `out` mount, and where it appears in the run's directory.
const PROBE_MOUNT: &str = "out";

/// ⭐ **The host as a runner** (the module doc).
#[derive(Debug, Clone)]
pub struct NativeDriver {
    /// What a stack's `native` must name: this host's platform ([`host_target`]).
    platform: String,
}

impl Default for NativeDriver {
    fn default() -> Self {
        Self::new()
    }
}

impl NativeDriver {
    pub fn new() -> Self {
        Self {
            platform: host_target(),
        }
    }
}

/// Every `at` a path inside the run's directory, and none inside another (two mounts in one place
/// would present one over the other by an order nobody wrote).
fn admit_stack(platform: &str, stack: &Stack) -> Result<(), String> {
    match &stack.environment {
        Environment::Native(p) if p == platform => {}
        Environment::Native(p) => {
            return Err(format!(
                "the stack runs on `{p}`, and this host is `{platform}` (RUNNER §3)"
            ))
        }
        other => {
            return Err(format!(
                "this runner runs a `{ENV_NATIVE}` environment; the stack's is `{}`",
                other.kind()
            ))
        }
    }
    let ats: Vec<&str> = stack.mounts.values().map(|m| m.at.as_str()).collect();
    for (i, a) in ats.iter().enumerate() {
        for b in &ats[i + 1..] {
            if a == b || crate::manifest::covers(a, b) || crate::manifest::covers(b, a) {
                return Err(format!(
                    "mounts at `{a}` and `{b}`: a native mount is a place of its own"
                ));
            }
        }
    }
    if let Some(w) = &stack.workdir {
        if !w.split('/').all(entity_entity::is_safe_path_segment) {
            return Err(format!(
                "`workdir` `{w}` is not a path inside the run's directory"
            ));
        }
    }
    Ok(())
}

fn open_log(path: &Path) -> Result<File, String> {
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("the run's log `{}` cannot be opened: {e}", path.display()))
}

/// The driver's own line in the run's log.
fn note(log: &mut File, line: &str) {
    let _ = writeln!(log, "[native driver] {line}");
}

/// Lay the mounts out as the run's directory: each `at` a link to the host side.
fn lay_out(work: &Path, stack: &Stack, mounts: &BTreeMap<String, PathBuf>) -> Result<(), String> {
    std::fs::create_dir_all(work).map_err(|e| format!("{}: {e}", work.display()))?;
    for (name, host) in mounts {
        let Some(m) = stack.mounts.get(name) else {
            return Err(format!("mount `{name}` is not the stack's"));
        };
        let link = work.join(&m.at);
        if let Some(parent) = link.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
        symlink(host, &link).map_err(|e| format!("mount `{name}` at `{}`: {e}", m.at))?;
    }
    Ok(())
}

#[cfg(unix)]
fn symlink(target: &Path, link: &Path) -> std::io::Result<()> {
    std::os::unix::fs::symlink(target, link)
}

#[cfg(not(unix))]
fn symlink(_target: &Path, _link: &Path) -> std::io::Result<()> {
    Err(std::io::Error::other("the native runner is Unix only"))
}

/// End the run's whole process group: the command and everything it started.
#[cfg(unix)]
async fn end_group(child: &mut tokio::process::Child) {
    if let Some(pid) = child.id() {
        let _ = tokio::process::Command::new("kill")
            .env_clear()
            .envs(entity_sdk::host_env::host_environment())
            .args(["-KILL", "--", &format!("-{pid}")])
            .status()
            .await;
    }
    let _ = child.kill().await;
}

#[cfg(not(unix))]
async fn end_group(child: &mut tokio::process::Child) {
    let _ = child.kill().await;
}

#[async_trait::async_trait]
impl Driver for NativeDriver {
    fn environment_kind(&self) -> &'static str {
        ENV_NATIVE
    }

    /// The runner record names the host (`host`, this crate's version, the platform). Refused off Unix.
    async fn describe(&self) -> Result<Described, String> {
        if !cfg!(unix) {
            return Err(format!(
                "the native runner is Unix only; this host is `{}`",
                self.platform
            ));
        }
        Ok(Described {
            record: RunnerRecord {
                name: "host".into(),
                version: env!("CARGO_PKG_VERSION").into(),
                host_platform: self.platform.clone(),
            },
            arch: vec![std::env::consts::ARCH.to_string()],
            system: self.platform.clone(),
        })
    }

    fn admit(&self, stack: &Stack) -> Result<(), String> {
        admit_stack(&self.platform, stack)
    }

    async fn run(&self, spec: RunSpec, cancel: Arc<Cancel>) -> RunEnd {
        let mut log = match open_log(&spec.log_path) {
            Ok(f) => f,
            Err(e) => return RunEnd::FailedToStart(e),
        };
        let stack = &spec.stack;
        let base = spec
            .log_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_default();
        let work = base.join(format!("native-{}", spec.run_id));
        if let Err(e) = lay_out(&work, stack, &spec.mounts) {
            note(&mut log, &format!("failed to start: {e}"));
            return RunEnd::FailedToStart(e);
        }
        let cwd = match &stack.workdir {
            Some(w) => work.join(w),
            None => work.clone(),
        };
        // A program named by a relative path with a `/` is the run directory's, never this process's.
        let program = &stack.command[0];
        let program = if program.contains('/') && !program.starts_with('/') {
            cwd.join(program).into_os_string()
        } else {
            program.into()
        };
        let (out, err) = match (log.try_clone(), log.try_clone()) {
            (Ok(o), Ok(e)) => (o, e),
            _ => return RunEnd::FailedToStart("the run's log cannot be shared".into()),
        };
        note(
            &mut log,
            &format!(
                "running {:?} in {} as the host (no sandbox, never hermetic)",
                stack.command,
                cwd.display()
            ),
        );
        let mut cmd = tokio::process::Command::new(&program);
        cmd.args(&stack.command[1..])
            .env_clear()
            .envs(entity_sdk::host_env::host_environment())
            .envs(&stack.env)
            .current_dir(&cwd)
            .stdin(Stdio::null())
            .stdout(Stdio::from(out))
            .stderr(Stdio::from(err))
            .kill_on_drop(true);
        #[cfg(unix)]
        cmd.process_group(0);
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                let why = format!("`{}` did not start: {e}", stack.command[0]);
                note(&mut log, &why);
                return RunEnd::FailedToStart(why);
            }
        };
        let limit = tokio::time::sleep(Duration::from_millis(spec.limit_ms));
        tokio::pin!(limit);
        let end = tokio::select! {
            status = child.wait() => match status {
                Ok(s) => RunEnd::Ended {
                    exit_code: s.code().map(i64::from),
                    ended_by: EndedBy::Payload,
                    reason: s.code().is_none().then(|| format!("ended by a signal: {s}")),
                },
                Err(e) => RunEnd::Ended {
                    exit_code: None,
                    ended_by: EndedBy::Supervisor,
                    reason: Some(format!("the command could not be waited on: {e}")),
                },
            },
            _ = &mut limit => {
                end_group(&mut child).await;
                RunEnd::Ended {
                    exit_code: None,
                    ended_by: EndedBy::Timeout,
                    reason: Some(format!("the limit of {} ms passed", spec.limit_ms)),
                }
            }
            _ = cancel.notify.notified() => {
                end_group(&mut child).await;
                RunEnd::Ended {
                    exit_code: None,
                    ended_by: cancel.reason().unwrap_or(EndedBy::Caller),
                    reason: None,
                }
            }
        };
        note(&mut log, &format!("ended: {end:?}"));
        end
    }

    /// RUNNER §3: the host bounds nothing for a command it runs as itself.
    fn isolation(&self, _stack: &Stack) -> Isolation {
        Isolation {
            network: false,
            files: false,
            privilege: false,
        }
    }

    /// `sh -c 'echo ok > out/probe'`, one directory `out` mount.
    fn probe_stack(&self) -> Option<Stack> {
        let mut mounts = BTreeMap::new();
        mounts.insert(
            PROBE_MOUNT.to_string(),
            Mount {
                dir: MountDir::Out,
                at: PROBE_MOUNT.to_string(),
                is_file: false,
            },
        );
        Some(Stack {
            environment: Environment::Native(self.platform.clone()),
            command: vec!["sh".into(), "-c".into(), "echo ok > out/probe".into()],
            env: Default::default(),
            workdir: None,
            mounts,
        })
    }
}
