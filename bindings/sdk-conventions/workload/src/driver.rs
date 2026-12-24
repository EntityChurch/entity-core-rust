//! RUNNER §2's interface, as the supervisor's only caller sees it: **describe · admit · run ·
//! cancel**. A driver never leaves the host (WORKLOAD's *Term: driver*) and hands back content,
//! never a name: the host names everything (§2's first MUST) — the supervisor lifts each `out`,
//! names the log and writes every record.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use tokio::sync::Notify;

use crate::records::{Isolation, Resources, RunnerRecord, Stack};

/// What [`Driver::describe`] reports: the runner record (its hash is the identity admission and
/// provenance read, §3.2), the architectures it accepts and the platform a run's `system` names.
#[derive(Debug, Clone)]
pub struct Described {
    pub record: RunnerRecord,
    pub arch: Vec<String>,
    /// `environment.system` (RUNNER §4): the innermost environment's platform.
    pub system: String,
}

/// One admitted run, as the host hands it over.
#[derive(Debug, Clone)]
pub struct RunSpec {
    /// The run's id (≥ 128 random bits, WORKLOAD §3.6); a driver may use it to name what it starts.
    pub run_id: String,
    pub stack: Stack,
    /// Each mount's host side. An `in`: a directory the host has already presented by 12.1's
    /// table (read-only). An `out` directory: an empty directory. An `out` with `is: "file"`: an
    /// existing empty file whose mtime the host set to the Unix epoch, so a run that never
    /// wrote it is told apart (WORKLOAD §3.3: a declared output the run did not produce is absent).
    pub mounts: BTreeMap<String, PathBuf>,
    /// The limit the run runs under (RUNNER 15.1), never above the runner's ceiling.
    pub limit_ms: u64,
    /// What the run is given (15.3).
    pub given: Resources,
    /// Where the driver appends the console and its own output (§3.6's log).
    pub log_path: PathBuf,
    /// The description's `requests.reach` was served (WORKLOAD §3; RUNNER 12.4's prepare step): the
    /// run is given the network. `false`: it reaches nothing (RUNNER 12.3's `network: "none"`).
    pub reach: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EndedBy {
    Payload,
    Timeout,
    Caller,
    Supervisor,
    /// 15.4: a ceiling's name, or `"undeclared"` for a wall the runner did not state.
    Limit(String),
}

impl EndedBy {
    pub fn word(&self) -> &'static str {
        match self {
            EndedBy::Payload => "payload",
            EndedBy::Timeout => "timeout",
            EndedBy::Caller => "caller",
            EndedBy::Supervisor => "supervisor",
            EndedBy::Limit(_) => "limit",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunEnd {
    /// The attempt never started (`state: "failed-to-start"`).
    FailedToStart(String),
    Ended {
        exit_code: Option<i64>,
        ended_by: EndedBy,
        reason: Option<String>,
    },
}

/// Why a cancel was asked, read by [`Driver::run`] once `cancel` fires.
#[derive(Debug, Default)]
pub struct Cancel {
    pub notify: Notify,
    pub by: std::sync::Mutex<Option<EndedBy>>,
}

impl Cancel {
    pub fn fire(&self, by: EndedBy) {
        *self.by.lock().unwrap_or_else(|p| p.into_inner()) = Some(by);
        self.notify.notify_waiters();
        self.notify.notify_one();
    }

    pub fn reason(&self) -> Option<EndedBy> {
        self.by.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }
}

#[async_trait::async_trait]
pub trait Driver: Send + Sync {
    /// The environment kind it runs (`"container"`), the `offered` entry's `kind`.
    fn environment_kind(&self) -> &'static str;

    async fn describe(&self) -> Result<Described, String>;

    /// Accept, or refuse naming what is missing (§2).
    fn admit(&self, stack: &Stack) -> Result<(), String>;

    /// Run to the end. Returns when the payload exited, the limit passed, or `cancel` fired. The
    /// limit is the driver's to enforce (`ended_by: "timeout"`), so a driver that cannot stop
    /// what it started does not exist.
    async fn run(&self, spec: RunSpec, cancel: Arc<Cancel>) -> RunEnd;

    /// RUNNER 12.3 / 14.1: per property, true where this level bounds it for this stack.
    fn isolation(&self, stack: &Stack) -> Isolation;

    /// R-11e-2: the no-op stack a host runs before it offers this runner, and again when what the
    /// runner rests on changes. `None`: this driver has nothing to probe with, and is not offered.
    fn probe_stack(&self) -> Option<Stack>;

    /// ⭐ **The same no-op on `environment`, the image a first apply names**, for a host that names no
    /// probe image of its own: R-11e-2 still holds (nothing is offered before a no-op run passes), and
    /// the image is the one the work chose, never one the host had to be told
    /// ([`crate::Supervisor::probe_on_first_apply`]). `None`: this driver probes only its own stack.
    fn probe_stack_on(&self, _environment: &crate::records::Environment) -> Option<Stack> {
        None
    }
}
