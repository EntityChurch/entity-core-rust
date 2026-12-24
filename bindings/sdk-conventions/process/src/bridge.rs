//! The bridge: admits a `run` or a `spawn`, records it before it starts, supervises it, writes its output
//! log and ends its record from what the OS reports (§4.5, §5.2, §5.4, 13.1); applies `input` in each
//! caller's order (§5.3), `resize` and `signal`; marks what a restart cannot account for `lost`; and ends
//! what it holds when the peer stops.
//!
//! **A process is named by its place under `host/process/`, `{prefix}{id}`** (Am. 7 18.2), called
//! `rel` below: the record is at `host/process/{rel}` and its output at
//! `host/process-output/{rel}/output` (Am. 8 19.1), a terminal's screen beside it at
//! `host/process-output/{rel}/screen` (Am. 11 22.4). The record's `id` is the last segment alone (Am. 9).
//!
//! **A terminal has one screen, and the bridge keeps it** (Am. 11): its reader logs a `resize` where
//! the size changed (22.2); an emulator ([`crate::emulator`]) is fed each page as it is bound, answers
//! the program's questions (22.3), and is bound as the screen before `oldest` passes it and at the end
//! (22.4).

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex as StdMutex, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ciborium::Value;
use entity_entity::Entity;
use entity_sdk::PeerContext;
use entity_sdk_append_log::{self as append_log, Cut, Flush, Log, Overflow, Retain, Tags};
use tokio::io::AsyncWriteExt;
use tokio::process::ChildStdin;
use tokio::sync::{watch, Mutex, Notify};
use tokio::time::{sleep_until, Instant};

use crate::authority::{Authority, CODE_CAPABILITY_DENIED};
use crate::emulator::Emulator;
use crate::exec::{self, Out, Spec};
use crate::pty::Master;
use crate::records::{decode_item, Item, Screen};
use crate::records::{
    output_item, resize_item, InputRequest, ProcessRecord, RunRequest, SpawnRequest,
    ENDED_BY_BRIDGE, ENDED_BY_CALLER, ENDED_BY_HANGUP, ENDED_BY_PROCESS, ENDED_BY_TIMEOUT,
    OVERFLOW_DROP_OLDEST, OVERFLOW_PAUSE, STATE_EXITED, STATE_LOST, STATE_RUNNING, STATE_SIGNALLED,
    STATE_STARTING, TYPE_OUTPUT_HEAD, TYPE_OUTPUT_PAGE, TYPE_RECORD,
};

// Every code this bridge emits, each defined in a specification (§3.3's force).
pub(crate) const CODE_INVALID_PARAMS: &str = "invalid_params";
pub(crate) const CODE_INVALID_REQUEST: &str = "invalid_request";
pub(crate) const CODE_STORAGE_ERROR: &str = "storage_error";
pub(crate) const CODE_SERVICE_UNAVAILABLE: &str = "service_unavailable";
pub(crate) const CODE_NOT_FOUND: &str = "not_found";
pub(crate) const CODE_INTERNAL_ERROR: &str = "internal_error";
/// §4.2: an OS refusal is the bridge's own domain error, carrying the OS's reason, never a
/// capability denial (`PROC-6`).
pub(crate) const CODE_OS_REFUSED: &str = "os_refused";
/// §5.3: an `input` ahead of the next expected `seq`, held for a bounded time, then refused.
pub(crate) const CODE_INPUT_GAP: &str = "input_gap";

/// A refusal: the `status`/`code` pair and what is missing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub status: u32,
    pub code: &'static str,
    pub message: String,
}

/// The refusal carrier `status_code_vocabulary.rs` reads (`refused(` + three digits + the code).
pub(crate) fn refused(status: u32, code: &'static str, message: impl Into<String>) -> Refusal {
    Refusal {
        status,
        code,
        message: message.into(),
    }
}

/// The bounds this peer allows (§7's configuration) and the cuts its output logs declare.
#[derive(Debug, Clone)]
pub struct BridgeConfig {
    /// The largest `timeout_ms` a caller may ask for.
    pub max_timeout_ms: u64,
    /// `max_output_bytes` when the request names none, and the largest a `run` may ask for: inline
    /// output is held in memory until the process ends and answered in one frame.
    pub default_max_output_bytes: u64,
    pub max_output_bytes: u64,
    /// The output log's cut for a `run` (§5.2: a build log can take seconds).
    pub run_cut: Cut,
    /// A `run`'s log keeps this many bytes, dropping the oldest page past it (§15.5): a `run` declares
    /// no `retain`, and without one a chatty program writes into the tree until its timeout.
    pub run_retain_bytes: u64,
    /// After a `terminate` the bridge sends to end a process (a timeout, a hangup, its own stop), how
    /// long before what remains of the group is killed (§5.4).
    pub grace_ms: u64,
    /// After the process ends, how long its output may stay open (a child it left behind holding it)
    /// before the output is ended without it: a wait on a shared point is bounded.
    pub drain_ms: u64,
    /// A `spawn`'s cut when it names none: a terminal's (§5.2: *"tens of milliseconds"*) …
    pub terminal_cut: Cut,
    /// … and one with pipes.
    pub pipes_cut: Cut,
    /// ⭐ A terminal's page closes once its output has been quiet this long, before `cut.max_ms` (append
    /// log Am. 2 §10.1: the cut's limits are upper bounds). What a person waits for on each keystroke is
    /// the shell's echo, which is one burst: closing when the burst ends, not at the time cut, is the
    /// latency back. `None`: pages close only at the cut.
    pub terminal_quiet_ms: Option<u64>,
    /// The smallest `cut.max_ms` and the largest `cut.max_bytes` a `spawn` may declare (§7).
    pub min_cut_ms: u64,
    pub max_cut_bytes: u64,
    /// A `spawn`'s `retain.max_bytes` when it names none, and the largest it may declare (§7).
    pub default_retain_bytes: u64,
    pub max_retain_bytes: u64,
    /// Whether a `spawn` may set no `idle_hangup_ms` and run detached (§5.4, §7), and the largest one.
    pub allow_detached: bool,
    pub max_idle_hangup_ms: u64,
    /// How long an `input` ahead of its caller's next `seq` is held before `input_gap` (§5.3).
    pub input_hold_ms: u64,
    /// The most bytes one `input` may carry.
    pub max_input_bytes: u64,
    /// How many lines above a terminal's screen its emulator keeps and its screen carries (Am. 11
    /// 22.5: the bridge's configuration).
    pub screen_scrollback_lines: usize,
}

impl Default for BridgeConfig {
    fn default() -> Self {
        BridgeConfig {
            max_timeout_ms: 10 * 60 * 1000,
            default_max_output_bytes: 64 * 1024,
            max_output_bytes: 1024 * 1024,
            run_cut: Cut {
                max_bytes: 64 * 1024,
                max_ms: 1_000,
            },
            run_retain_bytes: 64 * 1024 * 1024,
            grace_ms: 2_000,
            drain_ms: 1_000,
            terminal_cut: Cut {
                max_bytes: 16 * 1024,
                max_ms: 30,
            },
            pipes_cut: Cut {
                max_bytes: 64 * 1024,
                max_ms: 1_000,
            },
            terminal_quiet_ms: Some(2),
            min_cut_ms: 10,
            max_cut_bytes: 64 * 1024,
            default_retain_bytes: 4 * 1024 * 1024,
            max_retain_bytes: 64 * 1024 * 1024,
            allow_detached: false,
            max_idle_hangup_ms: 24 * 3600 * 1000,
            input_hold_ms: 2_000,
            max_input_bytes: 64 * 1024,
            screen_scrollback_lines: 1_000,
        }
    }
}

/// What a `run` or a `spawn` answers.
#[derive(Debug, Clone)]
pub struct Ran {
    pub record: ProcessRecord,
    /// The output log's prefix.
    pub log: String,
    /// `run` only: the output, inline, when it was within `max_output_bytes` (never on a repeat).
    pub output: Option<Vec<Value>>,
    /// A repeated key: nothing was started.
    pub repeated: bool,
}

/// What `input` answers (§5.1): accepted or not, the caller's next expected `seq`, and an ended
/// process's state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputAnswer {
    pub accepted: bool,
    pub next_seq: u64,
    pub state: Option<String>,
}

/// One caller's input sequence on one process (§5.3, R-13i-1: per caller, not per process).
#[derive(Default)]
struct Seq {
    next: u64,
    held: BTreeMap<u64, InputRequest>,
}

/// A process this bridge holds.
struct Live {
    record: StdMutex<ProcessRecord>,
    pgid: u32,
    stdin: Mutex<Option<ChildStdin>>,
    master: Option<Arc<Master>>,
    /// A terminal's reader, which applies a size between two reads (22.2).
    resize: Option<tokio::sync::mpsc::Sender<exec::Resize>>,
    /// Per author (the record's `author` form): each caller numbers its own input from 0.
    input: Mutex<HashMap<String, Seq>>,
    applied: Notify,
    last_input: StdMutex<Instant>,
    /// Who ended it, when the bridge sent the signal that did (§5.1 `ended_by`).
    cause: StdMutex<Option<&'static str>>,
    ended: watch::Sender<bool>,
}

impl Live {
    fn record(&self) -> ProcessRecord {
        self.record.lock().expect("record").clone()
    }

    fn end_by(&self, cause: &'static str, signal: i32) {
        self.cause.lock().expect("cause").get_or_insert(cause);
        exec::signal_group(self.pgid, signal);
    }
}

/// How one process is supervised: `run`'s timeout and inline output, or `spawn`'s retention and
/// idle hangup.
struct Policy {
    cut: Cut,
    /// Close a page once the output has been quiet this long (a terminal's, [`BridgeConfig::terminal_quiet_ms`]).
    quiet_ms: Option<u64>,
    retain: Option<Retain>,
    timeout_ms: Option<u64>,
    max_inline: Option<u64>,
    idle_hangup_ms: Option<u64>,
    /// A terminal's starting size: it has an emulator and a screen (22.3, 22.4).
    terminal: Option<(u16, u16)>,
    live: Option<Arc<Live>>,
}

/// How many ids a start may mint before it gives up: each is 128 random bits, so a second is already
/// a collision with a prefix or a record nobody should meet (19.2).
const MINT_ATTEMPTS: usize = 8;

pub struct Bridge {
    peer: Weak<PeerContext>,
    peer_id: String,
    config: BridgeConfig,
    /// One admission at a time, so two requests under one key start one process (13.1), and an id is
    /// judged free and taken in one step (19.2).
    admit: Mutex<()>,
    /// The processes held, by `rel`.
    live: StdMutex<HashMap<String, Arc<Live>>>,
    /// Per ended process (by `rel`), each caller's next `seq` (15.4: an ended process's `input`
    /// answers the caller's own `next_seq`). One small map per process this bridge ran; a restart
    /// forgets it.
    ended_seqs: StdMutex<HashMap<String, HashMap<String, u64>>>,
    mint: Box<dyn Fn() -> String + Send + Sync>,
}

impl Bridge {
    pub fn new(peer: &Arc<PeerContext>, config: BridgeConfig) -> Self {
        Bridge {
            peer: Arc::downgrade(peer),
            peer_id: peer.peer_id().to_string(),
            config,
            admit: Mutex::new(()),
            live: StdMutex::new(HashMap::new()),
            ended_seqs: StdMutex::new(HashMap::new()),
            mint: Box::new(Self::mint_id),
        }
    }

    /// Mint ids with `mint` instead of [`Self::mint_id`]: for a row that needs the bridge to meet an id
    /// it chose (19.2's bridge side, which nothing outside can drive). Never in production.
    #[doc(hidden)]
    pub fn with_minter(mut self, mint: impl Fn() -> String + Send + Sync + 'static) -> Self {
        self.mint = Box::new(mint);
        self
    }

    pub fn peer_id(&self) -> &str {
        &self.peer_id
    }

    /// The record of the process at `rel` (`{prefix}{id}`): `/{peer}/host/process/{rel}`.
    pub fn record_path(&self, rel: &str) -> String {
        format!("/{}/{}/{rel}", self.peer_id, crate::PATTERN)
    }

    /// Its output log's head (Am. 8 19.1): `/{peer}/host/process-output/{rel}/output`, a subtree of its
    /// own, so a grant over the records reads none of it.
    pub fn output_path(&self, rel: &str) -> String {
        format!("/{}/{}/{rel}/output", self.peer_id, crate::OUTPUT_PATTERN)
    }

    /// A terminal's screen (Am. 11 22.4): `/{peer}/host/process-output/{rel}/screen`, beside its log, so
    /// a grant that reads the output reads it and no other grant does (22.7).
    pub fn screen_path(&self, rel: &str) -> String {
        format!("/{}/{}/{rel}/screen", self.peer_id, crate::OUTPUT_PATTERN)
    }

    /// A fresh process id: 128 random bits, never the host's process id (§6 question 6).
    pub fn mint_id() -> String {
        entity_crypto::random_bytes::<16>()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// An entity by its hash from this peer's content store (an identity the envelope did not carry).
    pub(crate) fn lookup(&self, hash: &entity_hash::Hash) -> Option<Entity> {
        self.peer.upgrade()?.store().get_by_hash(hash)
    }

    fn peer(&self) -> Result<Arc<PeerContext>, Refusal> {
        self.peer.upgrade().ok_or_else(|| {
            refused(
                503,
                CODE_SERVICE_UNAVAILABLE,
                "host/process: the peer is gone",
            )
        })
    }

    fn held(&self, rel: &str) -> Option<Arc<Live>> {
        self.live.lock().expect("live").get(rel).cloned()
    }

    /// The processes this bridge holds right now, each by `rel`.
    pub fn running(&self) -> Vec<String> {
        self.live.lock().expect("live").keys().cloned().collect()
    }

    /// `run` (§5.1): admit, record, start, wait, end, under `prefix` (Am. 7 18.2: `""` or `a/`, `a/b/`, …
    /// beneath `host/process/`, which the handler read from the resource dispatch judged).
    pub async fn run(
        &self,
        prefix: String,
        req: RunRequest,
        authority: Authority,
    ) -> Result<Ran, Refusal> {
        let peer = self.peer()?;
        if req.timeout_ms == 0 || req.timeout_ms > self.config.max_timeout_ms {
            return Err(bad(format!(
                "`timeout_ms` {} is outside this peer's bound 1..={}",
                req.timeout_ms, self.config.max_timeout_ms
            )));
        }
        let max_inline = req
            .max_output_bytes
            .unwrap_or(self.config.default_max_output_bytes);
        if max_inline > self.config.max_output_bytes {
            return Err(bad(format!(
                "`max_output_bytes` {max_inline} is outside this peer's bound 0..={}",
                self.config.max_output_bytes
            )));
        }
        admit_program(&authority, &req.program, false)?;
        let (rel, record) = match self
            .admit_record(
                &peer,
                &prefix,
                &authority,
                &req.idempotency_key,
                |r| req.matches(r),
                |id, author| ProcessRecord {
                    id,
                    author,
                    capability: authority.capability,
                    idempotency_key: req.idempotency_key.clone(),
                    program: req.program.clone(),
                    args: req.args.clone(),
                    cwd: req.cwd.clone(),
                    env_names: req.env.keys().cloned().collect(),
                    terminal: None,
                    started_at: now_ms(),
                    state: STATE_STARTING.into(),
                    ended_at: None,
                    exit_code: None,
                    signal: None,
                    ended_by: None,
                },
            )
            .await?
        {
            Admitted::Repeat(rel, prior) => return Ok(self.repeat(&rel, prior)),
            Admitted::New(rel, record) => (rel, record),
        };
        let spec = Spec {
            program: &req.program,
            args: &req.args,
            cwd: req.cwd.as_deref(),
            env: &req.env,
            terminal: None,
            stdin: false,
        };
        let policy = Policy {
            cut: self.config.run_cut,
            quiet_ms: None,
            retain: Some(Retain {
                max_bytes: self.config.run_retain_bytes,
                overflow: Overflow::DropOldest,
            }),
            timeout_ms: Some(req.timeout_ms),
            max_inline: Some(max_inline),
            idle_hangup_ms: None,
            terminal: None,
            live: None,
        };
        let (record, started, output_log) = self.start(&peer, &spec, &rel, record, &policy).await?;
        let log = self.output_path(&rel);
        let (record, output) = self
            .supervise(&rel, record, started, output_log, policy)
            .await;
        Ok(Ran {
            record,
            log,
            output,
            repeated: false,
        })
    }

    /// `spawn` (§5.1): admit, record, start, and answer at once with the record running and its log;
    /// the process is supervised until it ends. `prefix` as for [`Self::run`].
    pub async fn spawn(
        self: &Arc<Self>,
        prefix: String,
        req: SpawnRequest,
        authority: Authority,
    ) -> Result<Ran, Refusal> {
        let peer = self.peer()?;
        // 16.4: the program and the terminal, both the authorizing entry's.
        admit_program(&authority, &req.program, req.terminal.is_some())?;
        let policy = self.spawn_policy(&req)?;
        let (rel, record) = match self
            .admit_record(
                &peer,
                &prefix,
                &authority,
                &req.idempotency_key,
                |r| req.matches(r),
                |id, author| ProcessRecord {
                    id,
                    author,
                    capability: authority.capability,
                    idempotency_key: req.idempotency_key.clone(),
                    program: req.program.clone(),
                    args: req.args.clone(),
                    cwd: req.cwd.clone(),
                    env_names: req.env.keys().cloned().collect(),
                    terminal: req.terminal.clone(),
                    started_at: now_ms(),
                    state: STATE_STARTING.into(),
                    ended_at: None,
                    exit_code: None,
                    signal: None,
                    ended_by: None,
                },
            )
            .await?
        {
            Admitted::Repeat(rel, prior) => return Ok(self.repeat(&rel, prior)),
            Admitted::New(rel, record) => (rel, record),
        };
        let spec = Spec {
            program: &req.program,
            args: &req.args,
            cwd: req.cwd.as_deref(),
            env: &req.env,
            terminal: req.terminal.as_ref(),
            stdin: true,
        };
        let (record, mut started, output_log) =
            self.start(&peer, &spec, &rel, record, &policy).await?;
        let (ended, _) = watch::channel(false);
        let live = Arc::new(Live {
            record: StdMutex::new(record.clone()),
            pgid: started.pgid,
            stdin: Mutex::new(started.stdin.take()),
            master: started.master.clone(),
            resize: started.resize.clone(),
            input: Mutex::new(HashMap::new()),
            applied: Notify::new(),
            last_input: StdMutex::new(Instant::now()),
            cause: StdMutex::new(None),
            ended,
        });
        self.live
            .lock()
            .expect("live")
            .insert(rel.clone(), live.clone());
        let me = self.clone();
        let supervised = record.clone();
        let log = self.output_path(&rel);
        tokio::spawn(async move {
            let policy = Policy {
                live: Some(live.clone()),
                ..policy
            };
            me.supervise(&rel, supervised, started, output_log, policy)
                .await;
            // Each caller's count outlives the process, before an `input` can stop finding it live.
            let seqs = live
                .input
                .lock()
                .await
                .iter()
                .map(|(who, s)| (who.clone(), s.next))
                .collect();
            me.ended_seqs
                .lock()
                .expect("ended seqs")
                .insert(rel.clone(), seqs);
            me.live.lock().expect("live").remove(&rel);
            let _ = live.ended.send(true);
        });
        Ok(Ran {
            log,
            record,
            output: None,
            repeated: false,
        })
    }

    /// A `spawn`'s cut, retain and idle hangup, within this peer's bounds (§5.2, §5.4, §7).
    fn spawn_policy(&self, req: &SpawnRequest) -> Result<Policy, Refusal> {
        let c = &self.config;
        let cut = match req.cut {
            None if req.terminal.is_some() => c.terminal_cut,
            None => c.pipes_cut,
            Some((max_bytes, max_ms)) => {
                if max_ms < c.min_cut_ms || max_bytes == 0 || max_bytes > c.max_cut_bytes {
                    return Err(bad(format!(
                        "`cut` {{max_bytes: {max_bytes}, max_ms: {max_ms}}} is outside this peer's \
                         bounds (max_ms ≥ {}, max_bytes 1..={})",
                        c.min_cut_ms, c.max_cut_bytes
                    )));
                }
                Cut { max_bytes, max_ms }
            }
        };
        let retain = match &req.retain {
            None => Retain {
                max_bytes: c.default_retain_bytes,
                overflow: Overflow::DropOldest,
            },
            Some((_, o)) if o == OVERFLOW_PAUSE => {
                return Err(bad(
                    "`retain.overflow: \"pause\"` has no release a reader can perform (append-log \
                     rule 8; §5.1 names none), so a watched process would stop at the bound for good: \
                     this peer offers `drop-oldest` on a spawn",
                ))
            }
            Some((max_bytes, o)) if o == OVERFLOW_DROP_OLDEST => {
                if *max_bytes == 0 || *max_bytes > c.max_retain_bytes {
                    return Err(bad(format!(
                        "`retain.max_bytes` {max_bytes} is outside this peer's bound 1..={}",
                        c.max_retain_bytes
                    )));
                }
                Retain {
                    max_bytes: *max_bytes,
                    overflow: Overflow::DropOldest,
                }
            }
            Some((_, o)) => return Err(bad(format!("`retain.overflow` `{o}` is not defined"))),
        };
        match req.idle_hangup_ms {
            None if !c.allow_detached => {
                return Err(bad(format!(
                    "this peer runs no process detached: name an `idle_hangup_ms` within 1..={}",
                    c.max_idle_hangup_ms
                )))
            }
            Some(n) if n == 0 || n > c.max_idle_hangup_ms => {
                return Err(bad(format!(
                    "`idle_hangup_ms` {n} is outside this peer's bound 1..={}",
                    c.max_idle_hangup_ms
                )))
            }
            _ => {}
        }
        Ok(Policy {
            cut,
            quiet_ms: req.terminal.as_ref().and(c.terminal_quiet_ms),
            retain: Some(retain),
            timeout_ms: None,
            max_inline: None,
            idle_hangup_ms: req.idle_hangup_ms,
            terminal: req.terminal.as_ref().map(|t| (t.cols, t.rows)),
            live: None,
        })
    }

    fn repeat(&self, rel: &str, prior: ProcessRecord) -> Ran {
        Ran {
            log: self.output_path(rel),
            record: prior,
            output: None,
            repeated: true,
        }
    }

    /// 13.1 and §4.5: a repeated key answers the record it caused (a different request under it,
    /// another prefix included, is refused); otherwise an id is minted under `prefix` and the record
    /// written **before** anything starts, and a host that cannot write it starts nothing.
    async fn admit_record(
        &self,
        peer: &PeerContext,
        prefix: &str,
        authority: &Authority,
        key: &str,
        matches: impl Fn(&ProcessRecord) -> bool,
        build: impl FnOnce(String, String) -> ProcessRecord,
    ) -> Result<Admitted, Refusal> {
        let _one = self.admit.lock().await;
        self.refuse_a_prefix_at_a_record(peer, prefix).await?;
        if let Some((rel, prior)) = self.by_key(peer, &authority.author, key).await? {
            // 18.2: the prefix is one of the parameters 13.1 compares.
            if prefix_of(&rel) != prefix {
                return Err(bad(format!(
                    "idempotency_key `{key}` already started a process under another prefix ({})",
                    self.record_path(&rel)
                )));
            }
            if !matches(&prior) {
                return Err(bad(format!(
                    "idempotency_key `{key}` already started a different process ({})",
                    self.record_path(&rel)
                )));
            }
            return Ok(Admitted::Repeat(rel, prior));
        }
        let id = self.fresh_id(peer, prefix).await?;
        let rel = format!("{prefix}{id}");
        let record = build(id, authority.author.clone());
        put_record(peer, &self.record_path(&rel), &record).await?;
        Ok(Admitted::New(rel, record))
    }

    /// ⛔ **19.2, the caller's side (`PROC-23`): a prefix that is, or lies under, a record's path is
    /// `400 invalid_request`** — the output of record `a` and of every process started under `a/` would
    /// share `host/process-output/a/`, so a grant to watch one would read the others. A store that
    /// cannot say refuses.
    async fn refuse_a_prefix_at_a_record(
        &self,
        peer: &PeerContext,
        prefix: &str,
    ) -> Result<(), Refusal> {
        let mut at = String::new();
        for segment in prefix.split_terminator('/') {
            at.push_str(segment);
            let path = self.record_path(&at);
            match peer.store().load(&path).await {
                Ok(Some(e)) if e.entity_type == TYPE_RECORD => {
                    let asked = self.record_path(prefix);
                    let why = format!("the prefix {asked} is or lies under the record {path}");
                    return Err(refused(400, CODE_INVALID_REQUEST, format!("{why} (19.2)")));
                }
                Ok(_) => {}
                Err(e) => return Err(refused(500, CODE_STORAGE_ERROR, format!("{path}: {e}"))),
            }
            at.push('/');
        }
        Ok(())
    }

    /// ⛔ **19.2, the bridge's side: an id is never a segment in use as a prefix at its level** (one any
    /// record is kept under), nor a record's own. Under the admission lock, so judged and taken in one
    /// step.
    async fn fresh_id(&self, peer: &PeerContext, prefix: &str) -> Result<String, Refusal> {
        for _ in 0..MINT_ATTEMPTS {
            let id = (self.mint)();
            let path = self.record_path(&format!("{prefix}{id}"));
            let storage = |e: String| refused(500, CODE_STORAGE_ERROR, format!("{path}: {e}"));
            let a_record = peer
                .store()
                .load(&path)
                .await
                .map_err(|e| storage(e.to_string()))?
                .is_some();
            let under = peer
                .store()
                .list_entities_async(&format!("{path}/"))
                .await
                .map_err(|e| storage(e.to_string()))?
                .iter()
                .any(|(_, e)| e.entity_type == TYPE_RECORD);
            if !a_record && !under {
                return Ok(id);
            }
        }
        Err(refused(
            500,
            CODE_INTERNAL_ERROR,
            format!(
                "host/process: no free id under {} after {MINT_ATTEMPTS} tries",
                self.record_path(prefix)
            ),
        ))
    }

    /// Open its output log, then start it (append-log rule 10: the path `run` and `spawn` answer, and a
    /// repeat of the key answers, always holds a head). On the OS's refusal the record keeps
    /// `starting`, ended by the bridge, and the log ends with no page (15.6).
    async fn start(
        &self,
        peer: &PeerContext,
        spec: &Spec<'_>,
        rel: &str,
        mut record: ProcessRecord,
        policy: &Policy,
    ) -> Result<(ProcessRecord, exec::Started, Log), Refusal> {
        let path = self.record_path(rel);
        let log_prefix = self.output_path(rel);
        let mut log = Log::new(policy.cut, policy.retain);
        let opened = append_log::bind(peer, &log_prefix, &output_tags(), &log.open(now_ms())).await;
        let refusal = match opened {
            Err(e) => refused(
                500,
                CODE_STORAGE_ERROR,
                format!("the output log could not be opened: {e}"),
            ),
            Ok(()) => match exec::start(spec) {
                Ok(started) => {
                    record.state = STATE_RUNNING.into();
                    if let Err(r) = put_record(peer, &path, &record).await {
                        tracing::warn!(id = %record.id, "host/process: running not recorded: {}", r.message);
                    }
                    return Ok((record, started, log));
                }
                Err(e) => refused(
                    403,
                    CODE_OS_REFUSED,
                    format!("the host refused to start `{}`: {e}", spec.program),
                ),
            },
        };
        // It never ran: the record keeps `starting` and the bridge ends it; then the log ends, no page.
        record.ended_at = Some(now_ms());
        record.ended_by = Some(ENDED_BY_BRIDGE.into());
        let _ = put_record(peer, &path, &record).await;
        if let Ok(flushes) = log.end(record.end_value(), now_ms()) {
            self.bind_all(&log_prefix, &output_tags(), &flushes).await;
        }
        Err(refusal)
    }

    /// Supervise one process to its end: its output into the log (and inline, for a `run`), its
    /// timeout, its idle hangup; then the last page, the ended head carrying the record's end fields,
    /// and the record (§4.5, §5.2, §5.4).
    async fn supervise(
        &self,
        rel: &str,
        mut record: ProcessRecord,
        mut started: exec::Started,
        mut log: Log,
        policy: Policy,
    ) -> (ProcessRecord, Option<Vec<Value>>) {
        let log_prefix = self.output_path(rel);
        let tags = output_tags();
        let mut screen = policy.terminal.map(|(cols, rows)| Kept {
            path: self.screen_path(rel),
            emulator: Emulator::new(cols, rows, self.config.screen_scrollback_lines),
            answers: started
                .master
                .as_ref()
                .map(|m| answerer(m, self.config.drain_ms)),
            at: None,
            bound: None,
        });
        let mut inline: Option<Vec<Value>> = policy.max_inline.map(|_| Vec::new());
        let max_inline = policy.max_inline.unwrap_or(0);
        let mut total = 0u64;
        let pgid = started.pgid;
        let far = Instant::now() + Duration::from_secs(365 * 24 * 3600);
        let timeout_at = policy
            .timeout_ms
            .map(|t| Instant::now() + Duration::from_millis(t));
        let mut timed_out = false;
        let mut kill_at: Option<Instant> = None;
        let mut status = None;
        let mut output_open = true;
        let mut drain_until: Option<Instant> = None;
        let idle = policy.idle_hangup_ms.map(Duration::from_millis);
        let mut idle_at = idle.map(|d| Instant::now() + d);
        let mut hung_up = false;
        let quiet = policy.quiet_ms.map(Duration::from_millis);
        // When the page being filled closes for quiet: reset by every burst.
        let mut quiet_at: Option<Instant> = None;

        loop {
            if status.is_some() && !output_open {
                break;
            }
            let log_due = log.deadline().map(instant_of).unwrap_or(far);
            tokio::select! {
                got = started.output.recv(), if output_open => match got {
                    // 22.2: where the reader applied a size; what it reads next follows.
                    Some(Out::Resized(cols, rows)) => {
                        if let Ok(Ok(flushes)) = log.push(resize_item(cols, rows), now_ms()) {
                            self.bind_kept(&log_prefix, &tags, &flushes, screen.as_mut(), false).await;
                        }
                        quiet_at = quiet.map(|q| Instant::now() + q);
                    }
                    Some(Out::Bytes(channel, bytes)) => {
                        total += bytes.len() as u64;
                        let item = output_item(channel, &bytes);
                        if let Some(items) = &mut inline {
                            if total <= max_inline {
                                items.push(item.clone());
                            } else {
                                inline = None;
                            }
                        }
                        // drop-oldest or none: a push is never paused, and nothing follows the end.
                        if let Ok(Ok(flushes)) = log.push(item, now_ms()) {
                            self.bind_kept(&log_prefix, &tags, &flushes, screen.as_mut(), false).await;
                        }
                        quiet_at = quiet.map(|q| Instant::now() + q);
                    }
                    None => output_open = false,
                },
                _ = sleep_until(quiet_at.unwrap_or(far)), if quiet_at.is_some() => {
                    quiet_at = None;
                    if let Some(f) = log.close_now(now_ms()) {
                        self.bind_kept(&log_prefix, &tags, &[f], screen.as_mut(), false).await;
                    }
                }
                _ = sleep_until(log_due), if log.deadline().is_some() => {
                    if let Some(f) = log.due(now_ms()) {
                        self.bind_kept(&log_prefix, &tags, &[f], screen.as_mut(), false).await;
                    }
                }
                s = started.child.wait(), if status.is_none() => {
                    status = Some(s);
                    drain_until = Some(Instant::now() + Duration::from_millis(self.config.drain_ms));
                }
                _ = sleep_until(timeout_at.unwrap_or(far)), if timeout_at.is_some() && !timed_out && status.is_none() => {
                    // §5.4: the timeout ends the process and its group, then a grace, then a kill.
                    timed_out = true;
                    exec::signal_group(pgid, crate::records::SIGTERM);
                    kill_at = Some(Instant::now() + Duration::from_millis(self.config.grace_ms));
                }
                _ = sleep_until(idle_at.unwrap_or(far)), if idle_at.is_some() && !hung_up && status.is_none() => {
                    let (live, d) = (policy.live.as_ref().expect("a spawn"), idle.expect("idle"));
                    let quiet_since = *live.last_input.lock().expect("last input");
                    if quiet_since + d > Instant::now() {
                        idle_at = Some(quiet_since + d);
                    } else if self.watched(&log_prefix).await {
                        // §5.4: a live subscription on the output keeps it.
                        idle_at = Some(Instant::now() + d);
                    } else {
                        // §5.4: no input and nobody watching — hang it up, and end what ignores it.
                        hung_up = true;
                        live.end_by(ENDED_BY_HANGUP, crate::records::SIGHUP);
                        kill_at = Some(Instant::now() + Duration::from_millis(self.config.grace_ms));
                    }
                }
                _ = sleep_until(kill_at.unwrap_or(far)), if kill_at.is_some() && status.is_none() => {
                    exec::signal_group(pgid, crate::records::SIGKILL);
                    kill_at = None;
                }
                _ = sleep_until(drain_until.unwrap_or(far)), if drain_until.is_some() && output_open => {
                    // A child left behind still holds the output: it ends without it.
                    output_open = false;
                }
            }
        }
        if timed_out {
            // Whatever of the group outlived its leader ends with it.
            exec::signal_group(pgid, crate::records::SIGKILL);
        }
        // Closing the bridge's end of a terminal hangs up whatever of its session is left: the reader
        // holding it is stopped, since a job left behind may hold the terminal open indefinitely.
        if let Some(reader) = started.reader.take() {
            reader.abort();
        }
        drop(started.master.take());

        let ended = match status {
            Some(Ok(s)) => exec::ended_of(s),
            _ => exec::Ended {
                exit_code: None,
                signal: None,
            },
        };
        let cause = policy
            .live
            .as_ref()
            .and_then(|l| *l.cause.lock().expect("cause"));
        record.ended_at = Some(now_ms());
        record.state = if ended.signal.is_some() {
            STATE_SIGNALLED.into()
        } else {
            STATE_EXITED.into()
        };
        record.exit_code = ended.exit_code;
        record.signal = ended.signal;
        record.ended_by = Some(
            if timed_out {
                ENDED_BY_TIMEOUT
            } else {
                cause.unwrap_or(ENDED_BY_PROCESS)
            }
            .into(),
        );
        // §5.2: the last page, then (22.4 ②) the screen at the log's last item, then the head ended with
        // the record's end fields; then the record.
        if let Ok(flushes) = log.end(record.end_value(), now_ms()) {
            self.bind_kept(&log_prefix, &tags, &flushes, screen.as_mut(), true)
                .await;
        }
        if let Some(live) = &policy.live {
            *live.record.lock().expect("record") = record.clone();
        }
        if let Some(peer) = self.peer.upgrade() {
            if let Err(r) = put_record(&peer, &self.record_path(rel), &record).await {
                tracing::warn!(id = %record.id, "host/process: the end not recorded: {}", r.message);
            }
        }
        (record, inline)
    }

    /// §5.4's *live subscription on its output*: a subscription record on this peer whose pattern
    /// covers the output and whose duration has not run out. It only keeps a process from being hung
    /// up; it grants nothing (`A-HP-2` item 4).
    async fn watched(&self, output: &str) -> bool {
        let Some(peer) = self.peer.upgrade() else {
            return false;
        };
        let prefix = format!("/{}/system/subscription/", self.peer_id);
        let Ok(records) = peer.store().list_entities_async(&prefix).await else {
            return false;
        };
        let pages = format!("{output}/*");
        let now = now_ms();
        records.iter().any(|(_, e)| {
            let Ok(Value::Map(m)) = ciborium::from_reader::<Value, _>(e.data.as_slice()) else {
                return false;
            };
            let field = |k: &str| {
                m.iter()
                    .find(|(key, _)| key.as_text() == Some(k))
                    .map(|(_, v)| v)
            };
            let Some(pattern) = field("pattern").and_then(|p| p.as_text()) else {
                return false;
            };
            let uint = |v: Option<&Value>| {
                v.and_then(|v| v.as_integer())
                    .and_then(|i| u64::try_from(i128::from(i)).ok())
            };
            let expired = match (
                uint(field("created_at")),
                uint(
                    field("limits")
                        .and_then(|l| l.as_map())
                        .and_then(|l| {
                            l.iter()
                                .find(|(k, _)| k.as_text() == Some("max_duration_ms"))
                        })
                        .map(|(_, v)| v),
                ),
            ) {
                (Some(at), Some(d)) => at.saturating_add(d) < now,
                _ => false,
            };
            !expired && (pattern == output || entity_capability::patterns_overlap(pattern, &pages))
        })
    }

    /// The record at `rel`: the held copy, else the tree's. `None` names no process (`404`).
    pub async fn record_of(&self, rel: &str) -> Result<Option<ProcessRecord>, Refusal> {
        if let Some(l) = self.held(rel) {
            return Ok(Some(l.record()));
        }
        let peer = self.peer()?;
        let path = self.record_path(rel);
        match peer.store().load(&path).await {
            Ok(Some(e)) => Ok(ProcessRecord::from_entity(&e).ok()),
            Ok(None) => Ok(None),
            Err(e) => Err(refused(500, CODE_STORAGE_ERROR, format!("{path}: {e}"))),
        }
    }

    /// The process at `rel`, or `404`. Who may act on it is the grant covering its path, which
    /// dispatch judged (Am. 5 16.3): no owner rule here.
    async fn existing(&self, rel: &str) -> Result<ProcessRecord, Refusal> {
        self.record_of(rel).await?.ok_or_else(|| {
            refused(
                404,
                CODE_NOT_FOUND,
                format!("host/process: no process at {}", self.record_path(rel)),
            )
        })
    }

    /// `input` (§5.3): applied in the caller's own `seq` order; a repeat is accepted and not applied
    /// again; one ahead is held for a bounded time, then refused `input_gap`.
    pub async fn input(
        &self,
        rel: &str,
        req: InputRequest,
        authority: Authority,
    ) -> Result<InputAnswer, Refusal> {
        let record = self.existing(rel).await?;
        let Some(live) = self.held(rel) else {
            // 15.4: answered, not refused — the caller's own `next_seq` (0 if it sent none, or this
            // bridge did not run it), and the state.
            let next_seq = self
                .ended_seqs
                .lock()
                .expect("ended seqs")
                .get(rel)
                .and_then(|m| m.get(&authority.author))
                .copied()
                .unwrap_or(0);
            return Ok(InputAnswer {
                accepted: false,
                next_seq,
                state: Some(record.state),
            });
        };
        if req.close && live.master.is_some() {
            return Err(bad(
                "a terminal has no end of input separate from its bytes (§5.3): send the byte, never `close`",
            ));
        }
        if req.bytes.as_ref().map_or(0, Vec::len) as u64 > self.config.max_input_bytes {
            return Err(bad(format!(
                "`bytes` is over this peer's bound of {} per input",
                self.config.max_input_bytes
            )));
        }
        *live.last_input.lock().expect("last input") = Instant::now();
        let who = authority.author.clone();
        let seq = req.seq;
        {
            let mut seqs = live.input.lock().await;
            let s = seqs.entry(who.clone()).or_default();
            if seq < s.next {
                return Ok(accepted(s.next));
            }
            if seq == s.next {
                let mut next = Some(req);
                while let Some(r) = next.take() {
                    apply(&live, &r).await;
                    s.next += 1;
                    next = s.held.remove(&s.next);
                }
                live.applied.notify_waiters();
                return Ok(accepted(s.next));
            }
            s.held.insert(seq, req);
        }
        // Ahead of the caller's next: held until its predecessors arrive, or refused.
        let until = Instant::now() + Duration::from_millis(self.config.input_hold_ms);
        loop {
            let notified = live.applied.notified();
            {
                let mut seqs = live.input.lock().await;
                let s = seqs.entry(who.clone()).or_default();
                if s.next > seq {
                    return Ok(accepted(s.next));
                }
                if Instant::now() >= until {
                    s.held.remove(&seq);
                    return Err(refused(
                        409,
                        CODE_INPUT_GAP,
                        format!("input seq {seq} is ahead; expected {} (§5.3)", s.next),
                    ));
                }
            }
            tokio::select! {
                _ = notified => {}
                _ = sleep_until(until) => {}
            }
        }
    }

    /// `resize` (§5.1): a terminal's size. Answers the record as it stands.
    pub async fn resize(
        &self,
        rel: &str,
        cols: u16,
        rows: u16,
        // Who asked; dispatch judged the grant over the process's path (16.3), and nothing here reads it.
        _authority: Authority,
    ) -> Result<ProcessRecord, Refusal> {
        let record = self.existing(rel).await?;
        if record.terminal.is_none() {
            return Err(bad(format!(
                "the process at {} has no terminal to resize",
                self.record_path(rel)
            )));
        }
        // 22.2: the reader applies it, between two reads, and logs it where it changed the size. One
        // that has stopped reading has a process that has ended: there is nothing to resize.
        if let Some(reader) = self.held(rel).and_then(|l| l.resize.clone()) {
            let (answer, applied) = tokio::sync::oneshot::channel();
            if reader.send((cols, rows, answer)).await.is_ok() {
                if let Ok(Err(e)) = applied.await {
                    return Err(refused(403, CODE_OS_REFUSED, format!("resize: {e}")));
                }
            }
        }
        // 22.1: the record's `terminal` stays the size the process started at.
        Ok(record)
    }

    /// `signal` (§5.1): delivered to the process group the bridge started (`A-HP-2` item 4). Answers
    /// the record as it stands.
    pub async fn signal(
        &self,
        rel: &str,
        signal: i32,
        // Who asked; dispatch judged the grant over the process's path (16.3), and nothing here reads it.
        _authority: Authority,
    ) -> Result<ProcessRecord, Refusal> {
        let record = self.existing(rel).await?;
        if let Some(live) = self.held(rel) {
            if signal == crate::records::SIGINT {
                exec::signal_group(live.pgid, signal);
            } else {
                // `terminate`, `hangup`, `kill` end a process: one that ends of it was ended by its caller.
                live.end_by(ENDED_BY_CALLER, signal);
            }
        }
        Ok(record)
    }

    /// §5.4 *"`lost` is a state, not an inference"*: on start, every record still `starting` or
    /// `running` that this bridge does not hold is rewritten `lost` and nothing else — no `ended_at`, no
    /// `ended_by` — and its log head is left `open` (append-log rule 7). Returns how many.
    pub async fn recover(&self) -> Result<usize, Refusal> {
        let peer = self.peer()?;
        let prefix = format!("/{}/{}/", self.peer_id, crate::PATTERN);
        let listed = peer
            .store()
            .list_entities_async(&prefix)
            .await
            .map_err(|e| refused(500, CODE_STORAGE_ERROR, format!("{prefix}: {e}")))?;
        let mut lost = 0;
        // Every record under every prefix (Am. 7): nothing else is kept under `host/process/` (19.1).
        for (path, e) in listed {
            let Ok(mut r) = ProcessRecord::from_entity(&e) else {
                continue;
            };
            if (r.state == STATE_STARTING && r.ended_at.is_none() || r.state == STATE_RUNNING)
                && self.held(&path[prefix.len()..]).is_none()
            {
                r.state = STATE_LOST.into();
                put_record(&peer, &path, &r).await?;
                lost += 1;
            }
        }
        Ok(lost)
    }

    /// The peer stops: every process this bridge holds is ended — `terminate`, the grace, `kill` —
    /// recorded `ended_by: "bridge"`, with its log ended. An orderly stop leaves nothing `lost`.
    pub async fn shutdown(&self) {
        let held: Vec<Arc<Live>> = self.live.lock().expect("live").values().cloned().collect();
        for l in &held {
            l.end_by(ENDED_BY_BRIDGE, crate::records::SIGTERM);
        }
        let grace = Duration::from_millis(self.config.grace_ms);
        for l in &held {
            let mut ended = l.ended.subscribe();
            if tokio::time::timeout(grace, ended.wait_for(|e| *e))
                .await
                .is_err()
            {
                exec::signal_group(l.pgid, crate::records::SIGKILL);
            }
        }
        let bound = Duration::from_millis(self.config.drain_ms + 1_000);
        for l in &held {
            let mut ended = l.ended.subscribe();
            let _ = tokio::time::timeout(bound, ended.wait_for(|e| *e)).await;
        }
    }

    /// Bind `flushes` in order, keeping a terminal's screen as they go (22.3, 22.4): each page is fed to
    /// the emulator as it is bound, so the emulator stands at the last item of the newest page bound;
    /// ⛔ **① a screen is bound between a page and the head that raises `oldest` past the screen's page**
    /// — after the page, since the page just closed is the one a drop never takes — and **② when
    /// `ending`, before the ended head**. A pipe process (`kept` none) binds as [`Self::bind_all`].
    async fn bind_kept(
        &self,
        prefix: &str,
        tags: &Tags,
        flushes: &[Flush],
        mut kept: Option<&mut Kept>,
        ending: bool,
    ) {
        let Some(peer) = self.peer.upgrade() else {
            return;
        };
        for f in flushes {
            for step in steps(f, kept.as_ref().map(|k| k.bound), ending) {
                match step {
                    Step::Page => {
                        let page = f.page.as_ref().expect("a page step has a page");
                        if let Some(k) = kept.as_deref_mut() {
                            k.feed(page.page, &page.items);
                        }
                        if let Err(e) = append_log::bind_page(&peer, prefix, tags, page).await {
                            tracing::warn!(prefix, "host/process: output not bound: {e}");
                        }
                    }
                    Step::Screen => {
                        if let Some(k) = kept.as_deref_mut() {
                            k.bind(&peer).await;
                        }
                    }
                    Step::Head => {
                        if let Err(e) = append_log::bind_head(&peer, prefix, tags, f).await {
                            tracing::warn!(prefix, "host/process: output not bound: {e}");
                        }
                    }
                }
            }
        }
    }

    async fn bind_all(&self, prefix: &str, tags: &Tags, flushes: &[Flush]) {
        let Some(peer) = self.peer.upgrade() else {
            return;
        };
        for f in flushes {
            if let Err(e) = append_log::bind(&peer, prefix, tags, f).await {
                tracing::warn!(prefix, "host/process: output not bound: {e}");
            }
        }
    }

    /// The record `author` started under `key`, under any prefix, with its `rel`. ⛔ **Loaded, never
    /// listed from the snapshot** (WORKLOAD's WL-3): after a restart a repeat must still find it; a
    /// store that cannot answer refuses the request rather than reading as "no prior process". Keys
    /// are the author's: another caller's key never answers this one.
    async fn by_key(
        &self,
        peer: &PeerContext,
        author: &str,
        key: &str,
    ) -> Result<Option<(String, ProcessRecord)>, Refusal> {
        let prefix = format!("/{}/{}/", self.peer_id, crate::PATTERN);
        let listed = peer
            .store()
            .list_entities_async(&prefix)
            .await
            .map_err(|e| refused(500, CODE_STORAGE_ERROR, format!("{prefix}: {e}")))?;
        Ok(listed.into_iter().find_map(|(p, e)| {
            let r = ProcessRecord::from_entity(&e).ok()?;
            (r.idempotency_key == key && r.author == author)
                .then(|| (p[prefix.len()..].to_string(), r))
        }))
    }
}

/// One write of [`Bridge::bind_kept`]'s.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    Page,
    Screen,
    Head,
}

/// ⛔ **The order one flush is bound in, as a pass structure** (22.4): its page, then — ① when the
/// head raises `oldest` past the screen's page (`screen`: the page of the screen bound last, for a
/// terminal; `None` for a pipe process), or ② when `ending` and this is the ended head — the screen,
/// then the head. A reader that reads the head and then the screen never finds the screen below the
/// `oldest` it read, and an ended head always has its screen beside it.
fn steps(f: &Flush, screen: Option<Option<u64>>, ending: bool) -> Vec<Step> {
    let mut out = Vec::with_capacity(3);
    if f.page.is_some() {
        out.push(Step::Page);
    }
    if let Some(bound) = screen {
        let oldest = f.dropped.last().map(|n| n + 1);
        let passed = oldest.is_some_and(|o| bound.is_none_or(|p| p < o));
        if passed || ending && f.page.is_none() {
            out.push(Step::Screen);
        }
    }
    out.push(Step::Head);
    out
}

/// A terminal's emulator and its screen (22.3, 22.4), kept by the task that writes its log.
struct Kept {
    path: String,
    emulator: Emulator,
    /// Where the program's questions are answered: the terminal, as its input (22.3).
    answers: Option<tokio::sync::mpsc::Sender<Vec<u8>>>,
    /// `(page, item)` the emulator stands after: the last item fed.
    at: Option<(u64, u64)>,
    /// The page of the screen bound last.
    bound: Option<u64>,
}

impl Kept {
    /// One page, in log order: its bytes fed and its sizes taken; each question answered once (22.3).
    fn feed(&mut self, page: u64, items: &[Value]) {
        for (i, item) in items.iter().enumerate() {
            match decode_item(item) {
                Ok(Item::Bytes { bytes, .. }) => {
                    for answer in self.emulator.feed(&bytes) {
                        if let Some(to) = &self.answers {
                            // A program not reading its input does not read its answers either.
                            if to.try_send(answer).is_err() {
                                tracing::debug!("host/process: an answer not written: input full");
                            }
                        }
                    }
                }
                Ok(Item::Resize { cols, rows }) => self.emulator.resize(cols, rows),
                Err(e) => tracing::warn!("host/process: an item the emulator cannot read: {e}"),
            }
            self.at = Some((page, i as u64));
        }
    }

    /// Bind the screen as the emulator stands (22.4), in place: an older screen is not kept. Before any
    /// item there is nothing to stand after, and the log from page 0 is the screen.
    async fn bind(&mut self, peer: &PeerContext) {
        let Some((page, item)) = self.at else {
            return;
        };
        let snap = self.emulator.snapshot();
        let screen = Screen {
            page,
            item,
            cols: snap.cols,
            rows: snap.rows,
            bytes: snap.bytes,
            scrollback: snap.scrollback,
            // Every item of 22.5's list is carried (`crate::emulator`).
            omitted: Vec::new(),
            // This bridge never adopts a running process (15.6): its emulator read from the start.
            whole: true,
            written_at: now_ms(),
        };
        let put = match screen.to_entity() {
            Ok(e) => peer
                .store()
                .put_async(&self.path, e)
                .await
                .map_err(|e| e.to_string()),
            Err(e) => Err(e),
        };
        match put {
            Ok(_) => self.bound = Some(page),
            Err(e) => tracing::warn!(path = %self.path, "host/process: screen not bound: {e}"),
        }
    }
}

/// The task that writes a terminal's answers to its questions, in order (22.3). Each write is bounded:
/// a program that has stopped reading holds no task, and no reference to the terminal, past it.
fn answerer(master: &Arc<Master>, bound_ms: u64) -> tokio::sync::mpsc::Sender<Vec<u8>> {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
    let master = Arc::downgrade(master);
    tokio::spawn(async move {
        while let Some(answer) = rx.recv().await {
            let Some(m) = master.upgrade() else { return };
            let wrote =
                tokio::time::timeout(Duration::from_millis(bound_ms), m.write_all(&answer)).await;
            if !matches!(wrote, Ok(Ok(()))) {
                tracing::debug!("host/process: an answer not written");
            }
        }
    });
    tx
}

/// Each with its `rel`.
enum Admitted {
    Repeat(String, ProcessRecord),
    New(String, ProcessRecord),
}

/// The prefix a process at `rel` was started under: `rel` up to and with its last `/`, `""` for none.
fn prefix_of(rel: &str) -> &str {
    rel.rfind('/').map_or("", |i| &rel[..=i])
}

fn bad(message: impl Into<String>) -> Refusal {
    refused(400, CODE_INVALID_PARAMS, message)
}

/// 16.4: an entry dispatch passed names the program (or `"*"`), and for a terminal allows one on that
/// same entry (core `-P` §5.2); an entry naming none starts none.
fn admit_program(authority: &Authority, program: &str, terminal: bool) -> Result<(), Refusal> {
    if authority.admits(program, terminal) {
        return Ok(());
    }
    Err(refused(
        403,
        CODE_CAPABILITY_DENIED,
        if terminal {
            format!(
                "host/process: the grant entry that authorized this request does not name \
                 `{program}` (or `*`) in `allowances.programs` with `allowances.terminal: true` (16.4)"
            )
        } else {
            format!(
                "host/process: the grant entry that authorized this request does not name \
                 `{program}` (or `*`) in `allowances.programs` (16.4)"
            )
        },
    ))
}

fn accepted(next_seq: u64) -> InputAnswer {
    InputAnswer {
        accepted: true,
        next_seq,
        state: None,
    }
}

/// One input's bytes, then the end of standard input when asked (pipes only). A process that has
/// stopped reading is past what input can reach: the input still takes its place in the sequence.
async fn apply(live: &Live, req: &InputRequest) {
    if let Some(bytes) = &req.bytes {
        let wrote = match &live.master {
            Some(m) => m.write_all(bytes).await,
            None => match live.stdin.lock().await.as_mut() {
                Some(stdin) => stdin.write_all(bytes).await,
                None => Ok(()),
            },
        };
        if let Err(e) = wrote {
            tracing::debug!("host/process: input not written: {e}");
        }
    }
    if req.close {
        // Dropping the pipe is its end of file.
        live.stdin.lock().await.take();
    }
}

async fn put_record(peer: &PeerContext, path: &str, record: &ProcessRecord) -> Result<(), Refusal> {
    let e: Entity = record
        .to_entity()
        .map_err(|e| refused(500, CODE_STORAGE_ERROR, e))?;
    peer.store()
        .put_async(path, e)
        .await
        .map(|_| ())
        .map_err(|e| refused(500, CODE_STORAGE_ERROR, format!("{path}: {e}")))
}

fn output_tags() -> Tags {
    Tags {
        head: TYPE_OUTPUT_HEAD.into(),
        page: TYPE_OUTPUT_PAGE.into(),
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// A wall-clock deadline in ms as a tokio instant.
fn instant_of(deadline_ms: u64) -> Instant {
    Instant::now() + Duration::from_millis(deadline_ms.saturating_sub(now_ms()))
}

#[cfg(test)]
mod a_flush_is_bound_in_order {
    use super::*;
    use entity_sdk_append_log::Page;

    fn flush(page: Option<u64>, dropped: Vec<u64>) -> Flush {
        Flush {
            page: page.map(|page| Page {
                page,
                items: Vec::new(),
                written_at: 0,
            }),
            head: Value::Null,
            dropped,
        }
    }

    /// ① The screen between the page and the head that raises `oldest` past it; ② before the ended
    /// head; neither for a pipe process, nor where the screen is already at or above the new `oldest`.
    #[test]
    fn the_screen_falls_between_the_page_and_the_head_that_would_pass_it() {
        use Step::*;
        // A drop with no screen yet, and one past the screen's page: page, screen, head.
        assert_eq!(
            steps(&flush(Some(5), vec![0, 1]), Some(None), false),
            [Page, Screen, Head]
        );
        assert_eq!(
            steps(&flush(Some(9), vec![3]), Some(Some(3)), false),
            [Page, Screen, Head]
        );
        // A drop the screen is already past (oldest 4, screen at 4), and no drop at all.
        assert_eq!(
            steps(&flush(Some(9), vec![3]), Some(Some(4)), false),
            [Page, Head]
        );
        assert_eq!(
            steps(&flush(Some(9), vec![]), Some(Some(4)), false),
            [Page, Head]
        );
        // ② The end: the last page as any, then the screen before the ended head.
        assert_eq!(
            steps(&flush(Some(9), vec![]), Some(Some(4)), true),
            [Page, Head]
        );
        assert_eq!(
            steps(&flush(None, vec![]), Some(Some(4)), true),
            [Screen, Head]
        );
        // A pipe process has no screen.
        assert_eq!(
            steps(&flush(Some(5), vec![0, 1]), None, false),
            [Page, Head]
        );
        assert_eq!(steps(&flush(None, vec![]), None, true), [Head]);
    }
}
