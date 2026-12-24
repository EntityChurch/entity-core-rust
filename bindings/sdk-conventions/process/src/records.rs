//! The process record (§5.1, 13.1), every operation's params and answer, and the output log's item
//! (§5.2).
//!
//! **The type tags are this build's** (§12 item 7: §5.1's names and fields are Band C, settled by the
//! builds; `-13-i` §2 proposes them to go): params `host/process/run`, `…/spawn`, `…/input`, `…/resize`,
//! `…/signal`; one answer `host/process/result` for `run` and `spawn`; `host/process/input-result`
//! (go's); `host/process/record` at `host/process/{prefix}{id}`, and the output log's
//! `host/process/output-head` / `host/process/output-page` at `host/process-output/{prefix}{id}/output`
//! (Am. 7, Am. 8). `resize` and `signal` answer the record. A terminal's screen (Am. 11 22.4) is
//! `host/process/screen` at `host/process-output/{prefix}{id}/screen`.

use std::collections::BTreeMap;

use ciborium::Value;
use entity_entity::Entity;
use entity_hash::Hash;

pub const TYPE_RUN: &str = "host/process/run";
pub const TYPE_SPAWN: &str = "host/process/spawn";
pub const TYPE_INPUT: &str = "host/process/input";
pub const TYPE_RESIZE: &str = "host/process/resize";
pub const TYPE_SIGNAL: &str = "host/process/signal";
pub const TYPE_INPUT_RESULT: &str = "host/process/input-result";
pub const TYPE_RESULT: &str = "host/process/result";
pub const TYPE_RECORD: &str = "host/process/record";
pub const TYPE_OUTPUT_HEAD: &str = "host/process/output-head";
pub const TYPE_OUTPUT_PAGE: &str = "host/process/output-page";
/// Am. 11 22.4: a terminal's one screen, beside its log.
pub const TYPE_SCREEN: &str = "host/process/screen";

/// §5.1's `state`.
pub const STATE_STARTING: &str = "starting";
pub const STATE_RUNNING: &str = "running";
pub const STATE_EXITED: &str = "exited";
pub const STATE_SIGNALLED: &str = "signalled";
/// §5.4: a process a restarted peer cannot account for. Nothing else is asserted about it.
pub const STATE_LOST: &str = "lost";

/// §5.1's `ended_by`.
pub const ENDED_BY_PROCESS: &str = "process";
pub const ENDED_BY_TIMEOUT: &str = "timeout";
pub const ENDED_BY_BRIDGE: &str = "bridge";
pub const ENDED_BY_CALLER: &str = "caller";
pub const ENDED_BY_HANGUP: &str = "hangup";

/// The output channel of a process attached to a terminal (§5.2: *"a terminal has one channel"*).
pub const CHANNEL_TERMINAL: &str = "terminal";

/// Am. 11 22.2: the item a terminal's log carries where a size was applied, `{channel, cols, rows}`.
/// It carries no bytes.
pub const CHANNEL_RESIZE: &str = "resize";

/// Am. 11 22.5's list, and no other: what a screen's bytes rebuild, each named in `omitted` when they
/// do not.
pub const SCREEN_ITEMS: [&str; 11] = [
    "alternate-screen",
    "cursor",
    "pen",
    "scroll-region",
    "modes",
    "mouse",
    "bracketed-paste",
    "charsets",
    "tab-stops",
    "title",
    "scrollback",
];

/// A pseudo-terminal's size and type (§5.1 `terminal`). All three members are required: there is no
/// default for two builds to disagree on (`-13-i` §2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Terminal {
    pub cols: u16,
    pub rows: u16,
    pub term: String,
}

impl Terminal {
    fn decode(v: &Value) -> Result<Self, String> {
        let Value::Map(m) = v else {
            return Err("`terminal` is not a map".into());
        };
        let term = req_text(m, "term")?;
        if term.is_empty() || term.contains(['\0', '=']) {
            return Err("`terminal.term` is empty or holds NUL or `=`".into());
        }
        Ok(Terminal {
            cols: size(m, "cols")?,
            rows: size(m, "rows")?,
            term,
        })
    }

    fn to_value(&self) -> Value {
        map(vec![
            ("cols", Value::from(self.cols)),
            ("rows", Value::from(self.rows)),
            ("term", text(&self.term)),
        ])
    }
}

/// A terminal dimension: 1..=65535, the range the host's window-size call carries.
fn size(m: &[(Value, Value)], key: &str) -> Result<u16, String> {
    let n = get_uint(m, key)?.ok_or_else(|| format!("`{key}` is required"))?;
    match u16::try_from(n) {
        Ok(n) if n > 0 => Ok(n),
        _ => Err(format!("`{key}` {n} is outside 1..=65535")),
    }
}

/// What starts a process, common to `run` and `spawn` (§5.1): `program`, `args`, `cwd`, `env`,
/// `idempotency_key`.
type Start = (
    String,
    Vec<String>,
    Option<String>,
    BTreeMap<String, String>,
    String,
);

fn decode_start(m: &[(Value, Value)]) -> Result<Start, String> {
    let args = match get(m, "args") {
        None => Vec::new(),
        Some(Value::Array(a)) => a
            .iter()
            .map(|v| v.as_text().map(str::to_string))
            .collect::<Option<Vec<_>>>()
            .ok_or("`args` holds a member that is not text")?,
        Some(_) => return Err("`args` is not an array".into()),
    };
    let env = match get(m, "env") {
        None => BTreeMap::new(),
        Some(Value::Map(e)) => e
            .iter()
            .map(|(k, v)| match (k.as_text(), v.as_text()) {
                (Some(k), Some(v)) if is_env_name(k) => Ok((k.to_string(), v.to_string())),
                _ => Err("`env` holds a member that is not name => text".to_string()),
            })
            .collect::<Result<_, _>>()?,
        Some(_) => return Err("`env` is not a map".into()),
    };
    let program = req_text(m, "program")?;
    if program.is_empty() || program.contains('\0') {
        return Err("`program` is empty or holds a NUL".into());
    }
    Ok((
        program,
        args,
        get_text(m, "cwd")?,
        env,
        req_text(m, "idempotency_key")?,
    ))
}

fn start_entries<'a>(
    program: &'a str,
    args: &'a [String],
    cwd: &'a Option<String>,
    env: &'a BTreeMap<String, String>,
    key: &'a str,
) -> Vec<(&'static str, Value)> {
    let mut e = vec![("idempotency_key", text(key)), ("program", text(program))];
    if !args.is_empty() {
        e.push(("args", Value::Array(args.iter().map(|a| text(a)).collect())));
    }
    if let Some(c) = cwd {
        e.push(("cwd", text(c)));
    }
    if !env.is_empty() {
        e.push((
            "env",
            Value::Map(env.iter().map(|(k, v)| (text(k), text(v))).collect()),
        ));
    }
    e
}

/// `run`'s params (§5.1 with 13.1's `idempotency_key`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunRequest {
    pub program: String,
    pub args: Vec<String>,
    pub cwd: Option<String>,
    /// Names and values; only the names are recorded (§5.1 `env_names`).
    pub env: BTreeMap<String, String>,
    pub timeout_ms: u64,
    pub max_output_bytes: Option<u64>,
    pub idempotency_key: String,
}

impl RunRequest {
    pub fn decode(params: &Entity) -> Result<Self, String> {
        let m = decode(params, TYPE_RUN)?;
        let (program, args, cwd, env, idempotency_key) = decode_start(&m)?;
        Ok(RunRequest {
            program,
            args,
            cwd,
            env,
            // §5.4: required, and a timeout is what ends the process.
            timeout_ms: get_uint(&m, "timeout_ms")?.ok_or("`timeout_ms` is required")?,
            max_output_bytes: get_uint(&m, "max_output_bytes")?,
            idempotency_key,
        })
    }

    pub fn to_entity(&self) -> Result<Entity, String> {
        let mut e = start_entries(
            &self.program,
            &self.args,
            &self.cwd,
            &self.env,
            &self.idempotency_key,
        );
        e.push(("timeout_ms", Value::from(self.timeout_ms)));
        if let Some(m) = self.max_output_bytes {
            e.push(("max_output_bytes", Value::from(m)));
        }
        entity_of(TYPE_RUN, &map(e))
    }

    /// Whether `record` is what this request would have started (13.1: a repeat with different
    /// parameters is refused). Judged on what the record keeps; the env's values and the bounds are
    /// not persisted, so a repeat is compared on the program, its arguments, its directory and the
    /// names of its variables.
    pub fn matches(&self, record: &ProcessRecord) -> bool {
        record.terminal.is_none()
            && record.program == self.program
            && record.args == self.args
            && record.cwd == self.cwd
            && record.env_names == self.env.keys().cloned().collect::<Vec<_>>()
    }
}

/// The overflow a `spawn` may declare (append-log rule 8). Only `drop-oldest`: `pause` has no release a
/// reader can perform (`A-HP-2` item 2, R-13i-2), so a watched process would stop at the bound for good.
pub const OVERFLOW_DROP_OLDEST: &str = "drop-oldest";
pub const OVERFLOW_PAUSE: &str = "pause";

/// `spawn`'s params (§5.1, 13.1): a long-lived program, with pipes or a terminal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpawnRequest {
    pub program: String,
    pub args: Vec<String>,
    pub cwd: Option<String>,
    pub env: BTreeMap<String, String>,
    pub terminal: Option<Terminal>,
    /// `(max_bytes, max_ms)`, within the peer's bounds.
    pub cut: Option<(u64, u64)>,
    /// `(max_bytes, overflow)`.
    pub retain: Option<(u64, String)>,
    /// Absent: none — detached, if the peer allows it (§5.4).
    pub idle_hangup_ms: Option<u64>,
    pub idempotency_key: String,
}

impl SpawnRequest {
    pub fn decode(params: &Entity) -> Result<Self, String> {
        let m = decode(params, TYPE_SPAWN)?;
        let (program, args, cwd, env, idempotency_key) = decode_start(&m)?;
        let pair = |key: &str, a: &str, b: &str| -> Result<Option<(Value, Value)>, String> {
            match get(&m, key) {
                None => Ok(None),
                Some(Value::Map(p)) => Ok(Some((
                    get(p, a)
                        .cloned()
                        .ok_or(format!("`{key}.{a}` is required"))?,
                    get(p, b)
                        .cloned()
                        .ok_or(format!("`{key}.{b}` is required"))?,
                ))),
                Some(_) => Err(format!("`{key}` is not a map")),
            }
        };
        let uint = |v: &Value, what: &str| -> Result<u64, String> {
            v.as_integer()
                .and_then(|i| u64::try_from(i128::from(i)).ok())
                .ok_or(format!("`{what}` is not an unsigned integer"))
        };
        let cut = match pair("cut", "max_bytes", "max_ms")? {
            None => None,
            Some((b, t)) => Some((uint(&b, "cut.max_bytes")?, uint(&t, "cut.max_ms")?)),
        };
        let retain = match pair("retain", "max_bytes", "overflow")? {
            None => None,
            Some((b, o)) => Some((
                uint(&b, "retain.max_bytes")?,
                o.as_text()
                    .ok_or("`retain.overflow` is not text")?
                    .to_string(),
            )),
        };
        Ok(SpawnRequest {
            program,
            args,
            cwd,
            env,
            terminal: get(&m, "terminal").map(Terminal::decode).transpose()?,
            cut,
            retain,
            idle_hangup_ms: get_uint(&m, "idle_hangup_ms")?,
            idempotency_key,
        })
    }

    pub fn to_entity(&self) -> Result<Entity, String> {
        let mut e = start_entries(
            &self.program,
            &self.args,
            &self.cwd,
            &self.env,
            &self.idempotency_key,
        );
        if let Some(t) = &self.terminal {
            e.push(("terminal", t.to_value()));
        }
        if let Some((b, t)) = self.cut {
            e.push((
                "cut",
                map(vec![
                    ("max_bytes", Value::from(b)),
                    ("max_ms", Value::from(t)),
                ]),
            ));
        }
        if let Some((b, o)) = &self.retain {
            e.push((
                "retain",
                map(vec![("max_bytes", Value::from(*b)), ("overflow", text(o))]),
            ));
        }
        if let Some(i) = self.idle_hangup_ms {
            e.push(("idle_hangup_ms", Value::from(i)));
        }
        entity_of(TYPE_SPAWN, &map(e))
    }

    /// 13.1 for `spawn`: the record a repeated key caused is this request's.
    pub fn matches(&self, record: &ProcessRecord) -> bool {
        record.terminal == self.terminal
            && record.program == self.program
            && record.args == self.args
            && record.cwd == self.cwd
            && record.env_names == self.env.keys().cloned().collect::<Vec<_>>()
    }
}

/// `input`'s params (§5.3): bytes for standard input, or its end, numbered by the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputRequest {
    pub seq: u64,
    pub bytes: Option<Vec<u8>>,
    pub close: bool,
}

impl InputRequest {
    pub fn decode(params: &Entity) -> Result<Self, String> {
        let m = decode(params, TYPE_INPUT)?;
        let bytes = match get(&m, "bytes") {
            None => None,
            Some(Value::Bytes(b)) => Some(b.clone()),
            Some(_) => return Err("`bytes` is not a byte string".into()),
        };
        let close = match get(&m, "close") {
            None => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => return Err("`close` is not a boolean".into()),
        };
        // §5.1 makes `bytes` and `close` both optional and refuses neither's absence: an `input`
        // carrying only its `seq` is a sequenced no-op, which takes its place in the caller's order.
        Ok(InputRequest {
            seq: get_uint(&m, "seq")?.ok_or("`seq` is required")?,
            bytes,
            close,
        })
    }

    pub fn to_entity(&self) -> Result<Entity, String> {
        let mut e = vec![("seq", Value::from(self.seq))];
        if let Some(b) = &self.bytes {
            e.push(("bytes", Value::Bytes(b.clone())));
        }
        if self.close {
            e.push(("close", Value::Bool(true)));
        }
        entity_of(TYPE_INPUT, &map(e))
    }
}

/// `resize`'s params (§5.1).
pub fn decode_resize(params: &Entity) -> Result<(u16, u16), String> {
    let m = decode(params, TYPE_RESIZE)?;
    Ok((size(&m, "cols")?, size(&m, "rows")?))
}

pub fn resize_params(cols: u16, rows: u16) -> Result<Entity, String> {
    entity_of(
        TYPE_RESIZE,
        &map(vec![
            ("cols", Value::from(cols)),
            ("rows", Value::from(rows)),
        ]),
    )
}

/// §5.1's signals by name, as a caller writes them in [`signal_params`].
pub const SIGNAL_INTERRUPT: &str = "interrupt";
pub const SIGNAL_TERMINATE: &str = "terminate";
pub const SIGNAL_HANGUP: &str = "hangup";
pub const SIGNAL_KILL: &str = "kill";

/// §5.1's signals, named by meaning, and the host signal each is.
#[cfg(not(target_arch = "wasm32"))]
pub const SIGNALS: [(&str, i32); 4] = [
    (SIGNAL_INTERRUPT, SIGINT),
    (SIGNAL_TERMINATE, SIGTERM),
    (SIGNAL_HANGUP, SIGHUP),
    (SIGNAL_KILL, SIGKILL),
];

#[cfg(all(not(target_arch = "wasm32"), unix))]
pub(crate) use libc::{SIGHUP, SIGINT, SIGKILL, SIGTERM};
// Windows has none of these to send: the POSIX numbers, as names the bridge reads
// (`exec::signal_group`).
#[cfg(all(not(target_arch = "wasm32"), not(unix)))]
pub(crate) const SIGHUP: i32 = 1;
#[cfg(all(not(target_arch = "wasm32"), not(unix)))]
pub(crate) const SIGINT: i32 = 2;
#[cfg(all(not(target_arch = "wasm32"), not(unix)))]
pub(crate) const SIGKILL: i32 = 9;
#[cfg(all(not(target_arch = "wasm32"), not(unix)))]
pub(crate) const SIGTERM: i32 = 15;

/// `signal`'s params (§5.1): one of [`SIGNALS`] by name.
#[cfg(not(target_arch = "wasm32"))]
pub fn decode_signal(params: &Entity) -> Result<(&'static str, i32), String> {
    let m = decode(params, TYPE_SIGNAL)?;
    let name = req_text(&m, "signal")?;
    SIGNALS
        .iter()
        .find(|(n, _)| *n == name)
        .copied()
        .ok_or_else(|| format!("`signal` `{name}` is none of interrupt, terminate, hangup, kill"))
}

pub fn signal_params(name: &str) -> Result<Entity, String> {
    entity_of(TYPE_SIGNAL, &map(vec![("signal", text(name))]))
}

/// `input`'s answer (§5.1; go's shape, `-13-i` §2): accepted or not, the caller's next expected `seq`,
/// and the state of a process that has ended.
pub fn input_result_entity(
    accepted: bool,
    next_seq: u64,
    state: Option<&str>,
) -> Result<Entity, String> {
    let mut m = vec![
        ("accepted", Value::Bool(accepted)),
        ("next_seq", Value::from(next_seq)),
    ];
    if let Some(s) = state {
        m.push(("state", text(s)));
    }
    entity_of(TYPE_INPUT_RESULT, &map(m))
}

/// §4.4: a variable name a process may be given — the POSIX portable set, never `=` or NUL.
fn is_env_name(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with(|c: char| c.is_ascii_digit())
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// The process record at `host/process/{prefix}{id}` (§5.1, 13.1, Am. 7 18.2). `id` is the one segment
/// the bridge minted, never the prefix with it (Am. 9 20.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessRecord {
    pub id: String,
    /// Am. 5 16.3: the request's author, as a peer id. It records who asked and authorizes nothing.
    pub author: String,
    /// The capability the caller presented (§4.5); absent for the peer's own act, which presents none.
    pub capability: Option<Hash>,
    pub idempotency_key: String,
    pub program: String,
    pub args: Vec<String>,
    pub cwd: Option<String>,
    pub env_names: Vec<String>,
    /// §5.1: the terminal a `spawn` attached, as it was started (a `resize` does not rewrite it).
    pub terminal: Option<Terminal>,
    pub started_at: u64,
    pub state: String,
    pub ended_at: Option<u64>,
    pub exit_code: Option<i64>,
    pub signal: Option<String>,
    pub ended_by: Option<String>,
}

impl ProcessRecord {
    pub fn is_ended(&self) -> bool {
        self.ended_at.is_some()
    }

    /// The end fields, as the output log's `end` record carries them (§5.2: *"ends the log with the
    /// process record's end fields"*).
    pub fn end_value(&self) -> Value {
        let mut m = vec![("state", text(&self.state))];
        if let Some(t) = self.ended_at {
            m.push(("ended_at", Value::from(t)));
        }
        if let Some(c) = self.exit_code {
            m.push(("exit_code", Value::from(c)));
        }
        if let Some(s) = &self.signal {
            m.push(("signal", text(s)));
        }
        if let Some(b) = &self.ended_by {
            m.push(("ended_by", text(b)));
        }
        map(m)
    }

    pub fn to_value(&self) -> Value {
        let mut m = vec![
            ("id", text(&self.id)),
            ("author", text(&self.author)),
            ("idempotency_key", text(&self.idempotency_key)),
            ("program", text(&self.program)),
            (
                "args",
                Value::Array(self.args.iter().map(|a| text(a)).collect()),
            ),
            (
                "env_names",
                Value::Array(self.env_names.iter().map(|a| text(a)).collect()),
            ),
            ("started_at", Value::from(self.started_at)),
            ("state", text(&self.state)),
        ];
        if let Some(h) = &self.capability {
            m.push(("capability", Value::Bytes(h.to_bytes())));
        }
        if let Some(c) = &self.cwd {
            m.push(("cwd", text(c)));
        }
        if let Some(t) = &self.terminal {
            m.push(("terminal", t.to_value()));
        }
        if let Some(t) = self.ended_at {
            m.push(("ended_at", Value::from(t)));
        }
        if let Some(c) = self.exit_code {
            m.push(("exit_code", Value::from(c)));
        }
        if let Some(s) = &self.signal {
            m.push(("signal", text(s)));
        }
        if let Some(b) = &self.ended_by {
            m.push(("ended_by", text(b)));
        }
        map(m)
    }

    pub fn to_entity(&self) -> Result<Entity, String> {
        entity_of(TYPE_RECORD, &self.to_value())
    }

    pub fn from_entity(e: &Entity) -> Result<Self, String> {
        Self::from_map(&decode(e, TYPE_RECORD)?)
    }

    pub fn from_value(v: &Value) -> Result<Self, String> {
        match v {
            Value::Map(m) => Self::from_map(m),
            _ => Err("a process record is a map".into()),
        }
    }

    fn from_map(m: &[(Value, Value)]) -> Result<Self, String> {
        let texts = |key: &str| -> Result<Vec<String>, String> {
            match get(m, key) {
                None => Ok(Vec::new()),
                Some(Value::Array(a)) => a
                    .iter()
                    .map(|v| v.as_text().map(str::to_string))
                    .collect::<Option<Vec<_>>>()
                    .ok_or_else(|| format!("`{key}` holds a member that is not text")),
                Some(_) => Err(format!("`{key}` is not an array")),
            }
        };
        let exit_code = match get(m, "exit_code") {
            None => None,
            Some(Value::Integer(i)) => {
                Some(i64::try_from(i128::from(*i)).map_err(|_| "`exit_code` is out of range")?)
            }
            Some(_) => return Err("`exit_code` is not an integer".into()),
        };
        let capability = match get(m, "capability") {
            None => None,
            Some(Value::Bytes(b)) => {
                Some(Hash::from_bytes(b).map_err(|e| format!("`capability`: {e}"))?)
            }
            Some(_) => return Err("`capability` is not a system/hash".into()),
        };
        Ok(ProcessRecord {
            id: req_text(m, "id")?,
            // A record this host wrote before Am. 5 named the field `owner`; still read, so a restart
            // marks it `lost` (§5.4) rather than skipping it. Written only as `author`.
            author: req_text(m, "author").or_else(|_| req_text(m, "owner"))?,
            capability,
            idempotency_key: req_text(m, "idempotency_key")?,
            program: req_text(m, "program")?,
            args: texts("args")?,
            cwd: get_text(m, "cwd")?,
            env_names: texts("env_names")?,
            terminal: get(m, "terminal").map(Terminal::decode).transpose()?,
            started_at: get_uint(m, "started_at")?.ok_or("`started_at` is required")?,
            state: req_text(m, "state")?,
            ended_at: get_uint(m, "ended_at")?,
            exit_code,
            signal: get_text(m, "signal")?,
            ended_by: get_text(m, "ended_by")?,
        })
    }
}

/// An output item (§5.2): a byte segment naming its channel, inline. (A segment beyond a page's bound
/// would be a blob by hash; a pipe read never exceeds the bound this bridge sets.)
pub fn output_item(channel: &str, bytes: &[u8]) -> Value {
    map(vec![
        ("bytes", Value::Bytes(bytes.to_vec())),
        ("channel", text(channel)),
    ])
}

/// Am. 11 22.2's `resize-item`: the size the bridge applied to the terminal at this point in its log.
pub fn resize_item(cols: u16, rows: u16) -> Value {
    map(vec![
        ("channel", text(CHANNEL_RESIZE)),
        ("cols", Value::from(cols)),
        ("rows", Value::from(rows)),
    ])
}

/// `run`'s answer: the process record, ended, with its output inline when the total is within
/// `max_output_bytes`, and always the output log's prefix (§5.2's last bullet).
pub fn result_entity(
    record: &ProcessRecord,
    log: &str,
    output: Option<&[Value]>,
) -> Result<Entity, String> {
    let mut m = vec![("log", text(log)), ("record", record.to_value())];
    if let Some(items) = output {
        m.push(("output", Value::Array(items.to_vec())));
    }
    entity_of(TYPE_RESULT, &map(m))
}

// ── the caller's half: what the bridge answers and writes, read back ─────────────────────────────

/// What `run` and `spawn` answer (`host/process/result`), as a caller reads it.
#[derive(Debug, Clone, PartialEq)]
pub struct Answer {
    /// The process record as of the answer: ended for a `run`, `running` for a `spawn`.
    pub record: ProcessRecord,
    /// The output log's prefix (§5.2): a head here, pages at `{log}/{n}`.
    pub log: String,
    /// `run` only: the output inline, when it was within `max_output_bytes`.
    pub output: Option<Vec<Value>>,
}

impl Answer {
    pub fn decode(answer: &Entity) -> Result<Self, String> {
        let m = decode(answer, TYPE_RESULT)?;
        let record = ProcessRecord::from_value(get(&m, "record").ok_or("`record` is required")?)?;
        let output = match get(&m, "output") {
            None => None,
            Some(Value::Array(items)) => Some(items.clone()),
            Some(_) => return Err("`output` is not an array".into()),
        };
        Ok(Answer {
            record,
            log: req_text(&m, "log")?,
            output,
        })
    }
}

/// What `input` answers (`host/process/input-result`), as a caller reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputAnswer {
    pub accepted: bool,
    /// The `seq` this caller sends next (§5.3: each caller numbers its own input from 0).
    pub next_seq: u64,
    /// Present when the process has ended: input reaches nothing any more.
    pub state: Option<String>,
}

impl InputAnswer {
    pub fn decode(answer: &Entity) -> Result<Self, String> {
        let m = decode(answer, TYPE_INPUT_RESULT)?;
        let accepted = match get(&m, "accepted") {
            Some(Value::Bool(b)) => *b,
            _ => return Err("`accepted` is required and true or false".into()),
        };
        Ok(InputAnswer {
            accepted,
            next_seq: get_uint(&m, "next_seq")?.ok_or("`next_seq` is required")?,
            state: get_text(&m, "state")?,
        })
    }
}

/// One output item read back (§5.2): its channel and its bytes.
pub type OutputItem = (String, Vec<u8>);

/// One output item read back, of either kind (Am. 11 22.2): a byte segment, or the size the terminal
/// took at this point. Bytes after a `Resize` were read at its size.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item {
    Bytes { channel: String, bytes: Vec<u8> },
    Resize { cols: u16, rows: u16 },
}

/// One output item read back, of either kind.
pub fn decode_item(item: &Value) -> Result<Item, String> {
    let Value::Map(m) = item else {
        return Err("an output item is not a map".into());
    };
    let channel = req_text(m, "channel")?;
    if channel == CHANNEL_RESIZE {
        return Ok(Item::Resize {
            cols: size(m, "cols")?,
            rows: size(m, "rows")?,
        });
    }
    let bytes = match get(m, "bytes") {
        Some(Value::Bytes(b)) => b.clone(),
        _ => return Err("an output item carries no inline `bytes`".into()),
    };
    Ok(Item::Bytes { channel, bytes })
}

/// One byte item read back (§5.2). A `resize` item is not one: [`decode_item`] reads both.
pub fn decode_output_item(item: &Value) -> Result<OutputItem, String> {
    match decode_item(item)? {
        Item::Bytes { channel, bytes } => Ok((channel, bytes)),
        Item::Resize { .. } => Err("a `resize` item carries no bytes (Am. 11 22.2)".into()),
    }
}

/// An output page (`host/process/output-page`) read back: its number and every item, in order.
pub fn decode_output_page_items(page: &Entity) -> Result<(u64, Vec<Item>), String> {
    let m = decode(page, TYPE_OUTPUT_PAGE)?;
    let n = get_uint(&m, "page")?.ok_or("`page` is required")?;
    let items = match get(&m, "items") {
        Some(Value::Array(items)) => items
            .iter()
            .map(decode_item)
            .collect::<Result<Vec<_>, _>>()?,
        None => Vec::new(),
        Some(_) => return Err("`items` is not an array".into()),
    };
    Ok((n, items))
}

/// An output page read back as its bytes: its number and its byte items, in order. **A `resize` item
/// is passed over** (Am. 11 22.2): a reader drawing at its own window's size reads a resized
/// terminal's page as it read one before resize items existed. A reader taking the terminal's size
/// reads [`decode_output_page_items`].
pub fn decode_output_page(page: &Entity) -> Result<(u64, Vec<OutputItem>), String> {
    let (n, items) = decode_output_page_items(page)?;
    let bytes = items
        .into_iter()
        .filter_map(|i| match i {
            Item::Bytes { channel, bytes } => Some((channel, bytes)),
            Item::Resize { .. } => None,
        })
        .collect();
    Ok((n, bytes))
}

/// A terminal's screen (Am. 11 22.4, `host/process/screen`): the state after item `item` of page
/// `page`, as VT bytes that rebuild it in a fresh terminal of `cols` × `rows`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Screen {
    pub page: u64,
    pub item: u64,
    /// The size in effect after that item.
    pub cols: u16,
    pub rows: u16,
    /// Inline. (A screen over a page's bound would be a blob by hash; this bridge writes it inline.)
    pub bytes: Vec<u8>,
    /// Lines above the screen the bytes carry.
    pub scrollback: u64,
    /// From [`SCREEN_ITEMS`], what the bytes do not carry. Empty is absent on the wire.
    pub omitted: Vec<String>,
    /// The emulator read every byte from the process's start.
    pub whole: bool,
    pub written_at: u64,
}

impl Screen {
    pub fn to_entity(&self) -> Result<Entity, String> {
        let mut m = vec![
            ("bytes", Value::Bytes(self.bytes.clone())),
            ("cols", Value::from(self.cols)),
            ("item", Value::from(self.item)),
            ("page", Value::from(self.page)),
            ("rows", Value::from(self.rows)),
            ("scrollback", Value::from(self.scrollback)),
            ("whole", Value::Bool(self.whole)),
            ("written_at", Value::from(self.written_at)),
        ];
        if !self.omitted.is_empty() {
            let omitted = self.omitted.iter().map(|o| text(o)).collect();
            m.push(("omitted", Value::Array(omitted)));
        }
        entity_of(TYPE_SCREEN, &map(m))
    }

    pub fn decode(screen: &Entity) -> Result<Self, String> {
        let m = decode(screen, TYPE_SCREEN)?;
        let uint = |k: &str| get_uint(&m, k)?.ok_or_else(|| format!("`{k}` is required"));
        let bytes = match get(&m, "bytes") {
            Some(Value::Bytes(b)) => b.clone(),
            _ => return Err("a screen carries no inline `bytes`".into()),
        };
        let omitted = match get(&m, "omitted") {
            None => Vec::new(),
            Some(Value::Array(a)) => a
                .iter()
                .map(|v| {
                    v.as_text()
                        .map(str::to_string)
                        .ok_or_else(|| "`omitted` holds a non-text member".to_string())
                })
                .collect::<Result<_, _>>()?,
            Some(_) => return Err("`omitted` is not an array".into()),
        };
        let whole = match get(&m, "whole") {
            Some(Value::Bool(b)) => *b,
            _ => return Err("`whole` is required and true or false".into()),
        };
        Ok(Screen {
            page: uint("page")?,
            item: uint("item")?,
            cols: size(&m, "cols")?,
            rows: size(&m, "rows")?,
            bytes,
            scrollback: uint("scrollback")?,
            omitted,
            whole,
            written_at: uint("written_at")?,
        })
    }
}

// ── encoding helpers ──────────────────────────────────────────────────────────────────────────────

pub(crate) fn text(s: &str) -> Value {
    Value::Text(s.to_string())
}

pub(crate) fn map(entries: Vec<(&str, Value)>) -> Value {
    Value::Map(entries.into_iter().map(|(k, v)| (text(k), v)).collect())
}

pub(crate) fn entity_of(entity_type: &str, value: &Value) -> Result<Entity, String> {
    Entity::new(entity_type, entity_ecf::to_ecf(value)).map_err(|e| format!("{entity_type}: {e}"))
}

pub(crate) fn decode(entity: &Entity, entity_type: &str) -> Result<Vec<(Value, Value)>, String> {
    if entity.entity_type != entity_type {
        return Err(format!(
            "expected a {entity_type}, found a {}",
            entity.entity_type
        ));
    }
    match ciborium::from_reader::<Value, _>(entity.data.as_slice()) {
        Ok(Value::Map(m)) => Ok(m),
        Ok(_) => Err(format!("{entity_type}: data is not a map")),
        Err(e) => Err(format!("{entity_type}: {e}")),
    }
}

pub(crate) fn get<'a>(m: &'a [(Value, Value)], key: &str) -> Option<&'a Value> {
    m.iter()
        .find(|(k, _)| k.as_text() == Some(key))
        .map(|(_, v)| v)
        // A present CBOR null on an optional member is absent (core §1).
        .filter(|v| !v.is_null())
}

fn get_text(m: &[(Value, Value)], key: &str) -> Result<Option<String>, String> {
    match get(m, key) {
        None => Ok(None),
        Some(Value::Text(s)) => Ok(Some(s.clone())),
        Some(_) => Err(format!("`{key}` is not text")),
    }
}

fn req_text(m: &[(Value, Value)], key: &str) -> Result<String, String> {
    get_text(m, key)?.ok_or_else(|| format!("`{key}` is required"))
}

fn get_uint(m: &[(Value, Value)], key: &str) -> Result<Option<u64>, String> {
    match get(m, key) {
        None => Ok(None),
        Some(Value::Integer(i)) => u64::try_from(i128::from(*i))
            .map(Some)
            .map_err(|_| format!("`{key}` is not an unsigned integer")),
        Some(_) => Err(format!("`{key}` is not an unsigned integer")),
    }
}

#[cfg(test)]
mod caller_half {
    use super::*;

    fn record(state: &str) -> ProcessRecord {
        ProcessRecord {
            id: "p1".into(),
            author: "author".into(),
            capability: None,
            idempotency_key: "k".into(),
            program: "/bin/sh".into(),
            args: vec!["-i".into()],
            cwd: None,
            env_names: vec![],
            terminal: Some(Terminal {
                cols: 80,
                rows: 24,
                term: "xterm-256color".into(),
            }),
            started_at: 1,
            state: state.into(),
            ended_at: None,
            exit_code: None,
            signal: None,
            ended_by: None,
        }
    }

    #[test]
    fn a_spawn_answer_reads_back_as_written() {
        let r = record(STATE_RUNNING);
        let e = result_entity(&r, "/p/host/process/p1/output", None).unwrap();
        let a = Answer::decode(&e).unwrap();
        assert_eq!(a.record, r);
        assert_eq!(a.log, "/p/host/process/p1/output");
        assert_eq!(a.output, None);
        let items = vec![output_item(CHANNEL_TERMINAL, b"hi")];
        let e = result_entity(&r, "/l", Some(&items)).unwrap();
        assert_eq!(Answer::decode(&e).unwrap().output, Some(items));
    }

    #[test]
    fn an_input_answer_reads_back_as_written() {
        let e = input_result_entity(true, 3, None).unwrap();
        assert_eq!(
            InputAnswer::decode(&e).unwrap(),
            InputAnswer {
                accepted: true,
                next_seq: 3,
                state: None
            }
        );
        let e = input_result_entity(false, 0, Some(STATE_EXITED)).unwrap();
        assert_eq!(
            InputAnswer::decode(&e).unwrap().state.as_deref(),
            Some(STATE_EXITED)
        );
    }

    /// Am. 11 22.2: a `resize` item reads back as one, among the bytes, in place; the byte reader
    /// passes over it, and reading it as a byte item is refused rather than read as empty bytes.
    #[test]
    fn a_resize_item_reads_back_in_place_and_the_byte_reader_passes_over_it() {
        let items = vec![
            output_item(CHANNEL_TERMINAL, b"at 80"),
            resize_item(100, 30),
            output_item(CHANNEL_TERMINAL, b"at 100"),
        ];
        let page = entity_of(
            TYPE_OUTPUT_PAGE,
            &map(vec![
                ("items", Value::Array(items.clone())),
                ("page", Value::from(4u64)),
            ]),
        )
        .unwrap();
        let (n, all) = decode_output_page_items(&page).unwrap();
        assert_eq!(n, 4);
        assert_eq!(
            all[1],
            Item::Resize {
                cols: 100,
                rows: 30
            }
        );
        let (_, bytes) = decode_output_page(&page).unwrap();
        assert_eq!(
            bytes,
            vec![
                (CHANNEL_TERMINAL.to_string(), b"at 80".to_vec()),
                (CHANNEL_TERMINAL.to_string(), b"at 100".to_vec()),
            ]
        );
        assert!(decode_output_item(&items[1]).is_err());
        // A size of 0 is no size.
        assert!(decode_item(&resize_item(0, 30)).is_err());
    }

    /// Am. 11 22.4: a screen reads back as written; an empty `omitted` is absent, never `[]`.
    #[test]
    fn a_screen_reads_back_and_omits_an_empty_omitted() {
        let mut s = Screen {
            page: 7,
            item: 3,
            cols: 80,
            rows: 24,
            bytes: b"\x1b[?1049hx".to_vec(),
            scrollback: 12,
            omitted: Vec::new(),
            whole: true,
            written_at: 5,
        };
        let e = s.to_entity().unwrap();
        assert_eq!(e.entity_type, TYPE_SCREEN);
        assert!(decode(&e, TYPE_SCREEN)
            .unwrap()
            .iter()
            .all(|(k, _)| k.as_text() != Some("omitted")));
        assert_eq!(Screen::decode(&e).unwrap(), s);
        s.omitted = vec!["title".into()];
        assert_eq!(Screen::decode(&s.to_entity().unwrap()).unwrap(), s);
    }

    #[test]
    fn an_output_page_reads_back_its_items_in_order() {
        let page = entity_sdk_append_log::Page {
            page: 4,
            items: vec![
                output_item(CHANNEL_TERMINAL, b"ab"),
                output_item(CHANNEL_TERMINAL, b"\x1b[0m"),
            ],
            written_at: 9,
        };
        let e = entity_of(TYPE_OUTPUT_PAGE, &page.to_value()).unwrap();
        let (n, items) = decode_output_page(&e).unwrap();
        assert_eq!(n, 4);
        assert_eq!(
            items,
            vec![
                (CHANNEL_TERMINAL.to_string(), b"ab".to_vec()),
                (CHANNEL_TERMINAL.to_string(), b"\x1b[0m".to_vec()),
            ]
        );
        // A head is not a page.
        let head = entity_of(TYPE_OUTPUT_HEAD, &page.to_value()).unwrap();
        assert!(decode_output_page(&head).is_err());
    }
}
