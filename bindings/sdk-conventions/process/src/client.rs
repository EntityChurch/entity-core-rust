//! ⭐ **A caller of another peer's `host/process`, over dispatch** — what every client of a process
//! runs: a terminal pane in a page, a command line attaching to a shell, an agent. Each operation is
//! one dispatch to the host; [`next_output`] is the step every client repeats to follow the output.
//!
//! ⛔ **Every operation's error is an [`OpError`]**: the host's refusal arrives as its `status`, `code`
//! and words ([`OpError::Answered`]), apart from *could not ask*, *nothing was sent* and *the answer
//! could not be read*. A verb, a pane and an agent branch on [`OpError::status`] and
//! [`OpError::code`], never on the sentence (core-rust `CR-14h-2`).
//!
//! Over [`entity_sdk_dispatch::DispatchHandle`], so it runs on every arm that has one: a native peer
//! (`DispatchHandle::Direct` over a `PeerContext`) and a page, either arm. It holds no state and starts
//! no task: the caller's state is [`crate::caller`]'s `InputQueue` and `OutputFollower`, and the
//! runtime is the caller's.

use entity_capability::ResourceTarget;
use entity_entity::Entity;
use entity_handler::ExecuteOptions;
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_dispatch::op_error::OpError;

use crate::caller::OutputFollower;
use crate::records::{
    self, Answer, InputAnswer, InputRequest, ProcessRecord, SpawnRequest, Terminal,
};
use crate::{OP_INPUT, OP_RESIZE, OP_SIGNAL, OP_SPAWN, OUTPUT_PATTERN, PATTERN};

/// The terminal type an interactive client emulates and the program is told (`TERM`).
pub const TERM: &str = "xterm-256color";

/// The output's cut for an interactive client, `(max_bytes, max_ms)`: a page closes this long after
/// its first byte, so `max_ms` is latency on every echo. 10 ms is the bridge's floor (30 ms, its
/// terminal default, measured 20 ms slower per keystroke).
pub const INTERACTIVE_CUT: (u64, u64) = (16 * 1024, 10);

fn handler_uri(host: &str) -> String {
    format!("entity://{host}/{PATTERN}")
}

fn on(path: &str) -> ExecuteOptions {
    ExecuteOptions {
        resource: Some(ResourceTarget {
            targets: vec![path.to_string()],
            exclude: vec![],
        }),
        ..Default::default()
    }
}

async fn call(
    dispatch: &DispatchHandle,
    host: &str,
    op: &str,
    params: Entity,
    opts: ExecuteOptions,
) -> Result<Entity, OpError> {
    let r = entity_sdk_dispatch::remote_read::remote_execute(
        dispatch,
        handler_uri(host),
        op.into(),
        params,
        opts,
    )
    .await?;
    OpError::ok(r)
}

/// `system/tree get` at `path`: the host's `404` is its answer, kept typed ([`absent`]).
async fn tree_get(dispatch: &DispatchHandle, host: &str, path: &str) -> Result<Entity, OpError> {
    let empty = Entity::new("system/empty", entity_ecf::to_ecf(&entity_ecf::Value::Null))
        .map_err(OpError::invalid)?;
    let r = entity_sdk_dispatch::remote_read::remote_execute(
        dispatch,
        format!("entity://{host}/system/tree"),
        "get".into(),
        empty,
        on(path),
    )
    .await?;
    OpError::ok(r)
}

/// The host answered `404`: nothing at the path, which a log page dropped under the retain bound
/// may ordinarily be. Any other error stays one.
fn absent(r: Result<Entity, OpError>) -> Result<Option<Entity>, OpError> {
    match r {
        Err(OpError::Answered { status: 404, .. }) => Ok(None),
        r => r.map(Some),
    }
}

/// How long a host keeps a terminal nobody watches (§5.4). A pane watches its output while it is
/// open, so this is the time after the window closes, or the page goes away, before it is hung up.
pub const IDLE_HANGUP_MS: u64 = 60_000;

/// The peer a fully qualified path is on: `/{host}/…` → `host`. `None` for a path with no peer.
pub fn host_of(path: &str) -> Option<&str> {
    path.strip_prefix('/')?
        .split('/')
        .next()
        .filter(|h| !h.is_empty())
}

/// ⛔ **The output log of the process whose record is at `at`** (Am. 8 19.1): `/{host}/host/process/{rel}`
/// → `/{host}/host/process-output/{rel}/output`, a head there and pages at `{log}/{n}`. The log is NOT
/// under the record. For a client that holds only the record's path (attaching to a running process);
/// one that started the process follows its answer's `log`. `None`: `at` names no process record.
pub fn output_log(at: &str) -> Option<String> {
    let host = host_of(at)?;
    let rel = at.strip_prefix(&namespace(host))?;
    (!rel.is_empty() && !rel.ends_with('/'))
        .then(|| format!("/{host}/{OUTPUT_PATTERN}/{rel}/output"))
}

/// The screen beside the output log at `log` (Am. 11 22.4): `{…}/output` → `{…}/screen`. `None`: `log`
/// names no output log.
pub fn screen_of(log: &str) -> Option<String> {
    log.strip_suffix("/output")
        .map(|rel| format!("{rel}/screen"))
}

/// A fresh idempotency key for a start (13.1), `{tag}-{16 hex}`. A caller that retries a start sends
/// the key it made the first time, never a fresh one.
pub fn fresh_key(tag: &str) -> String {
    let bytes = entity_crypto::random_bytes::<8>();
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!("{tag}-{hex}")
}

/// A process record's path on `host` under the empty prefix: `/{host}/host/process/{id}`.
pub fn record_path(host: &str, id: &str) -> String {
    format!("/{host}/{PATTERN}/{id}")
}

/// ⛔ **The record a start under `prefix` made** (Am. 9 20.1): `{prefix}{id}`, `prefix` the start's own
/// resource (`/{host}/host/process/…/`). The record's `id` is the one segment the host minted and never
/// carries the prefix, so a path made from the id alone is another process's.
pub fn record_under(prefix: &str, id: &str) -> String {
    format!("{}/{id}", prefix.trim_end_matches('/'))
}

/// The namespace on `host`, `/{host}/host/process/`: the resource a start names (Am. 5 16.2).
pub fn namespace(host: &str) -> String {
    format!("/{host}/{PATTERN}/")
}

/// ⭐ **Start `program` on `host` attached to a `cols`×`rows` terminal**, cut for interactive use.
/// `idle_hangup_ms`: how long the host keeps it with nobody watching (`None` asks for detached, if the
/// host allows it). `key` is the idempotency key: a repeat starts nothing and answers the same
/// process (13.1).
pub async fn spawn_terminal(
    dispatch: &DispatchHandle,
    host: &str,
    program: &str,
    cols: u16,
    rows: u16,
    idle_hangup_ms: Option<u64>,
    key: &str,
) -> Result<Answer, OpError> {
    let at = namespace(host);
    spawn_terminal_at(dispatch, &at, program, &[], cols, rows, idle_hangup_ms, key).await
}

/// [`spawn_terminal`] under the prefix `at` names (`/{host}/host/process/…/`, its host its first
/// segment), with `args`. Process Am. 7 §18.2: a start names a prefix its caller's grant covers; a
/// host that has not built it accepts only the namespace itself and refuses the rest in its own words.
#[allow(clippy::too_many_arguments)]
pub async fn spawn_terminal_at(
    dispatch: &DispatchHandle,
    at: &str,
    program: &str,
    args: &[String],
    cols: u16,
    rows: u16,
    idle_hangup_ms: Option<u64>,
    key: &str,
) -> Result<Answer, OpError> {
    let host = host_of(at)
        .ok_or_else(|| OpError::Invalid(format!("{at}: not a path on a peer (`/{{peer}}/…`)")))?;
    let req = SpawnRequest {
        program: program.to_string(),
        args: args.to_vec(),
        cwd: None,
        env: Default::default(),
        terminal: Some(Terminal {
            cols: cols.max(1),
            rows: rows.max(1),
            term: TERM.into(),
        }),
        cut: Some(INTERACTIVE_CUT),
        retain: None,
        idle_hangup_ms,
        idempotency_key: key.to_string(),
    };
    let params = req.to_entity().map_err(OpError::invalid)?;
    let answer = call(dispatch, host, OP_SPAWN, params, on(at)).await?;
    Answer::decode(&answer).map_err(OpError::malformed)
}

/// Send `bytes` to the process at `at`, numbered `seq` in this caller's own sequence. **Empty is the
/// sequenced no-op** (15.4): it carries nothing, and its answer names the caller's next `seq`.
pub async fn send_input(
    dispatch: &DispatchHandle,
    host: &str,
    at: &str,
    seq: u64,
    bytes: Vec<u8>,
) -> Result<InputAnswer, OpError> {
    let req = InputRequest {
        seq,
        bytes: (!bytes.is_empty()).then_some(bytes),
        close: false,
    };
    let params = req.to_entity().map_err(OpError::invalid)?;
    let answer = call(dispatch, host, OP_INPUT, params, on(at)).await?;
    InputAnswer::decode(&answer).map_err(OpError::malformed)
}

/// ⭐ **Send `bytes` once, from a caller that keeps no input sequence** — a command line's one
/// `input`. It learns its next `seq` the way 15.4 says (a `seq` 0 with nothing in it, whose answer
/// names the next) and sends under it. ⚠ The sequence is the AUTHOR's: if another caller under the
/// same peer (its open pane) takes that `seq` first, the host applies theirs and answers this as a
/// repeat. A caller that types continuously holds a [`crate::caller::InputQueue`] instead.
pub async fn send_input_once(
    dispatch: &DispatchHandle,
    host: &str,
    at: &str,
    bytes: Vec<u8>,
) -> Result<InputAnswer, OpError> {
    let probe = send_input(dispatch, host, at, 0, Vec::new()).await?;
    if probe.state.is_some() {
        return Ok(probe); // ended: input reaches nothing, and the answer says so
    }
    send_input(dispatch, host, at, probe.next_seq, bytes).await
}

/// The terminal at `at` is now `cols`×`rows`.
pub async fn resize(
    dispatch: &DispatchHandle,
    host: &str,
    at: &str,
    cols: u16,
    rows: u16,
) -> Result<(), OpError> {
    let params = records::resize_params(cols.max(1), rows.max(1)).map_err(OpError::invalid)?;
    call(dispatch, host, OP_RESIZE, params, on(at))
        .await
        .map(|_| ())
}

/// Send `signal` (`records::SIGNAL_*`) to the process at `at`.
pub async fn signal(
    dispatch: &DispatchHandle,
    host: &str,
    at: &str,
    signal: &str,
) -> Result<(), OpError> {
    let params = records::signal_params(signal).map_err(OpError::invalid)?;
    call(dispatch, host, OP_SIGNAL, params, on(at))
        .await
        .map(|_| ())
}

/// Hang up the terminal at `at`: what closing a terminal is, and what ends an interactive shell
/// (it ignores `terminate`).
pub async fn hang_up(dispatch: &DispatchHandle, host: &str, at: &str) -> Result<(), OpError> {
    signal(dispatch, host, at, records::SIGNAL_HANGUP).await
}

/// The process record at `at`. None there is the host's `404`, in its words.
pub async fn read_record(
    dispatch: &DispatchHandle,
    host: &str,
    at: &str,
) -> Result<ProcessRecord, OpError> {
    let e = tree_get(dispatch, host, at).await?;
    ProcessRecord::from_entity(&e).map_err(OpError::malformed)
}

/// ⭐ **A terminal's screen** beside the output log at `log` (Am. 11 22.6 step 1): the state after
/// `(page, item)`, as VT bytes for a fresh terminal of its size. `None`: none is bound — the log has
/// dropped no page yet, so it rebuilds the screen from page 0 (22.4 ①). A reader that finds the
/// screen's page below the head's `oldest` reads it again: a newer one was bound (step 4).
pub async fn read_screen(
    dispatch: &DispatchHandle,
    host: &str,
    log: &str,
) -> Result<Option<records::Screen>, OpError> {
    let path = screen_of(log).ok_or_else(|| OpError::malformed(format!("{log}: no output log")))?;
    match absent(tree_get(dispatch, host, &path).await)? {
        None => Ok(None),
        Some(e) => records::Screen::decode(&e)
            .map(Some)
            .map_err(OpError::malformed),
    }
}

/// What one read of an output log found.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct OutputRead {
    /// Each page read, `(number, its bytes)`, ascending.
    pub pages: Vec<(u64, Vec<u8>)>,
    /// The head says the log has ended: the process has, and nothing more will be written.
    pub ended: bool,
    /// Pages before the head's `oldest` were dropped before this caller read them (the retain bound).
    pub missed: bool,
}

/// ⭐ **Read the output log at `log` from page `from`** (append-log rule 9): the head, then every
/// held page from `from`. The head is authoritative for `ended` and `oldest`.
pub async fn read_output(
    dispatch: &DispatchHandle,
    host: &str,
    log: &str,
    from: u64,
) -> Result<OutputRead, OpError> {
    let head = tree_get(dispatch, host, log).await?;
    let head = entity_sdk_append_log::HeadView::decode(&head, records::TYPE_OUTPUT_HEAD)
        .map_err(OpError::malformed)?;
    let mut read = OutputRead {
        ended: head.ended,
        ..Default::default()
    };
    if head.oldest > from && head.oldest <= head.current {
        read.missed = true;
    }
    if head.oldest > head.current {
        return Ok(read); // nothing held yet (rule 10)
    }
    for n in from.max(head.oldest)..=head.current {
        let Some(page) = absent(tree_get(dispatch, host, &format!("{log}/{n}")).await)? else {
            // Dropped between the head and this read: the next head says so.
            read.missed = true;
            continue;
        };
        let (_, items) = records::decode_output_page(&page).map_err(OpError::malformed)?;
        read.pages
            .push((n, items.into_iter().flat_map(|(_, b)| b).collect()));
    }
    Ok(read)
}

/// What [`next_output`] brought.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Printed {
    /// What the program printed since the follower last held, in order, each byte once.
    pub bytes: Vec<u8>,
    /// The log has ended: the process has.
    pub ended: bool,
    /// Some output was dropped before it was read.
    pub missed: bool,
}

/// ⭐ **The step every client repeats**: read what is new after what `follower` holds, and advance
/// it. A page a notification already brought is not returned twice (the follower drops it).
pub async fn next_output(
    dispatch: &DispatchHandle,
    host: &str,
    follower: &mut OutputFollower,
) -> Result<Printed, OpError> {
    let read = read_output(dispatch, host, follower.log(), follower.next_page()).await?;
    let bytes = follower.take_pages(read.pages);
    if read.ended {
        follower.read_ended();
    }
    Ok(Printed {
        bytes,
        ended: read.ended,
        missed: read.missed,
    })
}

/// How a process ended, as a person reads it: `exit 0`, `hangup`, `lost`.
pub fn ending(record: &ProcessRecord) -> String {
    match (&record.signal, record.exit_code) {
        (Some(signal), _) => signal.clone(),
        (None, Some(code)) => format!("exit {code}"),
        (None, None) => record.state.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record() -> ProcessRecord {
        ProcessRecord {
            id: "p".into(),
            author: "o".into(),
            capability: None,
            idempotency_key: "k".into(),
            program: "/bin/bash".into(),
            args: vec![],
            cwd: None,
            env_names: vec![],
            terminal: None,
            started_at: 0,
            state: records::STATE_EXITED.into(),
            ended_at: Some(1),
            exit_code: Some(0),
            signal: None,
            ended_by: Some("process".into()),
        }
    }

    #[test]
    fn an_ending_reads_as_a_person_says_it() {
        let mut r = record();
        assert_eq!(ending(&r), "exit 0");
        r.signal = Some("hangup".into());
        assert_eq!(
            ending(&r),
            "hangup",
            "a signal names the ending over an exit code"
        );
        r.signal = None;
        r.exit_code = None;
        r.state = "lost".into();
        assert_eq!(ending(&r), "lost");
    }

    #[test]
    fn a_path_names_its_host_and_its_log() {
        assert_eq!(host_of("/H/host/process/7"), Some("H"));
        assert_eq!(host_of("/H"), Some("H"));
        assert_eq!(
            host_of("host/process/7"),
            None,
            "a relative path names no peer"
        );
        assert_eq!(host_of("/"), None);
        assert_eq!(
            output_log("/H/host/process/7").as_deref(),
            Some("/H/host/process-output/7/output"),
            "Am. 8 19.1: the log is its own subtree, never under the record"
        );
        assert_eq!(
            output_log("/H/host/process/bob/7").as_deref(),
            Some("/H/host/process-output/bob/7/output"),
            "the prefix travels into the output's path"
        );
        for not_a_record in [
            "/H/host/process/",
            "/H/host/process/bob/",
            "/H/host/files/7",
            "host/process/7",
        ] {
            assert_eq!(output_log(not_a_record), None, "{not_a_record}");
        }
    }

    #[test]
    fn a_fresh_key_is_tagged_and_never_repeats() {
        let (a, b) = (fresh_key("shell"), fresh_key("shell"));
        assert!(
            a.starts_with("shell-") && a.len() == "shell-".len() + 16,
            "{a}"
        );
        assert_ne!(a, b);
    }

    #[test]
    fn the_paths_are_the_hosts_namespace() {
        assert_eq!(record_path("H", "7"), "/H/host/process/7");
        assert_eq!(namespace("H"), "/H/host/process/");
        assert!(record_path("H", "7").starts_with(&namespace("H")));
        assert_eq!(
            record_under("/H/host/process/bob/", "7"),
            "/H/host/process/bob/7"
        );
        assert_eq!(record_under(&namespace("H"), "7"), record_path("H", "7"));
    }
}
