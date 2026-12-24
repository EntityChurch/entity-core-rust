//! `process <spawn|input|resize|signal|show|output>` — `host/process` extension verbs
//! (`EXTENSION-HOST-PROCESS`; `GUIDE-SHELL-FRAMING` §4.2, Tier E).
//!
//! A terminal is a process record: `spawn` starts a program on a pseudo-terminal, `input` types
//! into it, `resize` and `signal` act on it, and what it prints is an append log under the record.
//! **These verbs are what a window, a command line and a test drive alike**: each sub-op calls the
//! SAME typed op a Terminal window calls, `entity_sdk_process::client`, over the peer's
//! [`DispatchHandle`] (§8.1; D2 — the first verb off `PeerData`), and projects its typed answer to
//! text here. A window renders the same operations through xterm; nothing it does is reachable
//! only from it.
//!
//! **Every sub-op names a path** — `/{host}/host/process/…` — so the host is the path's peer and
//! `cd`, relative paths and `@alias` work as for any other verb. The path is the arg at position 1,
//! expanded at the dispatcher tier. Sub-op names are the extension's operations (§4.5) where one
//! exists (`spawn`, `input`, `resize`, `signal`); `show` and `output` are reads of the record and
//! its log.
//!
//! ```text
//! process spawn <prefix/> <program> [args…] [--cols N] [--rows N] [--idle-ms N]
//! process input <process> [-n] <text…>    a newline is sent after the text unless -n;
//!                                          \n \r \t \\ \xHH are decoded (\x03 is Ctrl-C)
//! process resize <process> <cols> <rows>
//! process signal <process> <interrupt|terminate|hangup|kill>
//! process show <process>
//! process output <process> [from-page]
//! ```

use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_process::client;
use entity_sdk_process::ProcessRecord;
use tokio::sync::mpsc;

use crate::binding::PeerBinding;
use crate::path;
use crate::result::{DispatchChunk, ShellError, VerbOutput};
use crate::runtime::BoxFuture;
use crate::shell::Shell;

/// The signals `process signal` names (§5.1).
pub const SIGNALS: &[&str] = &["interrupt", "terminate", "hangup", "kill"];

/// A terminal's size when `spawn` names none.
pub const DEFAULT_SIZE: (u16, u16) = (80, 24);

/// How long a terminal a verb starts is kept with nobody watching: the client's, which a window
/// starts with too.
pub const DEFAULT_IDLE_HANGUP_MS: u64 = client::IDLE_HANGUP_MS;

const USAGE: &str =
    "process: usage: process <spawn|input|resize|signal|show|output> <path> [args...]";

/// Verb-parser (§8.1): the sub-op router. Every sub-op's path is `args[1]`, already alias-expanded
/// by the dispatcher; it is resolved against the working directory here.
pub fn process<S>(
    shell: &Shell,
    args: &[&str],
    binding: &dyn PeerBinding,
    spawn: S,
) -> Result<VerbOutput, ShellError>
where
    S: FnOnce(BoxFuture<'static, ()>),
{
    let (sub, rest) = args.split_first().ok_or_else(|| ShellError::usage(USAGE))?;
    let (at, rest) = match rest.split_first() {
        Some((at, rest)) => (path::resolve(shell.wd(), at), rest),
        None if SUB_OPS.contains(sub) => {
            return Err(ShellError::usage(format!(
                "process {sub}: needs a process path"
            )))
        }
        None => return Err(unknown(sub)),
    };
    if path::peer_id_of(&at).is_none() {
        return Err(ShellError::usage(format!(
            "process {sub}: {at} is not a path on a peer (`/{{peer}}/host/process/…`)"
        )));
    }
    let pid = shell.peer_id();
    match *sub {
        "spawn" => {
            let (program, argv, cols, rows, idle) = spawn_args(rest)?;
            Ok(spawn_op(
                binding,
                pid,
                prefix(at),
                program,
                argv,
                cols,
                rows,
                Some(idle),
                spawn,
            ))
        }
        "input" => {
            let bytes = input_bytes(rest)?;
            Ok(input_op(binding, pid, at, bytes, spawn))
        }
        "resize" => {
            let [cols, rows] = rest else {
                return Err(ShellError::usage(
                    "process resize: usage: process resize <path> <cols> <rows>",
                ));
            };
            Ok(resize_op(
                binding,
                pid,
                at,
                size("cols", cols)?,
                size("rows", rows)?,
                spawn,
            ))
        }
        "signal" => {
            let [signal] = rest else {
                return Err(ShellError::usage(format!(
                    "process signal: usage: process signal <path> <{}>",
                    SIGNALS.join("|")
                )));
            };
            if !SIGNALS.contains(signal) {
                return Err(ShellError::usage(format!(
                    "process signal: unknown signal '{signal}'. Try: {}.",
                    SIGNALS.join(", ")
                )));
            }
            Ok(signal_op(binding, pid, at, signal.to_string(), spawn))
        }
        "show" => {
            if !rest.is_empty() {
                return Err(ShellError::usage(
                    "process show: usage: process show <path>",
                ));
            }
            Ok(show_op(binding, pid, at, spawn))
        }
        "output" => {
            let from = match rest {
                [] => 0,
                [n] => n.parse::<u64>().map_err(|_| {
                    ShellError::usage(format!(
                        "process output: page '{n}' is not a non-negative integer"
                    ))
                })?,
                _ => {
                    return Err(ShellError::usage(
                        "process output: usage: process output <path> [from-page]",
                    ))
                }
            };
            Ok(output_op(binding, pid, at, from, spawn))
        }
        other => Err(unknown(other)),
    }
}

const SUB_OPS: &[&str] = &["spawn", "input", "resize", "signal", "show", "output"];

fn unknown(sub: &str) -> ShellError {
    ShellError::unknown(format!(
        "process: unknown subcommand '{sub}'. Try: {}.",
        SUB_OPS.join(", ")
    ))
}

/// A start names a prefix, which ends in `/` (process Am. 7 §18.2).
fn prefix(at: String) -> String {
    if at.ends_with('/') {
        at
    } else {
        format!("{at}/")
    }
}

fn size(what: &str, v: &str) -> Result<u16, ShellError> {
    v.parse::<u16>().ok().filter(|n| *n > 0).ok_or_else(|| {
        ShellError::usage(format!("process: {what} '{v}' is not a positive integer"))
    })
}

type SpawnArgs = (String, Vec<String>, u16, u16, u64);

/// `<program> [args…] [--cols N] [--rows N] [--idle-ms N]` — the flags may sit anywhere; every
/// other token after the program is its argument.
fn spawn_args(rest: &[&str]) -> Result<SpawnArgs, ShellError> {
    let (mut cols, mut rows) = DEFAULT_SIZE;
    let mut idle = DEFAULT_IDLE_HANGUP_MS;
    let mut words: Vec<String> = Vec::new();
    let mut i = 0;
    while i < rest.len() {
        let flag = rest[i];
        if matches!(flag, "--cols" | "--rows" | "--idle-ms") {
            let v = rest.get(i + 1).ok_or_else(|| {
                ShellError::usage(format!("process spawn: {flag} needs a number"))
            })?;
            match flag {
                "--cols" => cols = size("cols", v)?,
                "--rows" => rows = size("rows", v)?,
                _ => {
                    idle = v.parse::<u64>().ok().filter(|n| *n > 0).ok_or_else(|| {
                        ShellError::usage(format!(
                            "process spawn: --idle-ms '{v}' is not a positive integer"
                        ))
                    })?
                }
            }
            i += 2;
        } else {
            words.push(flag.to_string());
            i += 1;
        }
    }
    if words.is_empty() {
        return Err(ShellError::usage(
            "process spawn: usage: process spawn <prefix/> <program> [args...] [--cols N] [--rows N] [--idle-ms N]",
        ));
    }
    let program = words.remove(0);
    Ok((program, words, cols, rows, idle))
}

/// `[-n] <text…>`: the words joined by one space, escapes decoded, a newline after unless `-n`.
fn input_bytes(rest: &[&str]) -> Result<Vec<u8>, ShellError> {
    let (newline, words) = match rest.split_first() {
        Some((&"-n", words)) => (false, words),
        _ => (true, rest),
    };
    if words.is_empty() && !newline {
        return Err(ShellError::usage(
            "process input: usage: process input <path> [-n] <text...>",
        ));
    }
    let mut bytes = unescape(&words.join(" "))?;
    if newline {
        bytes.push(b'\n');
    }
    Ok(bytes)
}

/// `\n` `\r` `\t` `\\` `\xHH` — what a line cannot carry otherwise (`\x03` is Ctrl-C, `\x04` Ctrl-D).
pub fn unescape(text: &str) -> Result<Vec<u8>, ShellError> {
    let mut out = Vec::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            let mut buf = [0u8; 4];
            out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            continue;
        }
        match chars.next() {
            Some('n') => out.push(b'\n'),
            Some('r') => out.push(b'\r'),
            Some('t') => out.push(b'\t'),
            Some('\\') => out.push(b'\\'),
            Some('x') => {
                let hex: String = chars.by_ref().take(2).collect();
                let b = u8::from_str_radix(&hex, 16)
                    .ok()
                    .filter(|_| hex.len() == 2)
                    .ok_or_else(|| {
                        ShellError::usage(format!("process input: '\\x{hex}' is not \\xHH"))
                    })?;
                out.push(b);
            }
            Some(other) => {
                return Err(ShellError::usage(format!(
                    "process input: unknown escape '\\{other}'. Try: \\n \\r \\t \\\\ \\xHH."
                )))
            }
            None => {
                return Err(ShellError::usage(
                    "process input: a trailing '\\' escapes nothing",
                ))
            }
        }
    }
    Ok(out)
}

/// Run `fut` on the embedding's runtime and answer its outcome as one `Dispatch` stream.
fn streamed<T, S>(
    echo: String,
    fut: BoxFuture<'static, Result<T, String>>,
    done: impl FnOnce(T) -> String + Send + 'static,
    spawn: S,
) -> VerbOutput
where
    T: Send + 'static,
    S: FnOnce(BoxFuture<'static, ()>),
{
    let (tx, rx) = mpsc::channel::<DispatchChunk>(2);
    let _ = tx.try_send(DispatchChunk::Dispatched(format!("→ {echo}")));
    spawn(Box::pin(async move {
        let chunk = match fut.await {
            Ok(v) => DispatchChunk::Complete(done(v)),
            Err(e) => DispatchChunk::Failed(ShellError::dispatch(format!("✗ {echo} → {e}"))),
        };
        let _ = tx.send(chunk).await;
    }));
    VerbOutput::Dispatch(rx)
}

/// The typed road to the process at `at`: the dispatching peer's handle, and the host the path names.
/// Taken before the future so a binding without one refuses in the verb's own `✗` line.
fn road(
    binding: &dyn PeerBinding,
    peer_id: &str,
    at: &str,
) -> Result<(DispatchHandle, String), String> {
    let handle = binding.dispatch_handle(peer_id)?;
    let host = client::host_of(at)
        .map(str::to_string)
        .ok_or_else(|| format!("{at}: not a path on a peer (`/{{peer}}/host/process/…`)"))?;
    Ok((handle, host))
}

/// Verb-op: start `program` under the prefix `at`, on a `cols`×`rows` terminal.
#[allow(clippy::too_many_arguments)]
pub fn spawn_op<S>(
    binding: &dyn PeerBinding,
    peer_id: &str,
    at: String,
    program: String,
    args: Vec<String>,
    cols: u16,
    rows: u16,
    idle_hangup_ms: Option<u64>,
    spawn: S,
) -> VerbOutput
where
    S: FnOnce(BoxFuture<'static, ()>),
{
    let echo = format!("process spawn {at} {program}");
    let road = road(binding, peer_id, &at);
    let fut: BoxFuture<'static, Result<(String, String, String), String>> = Box::pin(async move {
        let (handle, _) = road?;
        let key = client::fresh_key("shell");
        let a = client::spawn_terminal_at(
            &handle,
            &at,
            &program,
            &args,
            cols,
            rows,
            idle_hangup_ms,
            &key,
        )
        .await?;
        Ok((
            client::record_under(&at, &a.record.id),
            a.record.state,
            a.log,
        ))
    });
    streamed(
        echo,
        fut,
        |(record, state, log)| format!("← started {record}\n  state: {state}\n  output: {log}"),
        spawn,
    )
}

/// Verb-op: type `bytes` into the process at `at`, once.
pub fn input_op<S>(
    binding: &dyn PeerBinding,
    peer_id: &str,
    at: String,
    bytes: Vec<u8>,
    spawn: S,
) -> VerbOutput
where
    S: FnOnce(BoxFuture<'static, ()>),
{
    let echo = format!("process input {at} ({} bytes)", bytes.len());
    let road = road(binding, peer_id, &at);
    let fut: BoxFuture<'static, Result<Option<String>, String>> = Box::pin(async move {
        let (handle, host) = road?;
        Ok(client::send_input_once(&handle, &host, &at, bytes)
            .await?
            .state)
    });
    streamed(
        echo,
        fut,
        |ended| match ended {
            None => "← sent".to_string(),
            Some(state) => format!("← not sent: the process has ended ({state})"),
        },
        spawn,
    )
}

/// Verb-op: the terminal at `at` is now `cols`×`rows`.
pub fn resize_op<S>(
    binding: &dyn PeerBinding,
    peer_id: &str,
    at: String,
    cols: u16,
    rows: u16,
    spawn: S,
) -> VerbOutput
where
    S: FnOnce(BoxFuture<'static, ()>),
{
    let echo = format!("process resize {at} {cols}x{rows}");
    let road = road(binding, peer_id, &at);
    let fut: BoxFuture<'static, Result<(), String>> = Box::pin(async move {
        let (handle, host) = road?;
        Ok(client::resize(&handle, &host, &at, cols, rows).await?)
    });
    streamed(echo, fut, move |()| format!("← {cols}x{rows}"), spawn)
}

/// Verb-op: send `signal` to the process at `at`. `hangup` is what closing a terminal is.
pub fn signal_op<S>(
    binding: &dyn PeerBinding,
    peer_id: &str,
    at: String,
    signal: String,
    spawn: S,
) -> VerbOutput
where
    S: FnOnce(BoxFuture<'static, ()>),
{
    let echo = format!("process signal {at} {signal}");
    let road = road(binding, peer_id, &at);
    let sent = signal.clone();
    let fut: BoxFuture<'static, Result<(), String>> = Box::pin(async move {
        let (handle, host) = road?;
        Ok(client::signal(&handle, &host, &at, &signal).await?)
    });
    streamed(echo, fut, move |()| format!("← {sent} sent"), spawn)
}

/// Verb-op: the record at `at` as labeled rows.
pub fn show_op<S>(binding: &dyn PeerBinding, peer_id: &str, at: String, spawn: S) -> VerbOutput
where
    S: FnOnce(BoxFuture<'static, ()>),
{
    let echo = format!("process show {at}");
    let road = road(binding, peer_id, &at);
    let fut: BoxFuture<'static, Result<ProcessRecord, String>> = Box::pin(async move {
        let (handle, host) = road?;
        Ok(client::read_record(&handle, &host, &at).await?)
    });
    streamed(
        echo,
        fut,
        |r| {
            let rows = record_rows(&r);
            let width = rows.iter().map(|(l, _)| l.len()).max().unwrap_or(0);
            rows.iter()
                .map(|(l, v)| format!("  {l:width$}  {v}"))
                .collect::<Vec<_>>()
                .join("\n")
        },
        spawn,
    )
}

/// A process record as `process show` prints it: what runs, where it stands, and how it ended.
pub fn record_rows(r: &ProcessRecord) -> Vec<(String, String)> {
    let mut rows = vec![
        ("id".to_string(), r.id.clone()),
        (
            "program".to_string(),
            std::iter::once(r.program.as_str())
                .chain(r.args.iter().map(String::as_str))
                .collect::<Vec<_>>()
                .join(" "),
        ),
        ("state".to_string(), r.state.clone()),
        ("started by".to_string(), r.author.clone()),
    ];
    if let Some(t) = &r.terminal {
        rows.push((
            "terminal".into(),
            format!("{}x{} {}", t.cols, t.rows, t.term),
        ));
    }
    if r.is_ended() {
        rows.push(("ended".into(), client::ending(r)));
    }
    rows
}

/// Verb-op: what the process at `at` printed, from page `from`. The bytes are shown as text (an
/// invalid sequence as `�`); the next page to ask for closes the answer.
pub fn output_op<S>(
    binding: &dyn PeerBinding,
    peer_id: &str,
    at: String,
    from: u64,
    spawn: S,
) -> VerbOutput
where
    S: FnOnce(BoxFuture<'static, ()>),
{
    let echo = format!("process output {at} {from}");
    let road = road(binding, peer_id, &at);
    let fut: BoxFuture<'static, Result<client::OutputRead, String>> = Box::pin(async move {
        let (handle, host) = road?;
        let log = client::output_log(&at).ok_or_else(|| {
            format!("{at}: not a process record (`/{{peer}}/host/process/{{prefix}}{{id}}`)")
        })?;
        Ok(client::read_output(&handle, &host, &log, from).await?)
    });
    streamed(
        echo,
        fut,
        move |read| {
            let next_page = read.pages.last().map_or(from, |(n, _)| n + 1);
            let bytes: Vec<u8> = read.pages.into_iter().flat_map(|(_, b)| b).collect();
            let mut text = String::from_utf8_lossy(&bytes).into_owned();
            if !text.is_empty() && !text.ends_with('\n') {
                text.push('\n');
            }
            let mut tail = format!("← next page {next_page}");
            if read.missed {
                tail.push_str(" · some output was dropped before it was read");
            }
            if read.ended {
                tail.push_str(" · ended");
            }
            format!("{text}{tail}")
        },
        spawn,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binding::{EntityRead, TreeListingEntry};
    use std::sync::{Arc, Mutex};

    /// A session with no typed road: every verb that reaches the dispatch handle asks for it once
    /// (recorded) and is refused. What a running host answers is the headless gate's
    /// (`cmd/entity-peer/tests/every_shell_verb_runs_headless.rs`), on a real peer.
    #[derive(Default)]
    struct NoRoad {
        asked: Arc<Mutex<Vec<String>>>,
    }

    impl crate::PeerSession for NoRoad {
        fn peer_id(&self) -> &str {
            "me"
        }
        fn primary_peer_id(&self) -> String {
            "me".into()
        }
        fn peer_ids(&self) -> Vec<String> {
            vec!["me".into()]
        }
        fn connected_peers(&self) -> Vec<String> {
            vec!["B".into()]
        }
        fn peer_label(&self, pid: &str) -> Option<String> {
            (pid == "B").then(|| "desktop".into())
        }
        fn dispatch_handle(&self, peer_id: &str) -> Result<DispatchHandle, String> {
            self.asked.lock().unwrap().push(peer_id.to_string());
            Err("no road here".into())
        }
    }

    impl crate::PeerData for NoRoad {
        fn tree_listing(&self, _: &str, _: &str) -> Vec<TreeListingEntry> {
            Vec::new()
        }
        fn get_entity(&self, _: &str, _: &str) -> Option<EntityRead> {
            None
        }
    }

    /// Drive a line through the real dispatcher and drain the answer: `Ok(last)` or the `✗` line.
    fn run(line: &str, wd: &str, b: &NoRoad) -> Result<String, ShellError> {
        let mut shell = Shell::with_wd("me", wd);
        let task: Arc<Mutex<Option<BoxFuture<'static, ()>>>> = Default::default();
        let slot = task.clone();
        let out = crate::dispatcher::dispatch(line, &mut shell, b, None, &(), move |t| {
            *slot.lock().unwrap() = Some(t);
        })
        .expect("process is a dispatched verb")?;
        let VerbOutput::Dispatch(mut rx) = out else {
            panic!("process answers a Dispatch stream");
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        rt.block_on(async {
            let running = task.lock().unwrap().take();
            if let Some(t) = running {
                t.await;
            }
            let mut last = String::new();
            while let Some(c) = rx.recv().await {
                match c {
                    DispatchChunk::Complete(s) => last = s,
                    DispatchChunk::Failed(e) => return Err(e),
                    _ => {}
                }
            }
            Ok(last)
        })
    }

    #[test]
    fn every_sub_op_asks_the_shells_peer_for_its_road_and_refuses_in_its_own_words() {
        let b = NoRoad::default();
        for (line, echo) in [
            (
                "process spawn /B/host/process/ bash -l --cols 120",
                "process spawn /B/host/process/ bash",
            ),
            (
                "process input /B/host/process/7 ls -la",
                "process input /B/host/process/7 (7 bytes)",
            ),
            (
                "process resize /B/host/process/7 100 30",
                "process resize /B/host/process/7 100x30",
            ),
            (
                "process signal /B/host/process/7 hangup",
                "process signal /B/host/process/7 hangup",
            ),
            (
                "process show /B/host/process/7",
                "process show /B/host/process/7",
            ),
            (
                "process output /B/host/process/7 2",
                "process output /B/host/process/7 2",
            ),
        ] {
            let e = run(line, "/me/", &b).expect_err(line);
            assert_eq!(e.message, format!("✗ {echo} → no road here"), "{line}");
        }
        assert_eq!(
            *b.asked.lock().unwrap(),
            vec!["me"; 6],
            "the dispatching peer is the shell's; the host is the path's"
        );
    }

    #[test]
    fn a_process_path_resolves_like_any_other_path() {
        let b = NoRoad::default();
        let relative = run("process signal 7 interrupt", "/B/host/process/", &b).unwrap_err();
        assert!(
            relative
                .message
                .contains("process signal /B/host/process/7 interrupt"),
            "relative to the working directory: {}",
            relative.message
        );
        let alias = run("process spawn @desktop/host/process bash", "/me/", &b).unwrap_err();
        assert!(
            alias
                .message
                .contains("process spawn /B/host/process/ bash"),
            "an alias expands and a start names a prefix: {}",
            alias.message
        );
    }

    #[test]
    fn input_decodes_what_a_line_cannot_carry() {
        assert_eq!(input_bytes(&["-n", "\\x03"]).unwrap(), vec![3]);
        assert_eq!(
            input_bytes(&["echo", "a\\tb"]).unwrap(),
            b"echo a\tb\n".to_vec()
        );
        assert_eq!(
            input_bytes(&[]).unwrap(),
            b"\n".to_vec(),
            "an empty line is Enter"
        );
        assert!(input_bytes(&["-n"]).is_err());
        assert!(unescape("\\q").is_err());
        assert!(unescape("\\x0").is_err());
        assert!(unescape("tail\\").is_err());
    }

    #[test]
    fn a_wrong_line_is_a_usage_error_before_anything_is_sent() {
        let b = NoRoad::default();
        for line in [
            "process",
            "process spawn",
            "process spawn /B/host/process/",
            "process signal /B/host/process/7 stop",
            "process resize /B/host/process/7 80",
            "process resize /B/host/process/7 0 24",
            "process output /B/host/process/7 x",
            "process frob /B/host/process/7",
        ] {
            assert!(run(line, "/me/", &b).is_err(), "{line} must be refused");
        }
        assert!(
            b.asked.lock().unwrap().is_empty(),
            "no line reached for a peer"
        );
    }

    #[test]
    fn a_verb_starts_a_terminal_kept_as_long_as_a_window_starts_one() {
        assert_eq!(DEFAULT_IDLE_HANGUP_MS, client::IDLE_HANGUP_MS);
    }
}
