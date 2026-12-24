//! `workload <runner|runs|show|files|from|records|log|cat|apply|stop>` — `host/workload` verbs: builds and jobs on a host
//! (WORKLOAD §4.1, §3.6; PACKAGE §2, A4, A6-2; arch `-15-p` R-15p-4).
//!
//! **Each sub-op calls the SAME typed op a Builds window calls** (D2): `entity_sdk_workload::client`
//! over the shell peer's [`DispatchHandle`], and `entity_sdk_workload::review` for what the records
//! under a key are evidence of. This file parses a line and prints the typed answer.
//!
//! **Every sub-op names a path**, so the host is the path's peer and `cd`, relative paths and
//! `@alias` work as for any other verb:
//!
//! ```text
//! workload runner <host>                  the runner the host offers for builds, or none
//! workload runs <host|instance>            every run, failed ones too: the host's, or one instance's
//! workload show <run>                      one run record, with every setting it ran under
//! workload files <host> <bundle-hex>       the files of a bundle the host holds: a run's output or input
//! workload from <host> <input-hex>         every run handed that input (a version's bundle name)
//! workload records <host> <output-hex>     every build record about an output, by key
//! workload log <run> [<from>]              what a run printed: all of it once ended, else live from page <from>
//! workload cat <run> <output> [<path>]     a file in an ended run's output, as text
//! workload apply <instance> (--stack <path> | <description-hex>) [--source <input> --format <f>]
//!                [--input name=hex]… [--request <input>] [--target <t>] [--key <k>] [--timeout-ms N]
//! workload stop <instance>
//! ```
//!
//! ⭐ **`apply --stack <path>` supplies what it applies** (WORKLOAD Am. 9 17.1): the stack bound at
//! the path (any peer's, `@alias` and relative paths as for the instance) and a `container-stack`
//! description over it ride in the request's `included`. A description named by hex supplies
//! nothing, which only the host's own act can apply: from any other peer it is `404`.
//!
//! ⭐ **`log` and `cat` read bytes through the run** (`entity_sdk_builds_handler`): the host serves what
//! its kept run names — the log, a file in an output — to a caller granted the run, and nothing else.
//! A run still going is not kept yet, so `cat` does not answer until it ends; `log` reads its live
//! log instead (WORKLOAD §3.6), from a page, as `process output` reads a process's.
//!
//! ⛔ **Judges nothing** (PACKAGE A5-1): a record's settings are printed, never *trusted* or
//! *verified*, and two outputs under one key read as *not deterministic under this key, or an input
//! went unnamed* (A4-2).

use std::collections::BTreeMap;

use entity_hash::Hash;
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_workload::client::{self, JobAsk};
use entity_sdk_workload::records::{BuildStep, Isolation, Run};
use entity_sdk_workload::review::{self, Reading};
use tokio::sync::mpsc;

use crate::alias;
use crate::binding::PeerBinding;
use crate::path;
use crate::result::{DispatchChunk, ShellError, VerbOutput};
use crate::runtime::BoxFuture;
use crate::shell::Shell;

const USAGE: &str =
    "workload: usage: workload <runner|runs|show|files|from|records|log|cat|apply|stop> <path> [args...]";

/// The sub-ops, for `help` and the router.
pub const SUB_OPS: &[&str] = &[
    "runner", "runs", "show", "files", "from", "records", "log", "cat", "apply", "stop",
];

/// Verb-parser (§8.1): the sub-op router. Every sub-op's path is `args[1]`, already alias-expanded
/// by the dispatcher; it is resolved against the working directory here.
pub fn workload<S>(
    shell: &Shell,
    args: &[&str],
    binding: &dyn PeerBinding,
    spawn: S,
) -> Result<VerbOutput, ShellError>
where
    S: FnOnce(BoxFuture<'static, ()>),
{
    let (sub, rest) = args.split_first().ok_or_else(|| ShellError::usage(USAGE))?;
    if !SUB_OPS.contains(sub) {
        return Err(ShellError::unknown(format!(
            "workload: unknown subcommand '{sub}'. Try: {}.",
            SUB_OPS.join(", ")
        )));
    }
    let (at, rest) = match rest.split_first() {
        Some((at, rest)) => (path::resolve(shell.wd(), at), rest),
        None => {
            return Err(ShellError::usage(format!(
                "workload {sub}: needs a path on a peer"
            )))
        }
    };
    let host = path::peer_id_of(&at).ok_or_else(|| {
        ShellError::usage(format!("workload {sub}: {at} is not a path on a peer"))
    })?;
    let pid = shell.peer_id().to_string();
    let road = move || binding.dispatch_handle(&pid);
    match *sub {
        "runner" => {
            no_more(sub, rest, "workload runner <host>")?;
            let echo = format!("workload runner /{host}");
            let handle = road();
            Ok(streamed(
                echo,
                Box::pin(async move { runner(handle?, host).await }),
                spawn,
            ))
        }
        "runs" => {
            // The host alone: every instance's.
            let name = if whole_host(&host, &at) {
                None
            } else {
                Some(instance(sub, &host, &at)?)
            };
            no_more(sub, rest, "workload runs <host|instance>")?;
            let echo = format!("workload runs {at}");
            let handle = road();
            Ok(streamed(
                echo,
                Box::pin(async move { runs(handle?, host, name).await }),
                spawn,
            ))
        }
        "show" => {
            no_more(sub, rest, "workload show <run>")?;
            let echo = format!("workload show {at}");
            let handle = road();
            Ok(streamed(
                echo,
                Box::pin(async move {
                    let run = client::read_run(&handle?, &host, &at).await?;
                    Ok(show(&at, &run))
                }),
                spawn,
            ))
        }
        "files" => {
            let name = one_hash(sub, rest, "workload files <host> <bundle-hex>")?;
            let echo = format!("workload files /{host} {}", name.to_hex());
            let handle = road();
            Ok(streamed(
                echo,
                Box::pin(async move { files(handle?, host, name).await }),
                spawn,
            ))
        }
        "from" => {
            let input = one_hash(sub, rest, "workload from <host> <input-hex>")?;
            let echo = format!("workload from /{host} {}", input.to_hex());
            let handle = road();
            Ok(streamed(
                echo,
                Box::pin(async move { from(handle?, host, input).await }),
                spawn,
            ))
        }
        "records" => {
            let output = one_hash(sub, rest, "workload records <host> <output-hex>")?;
            let echo = format!("workload records /{host} {}", output.to_hex());
            let handle = road();
            Ok(streamed(
                echo,
                Box::pin(async move { records(handle?, host, output).await }),
                spawn,
            ))
        }
        "log" => {
            let from = match rest {
                [] => 0,
                [n] => n.parse::<u64>().map_err(|_| {
                    ShellError::usage(format!("workload log: '{n}' is not a page number"))
                })?,
                _ => {
                    return Err(ShellError::usage(
                        "workload log: usage: workload log <run> [<from>]",
                    ))
                }
            };
            let echo = format!("workload log {at} {from}");
            let handle = road();
            Ok(streamed(
                echo,
                Box::pin(async move { log(handle?, host, at, from).await }),
                spawn,
            ))
        }
        "cat" => {
            let usage = "workload cat <run> <output> [<path>]";
            let (output, rel) = match rest {
                [output] => (output.to_string(), String::new()),
                [output, rel] => (output.to_string(), rel.trim_start_matches('/').to_string()),
                _ => return Err(ShellError::usage(format!("workload cat: usage: {usage}"))),
            };
            let echo = format!("workload cat {at} {output} {rel}")
                .trim_end()
                .to_string();
            let handle = road();
            Ok(streamed(
                echo,
                Box::pin(async move { cat(handle?, host, at, output, rel).await }),
                spawn,
            ))
        }
        "apply" => {
            let name = instance(sub, &host, &at)?;
            let line = apply_args(rest)?;
            let (echo, stack) = match &line.described {
                Described::Named(_) => (format!("workload apply {at}"), None),
                Described::Stack(p) => {
                    let p = alias::expand(p, binding)
                        .map_err(|msg| ShellError::not_found(format!("workload apply: {msg}")))?;
                    let p = path::resolve(shell.wd(), &p);
                    let peer = path::peer_id_of(&p).ok_or_else(|| {
                        ShellError::usage(format!("workload apply: {p} is not a path on a peer"))
                    })?;
                    (format!("workload apply {at} --stack {p}"), Some((peer, p)))
                }
            };
            let handle = road();
            Ok(streamed(
                echo,
                Box::pin(async move {
                    let handle = handle?;
                    let ask = match (line.described.clone(), stack) {
                        (Described::Named(h), _) => line.ask(client::Supplied {
                            description: h,
                            entities: Vec::new(),
                        }),
                        (Described::Stack(_), Some((peer, p))) => {
                            line.ask(client::supply_stack(&handle, &peer, &p).await?)
                        }
                        (Described::Stack(_), None) => unreachable!("resolved above"),
                    };
                    let a = client::apply_job(&handle, &host, &name, &ask).await?;
                    let run = format!("{}{}", client::runs_prefix(&host, &name), a.run);
                    Ok(if a.repeated {
                        format!(
                            "← already applied under this key: {run} (attempt {})",
                            a.attempt
                        )
                    } else {
                        format!("← started {run} (attempt {})", a.attempt)
                    })
                }),
                spawn,
            ))
        }
        "stop" => {
            let name = instance(sub, &host, &at)?;
            no_more(sub, rest, "workload stop <instance>")?;
            let echo = format!("workload stop {at}");
            let handle = road();
            Ok(streamed(
                echo,
                Box::pin(async move {
                    client::stop(&handle?, &host, &name).await?;
                    Ok("← stopped".to_string())
                }),
                spawn,
            ))
        }
        _ => unreachable!("checked against SUB_OPS"),
    }
}

/// `/{host}/host/workload/{name}` → `name`; a grouped instance's (`{group}/{name}`, WORKLOAD 23.1,
/// a build step's `{H}/{step}`) whole.
fn instance(sub: &str, host: &str, at: &str) -> Result<String, ShellError> {
    let prefix = format!("/{host}/{}/", entity_sdk_workload::PATTERN);
    at.trim_end_matches('/')
        .strip_prefix(&prefix)
        .filter(|n| entity_sdk_workload::records::instance_name_parts(n).is_ok())
        .map(str::to_string)
        .ok_or_else(|| {
            ShellError::usage(format!(
                "workload {sub}: {at} is not an instance (`/{{peer}}/host/workload/{{name}}`)"
            ))
        })
}

fn no_more(sub: &str, rest: &[&str], usage: &str) -> Result<(), ShellError> {
    if rest.is_empty() {
        Ok(())
    } else {
        Err(ShellError::usage(format!("workload {sub}: usage: {usage}")))
    }
}

fn one_hash(sub: &str, rest: &[&str], usage: &str) -> Result<Hash, ShellError> {
    match rest {
        [hex] => hash_of(hex).ok_or_else(|| {
            ShellError::usage(format!("workload {sub}: '{hex}' is not a hash in hex"))
        }),
        _ => Err(ShellError::usage(format!("workload {sub}: usage: {usage}"))),
    }
}

/// A content hash from its hex, as `to_hex` writes it.
fn hash_of(hex: &str) -> Option<Hash> {
    if !hex.len().is_multiple_of(2) || !hex.is_ascii() {
        return None;
    }
    let bytes: Option<Vec<u8>> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
        .collect();
    Hash::from_bytes(&bytes?).ok()
}

/// What an `apply` line names as its description.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Described {
    /// By hex: supplied by nothing, so only the host's own act applies it (17.1).
    Named(Hash),
    /// `--stack <path>`, as typed: the stack bound there, described and supplied.
    Stack(String),
}

/// An `apply` line, parsed: everything but the description's hash and what it supplies, which a
/// `--stack` line has only after reading the stack.
#[derive(Debug)]
struct ApplyLine {
    described: Described,
    inputs: BTreeMap<String, Hash>,
    idempotency_key: String,
    timeout_ms: Option<u64>,
    build: Option<BuildStep>,
}

impl ApplyLine {
    fn ask(self, supplied: client::Supplied) -> JobAsk {
        JobAsk {
            description: supplied.description,
            inputs: self.inputs,
            idempotency_key: self.idempotency_key,
            timeout_ms: self.timeout_ms,
            build: self.build,
            supplied: supplied.entities,
        }
    }
}

/// `(--stack <path> | <description-hex>) [--source <input> --format <f>] [--input name=hex]…
/// [--request <input>] [--target <t>] [--key <k>] [--timeout-ms N]`. A build step when `--format`
/// is given; a plain job otherwise. No key: one is made, so a line typed twice is two runs.
fn apply_args(rest: &[&str]) -> Result<ApplyLine, ShellError> {
    let usage = || {
        ShellError::usage(
            "workload apply: usage: workload apply <instance> (--stack <path> | <description-hex>) \
             [--source <input> --format <f>] [--input name=hex]... [--request <input>] [--target <t>] \
             [--key <k>] [--timeout-ms N]",
        )
    };
    let (named, mut flags) = match rest.split_first() {
        Some((first, more)) if !first.starts_with("--") => {
            (Some(hash_of(first).ok_or_else(usage)?), more)
        }
        _ => (None, rest),
    };
    let mut inputs = BTreeMap::new();
    let (mut stack, mut source, mut format, mut request, mut target, mut key, mut timeout_ms) =
        (None, None, None, None, None, None, None);
    while let [flag, value, more @ ..] = flags {
        let value = value.to_string();
        match *flag {
            "--input" => {
                let (name, hex) = value.split_once('=').ok_or_else(usage)?;
                inputs.insert(name.to_string(), hash_of(hex).ok_or_else(usage)?);
            }
            "--stack" => stack = Some(value),
            "--source" => source = Some(value),
            "--format" => format = Some(value),
            "--request" => request = Some(value),
            "--target" => target = Some(value),
            "--key" => key = Some(value),
            "--timeout-ms" => timeout_ms = Some(value.parse::<u64>().map_err(|_| usage())?),
            _ => return Err(usage()),
        }
        flags = more;
    }
    if !flags.is_empty() {
        return Err(usage());
    }
    // Exactly one names the description.
    let described = match (named, stack) {
        (Some(h), None) => Described::Named(h),
        (None, Some(p)) => Described::Stack(p),
        _ => return Err(usage()),
    };
    let build = match (source, format) {
        (Some(source), Some(format)) => Some(BuildStep {
            request,
            source,
            format,
            target,
        }),
        (None, None) if request.is_none() && target.is_none() => None,
        _ => return Err(usage()),
    };
    Ok(ApplyLine {
        described,
        inputs,
        // Random bytes, as the process verb's are: never the clock, which a page's Worker has not
        // got (`SystemTime::now` panics on wasm32; core-rust `-16-b` R-16b-1).
        idempotency_key: key.unwrap_or_else(|| entity_sdk_process::client::fresh_key("shell")),
        timeout_ms,
        build,
    })
}

fn short(h: &Hash) -> String {
    h.to_hex().chars().take(12).collect()
}

fn yes_no(b: bool) -> &'static str {
    if b {
        "yes"
    } else {
        "no"
    }
}

/// PACKAGE A5-1's settings, as one line. `None` is *not stated* (A6-3).
pub fn settings_line(
    sandbox: Option<bool>,
    hermetic: Option<bool>,
    isolation: Option<&Isolation>,
    instance: Option<&str>,
) -> String {
    let flag = |b: Option<bool>| {
        b.map(|b| b.to_string())
            .unwrap_or_else(|| "not stated".into())
    };
    let isolation = match isolation {
        Some(i) => format!(
            "network {}, files {}, privilege {}",
            yes_no(i.network),
            yes_no(i.files),
            yes_no(i.privilege)
        ),
        None => "not stated".into(),
    };
    format!(
        "sandbox: {} · hermetic: {} · isolated: {isolation} · instance: {}",
        flag(sandbox),
        flag(hermetic),
        instance.unwrap_or("not stated")
    )
}

fn runner_line(runner: &BTreeMap<String, Hash>) -> String {
    if runner.is_empty() {
        return "not stated".into();
    }
    runner
        .iter()
        .map(|(k, h)| format!("{k}={}", short(h)))
        .collect::<Vec<_>>()
        .join(" ")
}

/// One line for a run: where, its state and how it ended.
fn run_line(at: &str, r: &Run) -> String {
    let mut line = format!("{at}  {}", r.state);
    if let Some(code) = r.exit_code {
        line.push_str(&format!(" · exit {code}"));
    }
    if let Some(by) = &r.ended_by {
        line.push_str(&format!(" · ended by {by}"));
    }
    if let Some(why) = &r.reason {
        line.push_str(&format!(" · {why}"));
    }
    line
}

/// A run record in full: every setting it ran under (A5-1), its inputs and outputs.
pub fn show(at: &str, r: &Run) -> String {
    let mut out = vec![
        run_line(at, r),
        format!(
            "  {}",
            settings_line(
                Some(r.sandbox),
                Some(r.hermetic),
                Some(&r.isolation),
                Some(&r.instance)
            )
        ),
        format!(
            "  system: {} · runner: {}",
            r.system,
            runner_line(&r.runner)
        ),
        format!(
            "  description: {} · attempt {}",
            r.description.to_hex(),
            r.attempt
        ),
    ];
    for (name, h) in &r.inputs {
        out.push(format!("  input {name}: {}", h.to_hex()));
    }
    for (name, h) in &r.outputs {
        out.push(format!("  output {name}: {}", h.to_hex()));
    }
    if let Some(log) = &r.log {
        out.push(format!("  log: {}", log.to_hex()));
    }
    out.join("\n")
}

/// `/{host}`, `/{host}/` or `/{host}/host/workload`: the host, not one instance.
fn whole_host(host: &str, at: &str) -> bool {
    // `strip_prefix`, not `trim_start_matches`, which repeats: `/B/B` is not the host.
    match at.trim_end_matches('/').strip_prefix(&format!("/{host}")) {
        Some(rest) => rest.is_empty() || rest == format!("/{}", entity_sdk_workload::PATTERN),
        None => false,
    }
}

/// The runner the host offers for containers, or that it offers none (RUNNER 15.2).
async fn runner(handle: DispatchHandle, host: String) -> Result<String, String> {
    let kind = entity_sdk_workload::records::ENV_CONTAINER;
    Ok(match client::offered(&handle, &host, kind).await? {
        None => {
            format!("{host} offers no {kind} runner: none is named, or its probe has not passed")
        }
        Some(o) => {
            let mut line = format!("{host} offers a {kind} runner: {}", o.runner.to_hex());
            if let Some(run) = o.shown_by {
                line.push_str(&format!("\n  shown by the run {}", run.to_hex()));
            }
            line
        }
    })
}

async fn runs(
    handle: DispatchHandle,
    host: String,
    name: Option<String>,
) -> Result<String, String> {
    // The host alone: every instance's, newest first, as a Builds window lists them.
    let (runs, what) = match name {
        Some(n) => (
            client::runs(&handle, &host, &n).await?,
            format!("/{host}/{}/{n}", entity_sdk_workload::PATTERN),
        ),
        None => (
            client::host_runs(&handle, &host)
                .await?
                .into_iter()
                .map(|r| (r.at, r.run))
                .collect(),
            host.clone(),
        ),
    };
    Ok(if runs.is_empty() {
        format!("no runs of {what}")
    } else {
        runs.iter()
            .map(|(at, r)| run_line(at, r))
            .collect::<Vec<_>>()
            .join("\n")
    })
}

/// The files of the bundle `host` holds as `name` (FILE-BUNDLE §2.3), checked against the name.
async fn files(handle: DispatchHandle, host: String, name: Hash) -> Result<String, String> {
    Ok(match client::held_files(&handle, &host, &name).await? {
        None => format!("{host} holds no bundle named {}", name.to_hex()),
        Some(entries) if entries.is_empty() => format!("{} is the empty bundle", name.to_hex()),
        Some(entries) => entries
            .iter()
            .map(|(rel, e)| crate::verbs::repo::entry_line(rel, e))
            .collect::<Vec<_>>()
            .join("\n"),
    })
}

/// What the run at `at` printed, read through the run.
/// What the run at `at` printed: the whole log it kept once it has ended; while it is still going,
/// its live log from page `from` (§3.6), closed by the next page to ask for — the same step a Builds
/// window repeats.
async fn log(
    handle: DispatchHandle,
    host: String,
    at: String,
    from: u64,
) -> Result<String, String> {
    let run = client::read_run(&handle, &host, &at).await?;
    let going = run.state == "starting" || run.state == "running";
    if going {
        let Some(read) = client::read_live_log(&handle, &host, &at, from).await? else {
            return Ok(format!(
                "{at} is {}; {host} writes no live log, so its log can be read once it ends",
                run.state
            ));
        };
        let mut text = String::from_utf8_lossy(&read.bytes()).into_owned();
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        let mut tail = format!("← next page {}", read.next_page(from));
        if read.missed {
            tail.push_str(" · some output was dropped before it was read");
        }
        tail.push_str(if read.ended {
            " · ended"
        } else {
            " · still running"
        });
        return Ok(format!("{text}{tail}"));
    }
    let Some(log) = run.log else {
        return Ok(format!("{at} kept no log"));
    };
    let bytes = entity_sdk_builds_handler::run_bytes(&handle, &host, &at, &run, &log)
        .await
        .map_err(|e| format!("{at}: its log: {e}"))?;
    Ok(as_text(bytes))
}

/// The file at `rel` in the run's output `output` (`""`: an output that is one file), read through
/// the run.
async fn cat(
    handle: DispatchHandle,
    host: String,
    at: String,
    output: String,
    rel: String,
) -> Result<String, String> {
    let run = client::read_run(&handle, &host, &at).await?;
    let Some(name) = run.outputs.get(&output) else {
        let named: Vec<&str> = run.outputs.keys().map(String::as_str).collect();
        return Err(format!(
            "{at} has no output '{output}' (it has: {})",
            if named.is_empty() {
                "none".to_string()
            } else {
                named.join(", ")
            }
        ));
    };
    let entries = client::held_files(&handle, &host, name)
        .await?
        .ok_or_else(|| format!("{host} holds no bundle named {}", name.to_hex()))?;
    let content = match entries.get(&rel) {
        Some(entity_local_files::BundleEntry::File { content, .. }) => *content,
        Some(_) => return Err(format!("{output}/{rel}: not a file")),
        None => return Err(format!("{output} holds no file '{rel}'")),
    };
    let bytes = entity_sdk_builds_handler::run_bytes(&handle, &host, &at, &run, &content)
        .await
        .map_err(|e| format!("{output}/{rel}: {e}"))?;
    Ok(as_text(bytes))
}

/// The bytes as text, or how many there are when they are not text.
fn as_text(bytes: Vec<u8>) -> String {
    match String::from_utf8(bytes) {
        Ok(text) => text,
        Err(e) => format!("{} bytes, not text", e.into_bytes().len()),
    }
}

async fn from(handle: DispatchHandle, host: String, input: Hash) -> Result<String, String> {
    let runs = client::runs_from(&handle, &host, None, &input).await?;
    Ok(if runs.is_empty() {
        format!("no run on {host} was handed {}", input.to_hex())
    } else {
        runs.iter()
            .map(|(at, r)| show(at, r))
            .collect::<Vec<_>>()
            .join("\n")
    })
}

/// Every record about `output`, grouped by key, each with its settings; a key naming two outputs
/// is said as A4-2 says it. Only what this host binds: another host's records are read from it.
async fn records(handle: DispatchHandle, host: String, output: Hash) -> Result<String, String> {
    let recorded = client::records_about(&handle, &host, &output).await?;
    if recorded.is_empty() {
        return Ok(format!(
            "no build record on {host} names {}",
            output.to_hex()
        ));
    }
    let mut out = Vec::new();
    let mut read = Vec::new();
    for r in &recorded {
        match review::read(r) {
            Ok(p) => read.push(p),
            Err(why) => out.push(format!("✗ {}: {why}", r.at)),
        }
    }
    for under in review::by_key(read) {
        let k = &under.key;
        out.push(format!(
            "key: {} request {} · output {} · target {:?} · {} input(s)",
            k.format,
            short(&k.request),
            k.output,
            k.target,
            k.inputs.len()
        ));
        if under.reading() == Reading::SeveralOutputs {
            out.push(format!(
                "  {} outputs under this key: not deterministic under it, or an input went unnamed",
                under.outputs.len()
            ));
        }
        for (attested, records) in &under.outputs {
            out.push(format!(
                "  output {} · {} record(s) · {} part(ies)",
                attested.to_hex(),
                records.len(),
                under.parties(attested).len()
            ));
            for p in records {
                out.push(format!("    {} by {}", p.at, short(&p.attesting)));
                let s = &p.settings;
                out.push(format!(
                    "      {}",
                    settings_line(
                        s.sandbox,
                        s.hermetic,
                        s.isolation.as_ref(),
                        s.instance.as_deref()
                    )
                ));
                out.push(format!(
                    "      system: {} · runner: {}",
                    s.system.as_deref().unwrap_or("not stated"),
                    runner_line(&s.runner)
                ));
            }
        }
    }
    Ok(out.join("\n"))
}

/// Run `fut` on the embedding's runtime and answer its outcome as one `Dispatch` stream.
fn streamed<S>(
    echo: String,
    fut: BoxFuture<'static, Result<String, String>>,
    spawn: S,
) -> VerbOutput
where
    S: FnOnce(BoxFuture<'static, ()>),
{
    let (tx, rx) = mpsc::channel::<DispatchChunk>(2);
    let _ = tx.try_send(DispatchChunk::Dispatched(format!("→ {echo}")));
    spawn(Box::pin(async move {
        let chunk = match fut.await {
            Ok(text) => DispatchChunk::Complete(text),
            Err(e) => DispatchChunk::Failed(ShellError::dispatch(format!("✗ {echo} → {e}"))),
        };
        let _ = tx.send(chunk).await;
    }));
    VerbOutput::Dispatch(rx)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ⭐ A build step's instance is grouped, `{H}/{step}` (BUILD-FILE §15.1, WORKLOAD 23.1): the
    /// verbs take it whole, as they take an ungrouped one; anything not an instance name is refused.
    /// **Mutation:** the one-segment filter (before §15.1) refuses every build step's instance.
    #[test]
    fn an_instance_is_one_segment_or_a_group_and_a_name() {
        let h = "ab12".repeat(16);
        assert_eq!(
            instance("runs", "P", "/P/host/workload/tool").unwrap(),
            "tool"
        );
        assert_eq!(
            instance("runs", "P", &format!("/P/host/workload/{h}/build/")).unwrap(),
            format!("{h}/build")
        );
        for not in [
            "/P/host/workload/",
            "/P/host/workload/a/b/c",
            "/P/host/workload/a/runs",
            "/Q/host/workload/tool",
            "/P/host/workload/offered/x",
        ] {
            assert!(instance("runs", "P", not).is_err(), "{not}");
        }
    }
    use crate::binding::{EntityRead, TreeListingEntry};
    use std::sync::{Arc, Mutex};

    /// A session with no typed road: every verb that reaches the dispatch handle asks for it once
    /// (recorded) and is refused. What a running host answers is the headless gate's.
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

    fn run(line: &str, wd: &str, b: &NoRoad) -> Result<String, ShellError> {
        let mut shell = Shell::with_wd("me", wd);
        let task: Arc<Mutex<Option<BoxFuture<'static, ()>>>> = Default::default();
        let slot = task.clone();
        let out = crate::dispatcher::dispatch(line, &mut shell, b, None, &(), move |t| {
            *slot.lock().unwrap() = Some(t);
        })
        .expect("workload is a dispatched verb")?;
        let VerbOutput::Dispatch(mut rx) = out else {
            panic!("workload answers a Dispatch stream");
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

    /// A SHA-256 hash as `to_hex` writes it: the format byte, then the digest.
    const H: &str = "0000112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    /// The dispatching peer is the shell's; the host is the path's. Falsify: ask for the path's
    /// peer's handle ⇒ `asked` reads `B`.
    #[test]
    fn every_sub_op_asks_the_shells_peer_for_its_road_and_refuses_in_its_own_words() {
        let b = NoRoad::default();
        let lines = [
            ("workload runner @desktop".to_string(), "workload runner /B".to_string()),
            ("workload runs /B".into(), "workload runs /B".into()),
            ("workload runs /B/host/workload/site".into(), "workload runs /B/host/workload/site".into()),
            (
                "workload show /B/host/workload/site/runs/r1".into(),
                "workload show /B/host/workload/site/runs/r1".into(),
            ),
            (format!("workload files @desktop {H}"), format!("workload files /B {H}")),
            (format!("workload from /B {H}"), format!("workload from /B {H}")),
            (format!("workload records /B/ {H}"), format!("workload records /B {H}")),
            (
                format!("workload apply /B/host/workload/site {H} --source src --format container-stack --input src={H}"),
                "workload apply /B/host/workload/site".into(),
            ),
            ("workload stop /B/host/workload/site".into(), "workload stop /B/host/workload/site".into()),
        ];
        for (line, echo) in &lines {
            let e = run(line, "/me/", &b).expect_err(line);
            assert_eq!(e.message, format!("✗ {echo} → no road here"), "{line}");
        }
        assert_eq!(*b.asked.lock().unwrap(), vec!["me"; lines.len()]);
    }

    #[test]
    fn a_workload_path_resolves_like_any_other_path() {
        let b = NoRoad::default();
        let relative = run("workload runs site", "/B/host/workload/", &b).unwrap_err();
        assert!(
            relative
                .message
                .contains("workload runs /B/host/workload/site"),
            "{}",
            relative.message
        );
        let alias = run("workload stop @desktop/host/workload/site", "/me/", &b).unwrap_err();
        assert!(
            alias
                .message
                .contains("workload stop /B/host/workload/site"),
            "{}",
            alias.message
        );
    }

    #[test]
    fn a_wrong_line_is_a_usage_error_before_anything_is_sent() {
        let b = NoRoad::default();
        for line in [
            "workload".to_string(),
            "workload runs".into(),
            "workload frob /B/host/workload/site".into(),
            "workload runs /B/host/process/site".into(),
            "workload runs /B/host/workload/site/runs".into(),
            "workload runner /B extra".into(),
            "workload from /B".into(),
            "workload from /B nothex".into(),
            "workload files /B".into(),
            "workload files /B nothex".into(),
            format!("workload files /B {H} extra"),
            "workload records /B {H} extra".into(),
            format!("workload apply /B/host/workload/site {H} --source src"),
            format!("workload apply /B/host/workload/site {H} --input src"),
            format!("workload apply /B/host/workload/site {H} --frob x"),
            "workload apply /B/host/workload/site".into(),
            // Exactly one names the description: both, or neither.
            format!("workload apply /B/host/workload/site {H} --stack s"),
            "workload apply /B/host/workload/site --source src --format container-stack".into(),
            "workload apply /B/host/workload/site --stack".into(),
        ] {
            assert!(run(&line, "/me/", &b).is_err(), "{line} must be refused");
        }
        assert!(
            b.asked.lock().unwrap().is_empty(),
            "no line reached for a peer"
        );
    }

    /// A build step is what `--source` with `--format` asks; a container stack names no request
    /// (WORKLOAD Am. 8 16.1), so none is invented.
    #[test]
    fn apply_builds_the_ask_the_client_sends() {
        let ask = apply_args(&[
            H,
            "--source",
            "src",
            "--format",
            "container-stack",
            "--input",
            &format!("src={H}"),
            "--key",
            "k1",
        ])
        .unwrap();
        let step = ask.build.unwrap();
        assert_eq!(
            (step.source.as_str(), step.format.as_str(), step.request),
            ("src", "container-stack", None)
        );
        assert_eq!(ask.inputs.len(), 1);
        assert_eq!(ask.idempotency_key, "k1");
        assert_eq!(ask.described, Described::Named(hash_of(H).unwrap()));
        assert!(apply_args(&[H]).unwrap().build.is_none(), "a plain job");
    }

    /// R-16b-1: no key is made from the clock, which a page's Worker has not got. Falsify: put
    /// `SystemTime::now` back ⇒ the prefix assert fails here, and the page panics.
    #[test]
    fn a_key_not_given_is_made_from_random_bytes() {
        let (a, b) = (apply_args(&[H]).unwrap(), apply_args(&[H]).unwrap());
        assert!(
            a.idempotency_key.starts_with("shell-"),
            "{}",
            a.idempotency_key
        );
        assert_ne!(
            a.idempotency_key, b.idempotency_key,
            "a line typed twice is two runs"
        );
    }

    /// R-16c-2: `--stack` names the description by the stack bound at a path, resolved like the
    /// instance's (relative, `@alias`), and says what it read in the echo. Falsify: send the path
    /// unresolved ⇒ the echo reads `--stack stack`.
    #[test]
    fn a_stack_path_resolves_like_any_other_path_and_is_echoed() {
        let b = NoRoad::default();
        let relative = run(
            "workload apply /B/host/workload/site --stack stack --key k",
            "/me/builds/",
            &b,
        )
        .unwrap_err();
        assert_eq!(
            relative.message,
            "✗ workload apply /B/host/workload/site --stack /me/builds/stack → no road here"
        );
        let alias = run(
            "workload apply /B/host/workload/site --stack @desktop/builds/stack",
            "/me/",
            &b,
        )
        .unwrap_err();
        assert!(
            alias.message.contains("--stack /B/builds/stack"),
            "{}",
            alias.message
        );
        let line = apply_args(&[
            "--stack",
            "s",
            "--source",
            "src",
            "--format",
            "container-stack",
        ])
        .unwrap();
        assert_eq!(line.described, Described::Stack("s".into()));
        assert!(line.build.is_some());
    }

    /// R-16b-2 (a): the host is `/{host}` once. Falsify: `trim_start_matches` ⇒ `/B/B` reads as `/B`.
    #[test]
    fn a_path_under_the_host_is_not_the_whole_host() {
        assert!(whole_host("B", "/B/"));
        assert!(whole_host("B", "/B/host/workload"));
        assert!(!whole_host("B", "/B/B"));
        assert!(!whole_host("B", "/B/B/host/workload"));
    }

    /// A5-1/A6-3: an unstated setting prints as *not stated*, never as `false`.
    #[test]
    fn an_unstated_setting_is_said_as_not_stated() {
        let line = settings_line(Some(true), None, None, None);
        assert_eq!(
            line,
            "sandbox: true · hermetic: not stated · isolated: not stated · instance: not stated"
        );
    }
}
