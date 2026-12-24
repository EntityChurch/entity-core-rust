//! `run` (§5.1) on real host processes, through the handler: what the process is given, what it is
//! recorded as, how it ends, and what its output log holds. Over the wire, each run under a literal
//! grant naming its program, so authority is not the axis here (`a_wildcard_never_reaches_the_bridge.rs` is). Every row asserts values — exit
//! codes, bytes, variable names, pids, page numbers — never only a status.
//!
//! `PROC-3` a repeated key starts one process · `PROC-4` the record is written before the start and
//! survives the end · `PROC-5` a process gets only the variables it was given · `PROC-6` an OS refusal
//! is `os_refused` · `PROC-9` a timeout leaves no process and records `ended_by: "timeout"` · `PROC-10`
//! the recorded exit code is the program's · `PROC-11` `args` arrive unexpanded · `PROC-12` a program
//! filling its error pipe first completes · `PROC-13` bytes that are not text arrive byte-identical.

mod common;

use std::collections::BTreeMap;

use ciborium::Value;
use common::{channel, entry, items, Server};
use entity_entity::Entity;
use entity_sdk_append_log::HeadView;
use entity_sdk_process::{BridgeConfig, ProcessRecord, RunRequest};

/// A server, and one client whose every `run` presents a literal grant naming its program: authority
/// is not the axis here (`a_wildcard_never_reaches_the_bridge.rs` is).
struct Rig {
    s: Server,
    c: common::Client,
}

async fn rig(config: BridgeConfig) -> Rig {
    let s = common::server(0x31, config).await;
    let c = s.client(0x32).await;
    Rig { s, c }
}

fn req(program: &str, args: &[&str], key: &str) -> RunRequest {
    RunRequest {
        program: program.into(),
        args: args.iter().map(|a| a.to_string()).collect(),
        cwd: None,
        env: BTreeMap::new(),
        timeout_ms: 20_000,
        max_output_bytes: None,
        idempotency_key: key.into(),
    }
}

/// What a `run` answered: the status, the code, the record, the inline output and the log prefix.
struct Answer {
    status: u32,
    code: Option<String>,
    record: Option<ProcessRecord>,
    output: Option<Vec<(String, Vec<u8>)>>,
    log: Option<String>,
}

impl Rig {
    async fn run(&self, r: &RunRequest) -> Answer {
        self.run_params(&r.program, &r.to_entity().unwrap()).await
    }

    async fn run_params(&self, program: &str, params: &Entity) -> Answer {
        let res = self
            .s
            .call(
                &self.c,
                vec![entry("host/process", &self.s.mine(), "run", &[program])],
                "run",
                None,
                params,
            )
            .await;
        Answer {
            status: res.status,
            code: res.code.clone(),
            record: res
                .field("record")
                .and_then(|r| ProcessRecord::from_value(&r).ok()),
            output: res.field("output").map(|o| items(&o)),
            log: res
                .field("log")
                .and_then(|l| l.as_text().map(str::to_string)),
        }
    }

    fn record(&self, id: &str) -> ProcessRecord {
        self.s.record(id)
    }

    fn log(&self, prefix: &str) -> (HeadView, Vec<(String, Vec<u8>)>) {
        self.s.log(prefix)
    }
}

/// `PROC-10`, `PROC-4`: the program's own exit code is recorded, the record is at its path after the
/// end with every end field, and the output log ends with the same end fields.
#[tokio::test(flavor = "multi_thread")]
async fn the_recorded_exit_code_is_the_programs_and_the_log_ends_with_the_record() {
    let r = rig(BridgeConfig::default()).await;
    let a = r
        .run(&req("sh", &["-c", "echo out; exit 3"], "exit3"))
        .await;
    assert_eq!((a.status, a.code.as_deref()), (200, None));
    let record = a.record.unwrap();
    assert_eq!(record.exit_code, Some(3), "PROC-10");
    assert_eq!(
        (record.state.as_str(), record.ended_by.as_deref()),
        ("exited", Some("process"))
    );
    assert_eq!(
        r.record(&record.id),
        record,
        "PROC-4: the record survives the end"
    );
    assert_eq!(
        record.id.len(),
        32,
        "§6: 128 random bits, never the host pid"
    );
    assert_eq!(
        channel(&a.output.unwrap(), "stdout"),
        b"out\n",
        "inline under the bound"
    );
    let (head, logged) = r.log(&a.log.unwrap());
    assert!(head.ended, "rule 6: the log is ended");
    assert_eq!(
        head.end.as_ref().map(entity_ecf::to_ecf),
        Some(entity_ecf::to_ecf(&record.end_value())),
        "§5.2: its end is the record's"
    );
    assert_eq!(channel(&logged, "stdout"), b"out\n");
}

/// `PROC-4`, `PROC-6`: a program the host cannot start is `os_refused` (never a capability denial),
/// and its record was written before the attempt — it is there, `starting`, ended by the bridge.
#[tokio::test(flavor = "multi_thread")]
async fn a_program_the_host_refuses_is_os_refused_and_its_record_was_written_first() {
    let r = rig(BridgeConfig::default()).await;
    let a = r
        .run(&req("/nonexistent/entity-no-such-program", &[], "nope"))
        .await;
    assert_eq!((a.status, a.code.as_deref()), (403, Some("os_refused")));
    let prefix = format!("/{}/host/process/", r.s.ctx.peer_id());
    let records: Vec<ProcessRecord> =
        r.s.ctx
            .store()
            .list(&prefix)
            .into_iter()
            .filter_map(|e| r.s.ctx.store().get(&e.path))
            .filter_map(|e| ProcessRecord::from_entity(&e).ok())
            .collect();
    assert_eq!(
        records.len(),
        1,
        "PROC-4: the record was written before the start"
    );
    let record = &records[0];
    assert_eq!(
        (
            record.state.as_str(),
            record.ended_by.as_deref(),
            record.exit_code
        ),
        ("starting", Some("bridge"), None),
        "it never ran; nothing is invented about an exit"
    );
}

/// `PROC-11`: `args` are the argument vector — no shell expands `$HOME`, `*` or `;`.
#[tokio::test(flavor = "multi_thread")]
async fn args_reach_the_program_unexpanded() {
    let r = rig(BridgeConfig::default()).await;
    let a = r
        .run(&req(
            "printf",
            &["%s|", "$HOME", "*", "a;b", "$(id)"],
            "args",
        ))
        .await;
    assert_eq!(a.status, 200);
    assert_eq!(channel(&a.output.unwrap(), "stdout"), b"$HOME|*|a;b|$(id)|");
}

/// `PROC-5`: a process gets the variables it was given and §4.4's four, never one of the peer's own.
#[tokio::test(flavor = "multi_thread")]
async fn a_process_gets_only_the_variables_it_was_given() {
    // The peer's own environment: something a process must never see.
    std::env::set_var("ENTITY_PEER_OWN_SECRET_PROC5", "the peer's");
    let r = rig(BridgeConfig::default()).await;
    let mut q = req("env", &[], "env");
    q.env.insert("GIVEN".into(), "yes".into());
    let a = r.run(&q).await;
    assert_eq!(a.status, 200);
    let out = String::from_utf8(channel(&a.output.unwrap(), "stdout")).unwrap();
    let names: Vec<&str> = out.lines().filter_map(|l| l.split('=').next()).collect();
    assert!(out.lines().any(|l| l == "GIVEN=yes"), "{out}");
    assert!(
        !out.contains("ENTITY_PEER_OWN_SECRET_PROC5"),
        "PROC-5: the peer's own variable reached the process"
    );
    for n in &names {
        assert!(
            ["PATH", "HOME", "USER", "LANG", "GIVEN"].contains(n),
            "PROC-5: `{n}` was not given: {out}"
        );
    }
    assert_eq!(
        a.record.unwrap().env_names,
        vec!["GIVEN".to_string()],
        "the names are recorded, never the values"
    );
}

fn alive(pid: i32) -> bool {
    // A zombie is ended: it only awaits its reaper.
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(stat) => stat
            .rsplit_once(')')
            .map(|(_, rest)| !rest.trim_start().starts_with('Z'))
            .unwrap_or(false),
        Err(_) => false,
    }
}

/// `PROC-9`: past its `timeout_ms` the process and the child it started are gone, and the record says
/// `ended_by: "timeout"` from what the OS reported.
#[tokio::test(flavor = "multi_thread")]
async fn a_run_past_its_timeout_leaves_no_process_and_records_the_timeout() {
    let r = rig(BridgeConfig {
        grace_ms: 500,
        ..BridgeConfig::default()
    })
    .await;
    let mut q = req(
        "sh",
        &["-c", "echo $$; sleep 30 & echo $!; wait"],
        "timeout",
    );
    q.timeout_ms = 300;
    let started = std::time::Instant::now();
    let a = r.run(&q).await;
    assert!(
        started.elapsed() < std::time::Duration::from_secs(10),
        "the run answered at its timeout, not the program's end"
    );
    assert_eq!(a.status, 200);
    let record = a.record.unwrap();
    assert_eq!(record.ended_by.as_deref(), Some("timeout"));
    assert_eq!(
        (record.state.as_str(), record.signal.as_deref()),
        ("signalled", Some("terminate"))
    );
    let out = String::from_utf8(channel(&a.output.unwrap(), "stdout")).unwrap();
    let pids: Vec<i32> = out.lines().map(|l| l.trim().parse().unwrap()).collect();
    assert_eq!(pids.len(), 2, "the shell and its background child: {out}");
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    for pid in pids {
        assert!(!alive(pid), "PROC-9: pid {pid} outlived the timeout");
    }
}

/// `PROC-12`, `PROC-13`, the log: a program that fills its error pipe before writing a byte of output
/// completes; the bytes arrive exactly, NUL and invalid UTF-8 included; past `max_output_bytes` the
/// answer carries no inline output and the log holds all of it, on dense pages.
#[tokio::test(flavor = "multi_thread")]
async fn a_full_error_pipe_does_not_stall_and_bytes_arrive_exactly() {
    let r = rig(BridgeConfig::default()).await;
    let a = r
        .run(&req(
            "sh",
            &[
                "-c",
                "head -c 300000 /dev/zero >&2; printf '\\377\\376\\000ok'",
            ],
            "pipes",
        ))
        .await;
    assert_eq!(a.status, 200, "PROC-12: it completed");
    assert_eq!(a.record.unwrap().exit_code, Some(0));
    assert!(
        a.output.is_none(),
        "over max_output_bytes: the log, not inline"
    );
    let (head, logged) = r.log(&a.log.unwrap());
    assert_eq!(head.oldest, 0);
    assert!(head.current >= 4, "300 KB at a 64 KiB cut is several pages");
    assert_eq!(channel(&logged, "stderr").len(), 300_000);
    assert!(channel(&logged, "stderr").iter().all(|b| *b == 0));
    assert_eq!(
        channel(&logged, "stdout"),
        vec![0xff, 0xfe, 0x00, b'o', b'k'],
        "PROC-13: byte-identical"
    );
}

/// `PROC-3` (13.1): a repeated key starts nothing and answers the record it caused; the same key
/// with different parameters is refused; a new key is a new process.
#[tokio::test(flavor = "multi_thread")]
async fn a_repeated_key_starts_one_process() {
    let r = rig(BridgeConfig::default()).await;
    let home = std::env::var("HOME").unwrap();
    let dir = std::path::PathBuf::from(home)
        .join(format!(".cache/scratch/hp-proc3-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let marker = dir.join("runs");
    let script = format!("echo run >> {}", marker.display());
    let first = r.run(&req("sh", &["-c", &script], "once")).await;
    let again = r.run(&req("sh", &["-c", &script], "once")).await;
    assert_eq!((first.status, again.status), (200, 200));
    assert_eq!(
        first.record.as_ref().unwrap().id,
        again.record.as_ref().unwrap().id,
        "the repeat answers the record it caused"
    );
    assert_eq!(
        std::fs::read_to_string(&marker).unwrap(),
        "run\n",
        "PROC-3: one process"
    );
    let other = r.run(&req("sh", &["-c", "exit 1"], "once")).await;
    assert_eq!(
        (other.status, other.code.as_deref()),
        (400, Some("invalid_params"))
    );
    let fresh = r.run(&req("sh", &["-c", &script], "twice")).await;
    assert_ne!(
        fresh.record.unwrap().id,
        first.record.unwrap().id,
        "a new key is a new process"
    );
    assert_eq!(std::fs::read_to_string(&marker).unwrap(), "run\nrun\n");
    let _ = std::fs::remove_dir_all(&dir);
}

/// `timeout_ms` is required (§5.4) and bounded by the peer (§7): refused before any record.
#[tokio::test(flavor = "multi_thread")]
async fn a_run_with_no_timeout_or_one_past_the_bound_is_refused_before_any_record() {
    let r = rig(BridgeConfig {
        max_timeout_ms: 1_000,
        ..BridgeConfig::default()
    })
    .await;
    let mut q = req("sh", &["-c", "exit 0"], "bound");
    q.timeout_ms = 5_000;
    let a = r.run(&q).await;
    assert_eq!((a.status, a.code.as_deref()), (400, Some("invalid_params")));
    let mut m: Vec<(Value, Value)> = match ciborium::from_reader::<Value, _>(
        req("sh", &[], "none").to_entity().unwrap().data.as_slice(),
    )
    .unwrap()
    {
        Value::Map(m) => m,
        _ => unreachable!(),
    };
    m.retain(|(k, _)| k.as_text() != Some("timeout_ms"));
    let params = Entity::new("host/process/run", entity_ecf::to_ecf(&Value::Map(m))).unwrap();
    let res =
        r.s.ctx
            .execute("host/process", "run", params, Default::default())
            .await
            .unwrap();
    assert_eq!(res.status, 400);
    assert!(
        r.s.ctx
            .store()
            .list(&format!("/{}/host/process/", r.s.ctx.peer_id()))
            .is_empty(),
        "no record for a refused run"
    );
}
