//! ⛔ **§4.1 and 13.3 over the real wire**: who may start a process.
//!
//! A server peer installs `host/process`; a client dials it and sends `run` under a capability the
//! server signs. Driven through the handshake, the envelope and §5.2's dispatch, because the rule is
//! that dispatch **admits** a wildcard entry and the bridge must refuse it anyway — a handler-direct
//! row cannot see which site answered. Every refusal asserts the `(status, code)` pair, and every
//! refusing row has an admitting sibling that differs in the one dimension under test.
//!
//! `PROC-1` no grant · `PROC-2` a grant over another prefix · `PROC-2a` a wildcard handler, resource or
//! operation · `PROC-18` `allowances.programs` names the program literally, and none named runs none.

mod common;

use std::collections::BTreeMap;

use common::{entry, Reply, Server, SH};
use entity_capability::GrantEntry;
use entity_sdk_process::{BridgeConfig, ProcessRecord, RunRequest, TYPE_RESULT};

/// The server, and the client that sends every `run`.
struct Wire {
    pid: String,
    s: Server,
    client: common::Client,
}

async fn wire(seed: u8) -> Wire {
    let s = common::server(seed, BridgeConfig::default()).await;
    let client = s.client(seed.wrapping_add(1)).await;
    Wire {
        pid: s.pid.clone(),
        s,
        client,
    }
}

fn run_params(program: &str, key: &str) -> RunRequest {
    RunRequest {
        program: program.into(),
        args: vec!["-c".into(), "exit 0".into()],
        cwd: None,
        env: BTreeMap::new(),
        timeout_ms: 10_000,
        max_output_bytes: None,
        idempotency_key: key.into(),
    }
}

impl Wire {
    /// `run` `program` at the namespace under a capability holding `grants`.
    async fn run(&self, grants: Vec<GrantEntry>, program: &str, key: &str) -> Reply {
        self.run_at(None, grants, &run_params(program, key)).await
    }

    async fn run_at(
        &self,
        resource: Option<&str>,
        grants: Vec<GrantEntry>,
        req: &RunRequest,
    ) -> Reply {
        self.s
            .call(
                &self.client,
                grants,
                "run",
                resource,
                &req.to_entity().unwrap(),
            )
            .await
    }
}

#[track_caller]
fn denied(got: &Reply, why: &str) {
    assert_eq!(got.pair(), (403, Some("capability_denied")), "{why}");
}

#[track_caller]
fn ran(got: &Reply, why: &str) -> ProcessRecord {
    got.ok(why);
    assert_eq!(got.result.entity_type, TYPE_RESULT);
    got.record()
}

/// `PROC-1`, `PROC-2`, `PROC-2a`: no grant, a grant over another prefix, and every wildcard spelling
/// are refused; the literal grant beside them runs, and records the caller as its owner.
#[tokio::test(flavor = "multi_thread")]
async fn only_a_grant_naming_the_bridge_literally_starts_a_process() {
    let w = wire(0x51).await;
    let pid = w.pid.clone();
    let mine = format!("/{pid}/host/process/*");

    // PROC-1: a capability with no entry for this bridge at all.
    denied(
        &w.run(
            vec![entry("system/tree", &format!("/{pid}/*"), "get", &[SH])],
            SH,
            "k1",
        )
        .await,
        "PROC-1: no grant over host/process starts nothing",
    );
    // PROC-2: the right handler and operation over a folder.
    denied(
        &w.run(
            vec![entry(
                "host/process",
                &format!("/{pid}/home/*"),
                "run",
                &[SH],
            )],
            SH,
            "k2",
        )
        .await,
        "PROC-2: a grant over another prefix does not reach a process",
    );
    // PROC-2a: each wildcard spelling, alone in its dimension.
    for (label, grant) in [
        ("handler `*`", entry("*", &mine, "run", &[SH])),
        (
            "resource `/*/*`",
            entry("host/process", "/*/*", "run", &[SH]),
        ),
        ("resource `*`", entry("host/process", "*", "run", &[SH])),
        (
            "resource `/{peer}/*`",
            entry("host/process", &format!("/{pid}/*"), "run", &[SH]),
        ),
        ("operation `*`", entry("host/process", &mine, "*", &[SH])),
    ] {
        denied(
            &w.run(vec![grant], SH, &format!("w-{label}")).await,
            &format!("PROC-2a: a wildcard {label} admitted `run`"),
        );
    }
    // CONTROL: the literal entry.
    let record = ran(
        &w.run(vec![entry("host/process", &mine, "run", &[SH])], SH, "lit")
            .await,
        "CONTROL: the literal grant runs",
    );
    assert_eq!(record.exit_code, Some(0));
    assert_eq!(
        record.owner,
        w.client.peer_id(),
        "§5.1: the owner is the request's author"
    );
    assert!(
        record.capability.is_some(),
        "§4.5: the capability presented is recorded"
    );
}

/// A literal entry BEHIND a wildcard one still admits: nothing is selected before the check, so the
/// entry dispatch matched first (the wildcard) does not decide. And the wildcard entry's programs are
/// never borrowed: a program only the wildcard entry names is refused.
#[tokio::test(flavor = "multi_thread")]
async fn a_literal_entry_behind_a_wildcard_admits_and_the_wildcard_lends_no_program() {
    let w = wire(0x55).await;
    let mine = format!("/{}/host/process/*", w.pid);
    let grants = vec![
        entry("*", "/*/*", "*", &["/bin/true"]),
        entry("host/process", &mine, "run", &[SH]),
    ];
    let record = ran(
        &w.run(grants.clone(), SH, "behind").await,
        "the literal entry admits",
    );
    assert_eq!(record.program, SH);
    denied(
        &w.run(grants, "/bin/true", "borrowed").await,
        "a program named only by the wildcard entry",
    );
}

/// `PROC-18`: a grant naming `/bin/sh` refuses any other program, and one naming none runs none.
#[tokio::test(flavor = "multi_thread")]
async fn a_grant_runs_only_the_programs_it_names_literally() {
    let w = wire(0x59).await;
    let mine = format!("/{}/host/process/*", w.pid);
    denied(
        &w.run(
            vec![entry("host/process", &mine, "run", &[SH])],
            "sh",
            "rel",
        )
        .await,
        "PROC-18: `sh` is not `/bin/sh` — the match is literal",
    );
    denied(
        &w.run(vec![entry("host/process", &mine, "run", &[])], SH, "none")
            .await,
        "PROC-18: a grant naming no program starts none",
    );
    ran(
        &w.run(
            vec![entry("host/process", &mine, "run", &[SH])],
            SH,
            "named",
        )
        .await,
        "CONTROL: the named program runs",
    );
}

/// `-13-i` §1, taken from go: **the peer's own act is refused** (§4.1 *no grant, no process*), and no
/// record is written for it.
#[tokio::test(flavor = "multi_thread")]
async fn the_peers_own_act_starts_no_process() {
    let w = wire(0x5d).await;
    let res =
        w.s.ctx
            .execute(
                "host/process",
                "run",
                run_params(SH, "own").to_entity().unwrap(),
                Default::default(),
            )
            .await
            .unwrap();
    assert_eq!(
        (res.status, common::code_of(&res.result).as_deref()),
        (403, Some("capability_denied")),
        "§4.1: the peer's own act presents no grant"
    );
    assert!(
        w.s.ctx.store().list(&format!("{}/", w.s.ns())).is_empty(),
        "no record for a refused run"
    );
}

/// `-13-i` §1, taken from go: `/*/host/process/*` names this bridge (a `*` peer, a literal bridge),
/// and the namespace may be named with its trailing `/`. `/*/*` beside it still never counts.
#[tokio::test(flavor = "multi_thread")]
async fn a_wildcard_peer_naming_the_bridge_admits_and_the_namespace_may_end_in_a_slash() {
    let w = wire(0x61).await;
    ran(
        &w.run(
            vec![entry("host/process", "/*/host/process/*", "run", &[SH])],
            SH,
            "any-peer",
        )
        .await,
        "a `*` peer naming host/process literally admits",
    );
    denied(
        &w.run(vec![entry("host/process", "/*/*", "run", &[SH])], SH, "all")
            .await,
        "CONTROL: `/*/*` names nothing in particular",
    );
    ran(
        &w.run_at(
            Some(&format!("{}/", w.s.ns())),
            vec![entry("host/process", &w.s.mine(), "run", &[SH])],
            &run_params(SH, "slash"),
        )
        .await,
        "the namespace with its trailing `/`",
    );
    assert_eq!(
        w.run_at(
            Some(&format!("{}/someone", w.s.ns())),
            vec![entry("host/process", &w.s.mine(), "run", &[SH])],
            &run_params(SH, "named"),
        )
        .await
        .pair(),
        (400, Some("invalid_params")),
        "CONTROL: `run` names no process"
    );
}

/// `-13-i` §1, taken from go: an absent `cwd` starts the process in the host account's `HOME`, never
/// the peer's own working directory (§4.4).
#[tokio::test(flavor = "multi_thread")]
async fn an_absent_cwd_starts_in_the_host_accounts_home() {
    let w = wire(0x65).await;
    let mut req = run_params("/bin/pwd", "pwd");
    req.args.clear();
    let got = w
        .run_at(
            None,
            vec![entry("host/process", &w.s.mine(), "run", &["/bin/pwd"])],
            &req,
        )
        .await;
    got.ok("pwd runs");
    let out = common::channel(&common::items(&got.field("output").unwrap()), "stdout");
    let home = std::env::var("HOME")
        .ok()
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "/".into());
    let want = std::fs::canonicalize(&home).unwrap();
    assert_eq!(
        std::fs::canonicalize(String::from_utf8(out).unwrap().trim()).unwrap(),
        want,
        "§4.4: HOME, not the peer's working directory ({:?})",
        std::env::current_dir().unwrap()
    );
}
