//! ⛔ **Am. 5 16.2–16.4 over the real wire: the grant is read as the core reads it.**
//!
//! A server peer installs `host/process`; a client dials it and sends `run` under a capability the
//! server signs. Driven through the handshake, the envelope and §5.2's dispatch, because what is under
//! test is the split between them: dispatch admits on the FIRST entry that passes, and the bridge
//! applies that entry's `allowances` and adds nothing. A handler-direct row cannot see which entry
//! dispatch chose. Every refusal asserts the `(status, code)` pair.
//!
//! Replaces the rows of the withdrawn rules (16.1: the literal-entry rule, the chain walk, the owner
//! rule), re-taken rather than ported: `PROC-1` · `PROC-2` · `PROC-2a` (replaced) · `PROC-2b`
//! (replaced) · `PROC-18` (gains `"*"`) · `PROC-21` (new) · go `-13-m` §2 (G-13i-1 inverted: the first
//! covering entry's allowances, never a later one's).

mod common;

use std::collections::BTreeMap;

use common::{entry, grant, Reply, Server, SH};
use entity_capability::{GrantEntry, IdScope, PathScope};
use entity_sdk_process::{
    BridgeConfig, InputRequest, ProcessRecord, RunRequest, SpawnRequest, TYPE_RESULT,
};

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

/// `{*, /*/*, *}` with `programs`, or with no `allowances` when `programs` is empty.
fn everything(programs: &[&str]) -> GrantEntry {
    entry("*", "/*/*", "*", programs)
}

impl Wire {
    /// `run` `program` at `host/process/` under a capability holding `grants`.
    async fn run(&self, grants: Vec<GrantEntry>, program: &str, key: &str) -> Reply {
        let start = self.s.start();
        self.run_at(Some(&start), grants, &run_params(program, key))
            .await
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

/// `PROC-1`, `PROC-2`: no grant over `host/process`, and a grant over another prefix, are refused by
/// the core. The grant beside them runs, and records the caller as its `author` (16.3).
#[tokio::test(flavor = "multi_thread")]
async fn no_grant_or_another_prefix_starts_nothing_and_a_covering_grant_runs() {
    let w = wire(0x51).await;
    let pid = w.pid.clone();
    denied(
        &w.run(
            vec![entry("system/tree", &format!("/{pid}/*"), "get", &[SH])],
            SH,
            "k1",
        )
        .await,
        "PROC-1: no grant over host/process starts nothing",
    );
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
        "PROC-2: a grant over another prefix does not reach host/process/",
    );
    let record = ran(
        &w.run(
            vec![entry("host/process", &w.s.mine(), "run", &[SH])],
            SH,
            "lit",
        )
        .await,
        "CONTROL: a grant over host/process/* runs",
    );
    assert_eq!(record.exit_code, Some(0));
    assert_eq!(
        record.author,
        w.client.peer_id(),
        "16.3: the author is the request's author"
    );
    assert!(
        record.capability.is_some(),
        "§4.5: the capability presented is recorded"
    );
}

/// `PROC-2a` (replaced, 16.7): `{*, /*/*, *}` with no `allowances` is refused `run` — by 16.4, the
/// entry names no program — and the same grant with `programs: ["*"]` admits it. Every wildcard
/// spelling that covers the path admits, with the program named: a grant means what it says.
#[tokio::test(flavor = "multi_thread")]
async fn a_broad_grant_starts_what_its_allowances_name() {
    let w = wire(0x53).await;
    denied(
        &w.run(vec![everything(&[])], SH, "bare").await,
        "PROC-2a: `{*, /*/*, *}` with no allowances starts nothing",
    );
    ran(
        &w.run(vec![everything(&["*"])], SH, "star").await,
        "PROC-2a: the same grant with `programs: [\"*\"]` runs",
    );
    let pid = w.pid.clone();
    for (label, grant) in [
        ("handler `*`", entry("*", &w.s.mine(), "run", &[SH])),
        (
            "resource `/*/*`",
            entry("host/process", "/*/*", "run", &[SH]),
        ),
        ("resource `*`", entry("host/process", "*", "run", &[SH])),
        (
            "resource `/{peer}/*`",
            entry("host/process", &format!("/{pid}/*"), "run", &[SH]),
        ),
        (
            "resource `/*/host/process/*`",
            entry("host/process", "/*/host/process/*", "run", &[SH]),
        ),
        (
            "operation `*`",
            entry("host/process", &w.s.mine(), "*", &[SH]),
        ),
    ] {
        ran(
            &w.run(vec![grant], SH, &format!("w-{label}")).await,
            &format!("a wildcard {label} that covers the path admits (16.1)"),
        );
    }
}

/// ⛔ **core `-P` DRAFT 4 §5.2 (P-1, P-2, P-3): a grant grants what each of its entries grants.**
/// Re-taken 2026-12-14 from `only_the_first_covering_entrys_allowances_apply`, which asserted the
/// withdrawn first-entry rule (go `-13-m` §2, A-13l-2): a program a later passing entry names now
/// runs, in either order; an entry that does not cover the operation is still passed over by the
/// core's check; a program no entry names is refused.
#[tokio::test(flavor = "multi_thread")]
async fn every_passing_entry_admits_the_program_it_names_in_either_order() {
    let w = wire(0x55).await;
    let mine = w.s.mine();
    let two = vec![
        entry("host/process", &mine, "run", &["/bin/true"]),
        entry("host/process", &mine, "run", &[SH]),
    ];
    ran(
        &w.run(two.clone(), "/bin/true", "first").await,
        "the first entry's program runs",
    );
    ran(
        &w.run(two, SH, "second").await,
        "-P: a program a later entry over the same scope names is not hidden",
    );
    let other_op = vec![
        entry("host/process", &mine, "spawn", &["/bin/true"]),
        entry("host/process", &mine, "run", &[SH]),
    ];
    ran(
        &w.run(other_op, SH, "passed-over").await,
        "an entry not covering `run` is passed over by the core's check; the next authorizes",
    );
    let floor_first = vec![everything(&[]), entry("host/process", &mine, "run", &[SH])];
    ran(
        &w.run(floor_first.clone(), SH, "p1").await,
        "P-1: `{*, /*/*, *}` with no allowances, first, no longer hides the entry naming the program",
    );
    ran(
        &w.run(
            vec![entry("host/process", &mine, "run", &[SH]), everything(&[])],
            SH,
            "p2",
        )
        .await,
        "P-2: the same entries reversed",
    );
    denied(
        &w.run(floor_first, "/bin/false", "p3").await,
        "P-3: a program no entry names is refused",
    );
    denied(
        &w.run(vec![everything(&[])], SH, "p1-control").await,
        "P-1 control: the naming entry removed, nothing starts",
    );
}

/// `PROC-18` (16.4): the match is the exact string, an entry naming no program starts none, and `"*"`
/// admits any program.
#[tokio::test(flavor = "multi_thread")]
async fn a_grant_runs_the_programs_it_names_or_any_under_the_star() {
    let w = wire(0x59).await;
    let mine = w.s.mine();
    denied(
        &w.run(
            vec![entry("host/process", &mine, "run", &[SH])],
            "sh",
            "rel",
        )
        .await,
        "PROC-18: `sh` is not `/bin/sh` — the exact string",
    );
    denied(
        &w.run(vec![entry("host/process", &mine, "run", &[])], SH, "none")
            .await,
        "PROC-18: an entry naming no program starts none",
    );
    ran(
        &w.run(
            vec![entry("host/process", &mine, "run", &["*"])],
            SH,
            "star",
        )
        .await,
        "PROC-18: `\"*\"` admits any program",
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

/// `PROC-21` (replaced by Am. 7 18.4): `run` names a PREFIX — `host/process/`, or a path under it
/// ending in `/`. Absent, the namespace without its slash, or a path not ending in `/` (a process's) is
/// `400 invalid_request`, under a grant the core admits all of them on, so the refusal is the bridge's
/// rule and not the core's; `host/process/a/` creates its record under `a/`.
#[tokio::test(flavor = "multi_thread")]
async fn run_names_the_prefix_it_starts_under() {
    let w = wire(0x61).await;
    let all = || vec![entry("host/process", "/*/*", "run", &[SH])];
    for (label, resource) in [
        ("absent", None),
        ("without its slash", Some(w.s.ns())),
        ("a process path", Some(format!("{}/someone", w.s.ns()))),
        ("a pattern", Some(format!("{}/a/*", w.s.ns()))),
        ("a wildcard segment", Some(format!("{}/a*/", w.s.ns()))),
        (
            "outside the namespace",
            Some(format!("/{}/host/files/", w.pid)),
        ),
    ] {
        assert_eq!(
            w.run_at(resource.as_deref(), all(), &run_params(SH, label))
                .await
                .pair(),
            (400, Some("invalid_request")),
            "PROC-21: `run` with its resource {label}"
        );
    }
    let at_root = ran(
        &w.run_at(Some(&w.s.start()), all(), &run_params(SH, "slash"))
            .await,
        "CONTROL: host/process/",
    );
    let under = ran(
        &w.run_at(
            Some(&format!("{}a/", w.s.start())),
            all(),
            &run_params(SH, "under"),
        )
        .await,
        "PROC-21: host/process/a/",
    );
    // Peer-relative, as a caller may write it: qualified in this peer's frame at the dispatch boundary
    // (both roads), so the handler reads the target dispatch judged. A handler reading the raw target
    // is an equivalent mutant here, traced 2026-12-15: no road hands it a relative one.
    let relative = ran(
        &w.run_at(
            Some("host/process/rel/"),
            all(),
            &run_params(SH, "relative"),
        )
        .await,
        "PROC-21: a peer-relative prefix",
    );
    assert_eq!(w.s.record(&format!("rel/{}", relative.id)), relative);
    assert_eq!(
        w.s.record(&at_root.id),
        at_root,
        "the empty prefix: today's path"
    );
    assert_eq!(
        w.s.record(&format!("a/{}", under.id)),
        under,
        "PROC-21: its record is under the prefix it named"
    );
    let listed = w.s.ctx.store().list(&w.s.start());
    assert_eq!(
        listed.len(),
        3,
        "three records and nothing else: the output is its own subtree (Am. 8 19.1), and the refused \
         five wrote none: {:?}",
        listed.iter().map(|e| &e.path).collect::<Vec<_>>()
    );
}

/// `PROC-2b` (replaced, 16.7): a leaf its holder delegated under `{*, /*/*, *}`, naming one process, admits
/// `input` into a process another caller started. The holder gained nothing it did not hold.
#[tokio::test(flavor = "multi_thread")]
async fn a_leaf_delegated_under_a_broad_parent_admits() {
    let s = common::server(0xb0, BridgeConfig::default()).await;
    let author = s.client(0xb2).await;
    let req = SpawnRequest {
        program: "/bin/cat".into(),
        args: Vec::new(),
        cwd: None,
        env: BTreeMap::new(),
        terminal: None,
        idle_hangup_ms: Some(30_000),
        cut: None,
        retain: None,
        idempotency_key: "started-by-b".into(),
    };
    let id = s
        .call(
            &author,
            vec![grant(
                "host/process",
                &s.mine(),
                &["spawn"],
                &["/bin/cat"],
                false,
            )],
            "spawn",
            Some(&s.start()),
            &req.to_entity().unwrap(),
        )
        .await
        .ok("b's spawn")
        .record()
        .id;
    let a = s.client(0xb1).await;
    let typed = InputRequest {
        seq: 0,
        bytes: Some(b"typed by a\n".to_vec()),
        close: false,
    }
    .to_entity()
    .unwrap();
    let broad = GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["*".into()]),
        resources: PathScope::new(vec!["/*/*".into()]),
        operations: IdScope::new(vec!["*".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    };
    s.call_delegated(
        &a,
        vec![broad],
        vec![entry("host/process", &s.path(&id), "input", &[])],
        "input",
        Some(&s.path(&id)),
        &typed,
    )
    .await
    .ok("PROC-2b: the leaf admits; its parent covers the path");
}

/// 16.2, 16.4: **the peer's own act holds no entry**, so it starts no program and writes no record
/// (as at go: `authorizing`, an own act has no allowances).
#[tokio::test(flavor = "multi_thread")]
async fn the_peers_own_act_starts_no_process() {
    let w = wire(0x5d).await;
    let res =
        w.s.ctx
            .execute(
                "host/process",
                "run",
                run_params(SH, "own").to_entity().unwrap(),
                entity_handler::ExecuteOptions {
                    resource: Some(entity_capability::ResourceTarget {
                        targets: vec![w.s.start()],
                        exclude: vec![],
                    }),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
    assert_eq!(
        (res.status, common::code_of(&res.result).as_deref()),
        (403, Some("capability_denied")),
        "16.4: no authorizing entry, no allowances, no program"
    );
    assert!(
        w.s.ctx.store().list(&format!("{}/", w.s.ns())).is_empty(),
        "no record for a refused run"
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
            Some(&w.s.start()),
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
