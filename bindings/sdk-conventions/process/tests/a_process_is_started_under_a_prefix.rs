//! **Process Am. 7, 8 and 9 on the wire**: a start names the prefix it is started under (18.2), a
//! process's output is its own subtree (19.1), no path is both a record and a prefix (19.2), and a
//! record's `id` is the one segment the bridge minted (20.1). Every row goes through the handshake, the
//! envelope and §5.2's dispatch, so a refusal is the one a caller meets.

mod common;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use common::{entry, grant, Reply, Server, SH};
use entity_capability::GrantEntry;
use entity_sdk_process::records::STATE_LOST;
use entity_sdk_process::{Bridge, BridgeConfig, ProcessRecord, RunRequest, SpawnRequest};

const CAT: &str = "/bin/cat";

fn run_req(key: &str) -> RunRequest {
    RunRequest {
        program: SH.into(),
        args: vec!["-c".into(), "echo out".into()],
        cwd: None,
        env: BTreeMap::new(),
        timeout_ms: 10_000,
        max_output_bytes: None,
        idempotency_key: key.into(),
    }
}

fn cat_req(key: &str) -> SpawnRequest {
    SpawnRequest {
        program: CAT.into(),
        args: Vec::new(),
        cwd: None,
        env: BTreeMap::new(),
        terminal: None,
        cut: None,
        retain: None,
        idle_hangup_ms: Some(30_000),
        idempotency_key: key.into(),
    }
}

/// Every handler, resource and operation, starting `sh` and `cat`.
fn all() -> Vec<GrantEntry> {
    vec![entry("*", "/*/*", "*", &[SH, CAT])]
}

/// `get` over `resource` through `system/tree`, and nothing else.
fn reads(resource: &str) -> Vec<GrantEntry> {
    vec![entry("system/tree", resource, "get", &[])]
}

struct Wire {
    s: Server,
    c: common::Client,
}

async fn wire(seed: u8) -> Wire {
    let s = common::server(seed, BridgeConfig::default()).await;
    let c = s.client(seed.wrapping_add(1)).await;
    Wire { s, c }
}

impl Wire {
    /// `/{peer}/host/process/{prefix}`.
    fn at(&self, prefix: &str) -> String {
        format!("{}{prefix}", self.s.start())
    }

    async fn run(&self, grants: Vec<GrantEntry>, prefix: &str, key: &str) -> Reply {
        let params = run_req(key).to_entity().unwrap();
        self.s
            .call(&self.c, grants, "run", Some(&self.at(prefix)), &params)
            .await
    }

    async fn spawn(&self, grants: Vec<GrantEntry>, prefix: &str, key: &str) -> Reply {
        let params = cat_req(key).to_entity().unwrap();
        self.s
            .call(&self.c, grants, "spawn", Some(&self.at(prefix)), &params)
            .await
    }

    async fn input(&self, grants: Vec<GrantEntry>, rel: &str) -> Reply {
        let params = entity_sdk_process::InputRequest {
            seq: 0,
            bytes: Some(b"x".to_vec()),
            close: false,
        }
        .to_entity()
        .unwrap();
        self.s
            .call(&self.c, grants, "input", Some(&self.s.path(rel)), &params)
            .await
    }

    /// End the `cat` at `rel`, so a row leaves nothing running.
    async fn kill(&self, rel: &str) {
        let params = entity_sdk_process::signal_params("kill").unwrap();
        self.s
            .call(&self.c, all(), "signal", Some(&self.s.path(rel)), &params)
            .await
            .ok("kill");
    }
}

#[track_caller]
fn started(r: &Reply, why: &str) -> ProcessRecord {
    r.ok(why);
    r.record()
}

/// `PROC-22` (18.2): a grant over `host/process/a/*` starts and drives under `a/`, and starts nothing at
/// the namespace or under `b/`; `input` to a process under `b/` is refused.
#[tokio::test(flavor = "multi_thread")]
async fn a_grant_over_a_prefix_starts_and_drives_only_under_it() {
    let w = wire(0x71).await;
    let over_a = || {
        vec![grant(
            "host/process",
            &format!("{}*", w.at("a/")),
            &["spawn", "input", "signal"],
            &[CAT],
            false,
        )]
    };
    let mine = started(
        &w.spawn(over_a(), "a/", "p22").await,
        "PROC-22: spawn under a/",
    );
    let mine = format!("a/{}", mine.id);
    w.input(over_a(), &mine)
        .await
        .ok("PROC-22: input to its own process under a/");
    for outside in ["", "b/"] {
        assert_eq!(
            w.spawn(over_a(), outside, &format!("p22-{outside}"))
                .await
                .pair(),
            (403, Some("capability_denied")),
            "PROC-22: spawn at host/process/{outside} under a grant over a/"
        );
    }
    let theirs = started(
        &w.spawn(all(), "b/", "p22-b").await,
        "CONTROL: spawn under b/",
    );
    let theirs = format!("b/{}", theirs.id);
    assert_eq!(
        w.input(over_a(), &theirs).await.pair(),
        (403, Some("capability_denied")),
        "PROC-22: input to a process under b/ under a grant over a/"
    );
    w.input(all(), &theirs)
        .await
        .ok("CONTROL: the same input under a grant covering b/");
    w.kill(&mine).await;
    w.kill(&theirs).await;
}

/// `PROC-23` (19.2, the caller's side): a prefix that is, or lies under, a record's path is `400
/// invalid_request` — at the empty prefix and under one — and starts nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_prefix_at_or_under_a_record_is_refused() {
    let w = wire(0x73).await;
    let root = started(&w.run(all(), "", "p23-root").await, "a record at the root");
    let nested = started(&w.run(all(), "p23/", "p23").await, "a record under p23/");
    let before = w.s.ctx.store().list(&w.s.start()).len();
    for (i, prefix) in [
        format!("{}/", root.id),
        format!("{}/deeper/", root.id),
        format!("p23/{}/", nested.id),
        format!("p23/{}/deeper/", nested.id),
    ]
    .iter()
    .enumerate()
    {
        assert_eq!(
            w.run(all(), prefix, &format!("p23-under-{i}")).await.pair(),
            (400, Some("invalid_request")),
            "PROC-23: a start under the record path host/process/{prefix}"
        );
    }
    assert_eq!(
        w.s.ctx.store().list(&w.s.start()).len(),
        before,
        "the refused four wrote nothing"
    );
    started(
        &w.run(all(), "p23/sibling/", "p23-sibling").await,
        "CONTROL: a prefix beside the record, not under it",
    );
}

/// `PROC-24` (18.2): the prefix is one of the parameters 13.1 compares — a repeated key under another
/// prefix is `400 invalid_params`; under the same one it answers the same record and starts nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_repeated_key_compares_the_prefix() {
    let w = wire(0x75).await;
    let first = started(&w.run(all(), "p24a/", "p24").await, "the first start");
    assert_eq!(
        w.run(all(), "p24b/", "p24").await.pair(),
        (400, Some("invalid_params")),
        "PROC-24: the key repeated under another prefix"
    );
    assert_eq!(
        w.run(all(), "", "p24").await.pair(),
        (400, Some("invalid_params")),
        "PROC-24: the key repeated at the empty prefix"
    );
    let again = w.run(all(), "p24a/", "p24").await;
    assert_eq!(
        started(&again, "CONTROL: the key repeated under its own prefix").id,
        first.id,
        "13.1: the repeat answers the record it caused"
    );
    assert_eq!(
        w.s.ctx.store().list(&w.s.start()).len(),
        1,
        "one process started"
    );
}

/// `PROC-25` (19.1): a grant of `get` over `host/process/*` lists and reads every record, and reads
/// nothing under `host/process-output/`. The record has nothing beneath it.
#[tokio::test(flavor = "multi_thread")]
async fn listing_records_reads_no_output() {
    let w = wire(0x77).await;
    let r = started(&w.run(all(), "p25/", "p25").await, "a run under p25/");
    let rel = format!("p25/{}", r.id);
    let lister = || reads(&format!("{}*", w.s.start()));
    w.s.tree_get(&w.c, lister(), &w.s.path(&rel))
        .await
        .ok("PROC-25: the record under get over host/process/*");
    assert_eq!(
        w.s.tree_get(&w.c, lister(), &w.s.output(&rel)).await.pair(),
        (403, Some("capability_denied")),
        "PROC-25: its output under get over host/process/*"
    );
    w.s.tree_get(&w.c, all(), &w.s.output(&rel))
        .await
        .ok("CONTROL: its output is there, under a grant that covers it");
    assert!(
        w.s.ctx
            .store()
            .list(&format!("{}/", w.s.path(&rel)))
            .is_empty(),
        "19.1: the record has nothing beneath it"
    );
}

/// `PROC-26` (19.1): a grant over one process's output subtree reads its output, and not the output
/// of a process beside it.
#[tokio::test(flavor = "multi_thread")]
async fn a_grant_over_one_output_reads_that_one() {
    let w = wire(0x79).await;
    let x = started(&w.run(all(), "p26/", "p26x").await, "x");
    let y = started(&w.run(all(), "p26/", "p26y").await, "y");
    let (x, y) = (format!("p26/{}", x.id), format!("p26/{}", y.id));
    let out = |rel: &str| w.s.output(rel);
    let watcher = || reads(&format!("{}/*", out(&x).trim_end_matches("/output")));
    let head = w.s.tree_get(&w.c, watcher(), &out(&x)).await;
    head.ok("PROC-26: x's output under a grant over its output subtree");
    assert_eq!(
        head.result.entity_type,
        entity_sdk_process::TYPE_OUTPUT_HEAD,
        "the head is there"
    );
    assert_eq!(
        w.s.tree_get(&w.c, watcher(), &out(&y)).await.pair(),
        (403, Some("capability_denied")),
        "PROC-26: y's output under a grant over x's"
    );
}

/// `PROC-28` (20.1): `spawn` under `host/process/bob/` answers a record whose `id` is one segment and is
/// listed at `host/process/bob/{id}`; its `log` is `/{peer}/host/process-output/bob/{id}/output`.
#[tokio::test(flavor = "multi_thread")]
async fn a_record_id_is_the_segment_the_bridge_minted() {
    let w = wire(0x7b).await;
    let answer = w.spawn(all(), "bob/", "p28").await;
    let r = started(&answer, "spawn under bob/");
    assert!(
        !r.id.is_empty() && !r.id.contains('/'),
        "PROC-28: the id {:?} is one segment",
        r.id
    );
    let rel = format!("bob/{}", r.id);
    assert_eq!(
        w.s.record(&rel).id,
        r.id,
        "listed at host/process/bob/{{id}}"
    );
    assert_eq!(
        answer.log(),
        format!("/{}/host/process-output/{rel}/output", w.s.pid),
        "PROC-28: the log names the prefix"
    );
    w.kill(&rel).await;
}

/// §5.4 under a prefix: a restart marks `lost` every record it does not hold, at any depth — the
/// listing that found them once skipped every path with a `/` beneath the namespace.
#[tokio::test(flavor = "multi_thread")]
async fn a_restart_marks_a_prefixed_record_lost() {
    let w = wire(0x7d).await;
    let r = started(&w.run(all(), "a/b/", "lost").await, "a run under a/b/");
    let rel = format!("a/b/{}", r.id);
    let mut running = w.s.record(&rel);
    running.state = "running".into();
    running.ended_at = None;
    running.ended_by = None;
    running.exit_code = None;
    w.s.ctx
        .store()
        .put_async(&w.s.path(&rel), running.to_entity().unwrap())
        .await
        .unwrap();
    assert_eq!(w.s.bridge.recover().await.unwrap(), 1, "one record to mark");
    assert_eq!(w.s.record(&rel).state, STATE_LOST);
}

/// 19.2, the bridge's side: an id is never a segment in use as a prefix at its level, nor a record's
/// own. Ids are random, so nothing outside meets this; a minter that offers both first drives it.
#[tokio::test(flavor = "multi_thread")]
async fn the_bridge_never_mints_a_segment_in_use() {
    let offered = Arc::new(AtomicUsize::new(0));
    let n = offered.clone();
    let s = common::server_with(0x7f, move |ctx| {
        Bridge::new(ctx, BridgeConfig::default()).with_minter(move || {
            ["taken", "taken", "fresh", "fresh"][n.fetch_add(1, Ordering::SeqCst).min(3)].into()
        })
    })
    .await;
    let c = s.client(0x80).await;
    let params = |key: &str| run_req(key).to_entity().unwrap();
    // "taken" is in use as a prefix at the root: a record is kept under host/process/taken/.
    let under = s
        .call(
            &c,
            all(),
            "run",
            Some(&format!("{}taken/", s.start())),
            &params("k1"),
        )
        .await;
    assert_eq!(started(&under, "a record under taken/").id, "taken");
    let r = s
        .call(&c, all(), "run", Some(&s.start()), &params("k2"))
        .await;
    assert_eq!(
        started(&r, "a run at the root").id,
        "fresh",
        "19.2: `taken` is a prefix in use at the root, so the bridge minted again"
    );
    assert_eq!(
        offered.load(Ordering::SeqCst),
        3,
        "it was offered `taken` and refused it"
    );
    // A record's own id: "fresh" is now a record at the root.
    let again = s
        .call(&c, all(), "run", Some(&s.start()), &params("k3"))
        .await;
    assert_eq!(
        (again.status, again.code.as_deref()),
        (500, Some("internal_error")),
        "every offer names a record or a prefix in use: refused, never overwritten"
    );
}
