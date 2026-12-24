//! `spawn`, `input`, `resize`, `signal` (§5.1–§5.4) over the real wire, on real host processes and a
//! real pseudo-terminal: what a person's terminal pane and a second device do. Every row asserts
//! values — bytes, sizes, states, who ended it — never only a status, and every refusal the pair.
//!
//! `PROC-7` a restarted bridge records `lost` · `PROC-14` (Am. 5 16.7) a grant covering a process's
//! path reaches it, whoever started it, and one naming another process is refused by the core ·
//! `PROC-15` a repeated `seq` is applied once. And the readings sent as `-13-i`: `seq` per
//! caller (R-13i-1), `pause` refused on a spawn (R-13i-2), what a `signal`, an idle hangup and an
//! orderly stop end (R-13i-4).

mod common;

use std::time::Duration;

use common::{grant, Client, Reply, Server, SH};
use entity_sdk_process::{
    resize_params, signal_params, BridgeConfig, InputRequest, ProcessRecord, SpawnRequest,
    Terminal, CHANNEL_RESIZE, CHANNEL_TERMINAL,
};

const OPS: [&str; 4] = ["spawn", "input", "resize", "signal"];

fn config() -> BridgeConfig {
    BridgeConfig {
        allow_detached: true,
        grace_ms: 300,
        drain_ms: 300,
        input_hold_ms: 300,
        ..BridgeConfig::default()
    }
}

fn spawn_req(program: &str, args: &[&str], key: &str) -> SpawnRequest {
    SpawnRequest {
        program: program.into(),
        args: args.iter().map(|a| a.to_string()).collect(),
        cwd: None,
        env: Default::default(),
        terminal: None,
        cut: Some((64 * 1024, 20)),
        retain: None,
        idle_hangup_ms: None,
        idempotency_key: key.into(),
    }
}

fn term(cols: u16, rows: u16) -> Terminal {
    Terminal {
        cols,
        rows,
        term: "xterm-256color".into(),
    }
}

/// A pane's grant: every operation over the namespace, the programs, and maybe a terminal.
fn pane(s: &Server, programs: &[&str], terminal: bool) -> Vec<entity_capability::GrantEntry> {
    vec![grant("host/process", &s.mine(), &OPS, programs, terminal)]
}

async fn spawn(
    s: &Server,
    c: &Client,
    programs: &[&str],
    terminal: bool,
    req: &SpawnRequest,
) -> Reply {
    s.call(
        c,
        pane(s, programs, terminal),
        "spawn",
        Some(&s.start()),
        &req.to_entity().unwrap(),
    )
    .await
}

async fn input_as(
    s: &Server,
    c: &Client,
    grants: Vec<entity_capability::GrantEntry>,
    id: &str,
    seq: u64,
    bytes: Option<&[u8]>,
    close: bool,
) -> Reply {
    let req = InputRequest {
        seq,
        bytes: bytes.map(|b| b.to_vec()),
        close,
    };
    s.call(
        c,
        grants,
        "input",
        Some(&s.path(id)),
        &req.to_entity().unwrap(),
    )
    .await
}

async fn input(s: &Server, c: &Client, id: &str, seq: u64, bytes: &[u8]) -> Reply {
    input_as(s, c, pane(s, &[], false), id, seq, Some(bytes), false).await
}

async fn close(s: &Server, c: &Client, id: &str, seq: u64) -> Reply {
    input_as(s, c, pane(s, &[], false), id, seq, None, true).await
}

fn uint(r: &Reply, k: &str) -> u64 {
    r.field(k)
        .and_then(|v| v.as_integer())
        .map(|i| u64::try_from(i128::from(i)).unwrap())
        .unwrap_or_else(|| panic!("`{k}` in {:?}", String::from_utf8_lossy(&r.result.data)))
}

fn yes(r: &Reply, k: &str) -> bool {
    r.field(k).and_then(|v| v.as_bool()).unwrap()
}

/// The record once it has ended, waiting at most `secs`.
async fn ended(s: &Server, id: &str, secs: u64) -> ProcessRecord {
    let until = std::time::Instant::now() + Duration::from_secs(secs);
    loop {
        let r = s.record(id);
        if r.ended_at.is_some() {
            return r;
        }
        assert!(std::time::Instant::now() < until, "{id} did not end: {r:?}");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// Every byte on `channel` the log holds so far (the head is bound once a page is).
fn so_far(s: &Server, id: &str, channel: &str) -> Vec<u8> {
    let prefix = s.output(id);
    if s.ctx.store().get(&prefix).is_none() {
        return Vec::new();
    }
    common::channel(&s.log(&prefix).1, channel)
}

/// Wait until the output on `channel` holds `needle`.
async fn shows(s: &Server, id: &str, channel: &str, needle: &str) -> String {
    let until = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        let out = String::from_utf8_lossy(&so_far(s, id, channel)).to_string();
        if out.contains(needle) {
            return out;
        }
        assert!(
            std::time::Instant::now() < until,
            "`{needle}` never appeared on {channel}: {out:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn alive(pid: i32) -> bool {
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(stat) => stat
            .rsplit_once(')')
            .map(|(_, rest)| !rest.trim_start().starts_with('Z'))
            .unwrap_or(false),
        Err(_) => false,
    }
}

/// `PROC-15`, §5.3: the owner's input applies in its `seq` order, a repeat is accepted and not applied
/// again, `close` ends standard input, and the process's end is its record's and its log's.
#[tokio::test(flavor = "multi_thread")]
async fn a_spawned_process_takes_its_owners_input_in_order_and_ends_with_its_record() {
    let s = common::server(0x71, config()).await;
    let c = s.client(0x72).await;
    let got = spawn(
        &s,
        &c,
        &["/bin/cat"],
        false,
        &spawn_req("/bin/cat", &[], "cat"),
    )
    .await;
    got.ok("spawn");
    let record = got.record();
    assert_eq!(record.state, "running", "§5.1: the record, running");
    assert_eq!(got.log(), s.output(&record.id));
    assert_eq!(record.author, c.peer_id(), "16.3: the request's author");

    let a = input(&s, &c, &record.id, 0, b"hello ").await;
    a.ok("seq 0");
    assert_eq!((yes(&a, "accepted"), uint(&a, "next_seq")), (true, 1));
    input(&s, &c, &record.id, 1, b"world\n").await.ok("seq 1");
    let again = input(&s, &c, &record.id, 1, b"world\n").await;
    again.ok("a repeat");
    assert_eq!(
        (yes(&again, "accepted"), uint(&again, "next_seq")),
        (true, 2),
        "§5.3: a repeated seq is answered accepted"
    );
    close(&s, &c, &record.id, 2).await.ok("close");

    let end = ended(&s, &record.id, 10).await;
    assert_eq!(
        (end.state.as_str(), end.exit_code, end.ended_by.as_deref()),
        ("exited", Some(0), Some("process"))
    );
    let (head, items) = s.log(&got.log());
    assert!(head.ended, "the log ends with the process");
    assert_eq!(
        common::channel(&items, "stdout"),
        b"hello world\n",
        "PROC-15: the repeated seq was applied once"
    );
}

/// §5.3: an `input` ahead of the caller's next `seq` is held, then applied in order when its
/// predecessor arrives; alone, it is refused `409 input_gap` naming the `seq` expected.
#[tokio::test(flavor = "multi_thread")]
async fn an_input_ahead_of_its_seq_is_held_then_applied_or_refused_as_a_gap() {
    let s = std::sync::Arc::new(common::server(0x75, config()).await);
    let c = std::sync::Arc::new(s.client(0x76).await);
    let got = spawn(
        &s,
        &c,
        &["/bin/cat"],
        false,
        &spawn_req("/bin/cat", &[], "gap"),
    )
    .await;
    let id = got.ok("spawn").record().id;

    let ahead = {
        let (s, c, id) = (s.clone(), c.clone(), id.clone());
        tokio::spawn(async move { input(&s, &c, &id, 1, b"B").await })
    };
    tokio::time::sleep(Duration::from_millis(80)).await;
    input(&s, &c, &id, 0, b"A").await.ok("seq 0");
    let ahead = ahead.await.unwrap();
    ahead.ok("the held seq 1 is applied once 0 arrives");
    assert_eq!(uint(&ahead, "next_seq"), 2);
    close(&s, &c, &id, 2).await.ok("close");
    ended(&s, &id, 10).await;
    assert_eq!(
        so_far(&s, &id, "stdout"),
        b"AB",
        "in seq order, not arrival order"
    );

    let got = spawn(
        &s,
        &c,
        &["/bin/cat"],
        false,
        &spawn_req("/bin/cat", &[], "gap2"),
    )
    .await;
    let id = got.ok("spawn").record().id;
    let started = std::time::Instant::now();
    let gap = input(&s, &c, &id, 5, b"x").await;
    assert_eq!(gap.pair(), (409, Some("input_gap")));
    assert!(
        started.elapsed() >= Duration::from_millis(250),
        "held before refused"
    );
    let e = entity_handler::decode_error_entity(&gap.result)
        .unwrap()
        .1
        .unwrap();
    assert!(e.contains("expected 0"), "it names the seq expected: {e}");
    close(&s, &c, &id, 0).await.ok("close");
    assert_eq!(ended(&s, &id, 10).await.exit_code, Some(0));
    assert!(
        so_far(&s, &id, "stdout").is_empty(),
        "the refused input was never applied"
    );
}

/// `PROC-14` (Am. 5 16.3, 16.7): a second caller whose grant covers `host/process/*` reaches a process
/// it did not start; one whose grant names one process's path reaches that one and is refused on
/// another by the core (`403 capability_denied`). Each caller **numbers its own input from 0**
/// (R-13i-1): the second's first keystroke is applied, not dropped as a repeat of the first's.
#[tokio::test(flavor = "multi_thread")]
async fn a_grant_covering_the_path_reaches_the_process_and_each_caller_numbers_its_own_input() {
    let s = common::server(0x79, config()).await;
    let author = s.client(0x7a).await;
    let other = s.client(0x7b).await;
    let mut ids = Vec::new();
    for key in ["share", "kept"] {
        let got = spawn(
            &s,
            &author,
            &["/bin/cat"],
            false,
            &spawn_req("/bin/cat", &[], key),
        )
        .await;
        ids.push(got.ok("spawn").record().id);
    }
    let (id, kept) = (ids[0].clone(), ids[1].clone());
    input(&s, &author, &id, 0, b"a")
        .await
        .ok("the author's seq 0");

    let b = input_as(&s, &other, pane(&s, &[], false), &id, 0, Some(b"b"), false).await;
    b.ok("PROC-14: a grant over host/process/* reaches a process its holder did not start");
    assert_eq!(uint(&b, "next_seq"), 1, "R-13i-1: its own sequence");
    let named = vec![grant("host/process", &s.path(&id), &["input"], &[], false)];
    let c = input_as(&s, &other, named.clone(), &id, 1, Some(b"c"), false).await;
    c.ok("PROC-14: a grant naming this process's path admits");
    let elsewhere = input_as(&s, &other, named, &kept, 0, Some(b"x"), false).await;
    assert_eq!(
        elsewhere.pair(),
        (403, Some("capability_denied")),
        "PROC-14: a grant naming one process does not reach another"
    );
    shows(&s, &id, "stdout", "abc").await;
    close(&s, &author, &id, 1).await.ok("close");
    ended(&s, &id, 10).await;
    assert_eq!(so_far(&s, &id, "stdout"), b"abc");
    close(&s, &author, &kept, 0).await.ok("close the other");
    ended(&s, &kept, 10).await;
    assert_eq!(
        so_far(&s, &kept, "stdout"),
        b"",
        "nothing reached the other process"
    );
}

/// §5.1, §5.2 (as Am. 11 22.2 restates it): a terminal's bytes are one channel, sized by its caller,
/// `TERM` given, and `resize` reaches the program and is placed in the log; `exit` ends it with its own
/// exit code.
#[tokio::test(flavor = "multi_thread")]
async fn a_terminal_is_one_channel_sized_by_its_caller_and_resized() {
    let s = common::server(0x7d, config()).await;
    let c = s.client(0x7e).await;
    let mut req = spawn_req(SH, &[], "tty");
    req.terminal = Some(term(80, 24));
    let got = spawn(&s, &c, &[SH], true, &req).await;
    let record = got.ok("spawn a terminal").record();
    assert_eq!(record.terminal, Some(term(80, 24)), "§5.1: recorded");
    let id = record.id;

    input(&s, &c, &id, 0, b"stty size; echo T=$TERM\n")
        .await
        .ok("type");
    shows(&s, &id, CHANNEL_TERMINAL, "24 80").await;
    shows(&s, &id, CHANNEL_TERMINAL, "T=xterm-256color").await;

    let r = s
        .call(
            &c,
            pane(&s, &[], true),
            "resize",
            Some(&s.path(&id)),
            &resize_params(100, 30).unwrap(),
        )
        .await;
    r.ok("resize");
    input(&s, &c, &id, 1, b"stty size\n").await.ok("type");
    shows(&s, &id, CHANNEL_TERMINAL, "30 100").await;
    input(&s, &c, &id, 2, b"exit 3\n").await.ok("exit");
    let end = ended(&s, &id, 10).await;
    assert_eq!(
        (end.state.as_str(), end.exit_code, end.ended_by.as_deref()),
        ("exited", Some(3), Some("process"))
    );
    let (_, items) = s.log(&s.output(&id));
    let resizes = items.iter().filter(|(ch, _)| ch == CHANNEL_RESIZE).count();
    assert!(
        items
            .iter()
            .all(|(ch, _)| ch == CHANNEL_TERMINAL || ch == CHANNEL_RESIZE),
        "§5.2, 22.2: a terminal's bytes are one channel, and its other item is a resize"
    );
    assert_eq!(
        resizes, 1,
        "22.2: the one resize that changed the size, in the log"
    );
}

/// Append log Am. 2 §10.1 (a writer may close a page sooner): a terminal's page closes once its output
/// goes quiet, not at the time cut. With a 5 s cut, the echo of one keystroke is in the tree in well
/// under a second; with the quiet close off, the same echo waits out the cut.
#[tokio::test(flavor = "multi_thread")]
async fn a_terminals_page_closes_when_its_output_goes_quiet_not_at_the_time_cut() {
    for (quiet, seed) in [(Some(2), 0x91u8), (None, 0x93u8)] {
        let s = common::server(
            seed,
            BridgeConfig {
                terminal_quiet_ms: quiet,
                ..config()
            },
        )
        .await;
        let c = s.client(seed + 1).await;
        let mut req = spawn_req(SH, &[], "quiet");
        req.terminal = Some(term(80, 24));
        req.cut = Some((16 * 1024, 5_000));
        let id = spawn(&s, &c, &[SH], true, &req)
            .await
            .ok("spawn a terminal")
            .record()
            .id;
        // Whatever the shell printed at start is flushed first: the echo is then a burst of its own.
        tokio::time::sleep(Duration::from_millis(5_500)).await;
        let typed = std::time::Instant::now();
        input(&s, &c, &id, 0, b"echo q-$((6*7))\n").await.ok("type");
        let mut seen = false;
        while typed.elapsed() < Duration::from_millis(1_000) {
            if String::from_utf8_lossy(&so_far(&s, &id, CHANNEL_TERMINAL)).contains("q-42") {
                seen = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            seen,
            quiet.is_some(),
            "quiet close {quiet:?}: the echo was {} within 1 s of a 5 s cut",
            if seen { "bound" } else { "not bound" }
        );
        input(&s, &c, &id, 1, b"exit 0\n").await.ok("exit");
        ended(&s, &id, 10).await;
    }
}

/// 16.4: `spawn` with a terminal needs the AUTHORIZING entry to name the program and allow a terminal.
/// A later entry over the same scope is never reached (core §5.2: the first entry that passes), so it
/// lends neither its program nor its terminal.
#[tokio::test(flavor = "multi_thread")]
async fn a_terminal_needs_one_entry_naming_the_program_and_allowing_a_terminal() {
    let s = common::server(0x81, config()).await;
    let c = s.client(0x82).await;
    let mut req = spawn_req(SH, &["-c", "exit 0"], "t1");
    req.terminal = Some(term(80, 24));
    let no_terminal = s
        .call(
            &c,
            vec![grant("host/process", &s.mine(), &OPS, &[SH], false)],
            "spawn",
            Some(&s.start()),
            &req.to_entity().unwrap(),
        )
        .await;
    assert_eq!(
        no_terminal.pair(),
        (403, Some("capability_denied")),
        "no terminal allowed"
    );
    req.idempotency_key = "t2".into();
    let split = s
        .call(
            &c,
            vec![
                grant("host/process", &s.mine(), &OPS, &[SH], false),
                grant("host/process", &s.mine(), &OPS, &["/bin/bash"], true),
            ],
            "spawn",
            Some(&s.start()),
            &req.to_entity().unwrap(),
        )
        .await;
    assert_eq!(
        split.pair(),
        (403, Some("capability_denied")),
        "the first covering entry allows no terminal; the second is never reached"
    );
    req.idempotency_key = "t3".into();
    let one = spawn(&s, &c, &[SH], true, &req).await;
    let id = one.ok("CONTROL: one entry with both").record().id;
    ended(&s, &id, 10).await;
}

/// §5.1, `A-HP-2` item 4: a caller's `terminate` reaches the whole group the bridge started, and the
/// record says the caller ended it.
#[tokio::test(flavor = "multi_thread")]
async fn a_callers_terminate_ends_the_group_and_the_record_says_the_caller() {
    let s = common::server(0x85, config()).await;
    let c = s.client(0x86).await;
    let req = spawn_req(SH, &["-c", "echo $$; sleep 30 & echo $!; wait"], "sig");
    let id = spawn(&s, &c, &[SH], false, &req)
        .await
        .ok("spawn")
        .record()
        .id;
    let out = {
        let until = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            let o = String::from_utf8(so_far(&s, &id, "stdout")).unwrap();
            if o.lines().count() >= 2 {
                break o;
            }
            assert!(std::time::Instant::now() < until, "no pids: {o:?}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let pids: Vec<i32> = out.lines().map(|l| l.trim().parse().unwrap()).collect();
    let r = s
        .call(
            &c,
            pane(&s, &[], false),
            "signal",
            Some(&s.path(&id)),
            &signal_params("terminate").unwrap(),
        )
        .await;
    r.ok("signal");
    let end = ended(&s, &id, 10).await;
    assert_eq!(
        (
            end.state.as_str(),
            end.signal.as_deref(),
            end.ended_by.as_deref()
        ),
        ("signalled", Some("terminate"), Some("caller"))
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    for pid in pids {
        assert!(!alive(pid), "pid {pid} outlived the group's terminate");
    }
}

/// §5.4, `A-HP-2` item 4: with no input and nobody watching, a spawned process is hung up and the
/// record says `hangup`; while a real subscription watches its output it is kept, and once the
/// subscription ends it is hung up.
#[tokio::test(flavor = "multi_thread")]
async fn an_idle_process_nobody_watches_is_hung_up_and_a_watched_one_is_not() {
    let s = common::server(0x89, config()).await;
    let c = s.client(0x8a).await;
    let mut req = spawn_req("/bin/sleep", &["30"], "idle");
    req.idle_hangup_ms = Some(300);
    let id = spawn(&s, &c, &["/bin/sleep"], false, &req)
        .await
        .ok("spawn")
        .record()
        .id;
    let end = ended(&s, &id, 10).await;
    assert_eq!(
        (
            end.state.as_str(),
            end.signal.as_deref(),
            end.ended_by.as_deref()
        ),
        ("signalled", Some("hangup"), Some("hangup"))
    );

    req.idempotency_key = "watched".into();
    let got = spawn(&s, &c, &["/bin/sleep"], false, &req).await;
    let id = got.ok("spawn").record().id;
    let watch = s
        .ctx
        .subscribe(format!("{}/*", got.log()), |_| {})
        .await
        .expect("a real subscription on the output");
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    assert_eq!(
        s.record(&id).state,
        "running",
        "§5.4: a live subscription on its output keeps it"
    );
    drop(watch);
    let end = ended(&s, &id, 10).await;
    assert_eq!(
        end.ended_by.as_deref(),
        Some("hangup"),
        "unwatched, it is hung up"
    );
}

/// R-13i-2 and §7: `pause` is refused on a spawn (no release exists), and a peer that runs nothing
/// detached refuses a spawn with no `idle_hangup_ms` — each before any record.
#[tokio::test(flavor = "multi_thread")]
async fn pause_and_detachment_are_refused_where_this_peer_offers_neither() {
    let s = common::server(0x8d, BridgeConfig::default()).await;
    let c = s.client(0x8e).await;
    let mut req = spawn_req("/bin/cat", &[], "p");
    req.idle_hangup_ms = Some(1_000);
    let pause = String::from("pause");
    req.retain = Some((1024, pause));
    assert_eq!(
        spawn(&s, &c, &["/bin/cat"], false, &req).await.pair(),
        (400, Some("invalid_params")),
        "R-13i-2: pause has no release"
    );
    req.retain = None;
    req.idle_hangup_ms = None;
    assert_eq!(
        spawn(&s, &c, &["/bin/cat"], false, &req).await.pair(),
        (400, Some("invalid_params")),
        "§7: this peer runs nothing detached"
    );
    req.idle_hangup_ms = Some(0);
    assert_eq!(
        spawn(&s, &c, &["/bin/cat"], false, &req).await.pair(),
        (400, Some("invalid_params"))
    );
    assert!(
        s.ctx.store().list(&format!("{}/", s.ns())).is_empty(),
        "no record for a refused spawn"
    );
}

/// `PROC-7`, §5.4: a bridge that starts over a store holding a record still `running` it does not
/// hold rewrites it `lost` — and nothing else: no `ended_at`, no `ended_by`, its log left `open`.
#[tokio::test(flavor = "multi_thread")]
async fn a_restarted_bridge_records_lost_and_asserts_nothing_else() {
    let s = common::server(0x91, config()).await;
    let c = s.client(0x92).await;
    let req = spawn_req(SH, &["-c", "echo up; exec sleep 30"], "lost");
    let id = spawn(&s, &c, &[SH], false, &req)
        .await
        .ok("spawn")
        .record()
        .id;
    shows(&s, &id, "stdout", "up").await;

    let restarted = entity_sdk_process::Bridge::new(&s.ctx, config());
    assert_eq!(restarted.recover().await.unwrap(), 1);
    let lost = s.record(&id);
    assert_eq!(
        (
            lost.state.as_str(),
            lost.ended_at,
            lost.ended_by.as_deref(),
            lost.exit_code
        ),
        ("lost", None, None, None),
        "PROC-7: lost, and nothing asserted"
    );
    let (head, _) = s.log(&s.output(&id));
    assert!(!head.ended, "append-log rule 7: silence is not an end");
    s.bridge.shutdown().await;
}

/// `A-HP-2` item 4: an orderly stop ends every process the bridge holds — pipes and a terminal —
/// recorded `ended_by: "bridge"`, logs ended; nothing is left `lost` or running.
#[tokio::test(flavor = "multi_thread")]
async fn an_orderly_stop_ends_what_the_bridge_holds() {
    let s = common::server(0x95, config()).await;
    let c = s.client(0x96).await;
    let a = spawn(
        &s,
        &c,
        &["/bin/sleep"],
        false,
        &spawn_req("/bin/sleep", &["30"], "a"),
    )
    .await;
    let mut t = spawn_req(SH, &[], "b");
    t.terminal = Some(term(80, 24));
    let b = spawn(&s, &c, &[SH], true, &t).await;
    let ids = [a.ok("a").record().id, b.ok("b").record().id];
    assert_eq!(s.bridge.running().len(), 2);

    s.bridge.shutdown().await;
    for id in &ids {
        let r = s.record(id);
        assert_eq!(r.ended_by.as_deref(), Some("bridge"), "{r:?}");
        assert!(r.ended_at.is_some());
        let (head, _) = s.log(&s.output(id));
        assert!(head.ended, "its log is ended");
    }
    assert!(s.bridge.running().is_empty());
    assert_eq!(
        entity_sdk_process::Bridge::new(&s.ctx, config())
            .recover()
            .await
            .unwrap(),
        0,
        "an orderly stop leaves nothing lost"
    );
}

/// §5.1: `input` to an ended process answers its state; an id naming no record is `404`; `close` on
/// a terminal and `resize` of pipes are `400`.
#[tokio::test(flavor = "multi_thread")]
async fn an_ended_process_answers_its_state_and_misuse_is_refused() {
    let s = common::server(0x99, config()).await;
    let c = s.client(0x9a).await;
    let id = spawn(
        &s,
        &c,
        &["/bin/cat"],
        false,
        &spawn_req("/bin/cat", &[], "e"),
    )
    .await
    .ok("spawn")
    .record()
    .id;
    let r = s
        .call(
            &c,
            pane(&s, &[], false),
            "resize",
            Some(&s.path(&id)),
            &resize_params(80, 24).unwrap(),
        )
        .await;
    assert_eq!(
        r.pair(),
        (400, Some("invalid_params")),
        "pipes have no terminal"
    );
    close(&s, &c, &id, 0).await.ok("close");
    ended(&s, &id, 10).await;
    // 15.4: its own count, never the `seq` it sent — this caller's next is 1, after its `close` at 0.
    let late = input(&s, &c, &id, 5, b"x").await;
    late.ok("§5.1: an ended process answers");
    assert_eq!(
        (yes(&late, "accepted"), uint(&late, "next_seq")),
        (false, 1),
        "15.4: the caller's own next_seq"
    );
    assert_eq!(late.field("state").unwrap().as_text(), Some("exited"));

    let none = input(&s, &c, "0123456789abcdef0123456789abcdef", 0, b"x").await;
    assert_eq!(none.pair(), (404, Some("not_found")));

    let mut t = spawn_req(SH, &[], "t");
    t.terminal = Some(term(80, 24));
    let tid = spawn(&s, &c, &[SH], true, &t)
        .await
        .ok("terminal")
        .record()
        .id;
    let r = close(&s, &c, &tid, 0).await;
    assert_eq!(
        r.pair(),
        (400, Some("invalid_params")),
        "§5.3: a terminal has no close"
    );
    input(&s, &c, &tid, 0, b"exit\n")
        .await
        .ok("the byte path still works");
    ended(&s, &tid, 10).await;
}

/// §5.1's `input` is `seq`, `bytes`?, `close`?: one carrying neither is a sequenced no-op, not a
/// malformed request. So it takes its place in the caller's sequence, and an id naming no record is
/// still `404` — go's `proc_input_to_an_ended_process_answers_its_state` sends exactly that.
#[tokio::test(flavor = "multi_thread")]
async fn an_input_carrying_only_its_seq_takes_its_place_and_an_unknown_id_is_404() {
    let s = common::server(0x9b, config()).await;
    let c = s.client(0x9c).await;
    let none = input_as(
        &s,
        &c,
        pane(&s, &[], false),
        "0123456789abcdef0123456789abcdef",
        0,
        None,
        false,
    )
    .await;
    assert_eq!(none.pair(), (404, Some("not_found")));

    let id = spawn(
        &s,
        &c,
        &["/bin/cat"],
        false,
        &spawn_req("/bin/cat", &[], "only-seq"),
    )
    .await
    .ok("spawn")
    .record()
    .id;
    let empty = input_as(&s, &c, pane(&s, &[], false), &id, 0, None, false).await;
    empty.ok("a seq-only input");
    assert_eq!(
        (yes(&empty, "accepted"), uint(&empty, "next_seq")),
        (true, 1)
    );
    input(&s, &c, &id, 1, b"after\n").await.ok("the next seq");
    close(&s, &c, &id, 2).await.ok("close");
    ended(&s, &id, 10).await;
    shows(&s, &id, "stdout", "after").await;
}

/// Append-log rule 10 (Am. 1): the `log` a `spawn` answers holds a head the moment the answer arrives,
/// before the program has written anything — `open`, `current: 0, oldest: 1`, no page held.
#[tokio::test(flavor = "multi_thread")]
async fn the_log_a_spawn_answers_has_a_head_before_any_output() {
    let s = common::server(0x9e, config()).await;
    let c = s.client(0x9f).await;
    let a = spawn(
        &s,
        &c,
        &["/bin/cat"],
        false,
        &spawn_req("/bin/cat", &[], "silent"),
    )
    .await;
    a.ok("spawn");
    let id = a.record().id;
    let (head, logged) = s.log(&a.log());
    assert!(!head.ended, "rule 7: open");
    assert_eq!((head.current, head.oldest), (0, 1), "rule 10");
    assert!(head.held().is_empty() && logged.is_empty(), "no page held");
    close(&s, &c, &id, 0).await.ok("close");
    ended(&s, &id, 10).await;
}

/// 13.1 for `spawn`: a repeated key starts nothing and answers the record it caused; different
/// parameters under it are refused.
#[tokio::test(flavor = "multi_thread")]
async fn a_repeated_spawn_key_starts_one_process() {
    let s = common::server(0x9d, config()).await;
    let c = s.client(0x9e).await;
    let req = spawn_req("/bin/cat", &[], "once");
    let first = spawn(&s, &c, &["/bin/cat"], false, &req)
        .await
        .ok("first")
        .record();
    let again = spawn(&s, &c, &["/bin/cat"], false, &req)
        .await
        .ok("again")
        .record();
    assert_eq!(
        first.id, again.id,
        "the repeat answers the record it caused"
    );
    assert_eq!(s.bridge.running().len(), 1, "one process");
    let other = spawn(
        &s,
        &c,
        &["/bin/cat"],
        false,
        &spawn_req("/bin/cat", &["-u"], "once"),
    )
    .await;
    assert_eq!(other.pair(), (400, Some("invalid_params")));
    close(&s, &c, &first.id, 0).await.ok("close");
    ended(&s, &first.id, 10).await;
}
