//! ⭐ **Every verb the shell knows runs from a line of text, with no window** (`DESIGN-2026-12-14-b`
//! D1; arch `GUIDE-SHELL-FRAMING` §8.1, `BR-14e-2`).
//!
//! Driven through the real entry point, `entity shell`, over its own native peer: the construction
//! every host makes (`ShellBinding` over a `DirectPeer`), so a verb that works only inside a window,
//! because its work sits in a window's model or behind the window's action sink, fails here. The
//! remote rows reach a second `entity` peer over TCP, as a command line reaches a running peer.
//!
//! **The rule:** every verb in `entity_shell::dispatcher::VERBS` has a row in [`rows`] or an entry in
//! [`NOT_HEADLESS`] that says why not. That list only shrinks: [`NOT_HEADLESS_CEILING`] holds it, so
//! a new verb lands with its row or turns this red, whoever owns the shell lane.

use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};

const BIN: &str = env!("CARGO_BIN_EXE_entity");

/// Verbs (or sub-ops) with no headless row, and why. **Shrink-only**: remove an entry when its verb
/// gets a row, and lower [`NOT_HEADLESS_CEILING`] in the same edit.
const NOT_HEADLESS: &[(&str, &str)] = &[
    (
        "open",
        "opens a window: presentation, not an operation on any peer",
    ),
    (
        "tail",
        "submitted to the window's AppActionSink; headless it prints `→ tail` and starts no stream",
    ),
    (
        "tails",
        "lists what `tail` started, which is nothing until `tail` runs headless",
    ),
    (
        "untail",
        "stops what `tail` started, which is nothing until `tail` runs headless",
    ),
    (
        "peer create|delete|rename",
        "submitted to the AppActionSink; headless they print what they would do and do nothing \
         (`peer list` has its row)",
    ),
];
const NOT_HEADLESS_CEILING: usize = 5;

/// A SHA-256 hash as `to_hex` writes it (the format byte, then the digest) that no bundle has.
const NAMED_BY_NOBODY: &str = "0000112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

/// One line and what its output must contain. Matched in order, each after the previous match, so
/// a failure names the row whose output is missing.
struct Row {
    verb: &'static str,
    line: String,
    expect: String,
}

fn row(verb: &'static str, line: impl Into<String>, expect: impl Into<String>) -> Row {
    Row {
        verb,
        line: line.into(),
        expect: expect.into(),
    }
}

/// The first invocation's script: every verb with a row, on `me`'s own tree and then on `srv`.
fn rows(me: &str, srv: &str, addr: &str, src: &str) -> Vec<Row> {
    vec![
        row("help", "help", "Navigation:"),
        row("pwd", "pwd", format!("/{me}/")),
        row("info", "info", format!("bound peer: {me}")),
        row(
            "put",
            "put note/a app/note {\"x\":1}",
            format!("put: kept /{me}/note/a (type=app/note)"),
        ),
        row("cd", "cd note", format!("cd: /{me}/note")),
        row("ls", "ls", format!("/{me}/note/a")),
        row("cat", "cat a", "app/note  4 bytes"),
        row("tree", format!("tree /{me}/note"), format!("/{me}/note/a")),
        row("query", "query app/note", "1 match(es)"),
        row("count", "count app/note", "← 1"),
        row(
            "exec",
            format!("exec /{me}/system/clock now"),
            "status=200 type=\"system/clock/state\"",
        ),
        row("compute", "compute list", "installed subgraphs (0)"),
        row("bootstrap", "bootstrap status", "bootstrapped: false"),
        row("inspect", format!("inspect under /{me}/note"), "1 bindings"),
        row("rm", "rm a", format!("rm: removed /{me}/note/a")),
        // A directory on this host committed as a repository, then read back as a window reads it.
        row(
            "repo",
            format!("repo create demo {src} -m first"),
            "1 bound, 0 removed, 0 unchanged",
        ),
        row("repo", "repo list", "demo"),
        row("repo", "repo log demo", "first"),
        row("repo", "repo ls demo", "  hello.txt"),
        // A build's input read back as a version: every version is read, and none has this name.
        row(
            "repo",
            format!("repo version-of demo {NAMED_BY_NOBODY}"),
            "none of the newest 20 versions of demo",
        ),
        // A build host's runs, read as a Builds window reads them: none here, and said so.
        row(
            "workload",
            format!("workload runs /{me}/host/workload/demo"),
            format!("no runs of /{me}/host/workload/demo"),
        ),
        // An output's files, read through the held prefix as a Builds window reads them.
        row(
            "workload",
            format!("workload files /{me} {NAMED_BY_NOBODY}"),
            format!("{me} holds no bundle named {NAMED_BY_NOBODY}"),
        ),
        // A closed room held on this peer, as the Chat window's *New group* holds it, then listed.
        row("chat", "chat rooms", "this peer holds no rooms"),
        row(
            "chat",
            format!("chat group {srv} -t Weekend plans"),
            "← room ",
        ),
        row("chat", "chat rooms", "Weekend plans"),
        // The lobby room joined, as the Chat window joins it by default; with a peer, granted and followed.
        row("chat", "chat lobby", "members held here: "),
        row(
            "chat",
            format!("chat lobby {srv}"),
            format!("following: {srv}"),
        ),
        row("peer", "peer list", "local (1)"),
        row("peers", "peers", "local (1)"),
        row(
            "connect",
            format!("connect tcp://{addr}"),
            format!("← connected to {}", short(srv)),
        ),
        // The peer network, as the Peer Network window reads it: the server is a native peer (it serves its disk),
        // and asked about alone it lists what it serves.
        row(
            "network",
            "network",
            format!("{}  native access · disk", short(srv)),
        ),
        row("network", format!("network {srv}"), "  host/filesystem  "),
        row(
            "process",
            // Under the prefix that is the caller's own peer id (Am. 7 18.2), which `:terminal`'s read
            // covers (19.4): the record the verb prints is the prefix's, never `host/process/{id}`.
            format!("process spawn /{srv}/host/process/{me}/ /bin/sh"),
            format!("← started /{srv}/host/process/{me}/"),
        ),
        row(
            "disconnect",
            format!("disconnect {srv}"),
            format!("disconnect: closed connection to {}", short(srv)),
        ),
    ]
}

fn short(pid: &str) -> String {
    entity_shell::display::short_pid(pid)
}

#[test]
fn every_verb_has_a_headless_row_or_a_named_reason() {
    let rows = rows("me", "srv", "addr", "src");
    let excused = |v: &str| NOT_HEADLESS.iter().any(|(n, _)| *n == v);
    for verb in entity_shell::dispatcher::VERBS {
        let has_row = rows.iter().any(|r| r.verb == *verb);
        assert!(
            has_row ^ excused(verb),
            "`{verb}`: every shell verb needs a headless row in `rows` or a reason in NOT_HEADLESS, \
             not both and not neither (has row: {has_row})"
        );
    }
    for r in &rows {
        assert!(
            entity_shell::dispatcher::VERBS.contains(&r.verb),
            "row for `{}`, which the shell no longer knows",
            r.verb
        );
    }
    assert!(
        NOT_HEADLESS.len() <= NOT_HEADLESS_CEILING,
        "NOT_HEADLESS only shrinks: {} entries over a ceiling of {NOT_HEADLESS_CEILING}. A new verb \
         lands with its headless row",
        NOT_HEADLESS.len()
    );
}

/// A scratch `ENTITY_HOME` under the target directory, never `/tmp`.
fn home(name: &str) -> PathBuf {
    let dir =
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A started peer, stopped when dropped: this test stops what it starts.
struct Served {
    _child: Child,
    addr: String,
    pid: String,
}

async fn serve(home: &PathBuf, args: &[String]) -> Served {
    let init = std::process::Command::new(BIN)
        .env("ENTITY_HOME", home)
        .args(["peer", "init", "srv"])
        .output()
        .unwrap();
    assert!(init.status.success(), "init: {init:?}");
    let mut child = Command::new(BIN)
        .env("ENTITY_HOME", home)
        .args(["peer", "start", "srv", "--listen", "127.0.0.1:0"])
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let (mut addr, mut pid) = (None, None);
    let found = tokio::time::timeout(Duration::from_secs(60), async {
        while let Some(line) = lines.next_line().await.unwrap() {
            let line = line.trim();
            if let Some(a) = line.strip_prefix("tcp:") {
                addr = Some(a.trim().to_string());
            } else if let Some(p) = line.strip_prefix("peer_id:") {
                pid = Some(p.trim().to_string());
            }
            if addr.is_some() && pid.is_some() {
                break;
            }
        }
    })
    .await;
    assert!(found.is_ok(), "the peer printed its address");
    tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });
    Served {
        _child: child,
        addr: addr.expect("tcp address"),
        pid: pid.expect("peer id"),
    }
}

/// One `entity shell --identity cli` invocation over `lines`, on stdin: (succeeded, stdout, stderr).
async fn shell(home: &PathBuf, lines: &[String]) -> (bool, String, String) {
    let mut child = Command::new(BIN)
        .env("ENTITY_HOME", home)
        .env("RUST_LOG", "error")
        .args(["shell", "--identity", "cli"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let script = lines.join("\n") + "\n";
    tokio::io::AsyncWriteExt::write_all(&mut stdin, script.as_bytes())
        .await
        .unwrap();
    drop(stdin);
    let out = tokio::time::timeout(Duration::from_secs(60), child.wait_with_output())
        .await
        .expect("the shell finished its lines")
        .unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn every_row_runs_through_entity_shell_on_a_native_peer() {
    let home = home("shell-headless");
    let created = std::process::Command::new(BIN)
        .env("ENTITY_HOME", &home)
        .args(["identity", "create", "cli"])
        .output()
        .unwrap();
    assert!(created.status.success(), "identity: {created:?}");
    let me = String::from_utf8_lossy(&created.stdout)
        .lines()
        .find_map(|l| {
            l.trim()
                .strip_prefix("peer_id:")
                .map(|p| p.trim().to_string())
        })
        .expect("the identity's peer id");
    // Starting and typing are the flag's entry, and `:terminal` adds the read of `cli`'s own terminals
    // (process Am. 8 19.4): what the verbs below read is under the prefix that is its peer id. Nothing
    // else is granted; the output of a terminal under any other prefix is not `cli`'s to read.
    let srv = serve(
        &home,
        &[
            "--host-process".into(),
            "--host-process-grant".into(),
            format!("{me}=/bin/sh:terminal"),
        ],
    )
    .await;

    // Every row, one invocation, in order.
    let src = home.join("repo-src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("hello.txt"), b"hello\n").unwrap();
    let rows = rows(&me, &srv.pid, &srv.addr, src.to_str().unwrap());
    let lines: Vec<String> = rows.iter().map(|r| r.line.clone()).collect();
    let (ok, out, err) = shell(&home, &lines).await;
    let mut at = 0;
    for r in &rows {
        match out[at..].find(&r.expect) {
            Some(i) => at += i + r.expect.len(),
            None => panic!(
                "`{}` (row for `{}`) printed no {:?} after the previous row's output.\nstdout:\n{out}\nstderr:\n{err}",
                r.line, r.verb, r.expect
            ),
        }
    }
    assert!(
        ok && err.trim().is_empty(),
        "every line succeeded: stderr:\n{err}"
    );

    // The terminal `process spawn` started, re-attached from three more invocations: a command line
    // is a client of a running process, not its parent.
    let started = out
        .lines()
        .find_map(|l| l.strip_prefix("← started "))
        .expect("the spawn's path")
        .trim()
        .to_string();
    let connect = format!("connect tcp://{}", srv.addr);
    let (ok, out, err) = shell(
        &home,
        &[
            connect.clone(),
            format!("process input {started} echo headless-$((6*7))"),
            format!("process resize {started} 100 30"),
        ],
    )
    .await;
    assert!(ok, "input and resize: {out}\n{err}");
    let mut seen = String::new();
    for _ in 0..50 {
        let (ok, out, err) = shell(
            &home,
            &[connect.clone(), format!("process output {started}")],
        )
        .await;
        assert!(ok, "output reads: {out}\n{err}");
        seen = out;
        if seen.contains("headless-42") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(
        seen.contains("headless-42"),
        "the shell's answer, read back by a later invocation:\n{seen}"
    );
    let (ok, out, err) = shell(
        &home,
        &[connect.clone(), format!("process signal {started} hangup")],
    )
    .await;
    assert!(ok, "hangup: {out}\n{err}");

    drop(srv);
    let _ = std::fs::remove_dir_all(&home);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_line_that_is_no_verb_fails_the_run_and_says_so() {
    let home = home("shell-unknown");
    let created = std::process::Command::new(BIN)
        .env("ENTITY_HOME", &home)
        .args(["identity", "create", "cli"])
        .output()
        .unwrap();
    assert!(created.status.success());
    let (ok, _, err) = shell(&home, &["pwd".into(), "frobnicate x".into()]).await;
    assert!(!ok, "a run with a failed line exits non-zero");
    assert!(err.contains("frobnicate: not a shell verb"), "{err}");
    let _ = std::fs::remove_dir_all(&home);
}
