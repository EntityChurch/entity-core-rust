//! The `entity` binary serves `host/process` when, and only as, its operator says.
//!
//! Driven through the real entry point: `entity peer init`, then `entity peer start` with the flags a
//! cross-impl seat would use, dialled over TCP by a client that presents **only the connection grant
//! the peer signed at the handshake** — no capability minted by the test. So what admits a `run` here
//! is the `--host-process-grant` seed entry and nothing else, and the two refusals beside the admitted
//! run show it: a program the entry does not name, and a peer it does not name.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use entity_core::ecf::Value;
use entity_core::entity::Entity;
use entity_core::peer::remote::{self, RemoteEndpoint as _};
use entity_core::peer::transport::{Connector, TcpConnector};
use entity_sdk_process::{ProcessRecord, RunRequest};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};

const BIN: &str = env!("CARGO_BIN_EXE_entity");

/// A scratch `ENTITY_HOME` under the target directory, never `/tmp`.
fn home(name: &str) -> PathBuf {
    let dir =
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn kp(seed: u8) -> entity_core::crypto::IdentityKeypair {
    entity_core::crypto::IdentityKeypair::Ed25519(entity_core::crypto::Keypair::from_seed(
        [seed; 32],
    ))
}

/// A started peer, killed when dropped: this test stops what it starts.
struct Served {
    child: Child,
    addr: String,
    pid: String,
}

impl Drop for Served {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
    }
}

async fn start(home: &PathBuf, args: &[String]) -> Served {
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
    // Keep draining stdout so the peer never blocks on a full pipe.
    tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });
    Served {
        child,
        addr: addr.expect("tcp address"),
        pid: pid.expect("peer id"),
    }
}

/// `run` from the peer holding `seed`'s key, under the grant it was handed at the handshake.
async fn run(s: &Served, seed: u8, program: &str, args: &[&str]) -> (u32, Option<String>, Entity) {
    let kp = kp(seed);
    let conn = TcpConnector.connect(&s.addr).await.expect("dial");
    let link = remote::perform_connect(conn, &kp, entity_core::hash::HASH_ALGORITHM_SHA256)
        .await
        .expect("connect");
    let params = RunRequest {
        program: program.into(),
        args: args.iter().map(|a| a.to_string()).collect(),
        cwd: None,
        env: BTreeMap::new(),
        timeout_ms: 20_000,
        max_output_bytes: None,
        idempotency_key: format!("k-{seed}-{program}"),
    }
    .to_entity()
    .unwrap();
    let envelope = remote::build_authenticated_execute(
        &kp,
        &link.capability,
        &link.auth_included,
        &HashMap::new(),
        "r1",
        &format!("/{}/host/process", s.pid),
        &s.pid,
        "run",
        &params,
        // Am. 5 16.2: `run` names the namespace with its slash.
        Some(&entity_core::capability::ResourceTarget {
            targets: vec![format!("/{}/host/process/", s.pid)],
            exclude: vec![],
        }),
        None,
        None,
        entity_core::hash::default_hash_format(),
    )
    .unwrap();
    let resp = link
        .dispatch_raw(
            "r1".to_string(),
            entity_core::wire::encode_envelope(&envelope),
        )
        .await
        .unwrap();
    let code = entity_core::handler::decode_error_entity(&resp.result).and_then(|(c, _)| c);
    (resp.status, code, resp.result)
}

fn field(e: &Entity, k: &str) -> Option<Value> {
    let v: Value = ciborium::from_reader(e.data.as_slice()).ok()?;
    v.as_map()?
        .iter()
        .find(|(key, _)| key.as_text() == Some(k))
        .map(|(_, v)| v.clone())
}

fn stdout_of(e: &Entity) -> String {
    let out = field(e, "output").expect("inline output");
    let mut bytes = Vec::new();
    for item in out.as_array().unwrap() {
        let m = item.as_map().unwrap();
        let get = |k: &str| {
            m.iter()
                .find(|(key, _)| key.as_text() == Some(k))
                .unwrap()
                .1
                .clone()
        };
        if get("channel").as_text() == Some("stdout") {
            bytes.extend(get("bytes").as_bytes().unwrap().clone());
        }
    }
    String::from_utf8(bytes).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_peer_granted_a_program_runs_it_and_nothing_else_does() {
    let home = home("hp-served");
    let granted = kp(0x51).peer_id().as_str().to_string();
    let s = start(
        &home,
        &[
            "--host-process".into(),
            "--host-process-grant".into(),
            format!("{granted}=/bin/echo"),
        ],
    )
    .await;

    let (status, code, result) = run(&s, 0x51, "/bin/echo", &["hello", "go"]).await;
    assert_eq!(
        (status, code.as_deref()),
        (200, None),
        "the granted program runs: {}",
        String::from_utf8_lossy(&result.data)
    );
    assert_eq!(stdout_of(&result), "hello go\n");
    let record = ProcessRecord::from_value(&field(&result, "record").unwrap()).unwrap();
    assert_eq!(
        (record.state.as_str(), record.exit_code),
        ("exited", Some(0))
    );
    assert_eq!(record.author, granted, "16.3: the request's author");

    let (status, code, _) = run(&s, 0x51, "/bin/sh", &["-c", "echo no"]).await;
    assert_eq!(
        (status, code.as_deref()),
        (403, Some("capability_denied")),
        "13.3: a program the grant does not name"
    );
    let (status, code, _) = run(&s, 0x52, "/bin/echo", &["no"]).await;
    assert_eq!(
        (status, code.as_deref()),
        (403, Some("capability_denied")),
        "§4.1: a peer no grant names"
    );
    drop(s);
    let _ = std::fs::remove_dir_all(&home);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_grant_for_a_bridge_not_installed_is_refused_at_start() {
    let home = home("hp-refused");
    let init = std::process::Command::new(BIN)
        .env("ENTITY_HOME", &home)
        .args(["peer", "init", "srv"])
        .output()
        .unwrap();
    assert!(init.status.success());
    let granted = kp(0x51).peer_id().as_str().to_string();
    // Bounded: a peer that wrongly starts serves until killed, and must read as a failure here.
    let child = Command::new(BIN)
        .env("ENTITY_HOME", &home)
        .args(["peer", "start", "srv", "--listen", "127.0.0.1:0"])
        .args(["--host-process-grant", &format!("{granted}=/bin/echo")])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let out = tokio::time::timeout(Duration::from_secs(30), child.wait_with_output())
        .await
        .expect("the peer exited rather than serving")
        .unwrap();
    assert!(!out.status.success(), "the peer refused to start");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("requires --host-process"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = std::fs::remove_dir_all(&home);
}
