//! ⛔ **`--serve-repos` and `--serve-builds` put `app/repos` and `app/builds` on the wire** (go
//! `-18-h` R-18h-2), through the real entry point: a second peer dispatches to each path. Served,
//! the answer is the handler's own (any refusal but `handler_not_found`); not asked for, the
//! kernel answers `404 handler_not_found`, the control that makes the first answer mean
//! something. The caller holds authority everywhere (`--debug-grants`), so no answer here is
//! about the grant.
//!
//! No container runs: `--serve-builds` needs `--workload-runner`, whose reference names nothing,
//! so its probe fails and the handlers serve, refusing every run.

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use entity_core::peer::remote::{self, RemoteEndpoint as _};
use entity_core::peer::transport::{Connector, TcpConnector};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};

const BIN: &str = env!("CARGO_BIN_EXE_entity");
const NOWHERE: &str = "localhost/entity-core-rust-no-such-runner@sha256:\
                       0000000000000000000000000000000000000000000000000000000000000000";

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

struct Served {
    _child: Child,
    addr: String,
    pid: String,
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
        .args([
            "peer",
            "start",
            "srv",
            "--listen",
            "127.0.0.1:0",
            "--debug-grants",
        ])
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let (mut addr, mut pid) = (None, None);
    let found = tokio::time::timeout(Duration::from_secs(120), async {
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

/// `(status, code)` of an operation no handler defines, at `/{pid}/{handler}`.
async fn knock(s: &Served, handler: &str) -> (u32, Option<String>) {
    let kp = kp(0x71);
    let conn = TcpConnector.connect(&s.addr).await.expect("dial");
    let link = remote::perform_connect(conn, &kp, entity_core::hash::HASH_ALGORITHM_SHA256)
        .await
        .expect("connect");
    let params = entity_core::entity::Entity::new(
        "test/knock",
        entity_core::ecf::to_ecf(&entity_core::ecf::Value::Map(vec![])),
    )
    .unwrap();
    let target = entity_core::capability::ResourceTarget {
        targets: vec![format!("/{}/{handler}/x", s.pid)],
        exclude: Vec::new(),
    };
    let envelope = remote::build_authenticated_execute(
        &kp,
        &link.capability,
        &link.auth_included,
        &HashMap::new(),
        "r1",
        &format!("/{}/{handler}", s.pid),
        &s.pid,
        "no-such-operation",
        &params,
        Some(&target),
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
    (resp.status, code)
}

#[tokio::test(flavor = "multi_thread")]
async fn repos_and_builds_are_served_only_when_asked_for() {
    let not_served = (404, Some("handler_not_found".to_string()));

    let bare = start(&home("serve-none"), &[]).await;
    for h in ["app/repos", "app/builds"] {
        assert_eq!(
            knock(&bare, h).await,
            not_served,
            "control: {h} not asked for"
        );
    }

    let both = start(
        &home("serve-both"),
        &[
            format!("--workload-runner={NOWHERE}"),
            "--serve-repos".into(),
            "--serve-builds".into(),
        ],
    )
    .await;
    for h in ["app/repos", "app/builds"] {
        let got = knock(&both, h).await;
        assert_ne!(got, not_served, "{h} is served");
        assert!(
            got.0 >= 400,
            "{h}: an unknown operation is refused: {got:?}"
        );
    }
}

/// `--serve-builds` with no runner would serve builds that can run no step: refused at start.
#[test]
fn serve_builds_without_a_runner_is_refused_at_start() {
    let home = home("serve-builds-alone");
    let init = std::process::Command::new(BIN)
        .env("ENTITY_HOME", &home)
        .args(["peer", "init", "srv"])
        .output()
        .unwrap();
    assert!(init.status.success());
    let out = std::process::Command::new(BIN)
        .env("ENTITY_HOME", &home)
        .args([
            "peer",
            "start",
            "srv",
            "--listen",
            "127.0.0.1:0",
            "--serve-builds",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success(), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--serve-builds"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}
