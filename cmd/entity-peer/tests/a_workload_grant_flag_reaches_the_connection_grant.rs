//! ⛔ **What `--workload-grant` and `--workload-reach` name is what the grantee holds** (go
//! `-18-h` R-18h-1), through the real entry point: the `entity` binary parses the flags, seeds the
//! policy entry, and signs the connection grant at the handshake. The grantee reads its
//! `host/workload` entry from that grant: `allowances.payload_kinds` as named, and
//! `allowances.reach.connect` as named, or absent with no `--workload-reach`.
//!
//! No container runs. The runner reference names an image that is nowhere, so the probe fails
//! and the peer serves refusing every `apply` (R-11e-2); the grant is minted all the same, and
//! the grant is the subject here. `the_entity_binary_serves_host_workload.rs` drives `apply`.

use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use entity_core::ecf::Value;
use entity_core::peer::remote;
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

/// A started peer, killed when dropped.
struct Served {
    _child: Child,
    addr: String,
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
    let mut addr = None;
    let found = tokio::time::timeout(Duration::from_secs(120), async {
        while let Some(line) = lines.next_line().await.unwrap() {
            if let Some(a) = line.trim().strip_prefix("tcp:") {
                addr = Some(a.trim().to_string());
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
    }
}

/// The `host/workload` entry's allowances in the grant `seed` is handed at the handshake.
async fn workload_allowances(
    s: &Served,
    seed: u8,
) -> Option<std::collections::BTreeMap<String, Value>> {
    let conn = TcpConnector.connect(&s.addr).await.expect("dial");
    let link = remote::perform_connect(conn, &kp(seed), entity_core::hash::HASH_ALGORITHM_SHA256)
        .await
        .expect("connect");
    entity_core::capability::CapabilityToken::from_entity(&link.capability)
        .expect("the connection grant decodes")
        .grants
        .iter()
        .find(|g| g.handlers.include == ["host/workload"])
        .map(|g| g.allowances.clone().unwrap_or_default())
}

fn texts(v: &Value) -> Vec<String> {
    v.as_array()
        .expect("an array")
        .iter()
        .map(|t| t.as_text().expect("text").to_string())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_grantee_holds_the_kinds_and_the_reach_the_flags_name() {
    let (a, b, c) = (kp(0x61), kp(0x62), kp(0x63));
    let (a, b, c) = (
        a.peer_id().as_str().to_string(),
        b.peer_id().as_str().to_string(),
        c.peer_id().as_str().to_string(),
    );
    let s = start(
        &home("wl-grant-flags"),
        &[
            format!("--workload-runner={NOWHERE}"),
            // a: every kind, reach any (WL-24's `*` arm, WL-33's admitting arm).
            format!("--workload-grant={a}=*"),
            format!("--workload-reach={a}=any"),
            // b: the default kind, one origin (WL-33's one-origin arm).
            format!("--workload-grant={b}"),
            format!("--workload-reach={b}=https://example.org"),
        ],
    )
    .await;

    let got = workload_allowances(&s, 0x61)
        .await
        .expect("a holds an entry");
    assert_eq!(texts(&got["payload_kinds"]), ["*"]);
    assert_eq!(
        got.get("reach"),
        Some(&Value::Map(vec![(
            Value::Text("connect".into()),
            Value::Text("any".into())
        )])),
        "a: reach connect any"
    );

    let got = workload_allowances(&s, 0x62)
        .await
        .expect("b holds an entry");
    assert_eq!(texts(&got["payload_kinds"]), ["container-stack"]);
    assert_eq!(
        got.get("reach"),
        Some(&Value::Map(vec![(
            Value::Text("connect".into()),
            Value::Array(vec![Value::Text("https://example.org".into())])
        )])),
        "b: reach one origin"
    );

    assert!(
        workload_allowances(&s, 0x63).await.is_none(),
        "{c}: a peer no flag names holds no host/workload entry"
    );
}

/// A `--workload-reach` with no `--workload-grant` for its peer would ride on nothing: the peer
/// refuses to start rather than ignore it.
#[test]
fn a_reach_for_a_peer_no_grant_names_is_refused_at_start() {
    let home = home("wl-reach-alone");
    let p = kp(0x64).peer_id().as_str().to_string();
    let init = std::process::Command::new(BIN)
        .env("ENTITY_HOME", &home)
        .args(["peer", "init", "srv"])
        .output()
        .unwrap();
    assert!(init.status.success());
    let out = std::process::Command::new(BIN)
        .env("ENTITY_HOME", &home)
        .args(["peer", "start", "srv", "--listen", "127.0.0.1:0"])
        .arg(format!("--workload-runner={NOWHERE}"))
        .arg(format!("--workload-reach={p}=any"))
        .output()
        .unwrap();
    assert!(!out.status.success(), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--workload-reach"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}
