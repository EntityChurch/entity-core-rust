//! ⛔ **`--repo-dir <REPO_ID>=<DIR>` keeps a repository in step with a host directory at every
//! start** (go `-19-b` G-19b-1), through the real entry point: `entity peer start` on a persistent
//! store, three times. The first start creates the repository from the directory, a start after
//! the directory changed makes one new version, and a start with nothing changed makes none
//! (`entity_sdk_repos::dir::sync_dir`). Each version is the host's own commit (REPOS §13c.1), the
//! road go's C29–C31 need: no `app/repos` operation commits a host's directory, and `entity shell`
//! runs on a peer of its own.
//!
//! The row reads what each start printed and then, over the wire, what the head binds.
//! **Mutation:** the install loop not syncing (the first start prints no repository) → RED.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use entity_core::peer::remote::{self, RemoteEndpoint as _};
use entity_core::peer::transport::{Connector, TcpConnector};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_entity");

fn fresh(name: &str) -> PathBuf {
    let dir =
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// One start: the repository line it printed, its address and peer id. The child is killed on
/// return of the caller's scope.
async fn start(home: &Path, src: &Path) -> (tokio::process::Child, String, String, String) {
    let mut child = Command::new(BIN)
        .env("ENTITY_HOME", home)
        .args([
            "peer",
            "start",
            "srv",
            "--listen",
            "127.0.0.1:0",
            "--debug-grants",
            "--storage",
            "sqlite",
        ])
        .arg(format!("--repo-dir=hello={}", src.display()))
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let (mut repo, mut addr, mut pid) = (None, None, None);
    let found = tokio::time::timeout(Duration::from_secs(120), async {
        while let Some(line) = lines.next_line().await.unwrap() {
            let line = line.trim();
            if line.starts_with("repo hello from ") {
                repo = Some(line.to_string());
            } else if let Some(a) = line.strip_prefix("tcp:") {
                addr = Some(a.trim().to_string());
            } else if let Some(p) = line.strip_prefix("peer_id:") {
                pid = Some(p.trim().to_string());
            }
            if repo.is_some() && addr.is_some() && pid.is_some() {
                break;
            }
        }
    })
    .await;
    assert!(
        found.is_ok(),
        "the peer printed its address and the repository it synced: {repo:?}"
    );
    tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });
    (
        child,
        repo.expect("the start printed the repository it synced"),
        addr.unwrap(),
        pid.unwrap(),
    )
}

/// Ended and reaped before the next start opens the same store.
async fn stop(mut child: tokio::process::Child) {
    child.kill().await.unwrap();
}

/// The version hex a start's line names.
fn version(line: &str) -> &str {
    line.rsplit("version ").next().unwrap()
}

/// `system/tree get` of `/{pid}/{rel}` over the wire: the bound entity's `content` bytes.
async fn tree_get(addr: &str, pid: &str, rel: &str) -> (u32, Option<entity_core::entity::Entity>) {
    let kp = entity_core::crypto::IdentityKeypair::Ed25519(
        entity_core::crypto::Keypair::from_seed([0x72; 32]),
    );
    let conn = TcpConnector.connect(addr).await.expect("dial");
    let link = remote::perform_connect(conn, &kp, entity_core::hash::HASH_ALGORITHM_SHA256)
        .await
        .expect("connect");
    let params = entity_core::entity::Entity::new(
        "system/tree/get-params",
        entity_core::ecf::to_ecf(&entity_core::ecf::Value::Map(vec![])),
    )
    .unwrap();
    let target = entity_core::capability::ResourceTarget {
        targets: vec![format!("/{pid}/{rel}")],
        exclude: Vec::new(),
    };
    let envelope = remote::build_authenticated_execute(
        &kp,
        &link.capability,
        &link.auth_included,
        &std::collections::HashMap::new(),
        "r1",
        &format!("/{pid}/system/tree"),
        pid,
        "get",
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
    (resp.status, (resp.status == 200).then_some(resp.result))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_repo_dir_is_created_versioned_and_left_alone_across_starts() {
    let home = fresh("repo-dir-home");
    let src = fresh("repo-dir-src");
    std::fs::write(src.join("f.txt"), b"one").unwrap();
    let init = std::process::Command::new(BIN)
        .env("ENTITY_HOME", &home)
        .args(["peer", "init", "srv"])
        .output()
        .unwrap();
    assert!(init.status.success(), "init: {init:?}");

    let (child, first, addr, pid) = start(&home, &src).await;
    assert!(first.contains(": created, version "), "{first}");
    let (status, bound) = tree_get(&addr, &pid, "src/hello/f.txt").await;
    assert_eq!(
        status, 200,
        "the first version's file is bound under the prefix"
    );
    let one = bound.unwrap().content_hash;
    stop(child).await;

    std::fs::write(src.join("f.txt"), b"two").unwrap();
    let (child, second, addr, pid) = start(&home, &src).await;
    assert!(
        second.contains("from ") && !second.contains("created") && !second.contains("unchanged"),
        "a changed directory is a new version: {second}"
    );
    assert_ne!(version(&second), version(&first));
    let (_, bound) = tree_get(&addr, &pid, "src/hello/f.txt").await;
    assert_ne!(bound.unwrap().content_hash, one, "the file moved with it");
    stop(child).await;

    let (_child, third, _, _) = start(&home, &src).await;
    assert!(third.contains(": unchanged, version "), "{third}");
    assert_eq!(
        version(&third),
        version(&second),
        "nothing changed: no version"
    );
}

/// A `--repo-dir` that names no directory refuses the start, naming the flag.
#[test]
fn a_repo_dir_that_is_no_directory_is_refused_at_start() {
    let home = fresh("repo-dir-missing");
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
            "--repo-dir=hello=/no/such/directory/here",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success(), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--repo-dir"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}
