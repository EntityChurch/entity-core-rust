//! The `entity` binary serves `host/workload` on rootless podman, and a second peer applies to it.
//!
//! `-13-d` §3's cross-peer apply, our side of it, through the real entry point: `--workload-runner`
//! probes the runner, the peer prints the probe's job description, and a client presenting **only
//! the connection grant the peer signed at the handshake** applies that description under its own
//! name. What admits it is the `--workload-grant` seed entry; a peer it does not name is refused.
//!
//! ⛔ **The client supplies the description and its stack** (WORKLOAD Am. 9 17.1). It builds them
//! from the same image reference the peer was started with, so their hash is the printed one, and
//! naming that hash without its bytes is `404 entity_not_found` (WL-32): the peer holding it admits
//! it for no caller.
//!
//! `#[ignore]`d: it starts containers. `make test-workload-podman-native` runs it with
//! `WORKLOAD_PODMAN_IMAGE` set to a local image's digest reference.

use std::collections::{BTreeMap, HashMap};

use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use entity_core::hash::Hash;
use entity_core::peer::remote::{self, RemoteEndpoint as _};
use entity_core::peer::transport::{Connector, TcpConnector};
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
    description: Option<Hash>,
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
    let (mut addr, mut pid, mut description) = (None, None, None);
    // The probe runs a container before the peer listens: minutes on a cold image.
    let found = tokio::time::timeout(Duration::from_secs(300), async {
        while let Some(line) = lines.next_line().await.unwrap() {
            let line = line.trim();
            if let Some(a) = line.strip_prefix("tcp:") {
                addr = Some(a.trim().to_string());
            } else if let Some(p) = line.strip_prefix("peer_id:") {
                pid = Some(p.trim().to_string());
            } else if let Some(d) = line.strip_prefix("host/workload: probe description") {
                description = Some(hash_of_hex(d.trim()));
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
        description,
    }
}

/// The printed form: the 33 bytes of a `system/hash` (format byte, digest) in hex.
fn hash_of_hex(hex: &str) -> Hash {
    let bytes: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
        .collect();
    Hash::from_bytes(&bytes).expect("a hash")
}

/// `apply` at `/{pid}/host/workload/{name}` from the peer holding `seed`'s key, under the grant it
/// was handed at the handshake.
async fn apply(
    s: &Served,
    seed: u8,
    name: &str,
    description: &Hash,
    supplied: &[entity_core::entity::Entity],
) -> (u32, Option<String>) {
    let kp = kp(seed);
    let conn = TcpConnector.connect(&s.addr).await.expect("dial");
    let link = remote::perform_connect(conn, &kp, entity_core::hash::HASH_ALGORITHM_SHA256)
        .await
        .expect("connect");
    let params = entity_sdk_workload::apply_params(
        description,
        "job",
        &BTreeMap::new(),
        &format!("k-{seed}-{name}"),
        None,
        None,
    )
    .unwrap();
    let target = entity_core::capability::ResourceTarget {
        targets: vec![format!("/{}/host/workload/{name}", s.pid)],
        exclude: Vec::new(),
    };
    let mut included = link.auth_included.clone();
    for e in supplied {
        included.insert(e.content_hash, e.clone());
    }
    let envelope = remote::build_authenticated_execute(
        &kp,
        &link.capability,
        &included,
        &HashMap::new(),
        "r1",
        &format!("/{}/host/workload", s.pid),
        &s.pid,
        "apply",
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
#[ignore = "starts containers: make test-workload-podman-native"]
async fn a_peer_granted_jobs_applies_the_probe_description_and_another_is_refused() {
    let image = std::env::var("WORKLOAD_PODMAN_IMAGE").expect("WORKLOAD_PODMAN_IMAGE");
    // What a caller supplies: the probe's stack and description, built on the caller's side.
    let stack = {
        use entity_sdk_workload::Driver as _;
        entity_sdk_workload::podman::PodmanDriver::from_reference(&image)
            .unwrap()
            .probe_stack()
            .unwrap()
            .to_entity()
            .unwrap()
    };
    let supplied_description = entity_sdk_workload::records::Description {
        payload_kind: entity_sdk_workload::records::KIND_CONTAINER_STACK.into(),
        payload: stack.content_hash,
        reserve: Default::default(),
        has_requests: false,
        reach: false,
    }
    .to_entity()
    .unwrap();
    let supplied = [supplied_description.clone(), stack];
    let home = home("wl-served");
    let granted = kp(0x53).peer_id().as_str().to_string();
    let s = start(
        &home,
        &[
            "--workload-runner".into(),
            image,
            "--workload-grant".into(),
            granted,
        ],
    )
    .await;
    let description = s
        .description
        .expect("the peer printed the probe's description");

    assert_eq!(
        supplied_description.content_hash, description,
        "the caller's description is the one the peer printed"
    );

    assert_eq!(
        apply(&s, 0x53, "named-only", &description, &[]).await,
        (404, Some("entity_not_found".into())),
        "WL-32: the peer holds it, and that admits it for no caller"
    );
    assert_eq!(
        apply(&s, 0x53, "from-a-peer", &description, &supplied).await,
        (202, None),
        "WL-31: a granted peer's apply, supplying what it applies, is accepted"
    );
    assert_eq!(
        apply(&s, 0x54, "from-another", &description, &supplied).await,
        (403, Some("capability_denied".into())),
        "a peer no grant names"
    );
    drop(s);
    let _ = std::fs::remove_dir_all(&home);
}
