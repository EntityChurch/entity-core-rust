//! ⛔ **`allowances.payload_kinds` is read from every entry of the caller's capability that admits the
//! `apply`, never only the one dispatch selected** (WORKLOAD §4.2, 13.1).
//!
//! Dispatch hands a handler the FIRST entry that covers the request. A grant under `--debug-grants`
//! (go's harness posture) carries a wildcard entry before any literal one, so a handler reading only
//! that entry finds no kinds and refuses an apply the caller's grant names in words — the "selected
//! before the check" defect. Driven over the wire, a second peer applying under a capability this
//! peer signed and recorded (-K), because dispatch's selection is what the row has to witness.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use ciborium::Value;
use entity_capability::{CapabilityToken, GrantEntry, Granter, IdScope, PathScope};
use entity_entity::Entity;
use entity_hash::Hash;
use entity_peer::remote::{self, RemoteEndpoint as _};
use entity_peer::transport::{Connector, MemoryConnector, MemoryListener, MemoryTransportRegistry};
use entity_peer::PeerConfig;
use entity_sdk::{PeerContext, PeerContextBuilder};
use entity_sdk_workload::records::{
    Description, Environment, Isolation, Mount, MountDir, Resources, RunnerRecord, Stack,
    KIND_CONTAINER_STACK,
};
use entity_sdk_workload::{apply_params, Cancel, Described, Driver, EndedBy, RunEnd, RunSpec};

const DIGEST: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";

/// A runner whose every run writes `out/done` and exits 0.
struct Done;

#[async_trait::async_trait]
impl Driver for Done {
    fn environment_kind(&self) -> &'static str {
        "container"
    }
    async fn describe(&self) -> Result<Described, String> {
        Ok(Described {
            record: RunnerRecord {
                name: "done".into(),
                version: "1".into(),
                host_platform: "x86_64-linux".into(),
            },
            arch: vec!["amd64".into()],
            system: "x86_64-linux".into(),
        })
    }
    fn admit(&self, _stack: &Stack) -> Result<(), String> {
        Ok(())
    }
    async fn run(&self, spec: RunSpec, _cancel: Arc<Cancel>) -> RunEnd {
        std::fs::write(&spec.log_path, b"").unwrap();
        if let Some(out) = spec.mounts.get("out") {
            std::fs::write(out.join("done"), b"ok").unwrap();
        }
        RunEnd::Ended {
            exit_code: Some(0),
            ended_by: EndedBy::Payload,
            reason: None,
        }
    }
    fn isolation(&self, _stack: &Stack) -> Isolation {
        Isolation {
            network: true,
            files: true,
            privilege: true,
        }
    }
    fn probe_stack(&self) -> Option<Stack> {
        Some(stack())
    }
}

fn stack() -> Stack {
    let mut mounts = BTreeMap::new();
    mounts.insert(
        "out".into(),
        Mount {
            dir: MountDir::Out,
            at: "/out".into(),
            is_file: false,
        },
    );
    Stack {
        environment: Environment::ContainerOci(DIGEST.into()),
        command: vec!["/bin/build".into()],
        env: BTreeMap::new(),
        workdir: None,
        mounts,
    }
}

fn kp(seed: u8) -> entity_crypto::IdentityKeypair {
    entity_crypto::IdentityKeypair::Ed25519(entity_crypto::Keypair::from_seed([seed; 32]))
}

struct Rig {
    pid: String,
    kp: entity_crypto::IdentityKeypair,
    ctx: Arc<PeerContext>,
    registry: Arc<MemoryTransportRegistry>,
    description: Hash,
    dir: std::path::PathBuf,
    _installed: entity_sdk::register_handler::RegisteredHandler,
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn rig(name: &str) -> Rig {
    let registry = MemoryTransportRegistry::new();
    let ctx = Arc::new(
        PeerContextBuilder::new()
            .keypair(entity_crypto::Keypair::from_seed([0x61; 32]))
            .config(PeerConfig {
                debug_open_grants: false,
                ..PeerConfig::default()
            })
            .build()
            .unwrap(),
    );
    ctx.start_engines();
    let pid = ctx.peer_id().to_string();
    let dir = std::path::PathBuf::from(std::env::var("HOME").unwrap())
        .join(".cache/scratch/wl-every-entry")
        .join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sup = entity_sdk_workload::Supervisor::new(&ctx, Arc::new(Done), dir.join("runs"));
    sup.probe(Resources::default(), None).await.expect("probe");
    let installed = entity_sdk_workload::install_on(&ctx, sup).await.unwrap();
    let payload = ctx
        .store()
        .put_content_async(stack().to_entity().unwrap())
        .await
        .unwrap();
    let description = ctx
        .store()
        .put_content_async(
            Description {
                payload_kind: KIND_CONTAINER_STACK.into(),
                payload,
                reserve: Resources::default(),
                has_requests: false,
            }
            .to_entity()
            .unwrap(),
        )
        .await
        .unwrap();
    let listener = MemoryListener::bind(pid.clone(), registry.clone()).unwrap();
    let serving = ctx.serve(listener);
    tokio::spawn(async move {
        let _ = serving.await;
    });
    tokio::task::yield_now().await;
    Rig {
        pid,
        kp: kp(0x61),
        ctx,
        registry,
        description,
        dir,
        _installed: installed,
    }
}

/// `*` on every axis, spelled so it means it (`/*/*`, explicit `*`).
fn wildcard() -> GrantEntry {
    GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["*".into()]),
        resources: PathScope::new(vec!["/*/*".into()]),
        operations: IdScope::new(vec!["*".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }
}

fn literal(pid: &str) -> GrantEntry {
    literal_at(&format!("/{pid}/host/workload/*"))
}

fn literal_at(resource: &str) -> GrantEntry {
    let mut allowances = BTreeMap::new();
    allowances.insert(
        "payload_kinds".to_string(),
        Value::Array(vec![Value::Text(KIND_CONTAINER_STACK.into())]),
    );
    GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["host/workload".into()]),
        resources: PathScope::new(vec![resource.to_string()]),
        operations: IdScope::new(vec!["apply".into()]),
        peers: None,
        constraints: None,
        allowances: Some(allowances),
    }
}

impl Rig {
    /// `apply` at `/{pid}/host/workload/{name}` from a second peer, under a root this peer signs
    /// and records as issued, holding `grants` in that order.
    async fn apply(&self, grants: Vec<GrantEntry>, name: &str) -> (u32, Option<String>) {
        let client = kp(0x62);
        let conn = MemoryConnector::new(self.registry.clone())
            .connect(&format!("memory://{}", self.pid))
            .await
            .unwrap();
        let link = remote::perform_connect(conn, &client, entity_hash::HASH_ALGORITHM_SHA256)
            .await
            .unwrap();
        let server_identity = self.kp.peer_entity().unwrap();
        let client_identity = client.peer_entity().unwrap();
        let cap = CapabilityToken {
            minted_under: None,
            grants,
            granter: Granter::Single(server_identity.content_hash),
            grantee: client_identity.content_hash,
            parent: None,
            created_at: entity_capability::wall_clock_ms().saturating_sub(1_000),
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        }
        .to_entity()
        .unwrap();
        let shared = self.ctx.peer().shared();
        entity_handler::record_issuance_async(
            &self.pid,
            &cap,
            shared.content_store.as_ref(),
            shared.pipeline.as_ref(),
        )
        .await
        .unwrap();
        let signature = entity_types::SignatureData {
            target: cap.content_hash,
            signer: server_identity.content_hash,
            signature: self.kp.sign(&cap.content_hash.to_bytes()),
        }
        .to_entity()
        .unwrap();
        let mut included = link.auth_included.clone();
        for e in [signature, server_identity, client_identity] {
            included.insert(e.content_hash, e);
        }
        let params: Entity = apply_params(
            &self.description,
            "job",
            &BTreeMap::new(),
            &format!("k-{name}"),
            None,
            None,
        )
        .unwrap();
        let target = entity_capability::ResourceTarget {
            targets: vec![format!("/{}/host/workload/{name}", self.pid)],
            exclude: Vec::new(),
        };
        let envelope = remote::build_authenticated_execute(
            &client,
            &cap,
            &included,
            &HashMap::new(),
            "r1",
            &format!("/{}/host/workload", self.pid),
            &self.pid,
            "apply",
            &params,
            Some(&target),
            None,
            None,
            entity_hash::default_hash_format(),
        )
        .unwrap();
        let resp = link
            .dispatch_raw("r1".into(), entity_wire::encode_envelope(&envelope))
            .await
            .unwrap();
        let code = entity_handler::decode_error_entity(&resp.result).and_then(|(c, _)| c);
        (resp.status, code)
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_literal_kind_behind_a_wildcard_entry_admits_the_apply() {
    let r = rig("behind").await;
    assert_eq!(
        r.apply(vec![wildcard(), literal(&r.pid)], "behind").await,
        (202, None),
        "dispatch selected the wildcard; the literal entry behind it names the kind"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_literal_kind_first_admits_the_apply() {
    let r = rig("first").await;
    assert_eq!(
        r.apply(vec![literal(&r.pid), wildcard()], "first").await,
        (202, None)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wildcard_alone_names_no_kind_and_admits_none() {
    let r = rig("alone").await;
    assert_eq!(
        r.apply(vec![wildcard()], "alone").await,
        (403, Some("capability_denied".into())),
        "§4.2: a wildcard admits none"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_kind_on_an_entry_that_does_not_admit_this_apply_counts_for_nothing() {
    let r = rig("elsewhere").await;
    let other = literal_at(&format!("/{}/host/workload/other", r.pid));
    assert_eq!(
        r.apply(vec![wildcard(), other], "elsewhere").await,
        (403, Some("capability_denied".into())),
        "the entry naming the kind covers another instance, not this one"
    );
}
