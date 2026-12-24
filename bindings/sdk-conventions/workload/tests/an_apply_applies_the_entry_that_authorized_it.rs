//! ⛔ **`allowances.payload_kinds` is the AUTHORIZING entry's** (core `-P` DRAFT 4 §5.2; WORKLOAD
//! Am. 7 §15): *a grant grants what each of its entries grants*. Dispatch hands the handler every
//! entry that passed; the authorizing one is the FIRST of those that names the kind asked, and its
//! terms apply whole. So a broad entry with no `allowances` first (go's `--debug-grants` connection
//! grant) no longer hides a later entry naming the kind (`-P` P-1). Driven over the wire, a second
//! peer applying under a capability this peer signed and recorded (-K), because which entries
//! dispatch passed is what the row has to witness. Re-taken 2026-12-14 for `-P`: the 12-13 rows
//! asserted the withdrawn first-entry rule.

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
    naming(resource, KIND_CONTAINER_STACK)
}

/// `wildcard()` with `payload_kinds: ["*"]`.
fn wildcard_star() -> GrantEntry {
    GrantEntry {
        allowances: naming("/*/*", "*").allowances,
        ..wildcard()
    }
}

fn naming(resource: &str, kind: &str) -> GrantEntry {
    let mut allowances = BTreeMap::new();
    allowances.insert(
        "payload_kinds".to_string(),
        Value::Array(vec![Value::Text(kind.into())]),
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

/// ⛔ **core `-P` DRAFT 4 §5.2 (P-1, P-2, P-3).** Re-taken 2026-12-14 from
/// `a_kind_behind_a_broad_entry_with_no_allowances_is_never_reached` and
/// `a_kind_on_the_first_covering_entry_admits_the_apply`, which asserted the withdrawn first-entry
/// rule: a kind a later passing entry names is admitted, in either order; a kind no entry names is
/// refused.
#[tokio::test(flavor = "multi_thread")]
async fn every_passing_entry_admits_the_kind_it_names_in_either_order() {
    let r = rig("either").await;
    assert_eq!(
        r.apply(vec![wildcard(), literal(&r.pid)], "p1").await,
        (202, None),
        "P-1: the broad entry naming no kind, first, no longer hides the entry naming it"
    );
    assert_eq!(
        r.apply(vec![literal(&r.pid), wildcard()], "p2").await,
        (202, None),
        "P-2: the same entries reversed"
    );
    let other_kind = naming(&format!("/{}/host/workload/*", r.pid), "native-stack");
    assert_eq!(
        r.apply(vec![wildcard(), other_kind], "p3").await,
        (403, Some("capability_denied".into())),
        "P-3: a kind no passing entry names is refused"
    );
}

/// WL-1's wildcard arm and WL-24 (Am. 6 14.3): `{*, /*/*, *}` with no `allowances` is refused; with
/// `payload_kinds: ["*"]` it admits every kind.
#[tokio::test(flavor = "multi_thread")]
async fn a_broad_grant_admits_what_its_allowances_name() {
    let r = rig("alone").await;
    assert_eq!(
        r.apply(vec![wildcard()], "alone").await,
        (403, Some("capability_denied".into())),
        "WL-1: absent allowances admit no kind"
    );
    assert_eq!(
        r.apply(vec![wildcard_star()], "star").await,
        (202, None),
        "WL-24: `*` admits every kind"
    );
}

/// An entry that does not cover this `apply` is passed over by the core's check, so it neither admits
/// nor hides anything: the next entry is the authorizing one.
#[tokio::test(flavor = "multi_thread")]
async fn an_entry_that_does_not_cover_the_apply_is_passed_over() {
    let r = rig("elsewhere").await;
    let other = literal_at(&format!("/{}/host/workload/other", r.pid));
    assert_eq!(
        r.apply(vec![other.clone(), wildcard()], "elsewhere").await,
        (403, Some("capability_denied".into())),
        "the kind is named only for another instance; the broad entry authorizes and names none"
    );
    assert_eq!(
        r.apply(vec![other, literal(&r.pid)], "next").await,
        (202, None),
        "passed over, and the next entry names the kind"
    );
}
