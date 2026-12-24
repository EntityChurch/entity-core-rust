//! ⛔ **`allowances.payload_kinds` is the AUTHORIZING entry's** (core `-P` DRAFT 4 §5.2; WORKLOAD
//! Am. 7 §15): *a grant grants what each of its entries grants*. Dispatch hands the handler every
//! entry that passed; the authorizing one is the FIRST of those that names the kind asked, and its
//! terms apply whole. So a broad entry with no `allowances` first (go's `--debug-grants` connection
//! grant) no longer hides a later entry naming the kind (`-P` P-1). Driven over the wire, a second
//! peer applying under a capability this peer signed and recorded (-K), because which entries
//! dispatch passed is what the row has to witness. Re-taken 2026-12-14 for `-P`: the 12-13 rows
//! asserted the withdrawn first-entry rule.
//!
//! Every apply here **supplies** its description and stack in `included` (WORKLOAD Am. 9 17.1): the
//! host holds both, and that admits them for no caller (WL-32, the last row).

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
    /// The description and its stack, as a caller supplies them (17.1).
    supplied: Vec<Entity>,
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
    let stack_e = stack().to_entity().unwrap();
    let payload = ctx
        .store()
        .put_content_async(stack_e.clone())
        .await
        .unwrap();
    let description_e = Description {
        payload_kind: KIND_CONTAINER_STACK.into(),
        payload,
        reserve: Resources::default(),
        has_requests: false,
        reach: false,
    }
    .to_entity()
    .unwrap();
    let description = ctx
        .store()
        .put_content_async(description_e.clone())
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
        supplied: vec![description_e, stack_e],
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
        self.apply_with(grants, name, self.description, &self.supplied)
            .await
    }

    /// A capability this peer signs and records as issued (-K) to `grantee`, with its signature
    /// and the two identities a chain walk reads.
    async fn minted(
        &self,
        grants: Vec<GrantEntry>,
        grantee: &entity_crypto::IdentityKeypair,
    ) -> (Entity, Vec<Entity>) {
        let server_identity = self.kp.peer_entity().unwrap();
        let grantee_identity = grantee.peer_entity().unwrap();
        let cap = CapabilityToken {
            minted_under: None,
            grants,
            granter: Granter::Single(server_identity.content_hash),
            grantee: grantee_identity.content_hash,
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
        (cap, vec![signature, server_identity, grantee_identity])
    }

    /// As [`Self::apply`], naming `description` and supplying `supplied` in `included`.
    async fn apply_with(
        &self,
        grants: Vec<GrantEntry>,
        name: &str,
        description: Hash,
        supplied: &[Entity],
    ) -> (u32, Option<String>) {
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
        for e in [signature, server_identity, client_identity]
            .into_iter()
            .chain(supplied.iter().cloned())
        {
            included.insert(e.content_hash, e);
        }
        let params: Entity = apply_params(
            &description,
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

/// ⛔ **WORKLOAD Am. 9 17.1, over the wire** (WL-31, WL-32): the handler admits a caller's
/// description only from what the EXECUTE carried. WL-31: one the host never held, supplied with its
/// stack, is applied. WL-32: the one the host holds, named and not supplied, is `404
/// entity_not_found`, the answer for a hash not held. Falsify: `admission_of` answering `NotJudged`
/// for a caller ⇒ WL-32 reads `202`. Reading `act_authority` instead of `readable_is_judged` is seen
/// by `the_peers_own_apply_carrying_a_capability_is_its_own_act_and_applies`: this road is never
/// peer-root.
#[tokio::test(flavor = "multi_thread")]
async fn a_caller_applies_only_what_its_execute_supplies() {
    let r = rig("supplies").await;
    let fresh = Description {
        payload_kind: KIND_CONTAINER_STACK.into(),
        payload: r.supplied[1].content_hash,
        reserve: Resources {
            processes: Some(1),
            ..Resources::default()
        },
        has_requests: false,
        reach: false,
    }
    .to_entity()
    .unwrap();
    assert!(r.ctx.store().get_by_hash(&fresh.content_hash).is_none());
    assert_eq!(
        r.apply_with(
            vec![literal(&r.pid)],
            "fresh",
            fresh.content_hash,
            &[fresh.clone(), r.supplied[1].clone()],
        )
        .await,
        (202, None),
        "WL-31: a description the host never held, supplied with its stack"
    );
    assert_eq!(
        r.apply_with(vec![literal(&r.pid)], "named", r.description, &[])
            .await,
        (404, Some("entity_not_found".into())),
        "WL-32: held here, named, not supplied"
    );
}

/// ⛔ **A peer-root dispatch is the peer's own act, whatever capability rides on it** (core §6.8
/// row 3; WORKLOAD §13.1: *"needs no grant entry"*; `HandlerContext::readable_is_judged`). The
/// host's own in-process apply carrying a capability this peer signed names the description it
/// holds, supplies nothing, and **applies** (`202`): admission does not judge it, and neither does
/// the kind step. Its instance records the peer as author and no capability, as the own act does.
///
/// Re-taken: it pinned the kind step's `403 capability_denied` (filed in our `-16-d`), which read
/// the owner's capability as a caller's grant with no `payload_kinds`. Falsify: `authority_of`
/// keyed on `act_authority()` alone ⇒ `403` at the kind step; `admission_of` keyed on it ⇒ `404
/// entity_not_found` at admission.
#[tokio::test(flavor = "multi_thread")]
async fn the_peers_own_apply_carrying_a_capability_is_its_own_act_and_applies() {
    let r = rig("rooted").await;
    let (cap, chain) = r.minted(vec![literal(&r.pid)], &r.kp).await;
    // An in-process principal's chain is read from the store, as core's b466 rows hold it.
    let shared = r.ctx.peer().shared();
    shared.content_store.put(cap.clone()).unwrap();
    let sig = shared.content_store.put(chain[0].clone()).unwrap();
    shared
        .pipeline
        .set_async(
            &entity_hash::invariant_signature_path(&r.pid, &cap.content_hash),
            sig,
            entity_store::EmitContext::default(),
        )
        .await;
    let params: Entity = apply_params(
        &r.description,
        "job",
        &BTreeMap::new(),
        "k-rooted",
        None,
        None,
    )
    .unwrap();
    let res = r
        .ctx
        .execute(
            "host/workload",
            "apply",
            params,
            entity_handler::ExecuteOptions {
                capability: Some(cap),
                resource: Some(entity_capability::ResourceTarget {
                    targets: vec![format!("/{}/host/workload/rooted", r.pid)],
                    exclude: Vec::new(),
                }),
                included: chain,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let (code, message) = entity_handler::decode_error_entity(&res.result)
        .map(|(c, m)| (c, m.unwrap_or_default()))
        .unwrap_or_default();
    assert_eq!(
        (res.status, code.as_deref()),
        (202, None),
        "the peer's own apply: {message}"
    );
    let instance = r
        .ctx
        .store()
        .get(&format!("/{}/host/workload/rooted", r.pid))
        .and_then(|e| entity_sdk_workload::records::Instance::from_entity(&e).ok())
        .expect("the instance is written");
    assert_eq!(
        (instance.author.as_str(), instance.capability),
        (r.pid.as_str(), None),
        "recorded as the peer's own act"
    );
    // The run ends before the rig's scratch directory goes.
    let runs = format!("/{}/host/workload/rooted/runs/", r.pid);
    let mut ended = false;
    for _ in 0..500 {
        ended = r
            .ctx
            .store()
            .list_entities(&runs)
            .iter()
            .filter_map(|(_, e)| entity_sdk_workload::records::Run::from_entity(e).ok())
            .any(|run| run.ended_at.is_some());
        if ended {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(ended, "the applied run ends");
}
