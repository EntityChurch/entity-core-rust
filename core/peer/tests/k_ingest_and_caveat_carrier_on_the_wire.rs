//! ⛔ **Core post-0.8.4 `-K` §6, on the wire, at the request path** — the
//! satisfaction mode the proposal names. Two of its rows:
//!
//! - **INGEST-1** (K3): a presented token with `expires_at: -1` reaches the
//!   chain step and is malformed there, `403 capability_denied` (§5.6
//!   *Ingest*), never read as *no expiry*. Its bignum arm (CBOR tag 2, `400
//!   non_canonical_ecf` at the frame) is in `preadmission_refusal_vector.rs`.
//! - **CAV-CARRIER-1** (K1): a token this peer rooted, carrying an unknown
//!   `delegation_caveats` key, presented ALONE with covering grants, is
//!   served; the same caveat on a link with a child delegated beneath it is
//!   `403 capability_denied`.
//!
//! The in-process rows for K1/K2/K3 are
//! `core/protocol/tests/k_a_caveat_binds_delegation_and_the_chain_step_runs_its_passes.rs`;
//! these drive the dispatcher, so every later step (scope, validity,
//! revocation, the issuance record, the handler's grant) runs too. Every
//! refusal asserts the `(status, code)` PAIR and has a served control on the
//! same peer and link.
#![allow(clippy::disallowed_methods)]
#![cfg(not(target_arch = "wasm32"))]

use std::collections::HashMap;
use std::sync::Arc;

use entity_capability::{CapabilityToken, GrantEntry, Granter, IdScope, PathScope, ResourceTarget};
use entity_crypto::{IdentityKeypair, Keypair};
use entity_entity::Entity;
use entity_hash::Hash;
use entity_peer::remote::{self, RemoteEndpoint as _};
use entity_peer::transport::{
    Connector as _, MemoryConnector, MemoryListener, MemoryTransportRegistry,
};
use entity_peer::{PeerBuilder, PeerShared};

const SEEDED: &str = "k/seeded";

struct Server {
    kp: Keypair,
    pid: String,
    shared: Arc<PeerShared>,
    registry: Arc<MemoryTransportRegistry>,
    task: tokio::task::JoinHandle<()>,
}

async fn start(seed: u8) -> Server {
    let registry = MemoryTransportRegistry::new();
    let peer = PeerBuilder::new()
        .keypair(Keypair::from_seed([seed; 32]))
        .with_seed_policy(vec![(
            "default".to_string(),
            vec![GrantEntry {
                readable: true,
                handlers: PathScope::new(vec!["*".into()]),
                resources: PathScope::new(vec!["*".into()]),
                operations: IdScope::new(vec!["*".into()]),
                peers: Some(IdScope::all()),
                constraints: None,
                allowances: None,
            }],
        )])
        .build()
        .unwrap();
    let pid = peer.peer_id().to_string();
    let shared = peer.shared();
    let seeded = Entity::new("test/k", entity_ecf::to_ecf(&entity_ecf::text("x"))).unwrap();
    let h = shared.content_store.put(seeded).unwrap();
    shared.location_index.set(&format!("/{pid}/{SEEDED}"), h);
    let listener = MemoryListener::bind(pid.clone(), registry.clone()).unwrap();
    peer.start_engines(&shared);
    let s = shared.clone();
    let task = tokio::spawn(async move {
        let _ = entity_peer::server::run(listener, s).await;
    });
    tokio::task::yield_now().await;
    Server {
        kp: Keypair::from_seed([seed; 32]),
        pid,
        shared,
        registry,
        task,
    }
}

fn client(seed: u8) -> IdentityKeypair {
    IdentityKeypair::Ed25519(Keypair::from_seed([seed; 32]))
}

async fn connect(server: &Server, who: &IdentityKeypair) -> remote::RemoteConnection {
    let conn = MemoryConnector::new(server.registry.clone())
        .connect(&format!("memory://{}", server.pid))
        .await
        .unwrap();
    remote::perform_connect(conn, who, entity_hash::HASH_ALGORITHM_SHA256)
        .await
        .expect("handshake")
}

fn identity_of(kp: &Keypair) -> Entity {
    entity_types::PeerData {
        public_key: kp.public_key_bytes().to_vec(),
        key_type: "ed25519".into(),
    }
    .to_entity()
    .unwrap()
}

fn sign(kp: &Keypair, signer: Hash, target: Hash) -> Entity {
    entity_types::SignatureData {
        target,
        signer,
        signature: kp.sign(&target.to_bytes()).to_vec(),
    }
    .to_entity()
    .unwrap()
}

/// Covers every handler, resource, operation and peer (the `/*/*` spelling,
/// never bare `*`).
fn token(granter: Hash, grantee: Hash, parent: Option<Hash>) -> CapabilityToken {
    CapabilityToken {
        minted_under: None,
        grants: vec![GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["/*/*".into()]),
            resources: PathScope::new(vec!["/*/*".into()]),
            operations: IdScope::all(),
            peers: Some(IdScope::all()),
            constraints: None,
            allowances: None,
        }],
        granter: Granter::Single(granter),
        grantee,
        parent,
        created_at: entity_capability::wall_clock_ms() - 60_000,
        expires_at: Some(entity_capability::wall_clock_ms() + 3_600_000),
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    }
}

/// `t` encoded, then `key` set to the raw CBOR `value`, keys in canonical
/// order, serialized as given — so a TAG survives into the bytes (ECF's own
/// encoder would drop it).
fn with_raw(t: &CapabilityToken, key: &str, value: ciborium::Value) -> Entity {
    let base = t.to_entity().unwrap();
    let v: ciborium::Value = ciborium::from_reader(base.data.as_slice()).unwrap();
    let mut map = v.into_map().unwrap();
    map.retain(|(k, _)| k.as_text() != Some(key));
    map.push((ciborium::Value::Text(key.into()), value));
    map.sort_by(|(a, _), (b, _)| {
        let (a, b) = (a.as_text().unwrap(), b.as_text().unwrap());
        (a.len(), a).cmp(&(b.len(), b))
    });
    let mut data = Vec::new();
    ciborium::ser::into_writer(&ciborium::Value::Map(map), &mut data).unwrap();
    Entity::new("system/capability/token", data).unwrap()
}

/// A `tree:get` of the seeded path, presenting `cap` with `extra` carried.
async fn get(
    server: &Server,
    who: &IdentityKeypair,
    link: &remote::RemoteConnection,
    cap: &Entity,
    extra: Vec<Entity>,
    rid: &str,
) -> (u32, Option<String>) {
    let extra: HashMap<Hash, Entity> = extra.into_iter().map(|e| (e.content_hash, e)).collect();
    let params = Entity::new(
        "system/tree/get-params",
        entity_ecf::to_ecf(&entity_ecf::Value::Null),
    )
    .unwrap();
    let envelope = remote::build_authenticated_execute(
        who,
        cap,
        &link.auth_included,
        &extra,
        rid,
        &format!("/{}/system/tree", server.pid),
        &server.pid,
        "get",
        &params,
        Some(&ResourceTarget {
            targets: vec![format!("/{}/{SEEDED}", server.pid)],
            exclude: vec![],
        }),
        None,
        None,
        entity_hash::default_hash_format(),
    )
    .unwrap();
    let resp = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        link.dispatch_raw(rid.to_string(), entity_wire::encode_envelope(&envelope)),
    )
    .await
    .expect("§4.1: every EXECUTE is answered")
    .expect("a response, not a transport error");
    let code = entity_handler::decode_error_entity(&resp.result).and_then(|(c, _)| c);
    (resp.status, code)
}

fn pair(status: u32, code: &str) -> (u32, Option<String>) {
    (status, Some(code.to_string()))
}

/// ⛔ **INGEST-1, the `-1` arm** (go `capability.ingest_rejects_unrepresentable_expiry`).
/// A root this peer signed for the caller, recorded — so the only fault is
/// the `expires_at` value. **Control:** the same root with a representable
/// `expires_at` is served. **Failed at `02f4a724`** as `400
/// verification_failed` (a token decode error). The bignum arm is refused at
/// the frame with no envelope name, which a caller's pending request cannot
/// see: `preadmission_refusal_vector.rs`'s
/// `ingest_1_a_bignum_expires_at_never_reaches_a_token`.
#[tokio::test]
async fn ingest_1_a_negative_expires_at_is_refused_at_the_chain_step() {
    let server = start(0xd1).await;
    let me = client(0xd2);
    let link = connect(&server, &me).await;
    let local_id = server.shared.identity_hash;
    let my_id = me.peer_entity().unwrap().content_hash;

    for (label, value, want) in [
        ("CONTROL: a representable expires_at", None, (200u32, None)),
        (
            "expires_at: -1",
            Some(ciborium::Value::Integer((-1i64).into())),
            pair(403, "capability_denied"),
        ),
    ] {
        let t = token(local_id, my_id, None);
        let root = match value {
            None => t.to_entity().unwrap(),
            Some(v) => with_raw(&t, "expires_at", v),
        };
        entity_handler::record_issuance_async(
            &server.pid,
            &root,
            server.shared.content_store.as_ref(),
            server.shared.pipeline.as_ref(),
        )
        .await
        .unwrap();
        let got = get(
            &server,
            &me,
            &link,
            &root,
            vec![sign(&server.kp, local_id, root.content_hash)],
            &format!("ingest-{}", label.len()),
        )
        .await;
        assert_eq!(got, want, "INGEST-1: {label}");
    }
    server.task.abort();
}

/// ⛔ **CAV-CARRIER-1 on the wire** (go `security.restriction_caveat_carrier_admitted`):
/// a root carrying `delegation_caveats: {only_on_tuesdays: true}`, presented
/// alone, is SERVED; the same caveat on a carrier with a child beneath it
/// (this peer → `mid`, `mid` → the caller) is `403 capability_denied`.
/// **Failed at `02f4a724`**: the alone arm answered `403 capability_denied`.
#[tokio::test]
async fn cav_carrier_1_a_carrier_is_served_and_only_its_delegate_is_denied() {
    let server = start(0xd3).await;
    let me = client(0xd4);
    let link = connect(&server, &me).await;
    let local_id = server.shared.identity_hash;
    let my_id = me.peer_entity().unwrap().content_hash;
    let unknown = ciborium::Value::Map(vec![(
        ciborium::Value::Text("only_on_tuesdays".into()),
        ciborium::Value::Bool(true),
    )]);

    // Alone.
    let alone = with_raw(
        &token(local_id, my_id, None),
        "delegation_caveats",
        unknown.clone(),
    );
    entity_handler::record_issuance_async(
        &server.pid,
        &alone,
        server.shared.content_store.as_ref(),
        server.shared.pipeline.as_ref(),
    )
    .await
    .unwrap();
    assert_eq!(
        get(
            &server,
            &me,
            &link,
            &alone,
            vec![sign(&server.kp, local_id, alone.content_hash)],
            "cav-alone",
        )
        .await
        .0,
        200,
        "-K K1: a carrier is not denied for its own caveats"
    );

    // With a child.
    let mid = Keypair::from_seed([0xd5; 32]);
    let mid_entity = identity_of(&mid);
    let mid_id = mid_entity.content_hash;
    let carrier = with_raw(
        &token(local_id, mid_id, None),
        "delegation_caveats",
        unknown,
    );
    entity_handler::record_issuance_async(
        &server.pid,
        &carrier,
        server.shared.content_store.as_ref(),
        server.shared.pipeline.as_ref(),
    )
    .await
    .unwrap();
    let child = token(mid_id, my_id, Some(carrier.content_hash))
        .to_entity()
        .unwrap();
    assert_eq!(
        get(
            &server,
            &me,
            &link,
            &child,
            vec![
                mid_entity,
                carrier.clone(),
                sign(&server.kp, local_id, carrier.content_hash),
                sign(&mid, mid_id, child.content_hash),
            ],
            "cav-child",
        )
        .await,
        pair(403, "capability_denied"),
        "-K K1: an unread caveat denies every link delegated FROM its carrier"
    );
    server.task.abort();
}
