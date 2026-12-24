//! ⛔ **ARM-REPLAY-2 on a peer, on the wire** (binding-admission §25.1,
//! Amendment 12; arch `-13-a` G-13a-1). Every committed write or removal at an
//! armed record's path ends its proof, **whoever makes it**: a record this
//! peer armed, replaced or removed by another principal's `system/tree:put`,
//! arms nothing when its old bytes are bound back. Otherwise an owner's
//! cancellation is undone by binding the old bytes again.
//!
//! **Failed before this file's commit:** each site disarmed only on its own
//! handler's ends, so after a foreign `put` and a `put` back, the record armed
//! again (go's kernel did not; arch ruled go's reading the text).
//!
//! The armed record is planted as a validating operation plants one
//! (`arm_record_async`, then the bind), at a CONTINUATION path; the reader is
//! the predicate every §22.2 site calls (`is_armed_async`, pinned by
//! `armed_record_sites.rs`). The foreign writes arrive over the wire, so what
//! is witnessed is the ender as the peer registers it.
//!
//! **Mutation (executed 2026-12-13):** the peer's `ArmedEndHook` registration
//! removed → both rows RED; the control stays green.
#![cfg(not(target_arch = "wasm32"))]

use std::collections::HashMap;
use std::sync::Arc;

use entity_capability::{GrantEntry, IdScope, PathScope, ResourceTarget};
use entity_crypto::{IdentityKeypair, Keypair};
use entity_entity::Entity;
use entity_hash::Hash;
use entity_peer::remote::{self, RemoteEndpoint as _};
use entity_peer::transport::{
    Connector as _, MemoryConnector, MemoryListener, MemoryTransportRegistry,
};
use entity_peer::{Peer, PeerBuilder, PeerShared};
use entity_store::EmitContext;

const SERVER_SEED: u8 = 0xb7;
const CLIENT_SEED: u8 = 0xb8;

fn wildcard() -> Vec<(String, Vec<GrantEntry>)> {
    vec![(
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
    )]
}

struct Server {
    _peer: Peer,
    shared: Arc<PeerShared>,
    pid: String,
    registry: Arc<MemoryTransportRegistry>,
    task: tokio::task::JoinHandle<()>,
}

async fn start() -> Server {
    let registry = MemoryTransportRegistry::new();
    let peer = PeerBuilder::new()
        .keypair(Keypair::from_seed([SERVER_SEED; 32]))
        .with_seed_policy(wildcard())
        .build()
        .unwrap();
    let pid = peer.peer_id().to_string();
    let shared = peer.shared();
    let listener = MemoryListener::bind(pid.clone(), registry.clone()).unwrap();
    peer.start_engines(&shared);
    let served = shared.clone();
    let task = tokio::spawn(async move {
        let _ = entity_peer::server::run(listener, served).await;
    });
    tokio::task::yield_now().await;
    Server {
        _peer: peer,
        shared,
        pid,
        registry,
        task,
    }
}

fn client() -> IdentityKeypair {
    IdentityKeypair::Ed25519(Keypair::from_seed([CLIENT_SEED; 32]))
}

fn signer() -> entity_handler::ArmSigner {
    entity_handler::ArmSigner::new(IdentityKeypair::Ed25519(Keypair::from_seed(
        [SERVER_SEED; 32],
    )))
    .unwrap()
}

async fn connect(server: &Server) -> remote::RemoteConnection {
    let conn = MemoryConnector::new(server.registry.clone())
        .connect(&format!("memory://{}", server.pid))
        .await
        .unwrap();
    remote::perform_connect(conn, &client(), entity_hash::HASH_ALGORITHM_SHA256)
        .await
        .unwrap()
}

fn record(tag: &str) -> Entity {
    Entity::new(
        "app/arm-replay-2/record",
        entity_ecf::to_ecf(&entity_ecf::text(tag)),
    )
    .unwrap()
}

/// `put-request` params: the entity, or none for a removal (§6.3).
fn put_params(entity: Option<&Entity>) -> Entity {
    let mut fields = Vec::new();
    if let Some(e) = entity {
        let data: ciborium::Value = ciborium::from_reader(e.data.as_slice()).unwrap();
        fields.push((
            entity_ecf::text("entity"),
            entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("content_hash"),
                    entity_ecf::Value::Bytes(e.content_hash.to_bytes().to_vec()),
                ),
                (entity_ecf::text("data"), data),
                (entity_ecf::text("type"), entity_ecf::text(&e.entity_type)),
            ]),
        ));
    }
    Entity::new(
        entity_types::TYPE_TREE_PUT_REQ,
        entity_ecf::to_ecf(&entity_ecf::Value::Map(fields)),
    )
    .unwrap()
}

/// Another principal's `system/tree:put` at `path` over the wire; its status.
async fn foreign_put(
    server: &Server,
    link: &remote::RemoteConnection,
    rid: &str,
    path: &str,
    entity: Option<&Entity>,
) -> u32 {
    let cap = link
        .auth_included
        .values()
        .find(|e| e.entity_type == entity_types::TYPE_CAP_TOKEN)
        .expect("the handshake granted a token")
        .clone();
    let carried: HashMap<Hash, Entity> = link.auth_included.clone();
    let envelope = remote::build_authenticated_execute(
        &client(),
        &cap,
        &carried,
        &HashMap::new(),
        rid,
        &format!("/{}/system/tree", server.pid),
        &server.pid,
        "put",
        &put_params(entity),
        Some(&ResourceTarget {
            targets: vec![path.to_string()],
            exclude: vec![],
        }),
        None,
        None,
        entity_hash::default_hash_format(),
    )
    .unwrap();
    link.dispatch_raw(rid.to_string(), entity_wire::encode_envelope(&envelope))
        .await
        .unwrap()
        .status
}

/// Plant `r` at `path` as its validating operation does: arm, then bind.
async fn armed_and_bound(server: &Server, path: &str, r: &Entity) {
    let s = &server.shared;
    s.content_store.put(r.clone()).unwrap();
    entity_handler::arm_record_async(
        &signer(),
        &server.pid,
        path,
        r,
        s.content_store.as_ref(),
        s.pipeline.as_ref(),
    )
    .await
    .expect("arm");
    s.pipeline
        .set_async(path, r.content_hash, EmitContext::default())
        .await;
}

async fn arms(server: &Server, path: &str, r: &Entity) -> bool {
    let s = &server.shared;
    entity_handler::is_armed_async(
        &server.pid,
        signer().identity(),
        path,
        &r.content_hash,
        s.content_store.as_ref(),
        s.location_index.as_ref(),
    )
    .await
    .unwrap()
}

/// ARM-REPLAY-2, replaced: another principal's `put` over the armed record,
/// then a `put` of its old bytes. Control: left in place it arms, and a
/// foreign write at ANOTHER path ends nothing here.
#[tokio::test(flavor = "multi_thread")]
async fn arm_replay_2_a_record_another_principal_replaced_bound_back_arms_nothing() {
    let server = start().await;
    let link = connect(&server).await;
    let path = format!("/{}/system/continuation/arm-replay-2-put", server.pid);
    let r = record("installed");
    armed_and_bound(&server, &path, &r).await;
    assert!(arms(&server, &path, &r).await, "control: armed in place");

    let elsewhere = format!("/{}/system/continuation/arm-replay-2-other", server.pid);
    assert_eq!(
        foreign_put(&server, &link, "o1", &elsewhere, Some(&record("x"))).await,
        200
    );
    assert!(
        arms(&server, &path, &r).await,
        "control: a write at another path ends nothing here"
    );

    assert_eq!(
        foreign_put(&server, &link, "p1", &path, Some(&record("owner's"))).await,
        200,
        "the foreign overwrite commits"
    );
    assert_eq!(
        foreign_put(&server, &link, "p2", &path, Some(&r)).await,
        200,
        "the old bytes are bound back"
    );
    assert_eq!(
        server.shared.location_index.lookup(&path).await.unwrap(),
        Some(r.content_hash)
    );
    assert!(
        !arms(&server, &path, &r).await,
        "§25.1: an overwrite another writer made was undone by binding the old bytes back"
    );
    server.task.abort();
}

/// ARM-REPLAY-2, removed: another principal's removal (`put` with no entity),
/// then a `put` of the removed bytes.
#[tokio::test(flavor = "multi_thread")]
async fn arm_replay_2_a_record_another_principal_removed_bound_back_arms_nothing() {
    let server = start().await;
    let link = connect(&server).await;
    let path = format!("/{}/system/continuation/arm-replay-2-rm", server.pid);
    let r = record("installed");
    armed_and_bound(&server, &path, &r).await;
    assert!(arms(&server, &path, &r).await, "control: armed in place");

    assert_eq!(foreign_put(&server, &link, "r1", &path, None).await, 200);
    assert_eq!(
        server.shared.location_index.lookup(&path).await.unwrap(),
        None
    );
    assert_eq!(
        foreign_put(&server, &link, "r2", &path, Some(&r)).await,
        200
    );
    assert!(
        !arms(&server, &path, &r).await,
        "§25.1: a cancellation was undone by binding the removed bytes back"
    );
    server.task.abort();
}
