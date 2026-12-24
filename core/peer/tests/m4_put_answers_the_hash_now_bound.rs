//! ⛔ **`put` answers the hash now bound at the path, as a `system/hash`
//! entity** (core §6.3 `put`, `PROPOSAL-POST-0.8.4-M` DRAFT 1 M4 and §6 rows
//! PUT-RESULT-1, -2; go `-09-e` G-09e-5).
//!
//! - **PUT-RESULT-1:** a `put` of an entity → `200`, `result` a `system/hash`
//!   entity whose `data` is the entity's `content_hash` as a byte string.
//!   Control: a following `put` naming that value as `expected_hash` → `200`.
//! - **PUT-RESULT-2:** a removal of a bound path → `200`, `result` `data`
//!   `ZERO_HASH`. Control: a following `put` with `expected_hash: ZERO_HASH`
//!   → `200` (CAS-create).
//!
//! Over the wire, the road go's rows measure. Asserted on the result's BYTES:
//! the type, and `data` equal to the ECF byte string of the hash — never a map
//! carrying it. Before: a `system/tree/put-result` map, `{content_hash}` for a
//! write and `{removed: true}` for a removal, a type no specification defines.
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
use entity_peer::{Peer, PeerBuilder};

const SERVER_SEED: u8 = 0xa4;
const CLIENT_SEED: u8 = 0xa5;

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
    let task = tokio::spawn(async move {
        let _ = entity_peer::server::run(listener, shared).await;
    });
    tokio::task::yield_now().await;
    Server {
        _peer: peer,
        pid,
        registry,
        task,
    }
}

fn client() -> IdentityKeypair {
    IdentityKeypair::Ed25519(Keypair::from_seed([CLIENT_SEED; 32]))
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

fn marker(tag: &str) -> Entity {
    Entity::new(
        "app/m4/marker",
        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("v"),
            entity_ecf::text(tag),
        )])),
    )
    .unwrap()
}

/// `put-request` params: the entity with all three keys (§6.3), or none for a
/// removal; `expected_hash` when given.
fn put_params(entity: Option<&Entity>, expected: Option<Hash>) -> Entity {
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
    if let Some(h) = expected {
        fields.push((
            entity_ecf::text("expected_hash"),
            entity_ecf::Value::Bytes(h.to_bytes().to_vec()),
        ));
    }
    Entity::new(
        entity_types::TYPE_TREE_PUT_REQ,
        entity_ecf::to_ecf(&entity_ecf::Value::Map(fields)),
    )
    .unwrap()
}

/// One `system/tree:put` over the wire: `(status, code, result)`.
async fn put(
    server: &Server,
    link: &remote::RemoteConnection,
    rid: &str,
    path: &str,
    params: &Entity,
) -> (u32, Option<String>, Entity) {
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
        params,
        Some(&ResourceTarget {
            targets: vec![format!("/{}/{path}", server.pid)],
            exclude: vec![],
        }),
        None,
        None,
        entity_hash::default_hash_format(),
    )
    .unwrap();
    let resp = link
        .dispatch_raw(rid.to_string(), entity_wire::encode_envelope(&envelope))
        .await
        .unwrap();
    let code = entity_handler::decode_error_entity(&resp.result).and_then(|(c, _)| c);
    (resp.status, code, resp.result)
}

/// The bytes `put`'s result must be: a `system/hash` entity whose `data` is
/// the hash's 33-byte wire form as one ECF byte string.
fn assert_is_hash_result(result: &Entity, want: &Hash, what: &str) {
    assert_eq!(
        result.entity_type,
        entity_types::TYPE_HASH,
        "{what}: the result is a system/hash entity, never a put-result map"
    );
    assert_eq!(
        result.data,
        entity_ecf::to_ecf(&entity_ecf::Value::Bytes(want.to_bytes().to_vec())),
        "{what}: the result's data is the hash as a byte string"
    );
}

/// PUT-RESULT-1, with its control.
#[tokio::test]
async fn put_result_1_a_put_answers_the_entitys_content_hash_and_it_works_as_expected_hash() {
    let server = start().await;
    let link = connect(&server).await;
    let path = "app/m4/one";

    let a = marker("a");
    let (status, code, result) =
        put(&server, &link, "m4-1a", path, &put_params(Some(&a), None)).await;
    assert_eq!((status, code), (200, None), "a put of an entity is 200");
    assert_is_hash_result(&result, &a.content_hash, "PUT-RESULT-1");

    // Control: the value answered is the one a conditional put names.
    let got: Vec<u8> = ciborium::from_reader::<ciborium::Value, _>(result.data.as_slice())
        .unwrap()
        .into_bytes()
        .unwrap();
    let named = Hash::from_bytes(&got).unwrap();
    let b = marker("b");
    let (status, code, result) = put(
        &server,
        &link,
        "m4-1b",
        path,
        &put_params(Some(&b), Some(named)),
    )
    .await;
    assert_eq!(
        (status, code),
        (200, None),
        "control: a put naming the result as expected_hash is 200"
    );
    assert_is_hash_result(&result, &b.content_hash, "PUT-RESULT-1 control");
    server.task.abort();
}

/// PUT-RESULT-2, with its control.
#[tokio::test]
async fn put_result_2_a_removal_answers_zero_hash_and_a_cas_create_with_it_is_200() {
    let server = start().await;
    let link = connect(&server).await;
    let path = "app/m4/two";

    let d = marker("d");
    let (status, _, _) = put(&server, &link, "m4-2a", path, &put_params(Some(&d), None)).await;
    assert_eq!(status, 200, "setup: the path is bound");

    let (status, code, result) = put(&server, &link, "m4-2b", path, &put_params(None, None)).await;
    assert_eq!(
        (status, code),
        (200, None),
        "a removal of a bound path is 200"
    );
    assert_is_hash_result(&result, &Hash::zero(), "PUT-RESULT-2");

    // Control: ZERO_HASH as expected_hash at the now-unbound path creates.
    let e = marker("e");
    let (status, code, result) = put(
        &server,
        &link,
        "m4-2c",
        path,
        &put_params(Some(&e), Some(Hash::zero())),
    )
    .await;
    assert_eq!(
        (status, code),
        (200, None),
        "control: a CAS-create with ZERO_HASH at the unbound path is 200"
    );
    assert_is_hash_result(&result, &e.content_hash, "PUT-RESULT-2 control");
    server.task.abort();
}
