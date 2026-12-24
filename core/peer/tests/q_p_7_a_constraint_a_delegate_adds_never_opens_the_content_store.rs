//! ⛔ **`Q-P-7` (companion DRAFT 3 §1.5; core `-P` DRAFT 4 §1a; B-566): a constraint a delegate
//! ADDS never opens the content store.**
//!
//! Landed QUERY admitted a content-store query when the entry carried `type_scope`. §5.6 lets a
//! child entry add a `constraints` key its parent lacks, so a holder of `{find, allowances: {scope:
//! content_store}}`, refused, could delegate the same entry plus `type_scope: {include: ["*"]}`, and
//! the delegate read every type. The content store is now opened by `allowances.content_store_types`,
//! which a delegate cannot add.
//!
//! Driven through the real wire dispatch, each entry presented as the handshake token's grant: the
//! defect is what QUERY admits for an entry of the delegate's SHAPE, and the chain that would carry
//! it is §5.6's, unchanged by this row. **Both the holder's entry and the delegate's are refused with
//! the same code**; the control carries the allowance and is admitted. The fourth arm is our
//! `--debug-grants` query entry, the posture go's harness runs us under, which must keep the content
//! store.

#![allow(clippy::disallowed_methods)]
#![cfg(all(not(target_arch = "wasm32"), feature = "query"))]

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use entity_capability::{GrantEntry, IdScope, PathScope};
use entity_crypto::{IdentityKeypair, Keypair};
use entity_entity::Entity;
use entity_peer::remote::{self, RemoteEndpoint as _};
use entity_peer::transport::{
    Connector as _, MemoryConnector, MemoryListener, MemoryTransportRegistry,
};
use entity_peer::{PeerBuilder, PeerShared};

struct Server {
    pid: String,
    shared: Arc<PeerShared>,
    registry: Arc<MemoryTransportRegistry>,
    task: tokio::task::JoinHandle<()>,
}

async fn start(seed: u8) -> Server {
    let registry = MemoryTransportRegistry::new();
    let peer = PeerBuilder::new()
        .keypair(Keypair::from_seed([seed; 32]))
        .build()
        .unwrap();
    let pid = peer.peer_id().to_string();
    let shared = peer.shared();
    let listener = MemoryListener::bind(pid.clone(), registry.clone()).unwrap();
    peer.start_engines(&shared);
    let s = shared.clone();
    let task = tokio::spawn(async move {
        let _ = entity_peer::server::run(listener, s).await;
    });
    tokio::task::yield_now().await;
    Server {
        pid,
        shared,
        registry,
        task,
    }
}

#[allow(dead_code)]
/// `system/query:find`, with `allowances` as given and `peers` as given.
fn find_grant(peers: Option<IdScope>, content_store: bool) -> GrantEntry {
    GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/query".into()]),
        resources: PathScope::new(vec!["/*/*".into()]),
        operations: IdScope::new(vec!["find".into()]),
        peers,
        constraints: None,
        allowances: content_store.then(|| {
            BTreeMap::from([(
                "scope".to_string(),
                ciborium::Value::Text("content_store".into()),
            )])
        }),
    }
}

/// The client's policy entry at the server: `grants`, in this order.
fn bind_policy(shared: &PeerShared, identity_hex: &str, grants: &[GrantEntry]) {
    let arr: Vec<entity_ecf::Value> = grants
        .iter()
        .map(entity_capability::encode_grant_entry)
        .collect::<Result<_, _>>()
        .unwrap();
    let entity = Entity::new(
        entity_types::TYPE_CAP_POLICY_ENTRY,
        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("grants"), entity_ecf::Value::Array(arr)),
            (
                entity_ecf::text("peer_pattern"),
                entity_ecf::text(identity_hex),
            ),
        ])),
    )
    .unwrap();
    let hash = shared.content_store.put(entity).unwrap();
    shared.location_index.set(
        &format!(
            "/{}/system/capability/policy/{identity_hex}",
            shared.peer_id
        ),
        hash,
    );
}

/// A `find` over the wire under the handshake token minted from `grants`:
/// the status and the refusal's code.
async fn find_under(seed: u8, grants: &[GrantEntry]) -> (u32, Option<String>) {
    let server = start(seed).await;
    let kp = IdentityKeypair::Ed25519(Keypair::from_seed([seed.wrapping_add(1); 32]));
    let identity = kp.peer_entity().unwrap().content_hash;
    bind_policy(&server.shared, &identity.to_hex(), grants);
    let conn = MemoryConnector::new(server.registry.clone())
        .connect(&format!("memory://{}", server.pid))
        .await
        .unwrap();
    let link = remote::perform_connect(conn, &kp, entity_hash::HASH_ALGORITHM_SHA256)
        .await
        .unwrap();
    let cap = link
        .auth_included
        .values()
        .find(|e| e.entity_type == entity_types::TYPE_CAP_TOKEN)
        .expect("the handshake granted a token")
        .clone();
    let minted = entity_capability::CapabilityToken::from_entity(&cap).unwrap();
    for g in grants {
        assert!(
            minted.grants.contains(g),
            "the premise: the token carries every entry of the policy"
        );
    }
    let expr = Entity::new(
        "system/query/expression",
        // Companion DRAFT 3 `Q-P-7`: each runs `find` NAMING `scope: "content_store"`. A query
        // naming none is a tree query (§1.6), which every passing entry admits.
        entity_ecf::to_ecf(&entity_ecf::cbor_map! {
            "type_filter" => entity_ecf::text("app/qp7/note"),
            "scope" => entity_ecf::text("content_store")
        }),
    )
    .unwrap();
    let envelope = remote::build_authenticated_execute(
        &kp,
        &cap,
        &link.auth_included,
        &HashMap::new(),
        "qp7",
        &format!("/{}/system/query", server.pid),
        &server.pid,
        "find",
        &expr,
        None,
        None,
        None,
        entity_hash::default_hash_format(),
    )
    .unwrap();
    let resp = link
        .dispatch_raw("qp7".to_string(), entity_wire::encode_envelope(&envelope))
        .await
        .unwrap();
    server.task.abort();
    let code = entity_handler::decode_error_entity(&resp.result).and_then(|(c, _)| c);
    (resp.status, code)
}

fn star() -> entity_ecf::Value {
    entity_ecf::cbor_map! { "include" => entity_ecf::Value::Array(vec![entity_ecf::text("*")]) }
}

/// `{find}` with `allowances.scope: content_store`, and as asked `content_store_types` and
/// `type_scope`, each `{include: ["*"]}`.
fn cs_entry(content_store_types: bool, type_scope: bool) -> GrantEntry {
    let mut allowances = BTreeMap::from([(
        "scope".to_string(),
        ciborium::Value::Text("content_store".into()),
    )]);
    if content_store_types {
        allowances.insert("content_store_types".to_string(), star());
    }
    GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/query".into()]),
        resources: PathScope::new(vec!["/*/*".into()]),
        operations: IdScope::new(vec!["find".into()]),
        peers: None,
        constraints: type_scope.then(|| BTreeMap::from([("type_scope".to_string(), star())])),
        allowances: Some(allowances),
    }
}

#[tokio::test]
async fn q_p_7_neither_the_holder_nor_a_delegate_that_adds_type_scope_reads_the_content_store() {
    assert_eq!(
        find_under(0x71, &[cs_entry(false, false)]).await,
        (403, Some("content_store_requires_types".to_string())),
        "the holder's entry: no content_store_types"
    );
    assert_eq!(
        find_under(0x73, &[cs_entry(false, true)]).await,
        (403, Some("content_store_requires_types".to_string())),
        "the delegate's entry: the holder's plus an added type_scope. Landed QUERY admitted it"
    );
    assert_eq!(
        find_under(0x75, &[cs_entry(true, false)]).await,
        (200, None),
        "CONTROL: the allowance opens it"
    );
    let debug_query_entry = entity_capability::debug_open_grants()
        .into_iter()
        .next()
        .expect("--debug-grants mints a query entry first");
    assert_eq!(
        find_under(0x77, &[debug_query_entry]).await,
        (200, None),
        "--debug-grants keeps the content store"
    );
}
