//! ⛔ **core -G Amendment 1 G4, row G-5: a handler applies the grant entry
//! dispatch matched** — *"the first entry of the presented capability's
//! `grants`, in order, that passes every test of its loop"* — and never
//! re-selects one by matching grant fields itself.
//!
//! `-G` §10.3 states G-5 in process. It is driven here through the real wire
//! dispatch, because the selection is the dispatcher's
//! (`check_permission_with_grant`, `ctx.matching_grant`) and a row that hands
//! `system/query` a grant directly cannot witness it. The visible difference is
//! QUERY's own: an entry whose `allowances.scope` is `content_store` and that
//! carries no `type_scope` is refused `403 content_store_requires_type_scope`
//! (§5.5.2), while one with no `allowances` reads the tree (`200`).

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
        entity_ecf::to_ecf(&entity_ecf::cbor_map! {
            "type_filter" => entity_ecf::text("app/g5/note")
        }),
    )
    .unwrap();
    let envelope = remote::build_authenticated_execute(
        &kp,
        &cap,
        &link.auth_included,
        &HashMap::new(),
        "g5",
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
        .dispatch_raw("g5".to_string(), entity_wire::encode_envelope(&envelope))
        .await
        .unwrap();
    server.task.abort();
    let code = entity_handler::decode_error_entity(&resp.result).and_then(|(c, _)| c);
    (resp.status, code)
}

/// **G-5.** B first, scoped to another peer Q (`peers: {include: [Q]}`) and
/// carrying `allowances.scope: content_store`; A after it, scoped to this peer
/// with no `allowances`. Dispatch matches A — B fails the peers dimension here
/// — so `system/query` applies A's allowances, the tree scope: `200`.
/// **Control:** B's `peers` absent (this peer), still first in `grants` — the
/// first entry that passes is B, and B's `content_store` scope applies: `403
/// content_store_requires_type_scope`.
///
/// **Mutation (measured):** hand the handler the first grant whose
/// `operations` name the request's, re-selected from the capability rather
/// than the one `check_permission_with_grant` matched (the selection G4
/// forbids); the first assert goes red with B's `403`.
#[tokio::test]
async fn g5_a_handler_applies_the_entry_dispatch_matched() {
    let q = Keypair::from_seed([0x5a; 32])
        .peer_id()
        .as_str()
        .to_string();
    let b_elsewhere = find_grant(Some(IdScope::new(vec![q])), true);
    let a = find_grant(None, false);
    assert_eq!(
        find_under(0x50, &[b_elsewhere, a.clone()]).await,
        (200, None),
        "G4: the handler applies A — the entry dispatch matched — not B, which \
         dispatch did not match at this peer"
    );

    let b_here = find_grant(None, true);
    assert_eq!(
        find_under(0x52, &[b_here, a]).await,
        (403, Some("content_store_requires_type_scope".to_string())),
        "CONTROL: B passes dispatch and is first in `grants`, so its `content_store` \
         scope applies"
    );
}
