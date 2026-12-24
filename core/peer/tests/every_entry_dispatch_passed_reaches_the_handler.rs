//! ⛔ **core `-P` DRAFT 4 §5.2: every entry dispatch PASSED reaches the handler, in order, and
//! no entry it failed does** — *"a grant grants what each of its entries grants"*. QUERY then
//! selects the first entry that admits the query as asked (companion DRAFT 3 §1.3).
//!
//! **Re-taken 2026-12-14 from G-5** (`g5_a_handler_applies_the_entry_dispatch_matched`), which
//! asserted the withdrawn first-entry rule: its control (*"B passes and is first, so its
//! `content_store` scope applies"*) is false under `-P`, where a query naming no `scope` is a tree
//! query (companion §1.6) and the entry never chooses one. Not ported: re-taken on the new rule.
//!
//! Driven through the real wire dispatch, because which entries reach the handler is the
//! dispatcher's (`check_permission_passing` → `HandlerContext::passing_grants`), and a row that
//! hands `system/query` its entries directly cannot witness that (QUERY's own `q_p_*` rows do).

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

/// `system/query:find`, with `peers` as given; `content_store` opens it for every type.
fn find_grant(peers: Option<IdScope>, content_store: bool) -> GrantEntry {
    GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/query".into()]),
        resources: PathScope::new(vec!["/*/*".into()]),
        operations: IdScope::new(vec!["find".into()]),
        peers,
        constraints: None,
        allowances: content_store.then(|| {
            BTreeMap::from([
                (
                    "scope".to_string(),
                    ciborium::Value::Text("content_store".into()),
                ),
                (
                    "content_store_types".to_string(),
                    entity_ecf::cbor_map! {
                        "include" => ciborium::Value::Array(vec![entity_ecf::text("*")])
                    },
                ),
            ])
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

/// A content-store `find` over the wire under the handshake token minted from `grants`: the
/// status and the refusal's code.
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
            "type_filter" => entity_ecf::text("app/p/note"),
            "scope" => entity_ecf::text("content_store")
        }),
    )
    .unwrap();
    let envelope = remote::build_authenticated_execute(
        &kp,
        &cap,
        &link.auth_included,
        &HashMap::new(),
        "p",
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
        .dispatch_raw("p".to_string(), entity_wire::encode_envelope(&envelope))
        .await
        .unwrap();
    server.task.abort();
    let code = entity_handler::decode_error_entity(&resp.result).and_then(|(c, _)| c);
    (resp.status, code)
}

/// **A later passing entry is not hidden.** A (no `allowances`) first, B (opens the content
/// store) after it, both passing here: the content-store query is admitted by B (`200`). Under
/// first-entry-wins the handler saw A alone and answered `scope_not_authorized`.
///
/// **An entry dispatch failed never arrives.** B scoped to another peer Q (`peers: {include:
/// [Q]}`) fails dispatch's peers test here, so only A reaches QUERY: `403 scope_not_authorized`,
/// A's answer. **Control:** A alone, the same answer.
///
/// **Mutation (measured):** `HandlerContextBuilder::passing_grants` keeping only the first entry;
/// the first assert goes red with `403 scope_not_authorized`.
#[tokio::test]
async fn every_entry_dispatch_passed_reaches_the_handler_and_no_other() {
    let q = Keypair::from_seed([0x5a; 32])
        .peer_id()
        .as_str()
        .to_string();
    let a = find_grant(None, false);
    let b_here = find_grant(None, true);
    assert_eq!(
        find_under(0x50, &[a.clone(), b_here]).await,
        (200, None),
        "-P §5.2: B, a later entry dispatch passed, admits the content-store query"
    );

    let b_elsewhere = find_grant(Some(IdScope::new(vec![q])), true);
    let refused = (403, Some("scope_not_authorized".to_string()));
    assert_eq!(
        find_under(0x52, &[b_elsewhere, a.clone()]).await,
        refused,
        "B failed dispatch at this peer, so it never reaches the handler: A's answer"
    );
    assert_eq!(find_under(0x54, &[a]).await, refused, "CONTROL: A alone");
}
