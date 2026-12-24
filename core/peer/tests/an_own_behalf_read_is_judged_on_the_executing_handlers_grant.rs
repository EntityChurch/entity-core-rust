//! ⛔ **`-L`'s *readable*, on an access a handler makes on its own behalf, is
//! judged under the EXECUTING handler's own grant** (binding-admits §16.4,
//! confirmed §22.4: *"never the grant of the handler that dispatched to
//! it"*; core §6.8 row 2; arch `-10-t` §6 R-10n-3).
//!
//! A compiled handler R, whose grant covers `system/content` `get` on the
//! whole namespace, sub-dispatches `system/content:get` with no caller, for a
//! hash the peer's own `ingest` bound there. Driven through the dispatcher, so
//! the context CONTENT judges is the one production builds:
//!
//! - CONTENT's own grant names no `system/content` `get` (as compiled) → the
//!   hash is `missing`, answered as one never held. Before, a no-principal
//!   `get` admitted every bound leaf (*"wider than that grant"*);
//! - CONTROL: CONTENT's own grant extended to that `get` → `found`.
//!
//! Mutation: `check_readable_under`'s no-principal arm judging the
//! dispatching grant (R's) → RED on the first arm (found).
#![cfg(all(not(target_arch = "wasm32"), feature = "content"))]
// The widened grant is installed with the synchronous writes.
#![allow(clippy::disallowed_methods)]

use std::sync::Arc;

use entity_capability::{CapabilityToken, GrantEntry, Granter, IdScope, PathScope, ResourceTarget};
use entity_crypto::{IdentityKeypair, Keypair};
use entity_entity::Entity;
use entity_handler::{
    Dispatcher as _, ExecuteOptions, Handler, HandlerContext, HandlerContextDispatcher,
    HandlerError, HandlerResult,
};
use entity_peer::{Peer, PeerBuilder};

const R: &str = "app/reader";
const NS: &str = "system/content/ns";
const SEED: [u8; 32] = [0x16; 32];

/// R: `system/content:get` of the hash in its params, on its own behalf, and
/// answers that sub-dispatch's result as its own.
struct Reader;

#[async_trait::async_trait]
impl Handler for Reader {
    async fn handle(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        let params = Entity::new("system/content/get-request", ctx.params.data.clone()).unwrap();
        let d = HandlerContextDispatcher::new(ctx).expect("a dispatcher");
        d.execute(
            "system/content",
            "get",
            params,
            ExecuteOptions {
                resource: Some(ResourceTarget {
                    targets: vec![NS.into()],
                    exclude: vec![],
                }),
                ..Default::default()
            },
        )
        .await
    }
    fn pattern(&self) -> &str {
        R
    }
    fn name(&self) -> &str {
        "reader"
    }
    fn operations(&self) -> &[&str] {
        &["read"]
    }
    fn internal_scope(&self) -> Option<Vec<GrantEntry>> {
        Some(vec![content_get()])
    }
}

fn content_get() -> GrantEntry {
    GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/content".into()]),
        resources: PathScope::new(vec![NS.into(), format!("{NS}/*")]),
        operations: IdScope::new(vec!["get".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }
}

/// A VALID self-grant for `system/content` over `grants`, installed as
/// `create_handler_grant` installs one (signed, its issuance recorded).
async fn install_content_grant(peer: &Peer, grants: Vec<GrantEntry>) {
    let kp = Keypair::from_seed(SEED);
    let identity = kp.peer_entity().unwrap().content_hash;
    let shared = peer.shared();
    let cap = CapabilityToken {
        minted_under: None,
        grants,
        granter: Granter::Single(identity),
        grantee: identity,
        parent: None,
        created_at: 0,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: Some(entity_capability::Nonce::fresh()),
    }
    .to_entity()
    .unwrap();
    shared.content_store.put(cap.clone()).unwrap();
    entity_handler::record_issuance_async(
        peer.peer_id().as_str(),
        &cap,
        shared.content_store.as_ref(),
        shared.pipeline.as_ref(),
    )
    .await
    .unwrap();
    let sig = entity_types::SignatureData {
        target: cap.content_hash,
        signer: identity,
        signature: kp.sign(&cap.content_hash.to_bytes()).to_vec(),
    }
    .to_entity()
    .unwrap();
    let sh = shared.content_store.put(sig).unwrap();
    shared.location_index.set(
        &entity_hash::invariant_signature_path(peer.peer_id().as_str(), &cap.content_hash),
        sh,
    );
    shared.location_index.set(
        &format!(
            "/{}/system/capability/grants/system/content",
            peer.peer_id()
        ),
        cap.content_hash,
    );
}

/// The peer's own `ingest` (§6.8 row 3) of `e` into the namespace.
async fn ingest(peer: &Peer, e: &Entity) {
    let data: ciborium::Value = ciborium::from_reader(e.data.as_slice()).unwrap();
    let params = Entity::new(
        "system/content/ingest-request",
        entity_ecf::to_ecf(&ciborium::Value::Map(vec![(
            entity_ecf::text("entity"),
            ciborium::Value::Map(vec![
                (entity_ecf::text("data"), data),
                (entity_ecf::text("type"), entity_ecf::text(&e.entity_type)),
            ]),
        )])),
    )
    .unwrap();
    let r = peer
        .execute_with_options(
            "system/content",
            "ingest",
            params,
            ExecuteOptions {
                resource: Some(ResourceTarget {
                    targets: vec![NS.into()],
                    exclude: vec![],
                }),
                ..Default::default()
            },
        )
        .await
        .expect("the ingest answers");
    assert_eq!(r.status, 200, "setup: the ingest landed: {:?}", r.result);
}

/// R's `get` of `h`: `(found, missing)`, each as the hashes' bytes.
async fn read_as_r(peer: &Peer, h: &entity_hash::Hash) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let params = Entity::new(
        "app/reader/read",
        entity_ecf::to_ecf(&ciborium::Value::Map(vec![(
            entity_ecf::text("hashes"),
            ciborium::Value::Array(vec![ciborium::Value::Bytes(h.to_bytes())]),
        )])),
    )
    .unwrap();
    let r = peer
        .execute_with_options(R, "read", params, ExecuteOptions::default())
        .await
        .expect("R answers");
    assert_eq!(r.status, 200, "R's get ran: {:?}", r.result);
    let v: ciborium::Value = ciborium::from_reader(r.result.data.as_slice()).unwrap();
    let list = |k: &str| -> Vec<Vec<u8>> {
        v.as_map()
            .and_then(|m| m.iter().find(|(key, _)| key.as_text() == Some(k)))
            .and_then(|(_, a)| a.as_array().cloned())
            .unwrap_or_default()
            .iter()
            .map(|x| match x {
                ciborium::Value::Bytes(b) => b.clone(),
                // `found` carries entity records; their hash is the field.
                ciborium::Value::Map(m) => m
                    .iter()
                    .find(|(key, _)| key.as_text() == Some("content_hash"))
                    .and_then(|(_, v)| v.as_bytes().cloned())
                    .unwrap_or_default(),
                _ => Vec::new(),
            })
            .collect()
    };
    (list("found"), list("missing"))
}

#[tokio::test]
async fn an_own_behalf_content_get_reads_under_contents_grant_not_the_dispatchers() {
    let peer = PeerBuilder::new()
        .identity_keypair(IdentityKeypair::Ed25519(Keypair::from_seed(SEED)))
        .handler(Arc::new(Reader))
        .build()
        .unwrap();
    let e = Entity::new(
        "app/r16/note",
        entity_ecf::to_ecf(&entity_ecf::text("bound in the namespace")),
    )
    .unwrap();
    ingest(&peer, &e).await;
    let want = e.content_hash.to_bytes().to_vec();

    let (found, missing) = read_as_r(&peer, &e.content_hash).await;
    assert!(
        found.is_empty() && missing == vec![want.clone()],
        "a no-principal get was admitted on a grant CONTENT does not hold — R's, the \
         dispatcher's (§22.4: the executing handler's own grant, and only that): \
         found {found:?}, missing {missing:?}"
    );

    // CONTROL: CONTENT's own grant extended to the namespace `get`.
    let mut grants = entity_content::SystemContentHandler::new(
        peer.peer_id().as_str(),
        peer.shared().content_store.clone(),
    )
    .internal_scope()
    .unwrap_or_default();
    grants.push(content_get());
    install_content_grant(&peer, grants).await;
    let (found, missing) = read_as_r(&peer, &e.content_hash).await;
    assert!(
        missing.is_empty() && found.len() == 1,
        "control: under CONTENT's own grant covering the get, the bound hash is found: \
         found {found:?}, missing {missing:?}"
    );
}

/// A capability this peer signed for itself over `grants`, its issuance
/// recorded — what a root dispatch's starter presents (the SDK owner's).
async fn self_capability(peer: &Peer, grants: Vec<GrantEntry>) -> Entity {
    let kp = Keypair::from_seed(SEED);
    let identity = kp.peer_entity().unwrap().content_hash;
    let shared = peer.shared();
    let cap = CapabilityToken {
        minted_under: None,
        grants,
        granter: Granter::Single(identity),
        grantee: identity,
        parent: None,
        created_at: 0,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: Some(entity_capability::Nonce::fresh()),
    }
    .to_entity()
    .unwrap();
    shared.content_store.put(cap.clone()).unwrap();
    entity_handler::record_issuance_async(
        peer.peer_id().as_str(),
        &cap,
        shared.content_store.as_ref(),
        shared.pipeline.as_ref(),
    )
    .await
    .unwrap();
    let sig = entity_types::SignatureData {
        target: cap.content_hash,
        signer: identity,
        signature: kp.sign(&cap.content_hash.to_bytes()).to_vec(),
    }
    .to_entity()
    .unwrap();
    let sh = shared.content_store.put(sig).unwrap();
    shared.location_index.set(
        &entity_hash::invariant_signature_path(peer.peer_id().as_str(), &cap.content_hash),
        sh,
    );
    cap
}

/// ⛔ **A peer-root dispatch is not judged by -L, whatever capability rides
/// on it** (-L: *"A peer-root dispatch (row 3 above) is not judged by it"*;
/// §6.8 row 3: *"the capability is informational"*) — the tree's order
/// (`authorize_path` returns on `peer_root` before any principal). A root
/// `system/content:get` presenting a capability whose resources name nothing
/// under the namespace reads the bound hash.
///
/// Mutation: `readable_is_judged`'s early return in `check_readable_under`
/// removed (R-10n-3 read it through `act_authority`, principal first) → RED
/// (`missing`).
#[tokio::test]
async fn a_root_content_get_presenting_a_capability_is_not_judged_by_it() {
    let peer = PeerBuilder::new()
        .identity_keypair(IdentityKeypair::Ed25519(Keypair::from_seed(SEED)))
        .build()
        .unwrap();
    let e = Entity::new(
        "app/r16/note",
        entity_ecf::to_ecf(&entity_ecf::text("bound, read by the owner")),
    )
    .unwrap();
    ingest(&peer, &e).await;
    let elsewhere = self_capability(
        &peer,
        vec![GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["system/content".into()]),
            resources: PathScope::new(vec!["app/elsewhere/*".into()]),
            operations: IdScope::new(vec!["get".into()]),
            peers: None,
            constraints: None,
            allowances: None,
        }],
    )
    .await;
    let params = Entity::new(
        "system/content/get-request",
        entity_ecf::to_ecf(&ciborium::Value::Map(vec![(
            entity_ecf::text("hashes"),
            ciborium::Value::Array(vec![ciborium::Value::Bytes(e.content_hash.to_bytes())]),
        )])),
    )
    .unwrap();
    let r = peer
        .execute_with_options(
            "system/content",
            "get",
            params,
            ExecuteOptions {
                capability: Some(elsewhere),
                resource: Some(ResourceTarget {
                    targets: vec![NS.into()],
                    exclude: vec![],
                }),
                ..Default::default()
            },
        )
        .await
        .expect("the get answers");
    assert_eq!(r.status, 200, "{:?}", r.result);
    let v: ciborium::Value = ciborium::from_reader(r.result.data.as_slice()).unwrap();
    let count = |k: &str| {
        v.as_map()
            .and_then(|m| m.iter().find(|(key, _)| key.as_text() == Some(k)))
            .and_then(|(_, a)| a.as_array().map(Vec::len))
            .unwrap_or(0)
    };
    assert_eq!(
        (count("found"), count("missing")),
        (1, 0),
        "a root dispatch was judged by the capability it presented, as row 1 — the tree \
         reads the same dispatch unjudged (-L row 3)"
    );
}
