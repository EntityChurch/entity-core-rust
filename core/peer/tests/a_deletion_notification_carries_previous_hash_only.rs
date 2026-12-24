//! ⛔ **A deletion's notification carries `previous_hash` only: `hash` is
//! ABSENT** (`EXTENSION-SUBSCRIPTION` §2.2: *"New entity hash (absent on
//! delete)"*; go `-21-j` G-21j-3, row
//! `subscriptions.notification_deleted_carries_no_hash`).
//!
//! The store's removal event carries the removed hash in `hash` as well as
//! `previous_hash`, and `build_notification` wrote `hash` whenever the
//! disclosure was `hashes` — so a deletion read as a put of the removed hash,
//! and §6.3's mirror recipe turned every removal into a `400` at the mirror.
//! Every row before this read a creation's notification only.
//!
//! A real server, `subscribe` on the wire, a put then a removal at the server,
//! and the notifications its own inbox bound read back by their members — the
//! bytes the peer wrote, not the builder's return value. The creation is the
//! control: it carries `hash`, so the row is not vacuous.

#![allow(clippy::disallowed_methods)]

use std::collections::HashMap;

use entity_capability::{CapabilityToken, GrantEntry, Granter, IdScope, PathScope};
use entity_entity::Entity;
use entity_hash::Hash;
use entity_peer::{remote, transport, PeerBuilder};
use remote::RemoteEndpoint as _;

fn sign(signer: &entity_crypto::IdentityKeypair, signer_id: &Entity, target: &Hash) -> Entity {
    entity_types::SignatureData {
        target: *target,
        signer: signer_id.content_hash,
        signature: signer.sign(&target.to_bytes()),
    }
    .to_entity()
    .unwrap()
}

fn cap_link(granter: Hash, grantee: Hash, parent: Option<Hash>, grants: Vec<GrantEntry>) -> Entity {
    CapabilityToken {
        minted_under: None,
        grants,
        granter: Granter::Single(granter),
        grantee,
        parent,
        created_at: 1,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    }
    .to_entity()
    .unwrap()
}

fn grant(handler: &str, ops: &[&str], resource: &str) -> GrantEntry {
    GrantEntry {
        readable: true,
        handlers: PathScope::new(vec![handler.into()]),
        resources: PathScope::new(vec![resource.into()]),
        operations: IdScope::new(ops.iter().map(|s| s.to_string()).collect()),
        peers: None,
        constraints: None,
        allowances: None,
    }
}

/// The notification's members, by name.
fn members(e: &Entity) -> HashMap<String, ciborium::Value> {
    let v: ciborium::Value = ciborium::from_reader(e.data.as_slice()).unwrap();
    v.into_map()
        .unwrap()
        .into_iter()
        .map(|(k, v)| (k.into_text().unwrap(), v))
        .collect()
}

#[tokio::test]
async fn a_deletions_notification_carries_previous_hash_and_no_hash() {
    use transport::Connector as _;
    use transport::{MemoryConnector, MemoryListener, MemoryTransportRegistry};
    let registry = MemoryTransportRegistry::new();
    let server_kp =
        entity_crypto::IdentityKeypair::Ed25519(entity_crypto::Keypair::from_seed([0x5d; 32]));
    let server = PeerBuilder::new()
        .identity_keypair(server_kp.clone_identity())
        .build()
        .unwrap();
    let pid = server.peer_id().to_string();
    let listener = MemoryListener::bind(pid.clone(), registry.clone()).unwrap();
    let shared = server.shared();
    server.start_engines(&shared);
    let task_shared = shared.clone();
    let task = tokio::spawn(async move {
        let _ = entity_peer::server::run(listener, task_shared).await;
    });
    tokio::task::yield_now().await;
    let client_kp =
        entity_crypto::IdentityKeypair::Ed25519(entity_crypto::Keypair::from_seed([0x5e; 32]));
    let client_id = client_kp.peer_entity().unwrap();
    let server_id = server_kp.peer_entity().unwrap();
    let conn = MemoryConnector::new(registry)
        .connect(&format!("memory://{pid}"))
        .await
        .unwrap();
    let link = remote::perform_connect(conn, &client_kp, entity_hash::HASH_ALGORITHM_SHA256)
        .await
        .unwrap();

    // The subscriber's capability and the deliver token: server roots,
    // recorded (-K); the token's leaf is the client's, back to the server.
    let record = |e: Entity| {
        let shared = shared.clone();
        let pid = pid.clone();
        async move {
            entity_handler::record_issuance_async(
                &pid,
                &e,
                shared.content_store.as_ref(),
                shared.pipeline.as_ref(),
            )
            .await
            .unwrap();
            e
        }
    };
    let cap = record(cap_link(
        server_id.content_hash,
        client_id.content_hash,
        None,
        // Tree `get` over the pattern: the `hashes` disclosure (A-67 DRAFT 3
        // Am. 2 §14.1), the only level that names a hash at all.
        vec![
            grant("system/subscription", &["subscribe"], "/*/*"),
            grant("system/tree", &["get"], "/*/*"),
        ],
    ))
    .await;
    let cap_sig = sign(&server_kp, &server_id, &cap.content_hash);
    let inbox_grants = vec![grant(
        "system/inbox",
        &["receive"],
        &format!("/{pid}/system/inbox/*"),
    )];
    let root = record(cap_link(
        server_id.content_hash,
        client_id.content_hash,
        None,
        inbox_grants.clone(),
    ))
    .await;
    let root_sig = sign(&server_kp, &server_id, &root.content_hash);
    let leaf = cap_link(
        client_id.content_hash,
        server_id.content_hash,
        Some(root.content_hash),
        inbox_grants,
    );
    let leaf_sig = sign(&client_kp, &client_id, &leaf.content_hash);

    let params = Entity::new(
        "system/subscription/params",
        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("deliver_to"),
                entity_ecf::Value::Map(vec![
                    (entity_ecf::text("operation"), entity_ecf::text("receive")),
                    (entity_ecf::text("uri"), entity_ecf::text("system/inbox/d")),
                ]),
            ),
            (
                entity_ecf::text("deliver_token"),
                entity_ecf::Value::Bytes(leaf.content_hash.to_bytes().to_vec()),
            ),
        ])),
    )
    .unwrap();
    let mut included = link.auth_included.clone();
    for e in [
        &cap_sig, &leaf, &leaf_sig, &root, &root_sig, &server_id, &client_id,
    ] {
        included.insert(e.content_hash, e.clone());
    }
    let envelope = remote::build_authenticated_execute(
        &client_kp,
        &cap,
        &included,
        &HashMap::new(),
        "sub-del",
        &format!("/{pid}/system/subscription"),
        &pid,
        "subscribe",
        &params,
        Some(&entity_capability::ResourceTarget {
            targets: vec![format!("/{pid}/app/*")],
            exclude: vec![],
        }),
        None,
        None,
        entity_hash::default_hash_format(),
    )
    .unwrap();
    let resp = link
        .dispatch_raw("sub-del".into(), entity_wire::encode_envelope(&envelope))
        .await
        .unwrap();
    assert_eq!(resp.status, 200, "subscribe");

    let inbox_prefix = format!("/{pid}/system/inbox/d/");
    let wait_for = |n: usize| {
        let shared = shared.clone();
        let inbox_prefix = inbox_prefix.clone();
        async move {
            for _ in 0..300 {
                let bound = shared.location_index.list(&inbox_prefix);
                if bound.len() >= n {
                    return bound;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            panic!("{n} notification(s) never reached the inbox");
        }
    };

    let path = format!("/{pid}/app/x");
    let written = Entity::new("app/data", b"to be removed".to_vec()).unwrap();
    let written_hash = written.content_hash;
    server.tree().put_async(&path, written).await.unwrap();
    wait_for(1).await;
    let (removed, _) = server.tree().remove_async(&path).await.unwrap();
    assert_eq!(removed, Some(written_hash), "the removal unbound the write");
    let bound = wait_for(2).await;

    let mut notifications: Vec<HashMap<String, ciborium::Value>> = Vec::new();
    for e in &bound {
        let entity = shared.content_store.load(&e.hash).await.unwrap().unwrap();
        notifications.push(members(&entity));
    }
    let by_event = |name: &str| {
        notifications
            .iter()
            .find(|m| m.get("event").and_then(|v| v.as_text()) == Some(name))
            .unwrap_or_else(|| panic!("no `{name}` notification in {notifications:?}"))
    };
    let bytes = |v: &ciborium::Value| v.as_bytes().unwrap().clone();

    // The control: a creation names the new entity in `hash`.
    let created = by_event("created");
    assert_eq!(
        created.get("hash").map(bytes),
        Some(written_hash.to_bytes().to_vec()),
        "a creation's notification carries the new hash"
    );

    // The row: a deletion carries `previous_hash`, the removed binding, and
    // no `hash` member at all — present with ANY value is the defect.
    let deleted = by_event("deleted");
    assert!(
        !deleted.contains_key("hash"),
        "§2.2: `hash` is absent on delete; the deletion carried {:?}",
        deleted.get("hash")
    );
    assert_eq!(
        deleted.get("previous_hash").map(bytes),
        Some(written_hash.to_bytes().to_vec()),
        "a deletion's previous_hash is the removed binding"
    );
    task.abort();
}
