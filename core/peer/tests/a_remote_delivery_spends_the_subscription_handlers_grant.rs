//! ⛔ **A subscription's delivery to another peer leaves under the SUBSCRIPTION
//! handler's grant, through the outbound gate** (core §1.4 F65/E2; arch `-11-p`
//! §4 item 3, go `-11-c` §3 item 1: *"every peer-level remote send from
//! extension code passes the outbound gate"*).
//!
//! The delivery engine is SUBSCRIPTION's own code: no caller is on the stack
//! when a write fires it, so by §1.4's provenance test it spends the handler's
//! grant, never the peer's root. It presents the deliver token, which is rooted
//! at the inbox's peer, so the gate relaxes the peers axis to that peer and
//! judges the rest against the handler's grant.
//!
//! | row | the publisher's SUBSCRIPTION grant | expects |
//! |---|---|---|
//! | control | as built (`receive` on any handler) | delivered at the subscriber's inbox |
//! | narrowed | signed and valid, its tree writes kept, `receive` dropped | NOT delivered; a `lost` marker `403 capability_denied` |
//!
//! ⚠ **Narrowed, not removed.** With no grant at all nothing leaves, but the
//! `lost` marker cannot land either: it is bound under the same grant. Keeping
//! the tree writes isolates the one thing the row is about, the send.
//!
//! **What this file measured when it was written:** the remote road ran under
//! `PeerRoot`, which the gate exempts, so the second row delivered.
#![cfg(all(not(target_arch = "wasm32"), feature = "subscription"))]
#![allow(clippy::disallowed_methods)]

use std::collections::HashMap;
use std::sync::Arc;

use entity_capability::{CapabilityToken, GrantEntry, Granter, IdScope, PathScope};
use entity_crypto::{IdentityKeypair, Keypair};
use entity_entity::Entity;
use entity_hash::Hash;
use entity_peer::transport::{MemoryConnector, MemoryListener, MemoryTransportRegistry};
use entity_peer::{remote, server, Peer, PeerBuilder};

fn sign(signer: &IdentityKeypair, target: &Hash) -> Entity {
    entity_types::SignatureData {
        target: *target,
        signer: signer.peer_entity().unwrap().content_hash,
        signature: signer.sign(&target.to_bytes()),
    }
    .to_entity()
    .unwrap()
}

fn root(granter: Hash, grantee: Hash, grants: Vec<GrantEntry>) -> Entity {
    CapabilityToken {
        minted_under: None,
        grants,
        granter: Granter::Single(granter),
        grantee,
        parent: None,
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

fn keypair(seed: u8) -> IdentityKeypair {
    IdentityKeypair::Ed25519(Keypair::from_seed([seed; 32]))
}

struct Rig {
    /// The publisher, which serves `subscribe` and delivers.
    a: Peer,
    a_pid: String,
    /// The subscriber, a full peer whose inbox receives. It dialed A, and A
    /// delivers back over that session.
    c: Peer,
    c_pid: String,
}

/// SUBSCRIPTION's declared grant (`internal_scope`) with `receive` dropped:
/// signed by the publisher and bound where the dispatcher loads it, so it is a
/// valid grant that covers everything but the delivery's send.
fn narrow_the_publishers_grant(a: &Peer, a_kp: &IdentityKeypair, a_pid: &str) {
    let shared = a.shared();
    let token = root(
        shared.identity_hash,
        shared.identity_hash,
        vec![
            GrantEntry {
                handlers: PathScope::all(),
                ..grant("*", &["advance"], "/*/*")
            },
            grant("system/tree", &["get", "put"], "/*/*"),
        ],
    );
    let hash = token.content_hash;
    shared.content_store.put(token).unwrap();
    let sig = sign(a_kp, &hash);
    let sig_hash = sig.content_hash;
    shared.content_store.put(sig).unwrap();
    shared.location_index.set(
        &format!("/{a_pid}/system/capability/grants/system/subscription"),
        hash,
    );
    shared.location_index.set(
        &entity_hash::invariant_signature_path(a_pid, &hash),
        sig_hash,
    );
}

async fn rig(seed: u8, narrow: bool) -> Rig {
    let registry = MemoryTransportRegistry::new();
    let a_kp = keypair(seed);
    let a = PeerBuilder::new()
        .identity_keypair(a_kp.clone_identity())
        .build()
        .unwrap();
    let a_pid = a.peer_id().to_string();
    let shared = a.shared();
    a.start_engines(&shared);
    let listener = MemoryListener::bind(a_pid.clone(), registry.clone()).unwrap();
    tokio::spawn(async move {
        let _ = server::run(listener, shared).await;
    });
    tokio::task::yield_now().await;

    let c_kp = keypair(seed.wrapping_add(1));
    let c = PeerBuilder::new()
        .identity_keypair(c_kp.clone_identity())
        .connector(Arc::new(MemoryConnector::new(registry.clone())))
        .build()
        .unwrap();
    let c_pid = c.peer_id().to_string();
    c.start_engines(&c.shared());
    let link = remote::connect_and_pool(&c.shared(), &format!("memory://{a_pid}"))
        .await
        .expect("C dials A");

    let a_id = a_kp.peer_entity().unwrap();
    let c_id = c_kp.peer_entity().unwrap();

    // The subscriber's capability: A's root to C, recorded at A (-K).
    let cap = root(
        a_id.content_hash,
        c_id.content_hash,
        vec![grant("system/subscription", &["subscribe"], "/*/*")],
    );
    let cap_sig = sign(&a_kp, &cap.content_hash);
    entity_handler::record_issuance_async(
        &a_pid,
        &cap,
        a.shared().content_store.as_ref(),
        a.shared().pipeline.as_ref(),
    )
    .await
    .unwrap();

    // The deliver token: C's root to A, `receive` on C's inbox, recorded at C,
    // which honours it on arrival.
    let token = root(
        c_id.content_hash,
        a_id.content_hash,
        vec![grant(
            "system/inbox",
            &["receive"],
            &format!("/{c_pid}/system/inbox/*"),
        )],
    );
    let token_sig = sign(&c_kp, &token.content_hash);
    entity_handler::record_issuance_async(
        &c_pid,
        &token,
        c.shared().content_store.as_ref(),
        c.shared().pipeline.as_ref(),
    )
    .await
    .unwrap();

    let params = Entity::new(
        "system/subscription/params",
        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("deliver_to"),
                entity_ecf::Value::Map(vec![
                    (entity_ecf::text("operation"), entity_ecf::text("receive")),
                    (
                        entity_ecf::text("uri"),
                        entity_ecf::text(format!("entity://{c_pid}/system/inbox/q")),
                    ),
                ]),
            ),
            (
                entity_ecf::text("deliver_token"),
                entity_ecf::Value::Bytes(token.content_hash.to_bytes().to_vec()),
            ),
        ])),
    )
    .unwrap();
    let mut included = link.auth_included().clone();
    for e in [&cap_sig, &token, &token_sig, &a_id, &c_id] {
        included.insert(e.content_hash, e.clone());
    }
    let rid = link.next_request_id();
    let envelope = remote::build_authenticated_execute(
        &c_kp,
        &cap,
        &included,
        &HashMap::new(),
        &rid,
        &format!("/{a_pid}/system/subscription"),
        &a_pid,
        "subscribe",
        &params,
        Some(&entity_capability::ResourceTarget {
            targets: vec![format!("/{a_pid}/app/*")],
            exclude: vec![],
        }),
        None,
        None,
        entity_hash::default_hash_format(),
    )
    .unwrap();
    let resp = link
        .dispatch_raw(rid, entity_wire::encode_envelope(&envelope))
        .await
        .unwrap();
    assert_eq!(
        resp.status,
        200,
        "setup: C subscribes at A — {:?}",
        entity_handler::decode_error_entity(&resp.result)
    );

    if narrow {
        narrow_the_publishers_grant(&a, &a_kp, &a_pid);
    }
    Rig { a, a_pid, c, c_pid }
}

impl Rig {
    /// One write under `app/` at A; then wait for C's inbox to bind something
    /// or for A to bind a `lost` marker. Returns `(delivered, lost markers)`.
    async fn write_and_watch(&self) -> (bool, Vec<String>) {
        let changed = Entity::new("app/data", b"changed".to_vec()).unwrap();
        self.a
            .tree()
            .put_async(&format!("/{}/app/x", self.a_pid), changed)
            .await
            .unwrap();
        let inbox = format!("/{}/system/inbox/q/", self.c_pid);
        let lost = format!("/{}/system/runtime/chain-errors/lost/", self.a_pid);
        for _ in 0..300 {
            let delivered = !self.c.shared().location_index.list(&inbox).is_empty();
            let lost: Vec<String> = self
                .a
                .shared()
                .location_index
                .list(&lost)
                .into_iter()
                .map(|e| e.path)
                .collect();
            if delivered || !lost.is_empty() {
                return (delivered, lost);
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        (false, Vec::new())
    }
}

/// The CONTROL: a token rooted at the inbox's peer delivers across peers. Without
/// it the row below is satisfied by a publisher that delivers nothing.
#[tokio::test]
async fn a_remote_delivery_under_the_handlers_grant_arrives() {
    let r = rig(0x81, false).await;
    let (delivered, lost) = r.write_and_watch().await;
    assert!(delivered, "the control delivers; lost markers: {lost:?}");
    assert!(lost.is_empty(), "{lost:?}");
}

/// ⛔ The publisher's SUBSCRIPTION grant does not cover `receive`: the delivery
/// is its code's, so it may not leave, whatever the token it carries.
#[tokio::test]
async fn a_remote_delivery_the_handlers_grant_does_not_cover_is_refused_before_it_leaves() {
    let r = rig(0x83, true).await;
    let (delivered, lost) = r.write_and_watch().await;
    assert!(
        !delivered,
        "⛔ the delivery left under the peer's root: SUBSCRIPTION's engine sent around the \
         outbound gate"
    );
    let [marker] = lost.as_slice() else {
        panic!("one refused delivery binds one §4.7 `lost` marker; got {lost:?}");
    };
    let shared = r.a.shared();
    let h = shared
        .location_index
        .lookup(marker)
        .await
        .unwrap()
        .expect("the marker is bound");
    let body = shared
        .content_store
        .load(&h)
        .await
        .unwrap()
        .expect("the marker's body");
    let v: ciborium::Value = ciborium::from_reader(body.data.as_slice()).unwrap();
    let field = |k: &str| {
        v.as_map()
            .and_then(|m| m.iter().find(|(key, _)| key.as_text() == Some(k)))
            .map(|(_, v)| v.clone())
    };
    assert_eq!(
        (
            field("status").and_then(|s| s.as_integer()).map(i128::from),
            field("code").and_then(|r| r.as_text().map(String::from)),
        ),
        (Some(403), Some("capability_denied".to_string())),
        "the marker names the gate's refusal — assert the PAIR. Body: {v:?}"
    );
}
