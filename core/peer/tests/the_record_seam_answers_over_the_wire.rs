//! ⛔ **`system/validate/record` answers over the wire** (core `-D` Am. 5 §10.3; go
//! `-10-e`'s RESUME-BOUNDS-2). go's harness probes it with an EXECUTE whose params are
//! an empty map and which names no resource, and uses it only when that probe answers
//! `200`; otherwise it falls back to the relay form. Our rows for the handler called
//! `handle()` directly, so the road in front of it was never driven (a row that calls
//! the checked function cannot witness the call site), and at go `89fa2433` the
//! probe fell back.
//!
//! The probe's exact shape, from a second peer under the gate's posture (every
//! caller granted everything, as `--debug-grants`); then a request carrying
//! `bounds`, whose answer echoes them.

#![cfg(all(
    not(target_arch = "wasm32"),
    feature = "network",
    feature = "conformance"
))]

use std::sync::Arc;

use entity_capability::{GrantEntry, IdScope, PathScope};
use entity_crypto::{IdentityKeypair, Keypair};
use entity_entity::Entity;
use entity_handler::{Bounds, ExecuteOptions};
use entity_peer::transport::{MemoryConnector, MemoryListener, MemoryTransportRegistry};
use entity_peer::{remote, server, transport_profile, Peer, PeerBuilder};

fn wildcard() -> Vec<(String, Vec<GrantEntry>)> {
    vec![(
        "default".to_string(),
        vec![GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["*".into()]),
            resources: PathScope::new(vec!["/*/*".into()]),
            operations: IdScope::new(vec!["*".into()]),
            peers: Some(IdScope::all()),
            constraints: None,
            allowances: None,
        }],
    )]
}

/// A (the caller) and B (serving the validate handlers), A holding B's profile.
async fn pair(seed: u8) -> (Peer, Peer) {
    let registry = MemoryTransportRegistry::new();
    let serve = |peer: &Peer| {
        let shared = peer.shared();
        peer.start_engines(&shared);
        let listener = MemoryListener::bind(peer.peer_id().to_string(), registry.clone()).unwrap();
        tokio::spawn(async move {
            let _ = server::run(listener, shared).await;
        });
    };
    let a = PeerBuilder::new()
        .identity_keypair(IdentityKeypair::Ed25519(Keypair::from_seed([seed; 32])))
        .connector(Arc::new(MemoryConnector::new(registry.clone())))
        .with_seed_policy(wildcard())
        .build()
        .expect("A builds");
    let b = PeerBuilder::new()
        .identity_keypair(IdentityKeypair::Ed25519(Keypair::from_seed(
            [seed.wrapping_add(1); 32],
        )))
        .connector(Arc::new(MemoryConnector::new(registry.clone())))
        .with_seed_policy(wildcard())
        .with_conformance_handlers()
        .build()
        .expect("B builds");
    serve(&a);
    serve(&b);
    tokio::task::yield_now().await;

    let (a_pid, b_pid) = (a.peer_id().to_string(), b.peer_id().to_string());
    let shared = a.shared();
    let hex = remote::load_peer_id_hex(
        &b_pid,
        shared.content_store.as_ref(),
        shared.location_index.as_ref(),
        &a_pid,
    )
    .await
    .unwrap()
    .expect("an identity-form peer id derives its hex");
    a.tree()
        .put_async(
            &format!("/{a_pid}/system/peer/transport/{hex}/primary"),
            transport_profile::TcpProfileData::for_local_listener_no_clock(
                &b_pid,
                format!("memory://{b_pid}"),
            )
            .to_entity(),
        )
        .await
        .expect("B's profile written at A");
    (a, b)
}

fn empty_map() -> Entity {
    Entity::new(
        "primitive/any",
        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![])),
    )
    .unwrap()
}

#[tokio::test]
async fn go_s_probe_of_the_record_seam_is_answered_200() {
    let (a, b) = pair(91).await;
    let target = format!("entity://{}/system/validate/record", b.peer_id());

    let r = a
        .execute_with_options(&target, "record", empty_map(), ExecuteOptions::default())
        .await
        .expect("an answer");
    assert_eq!(
        (
            r.status,
            entity_handler::decode_error_entity(&r.result).and_then(|(c, _)| c)
        ),
        (200, None),
        "⛔ go's probe (no resource, params {{}}) is refused, so RESUME-BOUNDS-2 never reaches record"
    );

    let r = a
        .execute_with_options(
            &target,
            "record",
            empty_map(),
            ExecuteOptions {
                bounds: Some(Bounds {
                    ttl: Some(41),
                    budget: Some(9),
                    chain_id: Some("record-row".into()),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .await
        .expect("an answer");
    assert_eq!(r.status, 200);
    let answer: ciborium::Value = ciborium::from_reader(r.result.data.as_slice()).unwrap();
    let bounds = answer
        .as_map()
        .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("bounds")))
        .map(|(_, v)| v.clone())
        .expect("the bounds the request carried are answered");
    let got = Bounds::from_wire(&bounds).expect("a bounds map");
    assert_eq!(
        (got.ttl, got.budget, got.chain_id.as_deref()),
        (Some(41), Some(9), Some("record-row")),
        "record answers the bounds as the request carried them"
    );
}

/// ⛔ **The local road, which a resume takes** (go `-10-e`'s RESUME-BOUNDS-2 at
/// `89fa2433`: the resumed EXECUTE into `record` answered `{}`). A request dispatched
/// on the serving peer has no wire EXECUTE; the local road's synthetic one carries no
/// `bounds`, so `record` must answer the context's. Red with the `or_else` in
/// `RecordHandler::handle` removed.
#[tokio::test]
async fn a_local_dispatch_into_record_answers_the_bounds_it_was_dispatched_with() {
    let (_a, b) = pair(95).await;
    let r = b
        .execute_with_options(
            "system/validate/record",
            "record",
            empty_map(),
            ExecuteOptions {
                bounds: Some(Bounds {
                    ttl: Some(41),
                    budget: Some(9),
                    chain_id: Some("local-row".into()),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .await
        .expect("an answer");
    assert_eq!(r.status, 200);
    let answer: ciborium::Value = ciborium::from_reader(r.result.data.as_slice()).unwrap();
    let got = answer
        .as_map()
        .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("bounds")))
        .and_then(|(_, v)| Bounds::from_wire(v))
        .expect("⛔ a local dispatch into record answered no bounds");
    assert_eq!(
        (got.ttl, got.budget, got.chain_id.as_deref()),
        (Some(41), Some(9), Some("local-row")),
    );

    // And none dispatched → `{}`: absent, never null.
    let r = b
        .execute_with_options(
            "system/validate/record",
            "record",
            empty_map(),
            ExecuteOptions::default(),
        )
        .await
        .expect("an answer");
    assert_eq!(r.status, 200);
    assert_eq!(
        ciborium::from_reader::<ciborium::Value, _>(r.result.data.as_slice()).unwrap(),
        ciborium::Value::Map(vec![]),
        "no bounds dispatched answers {{}}"
    );
}
