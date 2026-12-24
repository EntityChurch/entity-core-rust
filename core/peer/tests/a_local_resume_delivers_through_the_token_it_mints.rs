//! ⛔ **RESUME-DELIVER-1 at the dispatcher, on the wire** (EXTENSION-CONTINUATION
//! §3.7 as the resume draft states it, R4; §3.6 step 4, §8.1; deliver-token
//! DRAFT 2 §2.4). A `resume` whose suspended target is on THIS peer and whose
//! `deliver_to` names this peer's inbox: the dispatch mints a result
//! `deliver_token` granted to this peer (the servicing peer), and the delivery
//! presents it as a local arrival, so the inbox holds the result.
//!
//! **Failed before this file's commit:** the resume answered `202` and nothing
//! was delivered. The local road minted no token, so the delivery ran under the
//! target handler's own grant (`system/tree`'s), which covers no inbox (`§5.2
//! resource dimension`); only the remote road minted one. **Control:** the same
//! resume without `deliver_to` answers the `get`'s own `200` (R5).
#![allow(clippy::disallowed_methods)]
#![cfg(not(target_arch = "wasm32"))]

use entity_capability::{GrantEntry, IdScope, PathScope, ResourceTarget};
use entity_crypto::{IdentityKeypair, Keypair};
use entity_ecf::{text, Value};
use entity_entity::Entity;
use entity_peer::remote;
use entity_peer::transport::{
    Connector as _, MemoryConnector, MemoryListener, MemoryTransportRegistry,
};
use entity_peer::PeerBuilder;

#[tokio::test(flavor = "multi_thread")]
async fn a_local_resume_with_deliver_to_delivers_through_the_token_it_mints() {
    let registry = MemoryTransportRegistry::new();
    let peer = PeerBuilder::new()
        .keypair(Keypair::from_seed([0xd1; 32]))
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
    let target = format!("/{pid}/app/rd/target");
    let marker = Entity::new("test/rd-marker", entity_ecf::to_ecf(&text("rd"))).unwrap();
    peer.tree()
        .put_async(&target, marker.clone())
        .await
        .expect("fixture: the target");

    // A suspended `system/tree:get` of the target, planted at two paths: one
    // resumed without `deliver_to` (the control), one with.
    // Two distinct entries (each its own `chain_id`): a resume removes the
    // body it consumed from the content store.
    let suspended = |chain: &str| {
        Entity::new(
            "system/continuation/suspended",
            entity_ecf::to_ecf(&Value::Map(vec![
                (text("chain_id"), text(chain)),
                (text("operation"), text("get")),
                (
                    text("params"),
                    Value::Map(vec![(text("mode"), text("entity"))]),
                ),
                (
                    text("original_author"),
                    Value::Bytes(shared.identity_hash.to_bytes().to_vec()),
                ),
                (text("reason"), text("validation_test")),
                (text("suspended_at"), entity_ecf::integer(1_700_000_000_000)),
                (
                    text("resource"),
                    Value::Map(vec![(text("targets"), Value::Array(vec![text(&target)]))]),
                ),
                (text("target"), text("system/tree")),
            ])),
        )
        .unwrap()
    };
    let plain = format!("/{pid}/system/continuation/suspended/rd-plain");
    let delivering = format!("/{pid}/system/continuation/suspended/rd-deliver");
    for (p, chain) in [(&plain, "rd-plain"), (&delivering, "rd-deliver")] {
        peer.tree()
            .put_async(p, suspended(chain))
            .await
            .expect("fixture: plant the suspended entry");
    }

    let listener = MemoryListener::bind(pid.clone(), registry.clone()).unwrap();
    peer.start_engines(&shared);
    let s = shared.clone();
    let task = tokio::spawn(async move {
        let _ = entity_peer::server::run(listener, s).await;
    });
    tokio::task::yield_now().await;
    let me = IdentityKeypair::Ed25519(Keypair::from_seed([0xd2; 32]));
    let conn = MemoryConnector::new(registry.clone())
        .connect(&format!("memory://{pid}"))
        .await
        .unwrap();
    let link = remote::perform_connect(conn, &me, entity_hash::HASH_ALGORITHM_SHA256)
        .await
        .expect("handshake");

    let resume = |path: String, request: Value| {
        let link = &link;
        let me = &me;
        let pid = pid.clone();
        async move {
            let params = Entity::new(
                "system/continuation/resume-request",
                entity_ecf::to_ecf(&request),
            )
            .unwrap();
            remote::send_execute(
                link,
                me,
                &format!("/{pid}/system/continuation"),
                "resume",
                &params,
                Some(&ResourceTarget {
                    targets: vec![path],
                    exclude: vec![],
                }),
                None,
                None,
                &std::collections::HashMap::new(),
                None,
            )
            .await
            .unwrap()
        }
    };

    // CONTROL (R5): no deliver_to — the get's own answer.
    let resp = resume(plain, Value::Map(vec![])).await;
    assert_eq!(
        resp.status, 200,
        "control: a resume without deliver_to answers the dispatch's own response"
    );

    let inbox = format!("/{pid}/system/inbox/rd");
    let resp = resume(
        delivering.clone(),
        Value::Map(vec![(
            text("deliver_to"),
            Value::Map(vec![
                (text("operation"), text("receive")),
                (text("uri"), text(format!("entity://{pid}/system/inbox/rd"))),
            ]),
        )]),
    )
    .await;
    assert!(
        (200..300).contains(&resp.status),
        "the resume with deliver_to is accepted, got {}",
        resp.status
    );
    assert!(
        shared.location_index.get(&delivering).is_none(),
        "the resumed entry is consumed"
    );
    let mut delivered = Vec::new();
    for _ in 0..100 {
        delivered = shared.location_index.list(&format!("{inbox}/"));
        if !delivered.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    task.abort();
    assert!(
        !delivered.is_empty(),
        "RESUME-DELIVER-1 ①: the result was delivered to {inbox} — the dispatch carried a \
         deliver_token the inbox accepts (§3.6a; EXTENSION-INBOX §2.3), presented as a local \
         arrival (DRAFT 2 §2.4)"
    );
}
