//! ⛔ **Core `-N` rule 4 at the result `deliver_token` a `resume` mints**
//! (`ENTITY-CORE-PROTOCOL` §6.2 *Mints at a caller's request*, rule 4; `-N`
//! Am. 1 §10.7; EXTENSION-CONTINUATION §3.6a's *Bounded by the installer* is
//! rules 1–4; the resume draft's Am. 1 §9.4: every refusal precedes the delete;
//! go's row `resume_deliver_token_is_bounded_by_the_resumers_delegation_caveats`).
//!
//! The token is minted because the resumer asked, so it is judged as a
//! delegation from the resumer's presented leaf: a leaf carrying
//! `no_delegation` forbids it (`403 capability_denied`, the entry still bound,
//! nothing delivered), and a leaf carrying `max_delegation_ttl` clamps its
//! lifetime. The leaf is delegated by the client from the grant this peer
//! issued it at the handshake, and presented on the resume.
//!
//! **Failed before this file's commit:** the `no_delegation` arm resumed,
//! consumed the entry and delivered; the ttl arm's token lived the full
//! dispatch window.
#![allow(clippy::disallowed_methods)]
#![cfg(not(target_arch = "wasm32"))]

use entity_capability::{
    CapabilityToken, DelegationCaveats, GrantEntry, Granter, IdScope, PathScope, ResourceTarget,
};
use entity_crypto::{IdentityKeypair, Keypair};
use entity_ecf::{text, Value};
use entity_entity::Entity;
use entity_hash::Hash;
use entity_peer::remote;
use entity_peer::transport::{
    Connector as _, MemoryConnector, MemoryListener, MemoryTransportRegistry,
};
use entity_peer::PeerBuilder;
use std::collections::{HashMap, HashSet};

const TTL: u64 = 60_000;

fn grant(handler: &str, operation: &str, resource: &str) -> GrantEntry {
    GrantEntry {
        readable: true,
        handlers: PathScope::new(vec![handler.into()]),
        resources: PathScope::new(vec![resource.into()]),
        operations: IdScope::new(vec![operation.into()]),
        peers: Some(IdScope::all()),
        constraints: None,
        allowances: None,
    }
}

/// What one resume did: `(status, code, entry still bound, delivered,
/// the lifetimes of the result deliver_tokens it issued)`.
type Seen = (u32, String, bool, bool, Vec<u64>);

#[tokio::test(flavor = "multi_thread")]
async fn resume_deliver_token_is_bounded_by_the_resumers_delegation_caveats() {
    let registry = MemoryTransportRegistry::new();
    let peer = PeerBuilder::new()
        .keypair(Keypair::from_seed([0xc1; 32]))
        .with_seed_policy(vec![("default".to_string(), vec![grant("*", "*", "/*/*")])])
        .build()
        .unwrap();
    let pid = peer.peer_id().to_string();
    let shared = peer.shared();
    let target = format!("/{pid}/app/rdc/target");
    peer.tree()
        .put_async(
            &target,
            Entity::new("test/rdc-marker", entity_ecf::to_ecf(&text("rdc"))).unwrap(),
        )
        .await
        .expect("fixture: the target");

    let listener = MemoryListener::bind(pid.clone(), registry.clone()).unwrap();
    peer.start_engines(&shared);
    let s = shared.clone();
    let task = tokio::spawn(async move {
        let _ = entity_peer::server::run(listener, s).await;
    });
    tokio::task::yield_now().await;

    let x_kp = Keypair::from_seed([0xc2; 32]);
    let x_identity = x_kp.peer_entity().unwrap();
    let me = IdentityKeypair::Ed25519(Keypair::from_seed([0xc2; 32]));
    let conn = MemoryConnector::new(registry.clone())
        .connect(&format!("memory://{pid}"))
        .await
        .unwrap();
    let link = remote::perform_connect(conn, &me, entity_hash::HASH_ALGORITHM_SHA256)
        .await
        .expect("handshake");
    let session_cap = link.capability.clone();
    let parent = CapabilityToken::from_entity(&session_cap).expect("the session grant decodes");

    let issued_prefix = format!("/{pid}/{}", entity_hash::ISSUED_PREFIX);
    let resume = |arm: &'static str, caveats: Option<DelegationCaveats>| {
        let shared = shared.clone();
        let link = &link;
        let me = &me;
        let pid = pid.clone();
        let target = target.clone();
        let session_cap = session_cap.clone();
        let parent = parent.clone();
        let x_kp = &x_kp;
        let x_identity = x_identity.clone();
        let issued_prefix = issued_prefix.clone();
        async move {
            let sp = format!("/{pid}/system/continuation/suspended/rdc-{arm}");
            let inbox = format!("/{pid}/system/inbox/rdc-{arm}");
            let suspended = Entity::new(
                "system/continuation/suspended",
                entity_ecf::to_ecf(&Value::Map(vec![
                    (text("chain_id"), text(format!("rdc-{arm}"))),
                    (text("operation"), text("get")),
                    (
                        text("original_author"),
                        Value::Bytes(x_identity.content_hash.to_bytes().to_vec()),
                    ),
                    (
                        text("params"),
                        Value::Map(vec![(text("mode"), text("entity"))]),
                    ),
                    (text("reason"), text("validation_test")),
                    (
                        text("resource"),
                        Value::Map(vec![(text("targets"), Value::Array(vec![text(&target)]))]),
                    ),
                    (text("suspended_at"), entity_ecf::integer(1_700_000_000_000)),
                    (text("target"), text("system/tree")),
                ])),
            )
            .unwrap();
            shared
                .content_store
                .put(suspended.clone())
                .expect("fixture: the suspended body");
            shared.location_index.set(&sp, suspended.content_hash);

            // The resumer's leaf: X delegates from its session grant.
            let now = web_time::SystemTime::now()
                .duration_since(web_time::UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64;
            let leaf = CapabilityToken {
                minted_under: None,
                grants: vec![
                    grant("system/continuation", "resume", &sp),
                    grant("system/tree", "get", &target),
                    grant("system/inbox", "receive", &inbox),
                ],
                granter: Granter::Single(x_identity.content_hash),
                grantee: x_identity.content_hash,
                parent: Some(session_cap.content_hash),
                created_at: now.max(parent.created_at + 1),
                expires_at: parent.expires_at,
                not_before: None,
                delegation_caveats: caveats,
                nonce: Some(entity_capability::Nonce::fresh()),
            }
            .to_entity()
            .unwrap();
            let sig = entity_types::SignatureData {
                target: leaf.content_hash,
                signer: x_identity.content_hash,
                signature: x_kp.sign(&leaf.content_hash.to_bytes()).to_vec(),
            }
            .to_entity()
            .unwrap();
            let carried: HashMap<Hash, Entity> = [sig, x_identity.clone(), session_cap.clone()]
                .into_iter()
                .map(|e| (e.content_hash, e))
                .collect();

            let issued_before: HashSet<String> = shared
                .location_index
                .list(&issued_prefix)
                .into_iter()
                .map(|e| e.path)
                .collect();
            let request = Entity::new(
                "system/continuation/resume-request",
                entity_ecf::to_ecf(&Value::Map(vec![(
                    text("deliver_to"),
                    Value::Map(vec![
                        (text("operation"), text("receive")),
                        (text("uri"), text(format!("entity:/{inbox}"))),
                    ]),
                )])),
            )
            .unwrap();
            let resp = remote::send_execute(
                link,
                me,
                &format!("/{pid}/system/continuation"),
                "resume",
                &request,
                Some(&ResourceTarget {
                    targets: vec![sp.clone()],
                    exclude: vec![],
                }),
                None,
                Some(&leaf),
                &carried,
                None,
            )
            .await
            .unwrap();
            let code = entity_handler::decode_error_entity(&resp.result)
                .and_then(|(c, _)| c)
                .unwrap_or_default();
            let mut delivered = false;
            let tries = if (200..300).contains(&resp.status) {
                150
            } else {
                25
            };
            for _ in 0..tries {
                delivered = !shared.location_index.list(&format!("{inbox}/")).is_empty();
                if delivered {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            // The result deliver_tokens this resume issued: the roots recorded
            // (-K §5.1) whose one grant is `receive` at this inbox.
            let mut lifetimes = Vec::new();
            for e in shared.location_index.list(&issued_prefix) {
                if issued_before.contains(&e.path) {
                    continue;
                }
                let Some(body) = shared.content_store.load(&e.hash).await.unwrap() else {
                    continue;
                };
                let Ok(token) = CapabilityToken::from_entity(&body) else {
                    continue;
                };
                let names_inbox = token
                    .grants
                    .iter()
                    .any(|g| g.resources.include.iter().any(|r| r.contains(&inbox)));
                if names_inbox {
                    lifetimes.push(token.expires_at.unwrap_or(u64::MAX) - token.created_at);
                }
            }
            let bound = shared.location_index.get(&sp).is_some();
            (resp.status, code, bound, delivered, lifetimes) as Seen
        }
    };

    // CONTROL: the same leaf without delegation_caveats delivers, through a
    // token living longer than TTL, so the ttl arm below can move.
    let (status, code, _, delivered, lifetimes) = resume("control", None).await;
    assert!(
        (200..300).contains(&status) && delivered,
        "control: a resume under a leaf without delegation_caveats delivers; got {status} \
         {code:?}, delivered {delivered}"
    );
    assert!(
        lifetimes.iter().any(|l| *l > TTL),
        "control: the token outlives {TTL} ms when nothing clamps it: {lifetimes:?}"
    );

    // ① no_delegation on the leaf forbids the mint: refused before the delete.
    let (status, code, bound, delivered, _) = resume(
        "nodeleg",
        Some(DelegationCaveats {
            no_delegation: Some(true),
            max_delegation_depth: None,
            max_delegation_ttl: None,
            unknown_keys: Vec::new(),
        }),
    )
    .await;
    assert_eq!(
        (status, code.as_str()),
        (403, "capability_denied"),
        "① a leaf carrying no_delegation: the token would stand as its child (rule 4)"
    );
    assert!(
        bound,
        "① the refused resume left the entry bound (Am. 1 §9.4)"
    );
    assert!(!delivered, "① nothing was delivered");

    // ② max_delegation_ttl on the leaf clamps the token's lifetime.
    let (status, code, _, delivered, lifetimes) = resume(
        "ttl",
        Some(DelegationCaveats {
            no_delegation: None,
            max_delegation_depth: None,
            max_delegation_ttl: Some(TTL),
            unknown_keys: Vec::new(),
        }),
    )
    .await;
    task.abort();
    assert!(
        (200..300).contains(&status) && delivered,
        "② a leaf carrying max_delegation_ttl resumes and delivers: {status} {code:?}"
    );
    assert!(
        !lifetimes.is_empty() && lifetimes.iter().all(|l| *l <= TTL),
        "② the result deliver_token lives within the leaf's max_delegation_ttl ({TTL} ms): \
         {lifetimes:?}"
    );
}
