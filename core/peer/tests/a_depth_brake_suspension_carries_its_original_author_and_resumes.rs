//! ⛔ **RESUME-AUTHOR-1: a depth-brake suspension writes every member §2.4
//! requires, and resumes** (EXTENSION-CONTINUATION §2.4, §3.9; the resume
//! draft's Amendment 1 §9.3, SA-PY-166; go's row
//! `a_depth_brake_suspension_carries_its_original_author_and_resumes`).
//!
//! A chain begun by a request from author X (this client) runs to the §3.9
//! depth brake during a continuation's advance: a continuation installed at an
//! inbox path, targeting `system/inbox:receive` at that same path, kicked once.
//! The suspended entry carries `original_author` = X's identity hash (who began
//! the chain, as the chain carries it — never the handler, and the peer only
//! when its own act began the chain) and a `suspended_at`; a `resume` of it is
//! not refused `400 not_suspended` (§9.2 refuses an entry missing either).
//!
//! **Failed before this file's commit:** the brake wrote neither member, so
//! under §9.2 a resume refused this peer's own suspensions.
#![allow(clippy::disallowed_methods)]
#![cfg(not(target_arch = "wasm32"))]

use entity_capability::{CapabilityToken, GrantEntry, Granter, IdScope, PathScope, ResourceTarget};
use entity_crypto::{IdentityKeypair, Keypair};
use entity_ecf::{text, Value};
use entity_entity::Entity;
use entity_peer::remote;
use entity_peer::transport::{
    Connector as _, MemoryConnector, MemoryListener, MemoryTransportRegistry,
};
use entity_peer::PeerBuilder;
use std::collections::HashMap;

fn wide() -> Vec<GrantEntry> {
    vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["*".into()]),
        resources: PathScope::new(vec!["/*/*".into()]),
        operations: IdScope::new(vec!["*".into()]),
        peers: Some(IdScope::all()),
        constraints: None,
        allowances: None,
    }]
}

#[tokio::test(flavor = "multi_thread")]
async fn a_depth_brake_suspension_carries_its_original_author_and_resumes() {
    let registry = MemoryTransportRegistry::new();
    let peer = PeerBuilder::new()
        .keypair(Keypair::from_seed([0xa1; 32]))
        .with_seed_policy(vec![("default".to_string(), wide())])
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

    // X: the client that begins the chain.
    let x_kp = Keypair::from_seed([0xa2; 32]);
    let x_identity = x_kp.peer_entity().unwrap();
    let me = IdentityKeypair::Ed25519(Keypair::from_seed([0xa2; 32]));
    let conn = MemoryConnector::new(registry.clone())
        .connect(&format!("memory://{pid}"))
        .await
        .unwrap();
    let link = remote::perform_connect(conn, &me, entity_hash::HASH_ALGORITHM_SHA256)
        .await
        .expect("handshake");

    // The continuation's dispatch capability: X delegates, from the grant this
    // peer issued it at the handshake, `receive` on the inbox path the
    // continuation is installed at — signed by X and carried with its chain.
    let cont_path = format!("/{pid}/system/inbox/ra1");
    let session_cap = link.capability.clone();
    let parent = CapabilityToken::from_entity(&session_cap).expect("the session grant decodes");
    let now = web_time::SystemTime::now()
        .duration_since(web_time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let cap = CapabilityToken {
        minted_under: None,
        grants: vec![GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["system/inbox".into()]),
            resources: PathScope::new(vec![cont_path.clone()]),
            operations: IdScope::new(vec!["receive".into()]),
            peers: Some(IdScope::all()),
            constraints: None,
            allowances: None,
        }],
        granter: Granter::Single(x_identity.content_hash),
        grantee: shared.identity_hash,
        parent: Some(session_cap.content_hash),
        created_at: now.max(parent.created_at + 1),
        expires_at: parent.expires_at,
        not_before: None,
        delegation_caveats: None,
        nonce: Some(entity_capability::Nonce::fresh()),
    }
    .to_entity()
    .unwrap();
    let sig = entity_types::SignatureData {
        target: cap.content_hash,
        signer: x_identity.content_hash,
        signature: x_kp.sign(&cap.content_hash.to_bytes()).to_vec(),
    }
    .to_entity()
    .unwrap();
    let carried: HashMap<_, _> = [cap.clone(), sig, x_identity.clone(), session_cap]
        .into_iter()
        .map(|e| (e.content_hash, e))
        .collect();

    let at = |path: &str| ResourceTarget {
        targets: vec![path.to_string()],
        exclude: vec![],
    };
    let continuation = Entity::new(
        "system/continuation",
        entity_ecf::to_ecf(&Value::Map(vec![
            (
                text("dispatch_capability"),
                Value::Bytes(cap.content_hash.to_bytes().to_vec()),
            ),
            (text("operation"), text("receive")),
            (
                text("resource"),
                Value::Map(vec![(
                    text("targets"),
                    Value::Array(vec![text(&cont_path)]),
                )]),
            ),
            (text("target"), text(format!("entity://{pid}/system/inbox"))),
        ])),
    )
    .unwrap();
    let installed = remote::send_execute(
        &link,
        &me,
        &format!("/{pid}/system/continuation"),
        "install",
        &continuation,
        Some(&at(&cont_path)),
        None,
        None,
        &carried,
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        installed.status,
        200,
        "fixture: the self-referential continuation installs: {:?}",
        entity_handler::decode_error_entity(&installed.result)
    );

    // The kick: one advance from X begins the chain.
    let kick = Entity::new(
        "system/continuation/advance-request",
        entity_ecf::to_ecf(&Value::Map(vec![(
            text("result"),
            Value::Map(vec![(text("ra1"), text("kick"))]),
        )])),
    )
    .unwrap();
    let _ = remote::send_execute(
        &link,
        &me,
        &format!("/{pid}/system/continuation"),
        "advance",
        &kick,
        Some(&at(&cont_path)),
        None,
        None,
        &HashMap::new(),
        None,
    )
    .await
    .unwrap();

    let root = format!("/{pid}/system/continuation/suspended/");
    let mut found = Vec::new();
    for _ in 0..250 {
        found = shared.location_index.list(&root);
        if !found.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(
        !found.is_empty(),
        "fixture: the self-referential chain reached the §3.9 depth brake and was suspended \
         under {root}"
    );
    let suspended_path = found[0].path.clone();
    let entity = shared
        .content_store
        .load(&found[0].hash)
        .await
        .unwrap()
        .expect("the suspended entry's body is held");
    let data: ciborium::Value = ciborium::from_reader(entity.data.as_slice()).unwrap();
    let member = |name: &str| {
        data.as_map()
            .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some(name)))
            .map(|(_, v)| v.clone())
    };
    assert_eq!(
        member("original_author").and_then(|v| v.as_bytes().cloned()),
        Some(x_identity.content_hash.to_bytes().to_vec()),
        "§9.3: original_author is X's identity hash, who began the chain — never the handler \
         that writes the suspension"
    );
    let suspended_at = member("suspended_at")
        .and_then(|v| v.as_integer())
        .map(i128::from);
    assert!(
        matches!(suspended_at, Some(t) if t > 0),
        "§9.3: suspended_at is a uint, when the entry was written: {suspended_at:?}"
    );

    // The resume is the control: the entry satisfies §2.4's type. The
    // continuation goes first, so the resumed delivery does not loop again.
    shared.location_index.remove(&cont_path);
    let resumed = remote::send_execute(
        &link,
        &me,
        &format!("/{pid}/system/continuation"),
        "resume",
        &Entity::new(
            "system/continuation/resume-request",
            entity_ecf::to_ecf(&Value::Map(vec![])),
        )
        .unwrap(),
        Some(&at(&suspended_path)),
        None,
        None,
        &HashMap::new(),
        None,
    )
    .await
    .unwrap();
    task.abort();
    let code = entity_handler::decode_error_entity(&resumed.result)
        .and_then(|(c, _)| c)
        .unwrap_or_default();
    assert_ne!(
        (resumed.status, code.as_str()),
        (400, "not_suspended"),
        "a resume of this peer's own depth-brake suspension is not refused not_suspended (§9.2)"
    );
    assert!(
        (200..300).contains(&resumed.status),
        "the resume dispatched: {} {code:?}",
        resumed.status
    );
}
