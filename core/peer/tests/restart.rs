//! SQLite-backed restart-equivalence integration tests.
//!
//! These tests exercise the restart-equivalence contract (normative anchor:
//! SYSTEM-COMPOSITION §6.7; patterns in `entity-system-architecture`
//! `guides/GUIDE-RESTART-AND-PERSISTENCE.md`):
//! "a peer with durable storage that stops and restarts MUST produce
//! externally observable behavior equivalent to a continuously-running
//! peer holding the same durable state."
//!
//! Pattern: build a peer with SQLite at a temp path → exercise some
//! state → drop the peer → build a new peer with the same keypair at
//! the same path → assert the relevant state survives.
//!
//! All access goes through `ContentStore` / `LocationIndex` /
//! `AttestationIndex` trait surfaces. No backend-specific code in the
//! tests, so the same harness applies to future IndexedDB or other
//! durable backends once their stores plug into the same traits.

// The rows bind and read through `LocationIndex::{set, get}`, which step 5 keeps.
#![allow(clippy::disallowed_methods)]
#![cfg(feature = "sqlite")]

use std::path::Path;

use entity_crypto::Keypair;
use entity_peer::{Peer, PeerBuilder};

const TEST_SEED: [u8; 32] = [0x42; 32];

/// Build a peer with a SQLite backend at `db_path` and a stable test
/// keypair (so the peer_id is identical across restarts).
fn build_peer(db_path: &Path) -> Peer {
    PeerBuilder::new()
        .keypair(Keypair::from_seed(TEST_SEED))
        .sqlite(db_path)
        .expect("sqlite open")
        .build()
        .expect("peer build")
}

/// Sanity: the SQLite backend roundtrips an entity across stop/start.
/// If this fails, the durable-store wiring itself is broken and none of
/// the more specific restart tests are meaningful.
#[tokio::test]
async fn sqlite_backend_persists_entity_across_restart() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("peer.sqlite");

    let (peer_id, planted_hash) = {
        let peer = build_peer(&db);
        let pid = peer.peer_id().to_string();

        let entity =
            entity_entity::Entity::new("test/restart/marker", b"hello restart".to_vec()).unwrap();
        let hash = peer.content_store().put(entity).unwrap();
        peer.location_index()
            .set(&format!("/{}/test/restart/marker", pid), hash);
        (pid, hash)
    };

    // Drop above goes out of scope here; SQLite WAL flushes via Drop on
    // the connection. Build a fresh peer pointing at the same file.
    let peer = build_peer(&db);
    assert_eq!(peer.peer_id().to_string(), peer_id, "peer_id stable");

    let path = format!("/{}/test/restart/marker", peer_id);
    let recovered = peer
        .location_index()
        .get(&path)
        .expect("marker binding survives restart");
    assert_eq!(recovered, planted_hash, "marker hash stable across restart");

    let entity = peer
        .content_store()
        .load(&recovered)
        .await
        .unwrap()
        .expect("entity bytes survive restart");
    assert_eq!(entity.data, b"hello restart");
}

/// Subscription engine: the routing index MUST be rebuilt from
/// `/{peer_id}/system/subscription/*` entities on restart. Without this,
/// notifications silently drop after restart until subscribers
/// re-subscribe (the gap that triggered the architecture-team work).
///
/// ⛔ **And only from a record the load can RE-DECIDE** (A-67 DRAFT 3
/// Amendment 2 §14.1): a stored record is input a `tree:put` could have
/// written, so the peer's boot arms one only when the capability it names is
/// held, verifies here, is the subscriber's own and grants `subscribe` over
/// its pattern. Two records are planted through the store: one naming such a
/// capability (this peer signed it, recorded its issuance, kept its
/// signature) re-arms; the same record naming none — the shape every record
/// had before the member, and the shape this row used to plant — does not.
/// The rows driving each check one at a time are `entity-subscription`'s
/// `reload_tests`; this one is the peer's real boot road.
#[tokio::test]
#[cfg(feature = "subscription")]
async fn subscription_routing_index_rebuilds_from_tree_after_restart() {
    use entity_subscription::engine::SubscriptionData;

    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("peer.sqlite");

    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let subscriber_kp = Keypair::from_seed([0x43; 32]);
    let subscriber_identity = subscriber_kp.peer_entity().unwrap();
    let subscriber = subscriber_identity.content_hash;

    let peer_id = {
        let peer = build_peer(&db);
        let pid = peer.peer_id().to_string();
        let local_kp = Keypair::from_seed(TEST_SEED);
        let local_identity = local_kp.peer_entity().unwrap();
        let store = peer.content_store().clone();
        let pipeline = peer.pipeline().clone();
        store.put(subscriber_identity.clone()).unwrap();

        // The capability `subscribe` would have stored: this peer's root,
        // granted to the subscriber, granting `subscribe` over every path.
        let cap = entity_capability::CapabilityToken {
            minted_under: None,
            grants: vec![entity_capability::GrantEntry {
                readable: true,
                handlers: entity_capability::PathScope::new(vec!["system/subscription".into()]),
                resources: entity_capability::PathScope::new(vec!["/*/*".into()]),
                operations: entity_capability::IdScope::new(vec!["subscribe".into()]),
                peers: None,
                constraints: None,
                allowances: None,
            }],
            granter: entity_capability::Granter::Single(local_identity.content_hash),
            grantee: subscriber,
            parent: None,
            created_at: now_ms - 1_000,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        }
        .to_entity()
        .unwrap();
        let sig = entity_types::SignatureData {
            target: cap.content_hash,
            signer: local_identity.content_hash,
            signature: local_kp.sign(&cap.content_hash.to_bytes()).to_vec(),
        }
        .to_entity()
        .unwrap();
        entity_handler::record_issuance_async(&pid, &cap, store.as_ref(), pipeline.as_ref())
            .await
            .unwrap();
        let included = [
            (sig.content_hash, sig.clone()),
            (local_identity.content_hash, local_identity.clone()),
        ]
        .into();
        entity_handler::keep_chain_async(
            std::slice::from_ref(&cap),
            &included,
            "restart-row",
            store.as_ref(),
            pipeline.as_ref(),
            &entity_store::Retentions::new(),
        )
        .await
        .unwrap();

        let deliver_token =
            entity_hash::Hash::compute("system/capability/token", b"test-deliver-token");
        for (id, subscriber_capability) in [
            ("sub-restart-test", Some(cap.content_hash)),
            ("sub-restart-bare", None),
        ] {
            let sub = SubscriptionData {
                subscription_id: id.to_string(),
                pattern: format!("/{}/app/{id}/*", pid),
                events: vec!["created".to_string(), "updated".to_string()],
                deliver_uri: format!("/{}/system/inbox/restart-test", pid),
                deliver_operation: "receive".to_string(),
                subscriber_identity: subscriber,
                deliver_token,
                created_at: 1_700_000_000_000,
                limits: None,
                include_payload: false,
                subscriber_capability,
                disclosure: Some(entity_subscription::engine::Disclosure::Hashes),
            };
            let entity = entity_subscription::encode_subscription_entity(&sub).unwrap();
            let hash = store.put(entity.clone()).unwrap();
            let path = format!("/{}/system/subscription/{id}", pid);
            peer.location_index().set(&path, hash);
            // Armed as `subscribe` arms what it stores (binding-admission
            // §20.1): this row is about restart equivalence, and a record a
            // bare put bound re-arms nothing.
            let signer = entity_handler::ArmSigner::new(entity_crypto::IdentityKeypair::Ed25519(
                Keypair::from_seed(TEST_SEED),
            ))
            .unwrap();
            entity_handler::arm_record_async(
                &signer,
                &pid,
                &path,
                &entity,
                store.as_ref(),
                pipeline.as_ref(),
            )
            .await
            .unwrap();
        }
        pid
    };

    // Peer #2 with the same SQLite file.
    let peer = build_peer(&db);
    assert_eq!(peer.peer_id().to_string(), peer_id);

    let engine = peer
        .subscription_engine()
        .expect("subscription feature enabled");
    let armed = |id: &str| {
        engine.find_renewal(
            subscriber,
            &format!("/{}/app/{id}/*", peer_id),
            &format!("/{}/system/inbox/restart-test", peer_id),
        )
    };
    assert_eq!(
        armed("sub-restart-test").as_deref(),
        Some("sub-restart-test"),
        "subscription MUST be in routing index after restart"
    );
    assert_eq!(
        armed("sub-restart-bare"),
        None,
        "a record naming no subscriber_capability was re-armed at boot — a \
         stored record is not authority (A-67 §14.1)"
    );
}

/// EXTENSION-ATTESTATION §5.7: "Implementations MUST guarantee that
/// index lookups are consistent with current tree state across process
/// restarts." `AttestationIndex::load` walks the
/// `/{peer_id}/system/attestation/` prefix on peer build and inserts
/// every attestation it finds. Without that call, the index is empty
/// after restart even though entities are durable.
#[test]
#[cfg(feature = "attestation")]
fn attestation_index_rebuilds_from_tree_after_restart() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("peer.sqlite");

    // Plant an attestation on disk via peer #1, then drop.
    let (peer_id, att_hash, att_attested) = {
        let peer = build_peer(&db);
        let pid = peer.peer_id().to_string();

        // Two distinct dummy identity-entity hashes for attesting / attested.
        // The substrate doesn't introspect either; load() just keys the
        // index by content hash and decoded fields.
        let attesting = entity_hash::Hash::compute("system/peer", b"test-attesting");
        let attested = entity_hash::Hash::compute("system/peer", b"test-attested");

        let att = entity_attestation::AttestationData {
            attesting,
            attested,
            properties: Vec::new(),
            supersedes: None,
            not_before: None,
            expires_at: None,
        };
        let entity = att.to_entity().unwrap();
        let hash = entity.content_hash;
        peer.content_store().put(entity).unwrap();
        let path = format!(
            "/{}/system/attestation/{}",
            pid,
            entity_attestation::hex_segment(&hash)
        );
        peer.location_index().set(&path, hash);

        // Sanity: peer #1's index sees the attestation (the index hook
        // populated it on the set above).
        assert!(
            peer.attestation_index().get(&hash).is_some(),
            "peer #1: index populated by hook"
        );
        (pid, hash, attested)
    };

    // Peer #2: same SQLite file, fresh in-memory index.
    let peer = build_peer(&db);
    assert_eq!(peer.peer_id().to_string(), peer_id);

    let recovered = peer
        .attestation_index()
        .get(&att_hash)
        .expect("attestation MUST be in index after restart (rebuild)");
    assert_eq!(recovered.attested, att_attested);

    // Field-indexed lookups also work — proves the secondary indexes
    // are rebuilt, not just `by_hash`.
    let by_attested = peer.attestation_index().lookup_by_attested(&att_attested);
    assert!(
        by_attested.contains(&att_hash),
        "lookup_by_attested rebuilt across restart"
    );
}

/// RE-2: `system/peer/self/status` exists and reports `phase: "ready"`
/// once `build()` returns. Class L — the entity is updated as the peer
/// transitions through phases, so we don't test cross-restart equality
/// here (it WILL differ because `last_phase_transition` advances each
/// build). What matters is the entity exists and reports `ready`.
#[tokio::test]
async fn peer_self_status_reports_ready_after_build() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("peer.sqlite");

    let peer = build_peer(&db);
    let pid = peer.peer_id().to_string();
    let path = format!("/{}/system/peer/self/status", pid);

    let hash = peer
        .location_index()
        .get(&path)
        .expect("system/peer/self/status MUST be bound after build()");
    let entity = peer
        .content_store()
        .load(&hash)
        .await
        .unwrap()
        .expect("status entity bytes present");
    assert_eq!(entity.entity_type, "system/peer/self/status");

    // Minimal decode: just verify `phase: "ready"` is present.
    let val: ciborium::Value = ciborium::from_reader(entity.data.as_slice()).unwrap();
    let map = val.as_map().expect("status entity is a map");
    let phase = map
        .iter()
        .find_map(|(k, v)| {
            if k.as_text() == Some("phase") {
                v.as_text().map(String::from)
            } else {
                None
            }
        })
        .expect("phase field present");
    assert_eq!(
        phase, "ready",
        "phase MUST be `ready` once build() returns (RE-2)"
    );
}

/// Class I — self-issued handler capability grants are install-once.
/// They MUST NOT churn across restarts (per
/// `GUIDE-RESTART-AND-PERSISTENCE.md` §2.2 and PROPOSAL-RESTART-EQUIVALENCE
/// §5 sibling concern). Currently `create_handler_grant` mints with
/// `time.Now()` for `created_at` on every build, so this test FAILS
/// pre-fix.
#[test]
fn handler_cap_grant_hash_stable_across_restart() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("peer.sqlite");

    let (peer_id, first_hash) = {
        let peer = build_peer(&db);
        let pid = peer.peer_id().to_string();
        let path = format!("/{}/system/capability/grants/system/tree", pid);
        let hash = peer
            .location_index()
            .get(&path)
            .expect("tree handler grant bound on first build");
        (pid, hash)
    };

    let peer = build_peer(&db);
    let path = format!("/{}/system/capability/grants/system/tree", peer_id);
    let second_hash = peer
        .location_index()
        .get(&path)
        .expect("tree handler grant bound after restart");

    assert_eq!(
        first_hash, second_hash,
        "cap grant hash MUST be stable across restart (Class I — install-once)"
    );
}

/// ⛔ **A stored handler grant that no longer matches the handler's declared
/// scope is minted again at start** (core `-C` Am. 8 §14.4; hooks write under
/// their handler's grant since the row-64 (d) change). A store installed when
/// ROLE declared nothing holds an empty grant; kept, ROLE's exclusion sweep would
/// be refused on that store for good. Red with the install-once branch restored
/// unconditionally (the planted empty grant survives the restart).
#[tokio::test]
async fn a_handler_grant_that_differs_from_the_declared_scope_is_minted_again() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("peer.sqlite");
    let (pid, planted) = {
        let peer = build_peer(&db);
        let pid = peer.peer_id().to_string();
        let identity = peer.shared().identity_hash;
        let old = entity_capability::CapabilityToken {
            minted_under: None,
            grants: vec![],
            granter: entity_capability::Granter::Single(identity),
            grantee: identity,
            parent: None,
            created_at: 1,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        }
        .to_entity()
        .expect("an empty grant encodes");
        let planted = old.content_hash;
        peer.tree()
            .put_async(&format!("/{pid}/system/capability/grants/system/role"), old)
            .await
            .expect("an older store's empty ROLE grant is planted");
        (pid, planted)
    };
    let peer = build_peer(&db);
    let path = format!("/{pid}/system/capability/grants/system/role");
    let now = peer
        .location_index()
        .get(&path)
        .expect("ROLE's grant is bound");
    assert_ne!(
        now, planted,
        "⛔ the empty grant an older store held was kept"
    );
    let token = entity_capability::CapabilityToken::from_entity(
        &peer
            .content_store()
            .load(&now)
            .await
            .unwrap()
            .expect("held"),
    )
    .expect("decodes");
    assert!(
        !token.grants.is_empty(),
        "re-minted to ROLE's declared scope"
    );
}

/// ⛔ Only the peer's OWN self-grant is minted again at start (go `-10-e` §5).
/// A grant at a handler's path that a caller's `register` minted carries a
/// `minted_under`; it is that caller's authority, and replacing it would give
/// whatever is bound there the peer's root authority over the declared scope.
/// Red with the `own_self_grant` test removed from `create_handler_grant`.
#[tokio::test]
async fn a_handler_grant_minted_under_a_callers_capability_is_not_minted_again() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("peer.sqlite");
    let (pid, planted) = {
        let peer = build_peer(&db);
        let pid = peer.peer_id().to_string();
        let identity = peer.shared().identity_hash;
        let callers = entity_capability::CapabilityToken {
            // Any hash stands for the presented capability: the predicate
            // reads the field's presence, never its target.
            minted_under: Some(identity),
            grants: vec![],
            granter: entity_capability::Granter::Single(identity),
            grantee: identity,
            parent: None,
            created_at: 1,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        }
        .to_entity()
        .expect("a caller-minted grant encodes");
        let planted = callers.content_hash;
        peer.tree()
            .put_async(
                &format!("/{pid}/system/capability/grants/system/role"),
                callers,
            )
            .await
            .expect("a caller-minted grant is planted at ROLE's grant path");
        (pid, planted)
    };
    let peer = build_peer(&db);
    let now = peer
        .location_index()
        .get(&format!("/{pid}/system/capability/grants/system/role"))
        .expect("ROLE's grant path is bound");
    assert_eq!(
        now, planted,
        "⛔ a grant minted under a caller's capability was replaced by the peer's own at start"
    );
}
