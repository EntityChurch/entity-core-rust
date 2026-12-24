//! Smoke tests for the chain-consult algorithm's control flow.
//!
//! Spec-shaped conformance tests (TV-SS-CORE-1..7, TV-SS-COMP-1..4 et al.)
//! land alongside cross-impl validate-peer wiring. This file confirms
//! the v1 algorithm short-circuits, error mappings, and the cap-axis
//! grant check (per the named-capability-mapping ruling) in
//! isolation.
// Rows build fixtures with the synchronous writes until step 5 deletes them.
#![allow(clippy::disallowed_methods)]

use std::sync::Arc;

use entity_capability::{CapabilityToken, GrantEntry, Granter, IdScope, PathScope, ResourceTarget};
use entity_handler::{ExecuteFn, ExecuteOptions, HandlerError, HandlerResult};
use entity_hash::Hash;
use entity_storage_substitute_sources::{ChainConsultHook, ConsultMiss, SubstituteConsultHook};
use entity_store::{MemoryContentStore, MemoryLocationIndex};

// ⚠ **MUST decode as a peer-id** — 0.8.2.29 / 0.8.3.20 canonicalize both
// operands of the `peers` match (§3.6 rule 4) and an unresolvable value
// DENIES, so a readable placeholder now fails the dimension.
// `PeerId::from_public_key(&[0x11; 32])`.
const LOCAL_PEER: &str = "2K4vhuW4MkJ9paPeiZZzzWUPTV88KAAMk9JyXQLH5fuWVe";

fn fake_hash(byte: u8) -> Hash {
    let mut digest = [0u8; 32];
    digest[0] = byte;
    Hash::new(0, digest)
}

fn nop_execute_fn() -> ExecuteFn {
    Arc::new(|_handler, _op, _params, _opts: ExecuteOptions| {
        Box::pin(async move {
            // Never called in these short-circuit tests; if it is, fail.
            Err::<HandlerResult, HandlerError>(HandlerError::Internal(
                "execute_fn unexpectedly called in short-circuit test".to_string(),
            ))
        })
    })
}

fn build_hook() -> ChainConsultHook {
    let content_store: Arc<dyn entity_store::ContentStore> =
        Arc::new(MemoryContentStore::default());
    let location_index: Arc<dyn entity_store::LocationIndex> =
        Arc::new(MemoryLocationIndex::default());
    ChainConsultHook::new(content_store, location_index, LOCAL_PEER)
}

fn fake_id_hash() -> Hash {
    Hash::new(0, [0u8; 32])
}

/// Mint a capability token holding a single grant. Used as the source
/// of "what the caller presents" in the cap-axis tests below.
fn token_with_grant(grant: GrantEntry) -> CapabilityToken {
    CapabilityToken {
        minted_under: None,
        grants: vec![grant],
        granter: Granter::Single(fake_id_hash()),
        grantee: fake_id_hash(),
        parent: None,
        created_at: 0,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    }
}

fn properly_scoped_consult_grant() -> GrantEntry {
    GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/substitute/sources".into()]),
        resources: PathScope::new(vec![]),
        operations: IdScope::new(vec!["consult".into()]),
        peers: Some(IdScope::new(vec![LOCAL_PEER.into()])),
        constraints: None,
        allowances: None,
    }
}

#[tokio::test]
async fn bare_hash_query_short_circuits() {
    // TV-SS-BARE-1: query without claimed_source_peer_id → chain NOT
    // consulted; immediate NotResolved (CONTENT translates to 404).
    let hook = build_hook();
    let cap = token_with_grant(properly_scoped_consult_grant());

    let target = fake_hash(0x11);
    let result = hook
        .consult(&target, None, Some(&cap), None, &nop_execute_fn())
        .await;

    assert_eq!(result, Err(ConsultMiss::NoClaimedSource));
}

#[tokio::test]
async fn missing_cap_token_denies() {
    // RULING §6: fail-closed. No capability token → CapDenied BEFORE
    // any chain enumeration.
    let hook = build_hook();
    let target = fake_hash(0x22);
    let source = fake_hash(0x33);
    let result = hook
        .consult(&target, Some(&source), None, None, &nop_execute_fn())
        .await;
    assert_eq!(result, Err(ConsultMiss::CapDenied));
}

#[tokio::test]
async fn wrong_handler_grant_denies() {
    // Cap on a different handler (system/tree) must NOT permit consult.
    // This is the regression test for the prior "any-token" bug.
    let hook = build_hook();
    let grant = GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec![]),
        operations: IdScope::new(vec!["consult".into()]),
        peers: Some(IdScope::new(vec![LOCAL_PEER.into()])),
        constraints: None,
        allowances: None,
    };
    let cap = token_with_grant(grant);
    let target = fake_hash(0x44);
    let source = fake_hash(0x55);

    let result = hook
        .consult(&target, Some(&source), Some(&cap), None, &nop_execute_fn())
        .await;
    assert_eq!(result, Err(ConsultMiss::CapDenied));
}

#[tokio::test]
async fn wrong_operation_grant_denies() {
    // Cap on the right handler but the wrong operation (e.g., a "get"
    // grant on system/substitute/sources) must not permit "consult".
    let hook = build_hook();
    let grant = GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/substitute/sources".into()]),
        resources: PathScope::new(vec![]),
        operations: IdScope::new(vec!["get".into()]),
        peers: Some(IdScope::new(vec![LOCAL_PEER.into()])),
        constraints: None,
        allowances: None,
    };
    let cap = token_with_grant(grant);
    let target = fake_hash(0x66);
    let source = fake_hash(0x77);

    let result = hook
        .consult(&target, Some(&source), Some(&cap), None, &nop_execute_fn())
        .await;
    assert_eq!(result, Err(ConsultMiss::CapDenied));
}

#[tokio::test]
async fn properly_scoped_grant_no_resource_falls_through_to_disabled() {
    // Cap matches (handler, operation); chain is empty → falls through
    // to Disabled. Confirms the cap check itself passes — we get past
    // the gate but find no entries.
    let hook = build_hook();
    let cap = token_with_grant(properly_scoped_consult_grant());
    let target = fake_hash(0x88);
    let source = fake_hash(0x99);

    let result = hook
        .consult(&target, Some(&source), Some(&cap), None, &nop_execute_fn())
        .await;
    assert_eq!(result, Err(ConsultMiss::Disabled));
}

#[tokio::test]
async fn resource_outside_grant_scope_denies() {
    // Resource axis: grant scoped to namespace /peer-A/ns/permitted; a
    // consult against /peer-A/ns/other must not match.
    let hook = build_hook();
    let grant = GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/substitute/sources".into()]),
        resources: PathScope::new(vec![format!("/{}/ns/permitted", LOCAL_PEER)]),
        operations: IdScope::new(vec!["consult".into()]),
        peers: Some(IdScope::new(vec![LOCAL_PEER.into()])),
        constraints: None,
        allowances: None,
    };
    let cap = token_with_grant(grant);
    let target = fake_hash(0xAA);
    let source = fake_hash(0xBB);

    let bad_resource = ResourceTarget {
        targets: vec![format!("/{}/ns/other", LOCAL_PEER)],
        exclude: vec![],
    };

    let result = hook
        .consult(
            &target,
            Some(&source),
            Some(&cap),
            Some(&bad_resource),
            &nop_execute_fn(),
        )
        .await;
    assert_eq!(result, Err(ConsultMiss::CapDenied));
}

#[tokio::test]
async fn empty_chain_returns_disabled() {
    // No entries installed under `system/substitute/sources/...` →
    // substrate returns Disabled (CONTENT maps to NotResolved → push
    // to `missing`). Cap check passes; the empty chain is the
    // downstream signal.
    let hook = build_hook();
    let cap = token_with_grant(properly_scoped_consult_grant());

    let target = fake_hash(0xCC);
    let source = fake_hash(0xDD);
    let result = hook
        .consult(&target, Some(&source), Some(&cap), None, &nop_execute_fn())
        .await;

    assert_eq!(result, Err(ConsultMiss::Disabled));
}

/// ⛔ **A chain entry that is held and cannot be read is not a missing one**
/// (PLAN-2026-11-18-a step 3). Read with `get`, it was dropped, the chain
/// read empty and the consult answered `Disabled` — "no substitute installed".
/// Now the consult fails as `Transient` (503 `substitute_chain_pending`):
/// retry, never a chain consulted without the entry it could not read.
#[tokio::test]
async fn an_unreadable_chain_entry_is_a_transient_failure_not_an_empty_chain() {
    let cold = Arc::new(entity_store::testing::ColdBodiesStore::new());
    let content_store: Arc<dyn entity_store::ContentStore> = cold.clone();
    let location_index: Arc<dyn entity_store::LocationIndex> =
        Arc::new(MemoryLocationIndex::default());
    let entry = entity_entity::Entity::new(
        entity_storage_substitute_sources::TYPE_SUBSTITUTE_SOURCE,
        vec![0xa0],
    )
    .unwrap();
    let entry_hash = content_store.put(entry).unwrap();
    location_index.set(
        &format!(
            "/{}/{}one",
            LOCAL_PEER,
            entity_storage_substitute_sources::PATH_PREFIX_SUBSTITUTE_SOURCES
        ),
        entry_hash,
    );
    cold.make_unreadable(entry_hash);
    let hook = ChainConsultHook::new(content_store, location_index, LOCAL_PEER);
    let cap = token_with_grant(properly_scoped_consult_grant());
    let result = hook
        .consult(
            &fake_hash(0xE1),
            Some(&fake_hash(0xE2)),
            Some(&cap),
            None,
            &nop_execute_fn(),
        )
        .await;
    assert!(
        matches!(result, Err(ConsultMiss::Transient { attempted: 0, .. })),
        "an unreadable entry was dropped and the chain read empty: {result:?}"
    );
}

// ---------------------------------------------------------------------------
// SUBSTITUTE §8 as companion DRAFT 3 §2a states it (core `-P` DRAFT 4 §5.2,
// step d): the consult declares `source_peer_id` and `substitute_types`, and
// each source the chain consults is its own access
// ---------------------------------------------------------------------------

/// A publisher: its key and its identity entity, held by the consulting peer.
struct Publisher {
    kp: entity_crypto::Keypair,
    identity: entity_entity::Entity,
}

impl Publisher {
    fn new(seed: u8) -> Self {
        let kp = entity_crypto::Keypair::from_seed([seed; 32]);
        let identity = kp.peer_entity().unwrap();
        Self { kp, identity }
    }

    fn id(&self) -> Hash {
        self.identity.content_hash
    }
}

/// A consulting peer whose chain holds `sources`: `(publisher, substitute_type,
/// name)`, each entry signed by its publisher and bound under
/// `system/substitute/sources/`.
fn hook_with_chain(sources: &[(&Publisher, &str, &str)]) -> ChainConsultHook {
    use entity_store::{ContentStore, LocationIndex};
    let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::default());
    let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::default());
    for (priority, (publisher, substitute_type, name)) in sources.iter().enumerate() {
        cs.put(publisher.identity.clone()).unwrap();
        let data = entity_ecf::to_ecf(&ciborium::Value::Map(vec![
            (
                ciborium::Value::Text("enabled".into()),
                ciborium::Value::Bool(true),
            ),
            (
                ciborium::Value::Text("name".into()),
                ciborium::Value::Text((*name).into()),
            ),
            (
                ciborium::Value::Text("priority".into()),
                ciborium::Value::Integer((priority as i64).into()),
            ),
            (
                ciborium::Value::Text("source_peer_id".into()),
                ciborium::Value::Bytes(publisher.id().to_bytes().to_vec()),
            ),
            (
                ciborium::Value::Text("substitute_type".into()),
                ciborium::Value::Text((*substitute_type).into()),
            ),
        ]));
        let entry = entity_entity::Entity::new(
            entity_storage_substitute_sources::TYPE_SUBSTITUTE_SOURCE,
            data,
        )
        .unwrap();
        let entry_hash = cs.put(entry).unwrap();
        li.set(
            &format!(
                "/{}/{}{}",
                LOCAL_PEER,
                entity_storage_substitute_sources::PATH_PREFIX_SUBSTITUTE_SOURCES,
                name
            ),
            entry_hash,
        );
        let sig = entity_types::SignatureData {
            target: entry_hash,
            signer: publisher.id(),
            signature: publisher.kp.sign(&entry_hash.to_bytes()).to_vec(),
        }
        .to_entity()
        .unwrap();
        let sig_hash = cs.put(sig).unwrap();
        li.set(
            &entity_hash::invariant_signature_path(publisher.kp.peer_id().as_str(), &entry_hash),
            sig_hash,
        );
    }
    ChainConsultHook::new(cs, li, LOCAL_PEER)
}

/// An `execute_fn` that answers every `try` `404` and records the handler it
/// was sent to: which sources the chain consulted.
fn recording_execute_fn() -> (ExecuteFn, Arc<std::sync::Mutex<Vec<String>>>) {
    let tried = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = Arc::clone(&tried);
    let f: ExecuteFn = Arc::new(move |handler, _op, _params, _opts: ExecuteOptions| {
        seen.lock().unwrap().push(handler);
        Box::pin(async move {
            Ok::<HandlerResult, HandlerError>(HandlerResult::error(
                entity_handler::STATUS_NOT_FOUND,
                entity_entity::Entity::new("system/error", vec![0xa0]).unwrap(),
            ))
        })
    });
    (f, tried)
}

/// The consult grant narrowed by `constraints`.
fn consult_narrowed(pairs: Vec<(&str, ciborium::Value)>) -> GrantEntry {
    GrantEntry {
        constraints: Some(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect()),
        ..properly_scoped_consult_grant()
    }
}

fn token_with_grants(grants: Vec<GrantEntry>) -> CapabilityToken {
    CapabilityToken {
        grants,
        ..token_with_grant(properly_scoped_consult_grant())
    }
}

/// What a consult for `source`'s content sent `try` to, under `grants`.
async fn consulted(
    hook: &ChainConsultHook,
    source: &Hash,
    grants: Vec<GrantEntry>,
) -> (Result<entity_entity::Entity, ConsultMiss>, Vec<String>) {
    let (f, tried) = recording_execute_fn();
    let cap = token_with_grants(grants);
    let r = hook
        .consult(&fake_hash(0x51), Some(source), Some(&cap), None, &f)
        .await;
    let tried = tried.lock().unwrap().clone();
    (r, tried)
}

fn publisher_is(p: &Publisher) -> ciborium::Value {
    ciborium::Value::Bytes(p.id().to_bytes().to_vec())
}

/// **SUB-P-1** `[{consult, source_peer_id: A}, {consult, source_peer_id: B}]`,
/// a consult for B's content: B's sources are consulted, in either order —
/// a grant for two publishers is two entries, and the first does not hide the
/// second. Control: the second entry removed → not consulted (`Disabled`, a
/// 404 at CONTENT), with no `try` sent.
///
/// *Re-taken 2026-12-14 from `a_consult_grant_narrowed_by_constraints_is_
/// never_honored_wide`*, which pinned the withdrawn reading: the consult
/// declared neither key, so any narrowed entry was unreadable and refused.
#[tokio::test]
async fn sub_p_1_each_publisher_is_its_own_entry_in_either_order() {
    let a = Publisher::new(0xA1);
    let b = Publisher::new(0xB2);
    let hook = hook_with_chain(&[(&b, "http", "b-http")]);
    let for_a = || consult_narrowed(vec![("source_peer_id", publisher_is(&a))]);
    let for_b = || consult_narrowed(vec![("source_peer_id", publisher_is(&b))]);

    for grants in [vec![for_a(), for_b()], vec![for_b(), for_a()]] {
        let (_, tried) = consulted(&hook, &b.id(), grants.clone()).await;
        assert_eq!(
            tried,
            vec!["system/substitute/http".to_string()],
            "B's source under {grants:?}"
        );
    }
    let (r, tried) = consulted(&hook, &b.id(), vec![for_a()]).await;
    assert_eq!(
        (r.err(), tried),
        (Some(ConsultMiss::Disabled), vec![]),
        "control: no entry admits B, so B's source is not consulted"
    );
}

/// **SUB-P-2** `[{consult, substitute_types: ["http"]}]` and a chain holding
/// an `http` source and another: only the `http` source is consulted. Control:
/// unconstrained, both are.
#[tokio::test]
async fn sub_p_2_only_the_types_an_entry_names_are_consulted() {
    let a = Publisher::new(0xA1);
    let hook = hook_with_chain(&[(&a, "http", "a-http"), (&a, "static-cdn", "a-cdn")]);
    let http_only = consult_narrowed(vec![(
        "substitute_types",
        ciborium::Value::Array(vec![ciborium::Value::Text("http".into())]),
    )]);
    let (_, tried) = consulted(&hook, &a.id(), vec![http_only]).await;
    assert_eq!(tried, vec!["system/substitute/http".to_string()]);
    let (_, tried) = consulted(&hook, &a.id(), vec![properly_scoped_consult_grant()]).await;
    assert_eq!(
        tried,
        vec![
            "system/substitute/http".to_string(),
            "system/substitute/static-cdn".to_string()
        ],
        "control: unconstrained, every source is consulted"
    );
}

/// **S-13 inside the declared keys:** a `source_peer_id` that is not a
/// `system/hash`, a `substitute_types` that is not `[tstr]`, or an undeclared
/// key makes the entry unreadable for the consult: `CapDenied`, before the
/// chain is read. Control: the well-formed entry passes the cap step.
#[tokio::test]
async fn a_consult_constraint_of_the_wrong_shape_or_an_unknown_key_is_unreadable() {
    let a = Publisher::new(0xA1);
    let hook = hook_with_chain(&[(&a, "http", "a-http")]);
    for (key, value) in [
        ("source_peer_id", ciborium::Value::Text("not-a-hash".into())),
        ("substitute_types", ciborium::Value::Text("http".into())),
        (
            "substitute_types",
            ciborium::Value::Array(vec![ciborium::Value::Integer(1.into())]),
        ),
        ("frobnicate", ciborium::Value::Bool(true)),
    ] {
        let (r, tried) = consulted(
            &hook,
            &a.id(),
            vec![consult_narrowed(vec![(key, value.clone())])],
        )
        .await;
        assert_eq!(
            (r.err(), tried),
            (Some(ConsultMiss::CapDenied), vec![]),
            "`{key}: {value:?}` was read"
        );
    }
    let (_, tried) = consulted(
        &hook,
        &a.id(),
        vec![consult_narrowed(vec![("source_peer_id", publisher_is(&a))])],
    )
    .await;
    assert_eq!(tried, vec!["system/substitute/http".to_string()], "control");
}
