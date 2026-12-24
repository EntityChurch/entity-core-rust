//! ⛔ **core `-F` Amendment 4 row F-13: a marker outlives its token's expiry**
//! (W-2: *"a peer does not drop a marker while anything it ends is held"*, and
//! never on expiry). In process.
//!
//! R holds T1, a root this peer signed and recorded; T1 is revoked. The clock
//! is set past T1's `expires_at` while T1's record is held, and the peer runs
//! every housekeeping it has over this state — here one: -K §3.2's sweep of
//! expired issuance records (`sweep_expired_issuance_records_async`, which
//! the peer runs at startup). Nothing in this tree removes a marker at
//! runtime (searched: no `remove` under `system/capability/revocations/`).
//! The clock is set back before T1's `expires_at` (the real clock; T1
//! expires a minute from now) and T1 is presented as stored authority:
//! **refused, revoked** — the marker is still bound.
//!
//! **Control:** T1's record dropped and nothing stored resting on it →
//! refused at root trust, whether or not the marker stays. With the marker,
//! the answer is `capability_revoked`, because §5.2a's pinned order runs
//! revocation before the record; without it, `capability_denied`.
//!
//! A peer that never drops a marker meets F-13 by construction; it is driven
//! all the same, so a sweep that learns to drop markers goes red here.
#![cfg(not(target_arch = "wasm32"))]
// The row builds and reads its fixture with the index's synchronous calls
// (storage primitives the lint names; a fixture's writes do not wait).
#![allow(clippy::disallowed_methods)]

use std::sync::Arc;

use entity_capability::{CapabilityToken, Clocks, GrantEntry, Granter, IdScope, PathScope};
use entity_crypto::Keypair;
use entity_entity::Entity;
use entity_store::{ContentStore, MemoryContentStore, MemoryLocationIndex, WritePipeline};

struct Fixture {
    pid: String,
    identity: Entity,
    store: Arc<dyn ContentStore>,
    pipeline: Arc<dyn WritePipeline>,
}

fn fixture() -> Fixture {
    let local = Keypair::from_seed([0x13; 32]);
    let identity = local.peer_entity().unwrap();
    let store: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    store.put(identity.clone()).unwrap();
    Fixture {
        pid: local.peer_id().to_string(),
        identity,
        store,
        pipeline: entity_store::Unhooked::over(Arc::new(MemoryLocationIndex::new())),
    }
}

/// T1: a root this peer signs for R, expiring a minute from now, its
/// signature at the §3.5 pointer and its issuance record bound.
async fn t1(f: &Fixture) -> Entity {
    let local = Keypair::from_seed([0x13; 32]);
    let r = Keypair::from_seed([0x14; 32]).peer_entity().unwrap();
    f.store.put(r.clone()).unwrap();
    let now = entity_capability::wall_clock_ms();
    let t1 = CapabilityToken {
        minted_under: None,
        grants: vec![GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["system/tree".into()]),
            resources: PathScope::new(vec!["/*/*".into()]),
            operations: IdScope::new(vec!["get".into()]),
            peers: None,
            constraints: None,
            allowances: None,
        }],
        granter: Granter::Single(f.identity.content_hash),
        grantee: r.content_hash,
        parent: None,
        created_at: now - 1_000,
        expires_at: Some(now + 60_000),
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    }
    .to_entity()
    .unwrap();
    let sig = entity_types::SignatureData {
        target: t1.content_hash,
        signer: f.identity.content_hash,
        signature: local.sign(&t1.content_hash.to_bytes()).to_vec(),
    }
    .to_entity()
    .unwrap();
    let sig_h = f.store.put(sig).unwrap();
    f.pipeline.set(
        &entity_hash::invariant_signature_path(&f.pid, &t1.content_hash),
        sig_h,
    );
    entity_handler::record_issuance_async(&f.pid, &t1, f.store.as_ref(), f.pipeline.as_ref())
        .await
        .unwrap();
    t1
}

async fn verdict(f: &Fixture, t1: &Entity) -> Result<(), &'static str> {
    entity_protocol::stored_authority_verifies(
        &f.pid,
        f.identity.content_hash,
        f.store.as_ref(),
        f.pipeline.as_ref(),
        t1,
    )
    .await
    .expect("every read done")
}

#[tokio::test]
async fn f13_a_marker_outlives_its_tokens_expiry() {
    let f = fixture();
    let t1 = t1(&f).await;
    assert_eq!(verdict(&f, &t1).await, Ok(()), "PREMISE: T1 verifies");
    let marker = entity_hash::revocation_marker_path(&f.pid, &t1.content_hash);
    f.pipeline.set(&marker, t1.content_hash);
    assert_eq!(verdict(&f, &t1).await, Err("capability_revoked"));

    // The clock past T1's `expires_at`, past every skew: every housekeeping.
    let expires_at = CapabilityToken::from_entity(&t1)
        .unwrap()
        .expires_at
        .unwrap();
    let late = Clocks::at(
        expires_at + 3_600_000,
        Clocks::now().r_ms,
        Clocks::now().s_ms,
    );
    entity_handler::sweep_expired_issuance_records_async(
        &f.pid,
        f.store.as_ref(),
        f.pipeline.as_ref(),
        &late,
    )
    .await
    .unwrap();

    // The clock back before `expires_at` (the real clock).
    assert_eq!(
        f.pipeline.get(&marker),
        Some(t1.content_hash),
        "F-13: housekeeping dropped T1's marker after T1 expired (W-2)"
    );
    assert_eq!(
        verdict(&f, &t1).await,
        Err("capability_revoked"),
        "F-13: T1 reads revoked after the clock steps back"
    );

    // CONTROL: no record (the sweep may have dropped it; drop it if not).
    let record = entity_hash::issuance_record_path(&f.pid, &t1.content_hash);
    if f.pipeline.get(&record).is_some() {
        f.pipeline.remove(&record);
    }
    assert_eq!(
        verdict(&f, &t1).await,
        Err("capability_revoked"),
        "CONTROL: refused with the marker kept — revocation answers before the record"
    );
    f.pipeline.remove(&marker);
    assert_eq!(
        verdict(&f, &t1).await,
        Err("capability_denied"),
        "CONTROL: no record and no marker → refused at root trust"
    );
}
