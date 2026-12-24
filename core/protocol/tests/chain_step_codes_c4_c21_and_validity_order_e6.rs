//! ⛔ **The chain step answers with the walker's own codes, and a key type this
//! peer does not verify is named where a signature under it must verify**
//! (post-0.8.4 -C rows 4 and 21, `0.8.4.3`; go `-06-a` §2). And **§5.5's
//! validity order** (post-0.8.4 -E E6).
//!
//! | input | `(status, code)` |
//! |---|---|
//! | a link granted under a `key_type` this peer does not verify | `400 unsupported_key_type` |
//! | a link whose granter's signature does not verify | `403 capability_denied` |
//! | a request whose author's `key_type` this peer does not verify | `400 unsupported_key_type` |
//! | a link future-dated past `F + S`, whatever its interval | `403 capability_not_yet_valid` |
//! | a link whose interval is empty, starting in the future | `403 capability_expired` |
//!
//! Each row asserts the PAIR: a row asserting only the status cannot see a
//! wrong code (`AGENTS.md`).
//!
//! **Mutation.** Delete either `supports_signing()` arm in `verify.rs` → its
//! `unsupported_key_type` row reads `403 capability_denied` (link) or `401
//! authentication_failed` (author).

use std::collections::BTreeMap;

use entity_capability::{CapabilityToken, GrantEntry, Granter, IdScope, PathScope};
use entity_crypto::Keypair;
use entity_entity::{Entity, Envelope};
use entity_hash::Hash;
use entity_protocol::{
    chain_validity, verify_capability_chain, verify_request, Issuance, LocalPeer, ProtocolError,
};
use entity_types::{PeerData, SignatureData};

struct Id {
    kp: Keypair,
    entity: Entity,
    hash: Hash,
    peer_id: String,
}

fn id(seed: u8) -> Id {
    let kp = Keypair::from_seed([seed; 32]);
    let entity = PeerData {
        public_key: kp.public_key_bytes().to_vec(),
        key_type: "ed25519".into(),
    }
    .to_entity()
    .unwrap();
    Id {
        hash: entity.content_hash,
        peer_id: kp.peer_id().to_string(),
        kp,
        entity,
    }
}

/// An identity under `experimental-test` — allocated, with no sign/verify
/// semantics, so this peer can verify nothing under it.
fn unverifiable() -> Entity {
    PeerData {
        public_key: vec![0x11; entity_crypto::EXPERIMENTAL_TEST_PUBLIC_KEY_LEN],
        key_type: "experimental-test".into(),
    }
    .to_entity()
    .unwrap()
}

fn sig(signer: Hash, target: Hash, signature: Vec<u8>) -> Entity {
    SignatureData {
        target,
        signer,
        signature,
    }
    .to_entity()
    .unwrap()
}

fn grants() -> Vec<GrantEntry> {
    vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["/*/*".into()]),
        resources: PathScope::new(vec!["/*/*".into()]),
        operations: IdScope::all(),
        peers: Some(IdScope::all()),
        constraints: None,
        allowances: None,
    }]
}

fn now() -> u64 {
    entity_capability::wall_clock_ms()
}

/// ⚠ **One `created_at` for the whole file**, so a link built twice is the same
/// bytes twice — `control_…` rebuilds its chain, and a clock tick between the
/// two builds would change the child's hash.
fn t0() -> u64 {
    static T0: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *T0.get_or_init(now)
}

fn token(granter: Hash, grantee: Hash, parent: Option<Hash>) -> CapabilityToken {
    CapabilityToken {
        minted_under: None,
        grants: grants(),
        granter: Granter::Single(granter),
        grantee,
        parent,
        created_at: t0(),
        expires_at: Some(t0() + 3_600_000),
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    }
}

fn pair(e: &ProtocolError) -> (u32, &'static str) {
    (e.wire_status_code(), e.wire_error_code_or_default())
}

/// local → `mid` → leaf; `mid_sig` is `mid`'s signature over the child link.
fn chain(local: &Id, mid: &Entity, mid_sig: Vec<u8>) -> (Hash, BTreeMap<Hash, Entity>) {
    let leaf = id(0x33);
    let root = token(local.hash, mid.content_hash, None)
        .to_entity()
        .unwrap();
    let root_sig = sig(
        local.hash,
        root.content_hash,
        local.kp.sign(&root.content_hash.to_bytes()).to_vec(),
    );
    let child = token(mid.content_hash, leaf.hash, Some(root.content_hash))
        .to_entity()
        .unwrap();
    let child_sig = sig(mid.content_hash, child.content_hash, mid_sig);
    let mut inc = BTreeMap::new();
    for e in [
        local.entity.clone(),
        mid.clone(),
        leaf.entity,
        root,
        root_sig,
        child.clone(),
        child_sig,
    ] {
        inc.insert(e.content_hash, e);
    }
    (child.content_hash, inc)
}

fn local_frame(local: &Id) -> LocalPeer<'_> {
    LocalPeer::new(&local.peer_id, local.hash, Issuance::Records)
}

#[test]
fn a_link_granted_under_a_key_type_this_peer_does_not_verify_is_400_unsupported_key_type() {
    let local = id(0x31);
    let (leaf, inc) = chain(&local, &unverifiable(), vec![0u8; 64]);
    let err = verify_capability_chain(&leaf, &inc, &local_frame(&local))
        .expect_err("nothing verifies under experimental-test");
    assert_eq!(
        pair(&err),
        (400, "unsupported_key_type"),
        "-C row 4: refused where a signature under it must verify, and named"
    );
}

#[test]
fn a_link_whose_granter_signature_does_not_verify_is_403_capability_denied() {
    let local = id(0x31);
    let mid = id(0x32);
    let (leaf, inc) = chain(&local, &mid.entity, vec![0u8; 64]);
    let err = verify_capability_chain(&leaf, &inc, &local_frame(&local))
        .expect_err("a zeroed signature verifies nothing");
    assert_eq!(
        pair(&err),
        (403, "capability_denied"),
        "-C row 21: the walker's unannotated DENY, never 401"
    );
}

#[test]
fn control_the_same_chain_signed_verifies() {
    let local = id(0x31);
    let mid = id(0x32);
    // Sign the child the chain builder will build: build once to learn its
    // hash, then rebuild with the genuine signature.
    let (leaf, _) = chain(&local, &mid.entity, vec![0u8; 64]);
    let good = mid.kp.sign(&leaf.to_bytes()).to_vec();
    let (leaf2, inc) = chain(&local, &mid.entity, good);
    assert_eq!(leaf, leaf2, "the child link is the same bytes both times");
    let _ = verify_capability_chain(&leaf, &inc, &local_frame(&local))
        .expect("the signed chain verifies");
}

#[test]
fn a_request_whose_author_key_type_this_peer_does_not_verify_is_400_unsupported_key_type() {
    let local = id(0x31);
    let author = unverifiable();
    let cap = token(local.hash, author.content_hash, None)
        .to_entity()
        .unwrap();
    let cap_sig = sig(
        local.hash,
        cap.content_hash,
        local.kp.sign(&cap.content_hash.to_bytes()).to_vec(),
    );
    let execute = Entity::new(
        "system/protocol/execute",
        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("author"),
                entity_ecf::Value::Bytes(author.content_hash.to_bytes().to_vec()),
            ),
            (
                entity_ecf::text("capability"),
                entity_ecf::Value::Bytes(cap.content_hash.to_bytes().to_vec()),
            ),
            (entity_ecf::text("operation"), entity_ecf::text("get")),
            (entity_ecf::text("request_id"), entity_ecf::text("r1")),
            (
                entity_ecf::text("uri"),
                entity_ecf::text(format!("entity://{}/data/x", local.peer_id)),
            ),
        ])),
    )
    .unwrap();
    let exec_sig = sig(author.content_hash, execute.content_hash, vec![0u8; 64]);
    let mut env = Envelope::new(execute);
    for e in [local.entity.clone(), author, cap, cap_sig, exec_sig] {
        env.include(e);
    }
    let err = verify_request(&env, &local_frame(&local)).expect_err("nothing verifies");
    assert_eq!(
        pair(&err),
        (400, "unsupported_key_type"),
        "-C row 4 at the request's own signature (§7.3): not a forged-signature 401"
    );
}

// ── post-0.8.4 -E E6: the validity order ─────────────────────────────────────

fn single_link(created_at: u64, not_before: Option<u64>, expires_at: Option<u64>) -> Validity {
    let local = id(0x41);
    let holder = id(0x42);
    let mut t = token(local.hash, holder.hash, None);
    t.created_at = created_at;
    t.not_before = not_before;
    t.expires_at = expires_at;
    let cap = t.to_entity().unwrap();
    let mut inc = BTreeMap::new();
    inc.insert(cap.content_hash, cap.clone());
    chain_validity(&cap.content_hash, &inc)
}

type Validity = entity_capability::Validity;

/// ⭐ **An empty interval starting in the future is EXPIRED, not
/// not-yet-valid** (E6: *"then an empty interval (`start ≥ end`) is
/// `capability_expired`; then below `start − S`"*). It is a property of the
/// signed bytes and it never becomes valid.
#[test]
fn an_empty_interval_starting_in_the_future_is_expired() {
    let t = now();
    let v = single_link(t, Some(t + 7_200_000), Some(t + 3_600_000));
    assert_eq!(
        v,
        Validity::EmptyInterval,
        "-E E6: the empty interval is decided before the clock comparisons"
    );
}

/// ⭐ **A `created_at` past `F + S` is NOT-YET-VALID whatever its interval**
/// (E6's first test) — empty included.
#[test]
fn a_future_dated_link_is_not_yet_valid_even_with_an_empty_interval() {
    let t = now() + 86_400_000;
    let v = single_link(t, Some(t), Some(t));
    assert_eq!(
        v,
        Validity::NotYetValid,
        "-E E6: the created_at test runs first"
    );
}
