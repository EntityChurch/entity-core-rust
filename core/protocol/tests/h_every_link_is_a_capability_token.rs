//! ⛔ **core -H (keystone F336): every entity a chain collects is a
//! `system/capability/token`, or the chain step refuses it `403
//! capability_denied`, with M3's structural checks and before any signature.**
//!
//! §7.3 separates what one key signs by type, and the type is inside the
//! hashed bytes — which separates nothing unless the verifier reads it. Each
//! link below is **genuinely signed** by its granter: the attack is a holder's
//! real signature over a document of an open type whose fields read as a
//! token, so a row with a bad signature would pass for the wrong reason.
//!
//! In-process rows at this crate's chain step; H-1 and H-2 on the wire are
//! `entity-core-go`'s oracle rows, H-3 (stored authority) is
//! `h3_a_persisted_chain_link_of_another_type_ends_the_handler` in
//! `core/peer/src/connection.rs`.
//!
//! | input | `(status, code)` |
//! |---|---|
//! | a one-link chain, its only link of another type, verified directly | `403 capability_denied` |
//! | the middle link of a three-link chain of another type | `403 capability_denied` |
//! | a request presenting a capability of another type | `403 capability_denied` (was `400`) |
//!
//! **Measured against the verifier before -H** (`verify.rs` at its parent):
//! all three red. The one-link chain VERIFIED (`Ok`); the middle link and the
//! presented capability were refused `400 verification_failed` — the
//! attenuation pass's and the leaf's `CapabilityToken::from_entity` decode
//! error, a code §3.3 forbids on an authorization path, at a position ahead
//! of the leaf's grantee.

use std::collections::BTreeMap;

use entity_capability::{CapabilityToken, GrantEntry, Granter, IdScope, PathScope};
use entity_crypto::Keypair;
use entity_entity::{Entity, Envelope};
use entity_hash::Hash;
use entity_protocol::{
    verify_capability_chain, verify_request, Issuance, LocalPeer, ProtocolError,
};
use entity_types::{PeerData, SignatureData, TYPE_CAP_TOKEN};

struct Id {
    kp: Keypair,
    entity: Entity,
    hash: Hash,
    peer_id: String,
}

/// ⛔ **core `-H` Amendment 1 row H-4: the type test is EXACT.** A type that
/// `extends` `system/capability/token` (§2.9) is not one, and type conformance
/// (§2.11) is not this test. A type definition declaring the extension is no
/// input to the verifier — it reads the type string, never a definition — so
/// each row below names such a type, and `app/receipt` beside it, so a prefix
/// match fails too, not only an is-a read.
const EXTENDS_TOKEN: &str = "system/capability/token/receipt";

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

fn t0() -> u64 {
    static T0: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *T0.get_or_init(entity_capability::wall_clock_ms)
}

/// A link from `granter` to `grantee` under `parent`, stored as `ty` — a
/// token's fields either way — and signed by `granter`.
fn link(
    ty: &str,
    granter: &Id,
    grantee: Hash,
    parent: Option<Hash>,
    inc: &mut BTreeMap<Hash, Entity>,
) -> Entity {
    let token = CapabilityToken {
        minted_under: None,
        grants: grants(),
        granter: Granter::Single(granter.hash),
        grantee,
        parent,
        created_at: t0(),
        expires_at: Some(t0() + 3_600_000),
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    }
    .to_entity()
    .unwrap();
    let entity = Entity::new(ty, token.data).unwrap();
    let sig = SignatureData {
        target: entity.content_hash,
        signer: granter.hash,
        signature: granter.kp.sign(&entity.content_hash.to_bytes()).to_vec(),
    }
    .to_entity()
    .unwrap();
    inc.insert(entity.content_hash, entity.clone());
    inc.insert(sig.content_hash, sig);
    entity
}

fn pair(e: &ProtocolError) -> (u32, &'static str) {
    (e.wire_status_code(), e.wire_error_code_or_default())
}

fn local_frame(local: &Id) -> LocalPeer<'_> {
    LocalPeer::new(&local.peer_id, local.hash, Issuance::Records)
}

fn identities(ids: &[&Id], inc: &mut BTreeMap<Hash, Entity>) {
    for i in ids {
        inc.insert(i.hash, i.entity.clone());
    }
}

/// **A one-link chain verified directly** — the shape no request reaches
/// with a leaf of another type, and the one stored authority and §1.4's
/// presented-authority arm hand this function.
#[test]
fn a_one_link_chain_of_another_type_is_403_capability_denied() {
    let local = id(0x61);
    let holder = id(0x62);
    for (ty, want) in [
        ("primitive/any", Some((403, "capability_denied"))),
        (EXTENDS_TOKEN, Some((403, "capability_denied"))),
        ("app/receipt", Some((403, "capability_denied"))),
        (TYPE_CAP_TOKEN, None),
    ] {
        let mut inc = BTreeMap::new();
        identities(&[&local, &holder], &mut inc);
        let root = link(ty, &local, holder.hash, None, &mut inc);
        let got = verify_capability_chain(&root.content_hash, &inc, &local_frame(&local));
        match want {
            Some(pair_want) => assert_eq!(
                pair(&got.expect_err("a link of another type is no capability")),
                pair_want,
                "-H H1: the only link is `{ty}`"
            ),
            None => {
                let _ = got.expect("CONTROL: the same link as a token verifies");
            }
        }
    }
}

/// **H-2's shape, in process:** local → V (a token) → A (`primitive/any`,
/// signed by V) → B (a token, signed by A). Every signature verifies; the
/// middle link is a document V signed, read as V's delegation to A.
#[test]
fn a_middle_link_of_another_type_is_403_capability_denied() {
    let local = id(0x63);
    let v = id(0x64);
    let a = id(0x65);
    let b = id(0x66);
    for (ty, refused) in [
        ("primitive/any", true),
        (EXTENDS_TOKEN, true),
        ("app/receipt", true),
        (TYPE_CAP_TOKEN, false),
    ] {
        let mut inc = BTreeMap::new();
        identities(&[&local, &v, &a, &b], &mut inc);
        let root = link(TYPE_CAP_TOKEN, &local, v.hash, None, &mut inc);
        let middle = link(ty, &v, a.hash, Some(root.content_hash), &mut inc);
        let leaf = link(
            TYPE_CAP_TOKEN,
            &a,
            b.hash,
            Some(middle.content_hash),
            &mut inc,
        );
        let got = verify_capability_chain(&leaf.content_hash, &inc, &local_frame(&local));
        if refused {
            assert_eq!(
                pair(&got.expect_err("the middle link is no capability")),
                (403, "capability_denied"),
                "-H H1: every link, not the leaf alone"
            );
        } else {
            let _ = got.expect("CONTROL: every link a token verifies");
        }
    }
}

/// **H-1's shape, at `verify_request`:** the presented capability is a
/// `primitive/any` its granter signed. `403 capability_denied` at the chain
/// step — this was `400` (`ProtocolError::Invalid`), judged ahead of the
/// leaf's grantee.
#[test]
fn a_presented_capability_of_another_type_is_403_capability_denied() {
    let local = id(0x67);
    let author = id(0x68);
    for (ty, refused) in [
        ("primitive/any", true),
        (EXTENDS_TOKEN, true),
        ("app/receipt", true),
        (TYPE_CAP_TOKEN, false),
    ] {
        let mut inc = BTreeMap::new();
        identities(&[&local, &author], &mut inc);
        let cap = link(ty, &local, author.hash, None, &mut inc);
        let execute = Entity::new(
            "system/protocol/execute",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("author"),
                    entity_ecf::Value::Bytes(author.hash.to_bytes().to_vec()),
                ),
                (
                    entity_ecf::text("capability"),
                    entity_ecf::Value::Bytes(cap.content_hash.to_bytes().to_vec()),
                ),
                (entity_ecf::text("operation"), entity_ecf::text("get")),
                (entity_ecf::text("request_id"), entity_ecf::text("h1")),
                (
                    entity_ecf::text("uri"),
                    entity_ecf::text(format!("entity://{}/data/x", local.peer_id)),
                ),
            ])),
        )
        .unwrap();
        let exec_sig = SignatureData {
            target: execute.content_hash,
            signer: author.hash,
            signature: author.kp.sign(&execute.content_hash.to_bytes()).to_vec(),
        }
        .to_entity()
        .unwrap();
        let mut env = Envelope::new(execute);
        for e in inc.into_values().chain([exec_sig]) {
            env.include(e);
        }
        let got = verify_request(&env, &local_frame(&local));
        if refused {
            assert_eq!(
                pair(&got.expect_err("the capability is no capability")),
                (403, "capability_denied"),
                "-H H1 at the request's chain step"
            );
        } else {
            got.expect("CONTROL: the same capability as a token verifies");
        }
    }
}
