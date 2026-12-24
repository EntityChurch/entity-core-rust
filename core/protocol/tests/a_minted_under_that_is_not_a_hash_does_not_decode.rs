//! ⛔ **A chain link whose `minted_under` is present, not `null` and not a
//! `system/hash` does not decode: `403 capability_denied`, the pair C-10 gives
//! a link that carries a well-formed one** (-F Am. 3 F11/F12's reading, one
//! decoder for every consumer; B C-10, §5.2 step 3).
//!
//! The two decoders of a link read the field two ways.
//! `decode_capability_chain_fields` skipped any non-bytes value and read bytes
//! that are no hash as absent, so C-10's refusal never ran on a link that
//! CARRIES the field. `CapabilityToken::from_entity` refused bytes that are
//! no hash and read every other type as absent. Stored authority leans on the
//! second (the naming, a handler grant), so it is now strict too. Without the
//! first moving with it, a presented leaf the token decoder refuses answers
//! `400 verification_failed`, a code §3.3 forbids on an authorization path.
//!
//! | `minted_under` of the presented leaf / a middle link | `(status, code)` |
//! |---|---|
//! | a `system/hash` (C-10) | `403 capability_denied` |
//! | a text, an integer | `403 capability_denied` (measured at the parent: verified, `Ok`) |
//! | bytes that are no hash | `403 capability_denied` (read at the parent: the leaf `400`) |
//! | `null` — absent (§1.3) | verifies (CONTROL) |
//!
//! **Mutations, measured:** restore the chain-fields arm alone, and the text
//! rows answer `400 verification_failed` at both positions (the token decoder
//! refuses what collection let through). Restore both arms, and they verify.
//! The token arm alone moves no row here, since collection refuses first. Its
//! row is stored authority's,
//! `f11_f12_a_stored_token_whose_minted_under_is_not_a_hash_does_not_decode`
//! (`core/peer/src/connection.rs`).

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

fn t0() -> u64 {
    static T0: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *T0.get_or_init(entity_capability::wall_clock_ms)
}

/// A token from `granter` to `grantee` under `parent`, with `minted_under`
/// written as given (`None`: the key absent), signed by `granter`.
fn link(
    granter: &Id,
    grantee: Hash,
    parent: Option<Hash>,
    minted_under: Option<entity_ecf::Value>,
    inc: &mut BTreeMap<Hash, Entity>,
) -> Entity {
    let token = CapabilityToken {
        minted_under: None,
        grants: vec![GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["/*/*".into()]),
            resources: PathScope::new(vec!["/*/*".into()]),
            operations: IdScope::all(),
            peers: Some(IdScope::all()),
            constraints: None,
            allowances: None,
        }],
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
    let entity = match minted_under {
        None => token,
        Some(written) => {
            let Ok(entity_ecf::Value::Map(mut fields)) =
                ciborium::from_reader::<entity_ecf::Value, _>(token.data.as_slice())
            else {
                unreachable!("a token's data is a map")
            };
            fields.push((entity_ecf::text("minted_under"), written));
            Entity::new(
                TYPE_CAP_TOKEN,
                entity_ecf::to_ecf(&entity_ecf::Value::Map(fields)),
            )
            .unwrap()
        }
    };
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

/// `(label, minted_under as written, refused)`.
fn cases() -> Vec<(&'static str, entity_ecf::Value, bool)> {
    vec![
        (
            "a system/hash (C-10)",
            entity_ecf::Value::Bytes(Hash::compute("t", b"m").to_bytes().to_vec()),
            true,
        ),
        ("a text", entity_ecf::text("not a hash"), true),
        ("an integer", entity_ecf::Value::Integer(7.into()), true),
        (
            "bytes that are no hash",
            entity_ecf::Value::Bytes(vec![0x00, 0x01]),
            true,
        ),
        (
            "null (CONTROL: absent, §1.3)",
            entity_ecf::Value::Null,
            false,
        ),
    ]
}

#[test]
fn a_presented_capability_whose_minted_under_does_not_decode_is_403_capability_denied() {
    let local = id(0x71);
    let author = id(0x72);
    for (label, written, refused) in cases() {
        let mut inc = BTreeMap::new();
        inc.insert(local.hash, local.entity.clone());
        inc.insert(author.hash, author.entity.clone());
        let cap = link(&local, author.hash, None, Some(written), &mut inc);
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
                (entity_ecf::text("request_id"), entity_ecf::text("mu")),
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
                pair(&got.expect_err("refused")),
                (403, "capability_denied"),
                "the presented leaf's minted_under is {label}"
            );
        } else {
            got.expect(label);
        }
    }
}

#[test]
fn a_middle_link_whose_minted_under_does_not_decode_is_403_capability_denied() {
    let local = id(0x73);
    let v = id(0x74);
    let a = id(0x75);
    let b = id(0x76);
    for (label, written, refused) in cases() {
        let mut inc = BTreeMap::new();
        for i in [&local, &v, &a, &b] {
            inc.insert(i.hash, i.entity.clone());
        }
        let root = link(&local, v.hash, None, None, &mut inc);
        let middle = link(&v, a.hash, Some(root.content_hash), Some(written), &mut inc);
        let leaf = link(&a, b.hash, Some(middle.content_hash), None, &mut inc);
        let got = verify_capability_chain(&leaf.content_hash, &inc, &local_frame(&local));
        if refused {
            assert_eq!(
                pair(&got.expect_err("refused")),
                (403, "capability_denied"),
                "the middle link's minted_under is {label}"
            );
        } else {
            let _ = got.expect(label);
        }
    }
}
