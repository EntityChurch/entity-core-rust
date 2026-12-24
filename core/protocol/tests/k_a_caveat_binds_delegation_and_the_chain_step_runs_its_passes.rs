//! ⛔ **Core post-0.8.4 `-K` DRAFT 1, at the request path's chain step**
//! (`verify_request`, the entry point the dispatcher calls): K1, K2 and the
//! request-path arm of K3's ingest rule.
//!
//! - **K1** — an unknown, unreadable or mistyped `delegation_caveats` denies
//!   every link delegated FROM its carrier, never the carrier itself
//!   (CAV-CARRIER-1, CAV-CARRIER-2).
//! - **K2** — the chain step runs §5.5's passes in order: structural (type,
//!   M3, `NEVER_MATCH`), then the address format, then the root's trust, then
//!   link by link from the leaf, granter before grantee (CHAIN-PASS-1, and the
//!   two rows go `-08-m` §2 names for the root-trust shape).
//! - **K3 / §5.6 *Ingest*** — a negative temporal field is malformed and is
//!   `403 capability_denied`, never read as absent (INGEST-1's `-1` arm; its
//!   bignum arm is the frame's, `core/peer/tests/k_ingest_and_caveat_carrier_on_the_wire.rs`).
//!
//! Every row asserts the wire PAIR (`status`, `code`); every order row drives
//! an input that fails two steps, and has a control on the other step.

use entity_capability::{CapabilityToken, GrantEntry, Granter, IdScope, MultiGranter, PathScope};
use entity_crypto::Keypair;
use entity_entity::{Entity, Envelope};
use entity_hash::Hash;
use entity_protocol::{LocalPeer, ProtocolError};
use entity_types::{PeerData, SignatureData};

struct Id {
    kp: Keypair,
    entity: Entity,
    hash: Hash,
    peer_id: String,
}

fn id(seed: u8) -> Id {
    let mut bytes = [0u8; 32];
    bytes[0] = seed;
    bytes[1] = seed.wrapping_mul(13);
    let kp = Keypair::from_seed(bytes);
    let peer_id = kp.peer_id().to_string();
    let entity = PeerData {
        public_key: kp.public_key_bytes().to_vec(),
        key_type: "ed25519".into(),
    }
    .to_entity()
    .unwrap();
    let hash = entity.content_hash;
    Id {
        kp,
        entity,
        hash,
        peer_id,
    }
}

fn sign(by: &Id, target: Hash) -> Entity {
    SignatureData {
        target,
        signer: by.hash,
        signature: by.kp.sign(&target.to_bytes()).to_vec(),
    }
    .to_entity()
    .unwrap()
}

fn frame(local: &Id) -> LocalPeer<'_> {
    LocalPeer::new(
        &local.peer_id,
        local.hash,
        entity_protocol::Issuance::Records,
    )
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

fn token(granter: Granter, grantee: Hash, parent: Option<Hash>) -> CapabilityToken {
    CapabilityToken {
        minted_under: None,
        grants: grants(),
        granter,
        grantee,
        parent,
        created_at: 0,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    }
}

/// `t` encoded, then `key` set to the raw CBOR `value` — a member a
/// `CapabilityToken` cannot spell (an unread caveat, a negative time, a granter
/// under a format nobody runs). Inserted in ECF key order.
fn with_raw(t: &CapabilityToken, key: &str, value: ciborium::Value) -> Entity {
    let base = t.to_entity().unwrap();
    let v: ciborium::Value = ciborium::from_reader(base.data.as_slice()).unwrap();
    let mut map = v.into_map().unwrap();
    map.retain(|(k, _)| k.as_text() != Some(key));
    map.push((ciborium::Value::Text(key.into()), value));
    // ECF §1.3: shorter keys first, then bytewise.
    map.sort_by(|(a, _), (b, _)| {
        let (a, b) = (a.as_text().unwrap(), b.as_text().unwrap());
        (a.len(), a).cmp(&(b.len(), b))
    });
    Entity::new(
        "system/capability/token",
        entity_ecf::to_ecf(&ciborium::Value::Map(map)),
    )
    .unwrap()
}

fn caveats(entries: Vec<(&str, ciborium::Value)>) -> ciborium::Value {
    ciborium::Value::Map(
        entries
            .into_iter()
            .map(|(k, v)| (ciborium::Value::Text(k.into()), v))
            .collect(),
    )
}

fn execute(local: &Id, author: Hash, capability: Hash) -> Entity {
    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
        (
            entity_ecf::text("author"),
            entity_ecf::Value::Bytes(author.to_bytes().to_vec()),
        ),
        (
            entity_ecf::text("capability"),
            entity_ecf::Value::Bytes(capability.to_bytes().to_vec()),
        ),
        (entity_ecf::text("operation"), entity_ecf::text("get")),
        (entity_ecf::text("request_id"), entity_ecf::text("r1")),
        (
            entity_ecf::text("uri"),
            entity_ecf::text(format!("entity://{}/data/x", local.peer_id)),
        ),
    ]));
    Entity::new("system/protocol/execute", data).unwrap()
}

/// A request by `holder` presenting `leaf`, signed by `holder`, carrying
/// `local`'s and `holder`'s identities and `extra`.
fn request(local: &Id, holder: &Id, leaf: &Entity, extra: Vec<Entity>) -> Envelope {
    let exec = execute(local, holder.hash, leaf.content_hash);
    let mut env = Envelope::new(exec.clone());
    env.include(sign(holder, exec.content_hash));
    for e in [local.entity.clone(), holder.entity.clone(), leaf.clone()]
        .into_iter()
        .chain(extra)
    {
        env.include(e);
    }
    env
}

fn pair(r: Result<impl std::fmt::Debug, ProtocolError>) -> (u32, &'static str) {
    let e = r.expect_err("refused");
    (e.wire_status_code(), e.wire_error_code_or_default())
}

const DENIED: (u32, &str) = (403, "capability_denied");

// ---------------------------------------------------------------------------
// K1 — a caveat binds delegation FROM its carrier
// ---------------------------------------------------------------------------

/// Drive one caveats value both ways (`-K` §6): the carrier presented ALONE,
/// its grants covering the request, is admitted; the same carrier with a child
/// delegated beneath it and presented is `403 capability_denied`.
fn carrier_both_ways(label: &str, caveats_value: ciborium::Value) {
    let (local, holder, mid) = (id(1), id(2), id(3));

    // Alone: local → holder, the caveats on the leaf itself.
    let alone = with_raw(
        &token(Granter::Single(local.hash), holder.hash, None),
        "delegation_caveats",
        caveats_value.clone(),
    );
    let env = request(
        &local,
        &holder,
        &alone,
        vec![sign(&local, alone.content_hash)],
    );
    entity_protocol::verify_request(&env, &frame(&local)).unwrap_or_else(|e| {
        panic!(
            "{label}: -K K1 — a carrier is not denied for its own caveats (`delegation is \
             all a caveat restricts`); refused {e:?}"
        )
    });

    // With a child: local → mid (the carrier), mid → holder (the child).
    let carrier = with_raw(
        &token(Granter::Single(local.hash), mid.hash, None),
        "delegation_caveats",
        caveats_value,
    );
    let child = token(
        Granter::Single(mid.hash),
        holder.hash,
        Some(carrier.content_hash),
    )
    .to_entity()
    .unwrap();
    let env = request(
        &local,
        &holder,
        &child,
        vec![
            mid.entity.clone(),
            carrier.clone(),
            sign(&local, carrier.content_hash),
            sign(&mid, child.content_hash),
        ],
    );
    assert_eq!(
        pair(entity_protocol::verify_request(&env, &frame(&local))),
        DENIED,
        "{label}: -K K1 — what the verifier cannot read in a link's caveats denies every \
         link delegated FROM it"
    );
}

/// ⛔ **CAV-CARRIER-1** (go `security.restriction_caveat_carrier_admitted`):
/// an unknown key. **Failed at `02f4a724`**: the alone arm answered `403
/// capability_denied` — the chain walk's S-13 carrier check (`2e`).
#[test]
fn cav_carrier_1_an_unknown_caveat_denies_delegation_from_its_carrier_not_the_carrier() {
    carrier_both_ways(
        "unknown key",
        caveats(vec![("only_on_tuesdays", ciborium::Value::Bool(true))]),
    );
}

/// CAV-CARRIER-1's control: the same two-link shape under caveats this peer
/// reads, and which permit the delegation — admitted. Without it the
/// with-child arm above is satisfied by a verifier refusing every chain.
#[test]
fn cav_carrier_1_control_a_two_link_chain_under_known_caveats_is_admitted() {
    let (local, holder, mid) = (id(4), id(5), id(6));
    let carrier = with_raw(
        &token(Granter::Single(local.hash), mid.hash, None),
        "delegation_caveats",
        caveats(vec![(
            "max_delegation_depth",
            ciborium::Value::Integer(5.into()),
        )]),
    );
    let child = token(
        Granter::Single(mid.hash),
        holder.hash,
        Some(carrier.content_hash),
    )
    .to_entity()
    .unwrap();
    let env = request(
        &local,
        &holder,
        &child,
        vec![
            mid.entity.clone(),
            carrier.clone(),
            sign(&local, carrier.content_hash),
            sign(&mid, child.content_hash),
        ],
    );
    entity_protocol::verify_request(&env, &frame(&local))
        .expect("control: a two-link chain under caveats this peer reads is admitted");
}

/// ⛔ **CAV-CARRIER-2**: the caveats a non-map (`5`), then a defined caveat of
/// the wrong type (`no_delegation: 1`). Each carrier alone is admitted; each
/// with a child is `403 capability_denied`. **Failed at `02f4a724`**: both
/// alone arms answered `403 capability_denied` (the same carrier check — the
/// decoder records both in `unknown_keys`).
#[test]
fn cav_carrier_2_a_non_map_or_mistyped_caveat_denies_delegation_from_its_carrier_only() {
    carrier_both_ways("not a map", ciborium::Value::Integer(5.into()));
    carrier_both_ways(
        "no_delegation: 1",
        caveats(vec![("no_delegation", ciborium::Value::Integer(1.into()))]),
    );
}

/// K1's other half: a decoded token whose caveats hold what this peer did not
/// read is NEVER re-encoded — the encoder refuses rather than drop it (go
/// `-08-m` §3: *"Dropping it on a re-encode would widen the link"*). **Failed
/// at `02f4a724`**: `to_entity` succeeded, emitting a block without the key —
/// a different hash, and a link that permits the delegation its original
/// refused. **Control:** a block of known caveats round-trips to its bytes.
#[test]
fn k1_a_token_holding_an_unread_caveat_refuses_to_re_encode() {
    let (local, holder) = (id(7), id(8));
    for (label, value) in [
        (
            "unknown key",
            caveats(vec![("only_on_tuesdays", ciborium::Value::Bool(true))]),
        ),
        ("not a map", ciborium::Value::Integer(5.into())),
        (
            "no_delegation: 1",
            caveats(vec![("no_delegation", ciborium::Value::Integer(1.into()))]),
        ),
    ] {
        let carried = with_raw(
            &token(Granter::Single(local.hash), holder.hash, None),
            "delegation_caveats",
            value,
        );
        let decoded = CapabilityToken::from_entity(&carried)
            .unwrap_or_else(|e| panic!("{label}: decodes (tolerantly): {e:?}"));
        assert!(
            decoded.to_entity().is_err(),
            "{label}: re-encoding a token whose caveats hold an unread restriction must \
             refuse, never narrow it away"
        );
    }
    let known = with_raw(
        &token(Granter::Single(local.hash), holder.hash, None),
        "delegation_caveats",
        caveats(vec![("no_delegation", ciborium::Value::Bool(true))]),
    );
    assert_eq!(
        CapabilityToken::from_entity(&known)
            .unwrap()
            .to_entity()
            .unwrap()
            .content_hash,
        known.content_hash,
        "control: known caveats re-encode to the bytes they came from"
    );
}

// ---------------------------------------------------------------------------
// K2 — the chain step's passes, in §5.5's order
// ---------------------------------------------------------------------------

/// A reserved format code every peer refuses (§1.2), at a 33-byte width.
fn unrun() -> ciborium::Value {
    ciborium::Value::Bytes([vec![0x02u8], vec![0xabu8; 32]].concat())
}

/// ⛔ **CHAIN-PASS-1** (go `security.chain_structural_pass_precedes_format_pass`):
/// a leaf whose single-sig granter is under `0x02`, beneath a multi-granter
/// root `[local, holder]` with `threshold: 1` — M3 (pass 1) and the format
/// (pass 2) both fail; `403 capability_denied`. **Control:** the root made
/// valid (`threshold: 2`) gives the format pass's `400
/// unsupported_content_hash_format`. Neither link is signed, so a verifier
/// that checks a signature first fails the control. **Failed at `02f4a724`**:
/// the threshold-1 arm answered `400 unsupported_content_hash_format`.
#[test]
fn chain_pass_1_the_structural_pass_precedes_the_format_pass() {
    let (local, holder) = (id(9), id(10));
    for (threshold, want) in [
        (1u64, DENIED),
        (2u64, (400, "unsupported_content_hash_format")),
    ] {
        let root = token(
            Granter::Multi(MultiGranter {
                signers: vec![local.hash, holder.hash],
                threshold,
                audience: None,
            }),
            holder.hash,
            None,
        )
        .to_entity()
        .unwrap();
        let leaf = with_raw(
            &token(
                Granter::Single(holder.hash),
                holder.hash,
                Some(root.content_hash),
            ),
            "granter",
            unrun(),
        );
        let env = request(&local, &holder, &leaf, vec![root]);
        assert_eq!(
            pair(entity_protocol::verify_request(&env, &frame(&local))),
            want,
            "-K K2: threshold {threshold}"
        );
    }
}

/// ⛔ **The structural pass reads a link that HOLDS an unrun-format address**
/// (`-K` K2): pass 1 must see such a link's multi-granter and its patterns
/// before pass 2 refuses its address. Two inputs, each failing both passes in
/// ONE link, so the token decoder (which refuses the link) cannot be what pass
/// 1 reads:
///
/// - a multi-granter root whose `signers` are `[0x02…, local]`, `threshold: 1`;
/// - a one-link chain whose granter is under `0x02` and whose `resources`
///   exclude `*/secret`, which canonicalizes to `NEVER_MATCH`.
///
/// Each is `403 capability_denied`. **Controls:** `threshold: 2`, and the
/// exclude spelt `/*/secret`, give pass 2's `400
/// unsupported_content_hash_format`. **Failed at `02f4a724`**: both answered
/// `400` — the multi-granter became a single-sig placeholder (M3 unseen) and
/// the `NEVER_MATCH` pass skipped a link that did not decode.
#[test]
fn k2_the_structural_pass_reads_a_link_holding_an_unrun_address() {
    let (local, holder) = (id(22), id(23));
    let unrun_bytes = || match unrun() {
        ciborium::Value::Bytes(b) => b,
        _ => unreachable!(),
    };

    for (threshold, want) in [
        (1u64, DENIED),
        (2u64, (400, "unsupported_content_hash_format")),
    ] {
        let base = token(
            Granter::Multi(MultiGranter {
                signers: vec![holder.hash, local.hash],
                threshold,
                audience: None,
            }),
            holder.hash,
            None,
        );
        let multi = ciborium::Value::Map(vec![
            (
                ciborium::Value::Text("signers".into()),
                ciborium::Value::Array(vec![
                    ciborium::Value::Bytes(unrun_bytes()),
                    ciborium::Value::Bytes(local.hash.to_bytes().to_vec()),
                ]),
            ),
            (
                ciborium::Value::Text("threshold".into()),
                ciborium::Value::Integer(threshold.into()),
            ),
        ]);
        let root = with_raw(&base, "granter", multi);
        let env = request(&local, &holder, &root, vec![]);
        assert_eq!(
            pair(entity_protocol::verify_request(&env, &frame(&local))),
            want,
            "an unrun signer in a threshold-{threshold} multi-granter"
        );
    }

    for (exclude, want) in [
        ("*/secret", DENIED),
        ("/*/secret", (400, "unsupported_content_hash_format")),
    ] {
        let mut t = token(Granter::Single(local.hash), holder.hash, None);
        t.grants[0].resources = PathScope {
            include: vec!["/*/*".into()],
            exclude: vec![exclude.into()],
        };
        let leaf = with_raw(&t, "granter", unrun());
        let env = request(&local, &holder, &leaf, vec![]);
        assert_eq!(
            pair(entity_protocol::verify_request(&env, &frame(&local))),
            want,
            "an unrun granter on a link excluding {exclude:?}"
        );
    }
}

/// ⛔ **The root's trust precedes the per-link tests** (go `-08-m` §2's second
/// shape, `…RootTrustPrecedesThePerLinkTests_K2`): a chain from a STRANGER
/// root whose interior grantee does not resolve fails root trust (`403`) and
/// grantee resolution (`401`); the root's `403 capability_denied` answers.
/// **Controls:** the stranger root with the interior identity carried is
/// refused by root trust alone (`403`); the same chain rooted at this peer,
/// identity carried, verifies — so neither refusal is a verifier refusing
/// every chain. **Failed at `02f4a724`**: `401 unresolvable_grantee` — a
/// grantee pass over every link ran before anything else.
#[test]
fn k2_the_roots_trust_precedes_an_interior_grantee_that_does_not_resolve() {
    let (local, holder, stranger, interior) = (id(11), id(12), id(13), id(14));
    let chain = |root_by: &Id, carry_interior: bool| {
        let root = token(Granter::Single(root_by.hash), interior.hash, None)
            .to_entity()
            .unwrap();
        let leaf = token(
            Granter::Single(interior.hash),
            holder.hash,
            Some(root.content_hash),
        )
        .to_entity()
        .unwrap();
        let mut extra = vec![
            root_by.entity.clone(),
            root.clone(),
            sign(root_by, root.content_hash),
            sign(&interior, leaf.content_hash),
        ];
        if carry_interior {
            extra.push(interior.entity.clone());
        }
        request(&local, &holder, &leaf, extra)
    };
    assert_eq!(
        pair(entity_protocol::verify_request(
            &chain(&stranger, false),
            &frame(&local)
        )),
        DENIED,
        "-K K2: the root's trust (pass 3) precedes every per-link test"
    );
    assert_eq!(
        pair(entity_protocol::verify_request(
            &chain(&stranger, true),
            &frame(&local)
        )),
        DENIED,
        "control: root trust alone refuses a stranger's root"
    );
    entity_protocol::verify_request(&chain(&local, true), &frame(&local))
        .expect("control: the same chain rooted here verifies");
}

/// ⛔ **An interior link whose granter does not resolve is `403
/// capability_denied`, never `401`** (arch `-08-r` §3, folded at `0.8.4.11`:
/// *"link by link from the leaf, granter before grantee; `401` is the leaf's
/// only"*). leaf (`mid` → holder) ← interior (`gone` → `mid`) ← root (local →
/// `gone`), with `gone`'s identity not carried: the interior link's granter
/// fails, and so does the root's grantee. **Control:** `gone` carried — the
/// chain verifies. **Failed at `02f4a724`**: `401 unresolvable_grantee`.
#[test]
fn k2_an_interior_link_whose_granter_does_not_resolve_is_403() {
    let (local, holder, mid, gone) = (id(15), id(16), id(17), id(18));
    let root = token(Granter::Single(local.hash), gone.hash, None)
        .to_entity()
        .unwrap();
    let interior = token(
        Granter::Single(gone.hash),
        mid.hash,
        Some(root.content_hash),
    )
    .to_entity()
    .unwrap();
    let leaf = token(
        Granter::Single(mid.hash),
        holder.hash,
        Some(interior.content_hash),
    )
    .to_entity()
    .unwrap();
    let chain = |carry_gone: bool| {
        let mut extra = vec![
            mid.entity.clone(),
            root.clone(),
            interior.clone(),
            sign(&local, root.content_hash),
            sign(&gone, interior.content_hash),
            sign(&mid, leaf.content_hash),
        ];
        if carry_gone {
            extra.push(gone.entity.clone());
        }
        request(&local, &holder, &leaf, extra)
    };
    assert_eq!(
        pair(entity_protocol::verify_request(
            &chain(false),
            &frame(&local)
        )),
        DENIED,
        "an interior granter that does not resolve is the link's 403, ahead of any grantee"
    );
    entity_protocol::verify_request(&chain(true), &frame(&local))
        .expect("control: with the interior granter carried, the chain verifies");
}

// ---------------------------------------------------------------------------
// K3 / §5.6 Ingest — the request path's arm
// ---------------------------------------------------------------------------

/// ⛔ **INGEST-1's `-1` arm, at the request path, and every link**: a token
/// whose `expires_at` (or `not_before`, or `created_at`) is a negative integer
/// is malformed — `403 capability_denied`, the chain step's (§5.6: *"Refusal
/// is the `capability_denied` disposition of §5.2"*). On the leaf, and on the
/// root of a two-link chain. **Failed at `02f4a724`**: the leaf answered `400
/// verification_failed` (a token decode error, `Invalid`), and so did the
/// root (attenuation's decode of the parent). **Control:** the same fields at
/// `0` pass the chain step (validity, which `0` may fail, is a later step).
#[test]
fn ingest_1_a_negative_temporal_field_is_403_on_every_link() {
    let (local, holder, mid) = (id(19), id(20), id(21));
    for field in ["expires_at", "not_before", "created_at"] {
        for value in [-1i64, 0] {
            let v = ciborium::Value::Integer(value.into());
            let want_ok = value == 0;
            // The leaf itself.
            let leaf = with_raw(
                &token(Granter::Single(local.hash), holder.hash, None),
                field,
                v.clone(),
            );
            let env = request(
                &local,
                &holder,
                &leaf,
                vec![sign(&local, leaf.content_hash)],
            );
            let got = entity_protocol::verify_request(&env, &frame(&local));
            if want_ok {
                got.expect("control: a representable value passes the chain step");
            } else {
                assert_eq!(pair(got), DENIED, "leaf {field}: {value}");
            }

            // The root of a two-link chain.
            let root = with_raw(
                &token(Granter::Single(local.hash), mid.hash, None),
                field,
                v.clone(),
            );
            // A child that does not outlive a root bounded at `0` (§5.6), so
            // the control's attenuation holds.
            let mut child = token(
                Granter::Single(mid.hash),
                holder.hash,
                Some(root.content_hash),
            );
            if field == "expires_at" {
                child.expires_at = Some(0);
            }
            let child = child.to_entity().unwrap();
            let env = request(
                &local,
                &holder,
                &child,
                vec![
                    mid.entity.clone(),
                    root.clone(),
                    sign(&local, root.content_hash),
                    sign(&mid, child.content_hash),
                ],
            );
            let got = entity_protocol::verify_request(&env, &frame(&local));
            if want_ok {
                got.expect("control: a representable value passes the chain step");
            } else {
                assert_eq!(pair(got), DENIED, "root {field}: {value}");
            }
        }
    }
}
