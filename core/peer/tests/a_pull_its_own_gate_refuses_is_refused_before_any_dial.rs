//! ⛔ `REV-PULL-OWN-GATE` (KEPT §3p.2 `[MUST]`, our `R-11a-5`): a follower whose handler grant
//! does not reach the remote is refused by **this peer's own outbound gate** (§1.4 PD-2),
//! **before any dial**, and the remote sees no request.
//!
//! REVISION DECLARES `peers: ["*"]` on its fetch entry (2026-12-12): a `pull`'s remote is the
//! caller's argument, unknowable at manifest time, as go declares it. So the posture this row
//! needs is an OPERATOR's: the stored grant at `system/capability/grants/system/revision`
//! narrowed to name no `peers` ([`narrow_revision_grant`], bound as `create_handler_grant`
//! binds one, read at every dispatch). Under it, with no credential the remote minted for us, a
//! `pull` from a peer we hold no session with is ours to refuse: the gate's `403
//! capability_denied`, where a dial would be `503 service_unavailable` (nobody answers at that
//! peer id). Control (`a_pull_under_the_declared_grant_dials`): the declared grant dials, and
//! the same pull answers `503 service_unavailable` (REV-PULL-UNREACHABLE).
//!
//! ⚠ **Known limit, rowed as what it is.** The ruled answer is `403 capability_denied` AS
//! ITSELF. Ours wraps it as `502 remote_refused` with `remote_status` 403 and `remote_code`
//! `capability_denied`, because the dispatcher's refusal reaches `pull` shaped exactly like a
//! remote's (`HandlerResult` carries no origin) — `docs/BACKLOG.md`, *A dial loses the
//! responder's refusal code*, which names this case too. When the dispatcher marks its own
//! refusals, this row's `known_limit` assertion flips to the ruled pair.
//!
//! Mutation: `connection.rs`'s `if !authorized` arm disabled → RED (`503`: it dialled).
//!
//! ⛔ `REV-PULL-OPEN-ONLY-FIRST` (KEPT §3r.2 `[MUST]`; open-only Am. 2, `SDK-OPEN-ONLY-8`): the
//! same `pull` under the open-only option is `503 no_open_connection` **as itself** — the option
//! is read before the gate, since with no session there is no send for it to judge. The row
//! above is its control: the same call without the option is the gate's `403`.
//!
//! Mutation: the dispatcher's open-only read moved back below the PD-2 gate → RED (the gate's
//! `403` arrives as `502 remote_refused`). **Executed 2026-12-12** (the early `503` return in
//! `connection.rs` removed, so the gate judges first): this row red, its control green; restored.
//!
//! **An in-process row, never counted in a wire PASS** (KEPT §3s.2, `GUIDE-CONFORMANCE`
//! §5.2b.1): open-only is a host's mark on its own dispatch, no wire field produces it, and no
//! seam is added to make it reachable. Void the moment a wire caller can set the option.
#![cfg(all(not(target_arch = "wasm32"), feature = "revision"))]
// The operator's narrowed grant is installed with the synchronous writes, as
// `handler_grant_vector.rs` installs one.
#![allow(clippy::disallowed_methods)]

use std::collections::HashMap;

use entity_capability::{CapabilityToken, GrantEntry, Granter, IdScope, PathScope};
use entity_crypto::{IdentityKeypair, Keypair};
use entity_entity::Entity;
use entity_handler::{ExecuteOptions, HandlerResult};
use entity_peer::connection::{make_execute_fn, DispatchCeiling};
use entity_peer::{Peer, PeerBuilder};
use entity_types::SignatureData;

fn peer(seed: u8) -> Peer {
    PeerBuilder::new()
        .identity_keypair(IdentityKeypair::Ed25519(Keypair::from_seed([seed; 32])))
        .build()
        .unwrap()
}

/// ⛔ **The operator's posture: REVISION's stored grant narrowed to name no `peers`** — the
/// declared fetch entry less its `peers`, signed by this peer and bound at
/// `system/capability/grants/system/revision` with its signature at the invariant pointer, as
/// `create_handler_grant` binds one. The dispatcher reads it at every sub-dispatch.
fn narrow_revision_grant(follower: &Peer, seed: u8) {
    let shared = follower.shared();
    let pid = follower.peer_id().to_string();
    let identity = shared.identity_hash;
    let token = CapabilityToken {
        minted_under: None,
        grants: vec![GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["system/revision".into()]),
            operations: IdScope::new(vec!["fetch".into(), "fetch-entities".into()]),
            resources: PathScope::new(vec!["/*/*".into()]),
            peers: None,
            constraints: None,
            allowances: None,
        }],
        granter: Granter::Single(identity),
        grantee: identity,
        parent: None,
        created_at: 0,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    };
    let entity = token.to_entity().expect("grant entity");
    let hash = entity.content_hash;
    shared.content_store.put(entity).expect("grant put");
    let sig = SignatureData {
        target: hash,
        signer: identity,
        signature: Keypair::from_seed([seed; 32])
            .sign(&hash.to_bytes())
            .to_vec(),
    }
    .to_entity()
    .expect("signature entity");
    let sig_hash = sig.content_hash;
    shared.content_store.put(sig).expect("sig put");
    shared.location_index.set(
        &format!("/{pid}/system/capability/grants/system/revision"),
        hash,
    );
    shared.location_index.set(
        &entity_hash::invariant_signature_path(&pid, &hash),
        sig_hash,
    );
}

fn pull_params(remote: &str) -> Entity {
    let data = entity_ecf::to_ecf(&ciborium::Value::Map(vec![
        (entity_ecf::text("prefix"), entity_ecf::text("data/")),
        (entity_ecf::text("remote"), entity_ecf::text(remote)),
    ]));
    Entity::new("system/revision/pull-params", data).unwrap()
}

fn pair(r: &HandlerResult) -> (u32, String) {
    let code = entity_handler::decode_error_entity(&r.result)
        .and_then(|(c, _)| c)
        .unwrap_or_default();
    (r.status, code)
}

fn field(r: &HandlerResult, name: &str) -> Option<ciborium::Value> {
    let v: ciborium::Value = ciborium::from_reader(r.result.data.as_slice()).ok()?;
    v.as_map()?
        .iter()
        .find(|(k, _)| k.as_text() == Some(name))
        .map(|(_, v)| v.clone())
}

#[tokio::test]
async fn a_pull_its_own_gate_refuses_is_refused_before_any_dial() {
    let follower = peer(0x51);
    narrow_revision_grant(&follower, 0x51);
    // A peer id nobody serves: a dial to it establishes nothing.
    let remote = peer(0x52).peer_id().to_string();

    let execute_fn = make_execute_fn(
        follower.shared(),
        None,
        HashMap::new(),
        None,
        None,
        DispatchCeiling::PeerRoot,
    );
    let r = execute_fn(
        "system/revision".into(),
        "pull".into(),
        pull_params(&remote),
        ExecuteOptions::default(),
    )
    .await
    .expect("pull answers");

    assert_ne!(
        r.status,
        entity_handler::STATUS_UNAVAILABLE,
        "the pull dialled a peer its handler grant does not reach: {:?}",
        pair(&r)
    );
    let remote_pair = (
        field(&r, "remote_status").and_then(|v| v.as_integer().map(|i| i128::from(i) as u32)),
        field(&r, "remote_code").and_then(|v| v.as_text().map(str::to_string)),
    );
    assert_eq!(
        remote_pair,
        (Some(403), Some("capability_denied".to_string())),
        "the refusal is the outbound gate's §1.4 PD-2 answer: {:?}",
        pair(&r)
    );
    let known_limit = (502, "remote_refused".to_string());
    assert_eq!(
        pair(&r),
        known_limit,
        "KEPT §3p.2 rules `403 capability_denied` as itself; if this now reads so, the \
         dispatcher marks its own refusals — flip this assertion to the ruled pair"
    );
}

#[tokio::test]
async fn an_open_only_pull_with_no_session_was_not_attempted_whatever_its_own_gate_says() {
    let follower = peer(0x53);
    narrow_revision_grant(&follower, 0x53);
    let remote = peer(0x54).peer_id().to_string();

    let execute_fn = make_execute_fn(
        follower.shared(),
        None,
        HashMap::new(),
        None,
        None,
        DispatchCeiling::PeerRoot,
    );
    let r = execute_fn(
        "system/revision".into(),
        "pull".into(),
        pull_params(&remote),
        ExecuteOptions {
            open_connection_only: true,
            ..ExecuteOptions::default()
        },
    )
    .await
    .expect("pull answers");

    assert_eq!(
        pair(&r),
        (
            entity_handler::STATUS_UNAVAILABLE,
            entity_handler::CODE_NO_OPEN_CONNECTION.to_string()
        ),
        "KEPT §3r.2: nothing was attempted, and the gate was not consulted for a send that \
         cannot be made (remote_status {:?}, remote_code {:?})",
        field(&r, "remote_status"),
        field(&r, "remote_code"),
    );
}

/// **Control: the declared grant reaches the remote, so the same pull dials** (REVISION's fetch
/// entry declares `peers: ["*"]`). Nobody answers at that peer id: `503 service_unavailable`,
/// as itself (REV-PULL-UNREACHABLE, KEPT §3o.1), never the gate's `403` and never
/// `remote_refused`. Before the declaration this answered the gate's refusal, and twelve of
/// go's REVISION wire rows were NOT MEASURED at our peer for it.
#[tokio::test]
async fn a_pull_under_the_declared_grant_dials() {
    let follower = peer(0x55);
    let remote = peer(0x56).peer_id().to_string();
    let execute_fn = make_execute_fn(
        follower.shared(),
        None,
        HashMap::new(),
        None,
        None,
        DispatchCeiling::PeerRoot,
    );
    let r = execute_fn(
        "system/revision".into(),
        "pull".into(),
        pull_params(&remote),
        ExecuteOptions::default(),
    )
    .await
    .expect("pull answers");
    assert_eq!(
        pair(&r),
        (
            entity_handler::STATUS_UNAVAILABLE,
            "service_unavailable".to_string()
        ),
        "the declared grant dials: remote_status {:?}, remote_code {:?}",
        field(&r, "remote_status"),
        field(&r, "remote_code"),
    );
}
