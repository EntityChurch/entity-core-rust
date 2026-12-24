//! ⛔ `REV-PULL-OWN-GATE` (KEPT §3p.2 `[MUST]`, our `R-11a-5`): a follower whose handler grant
//! does not reach the remote is refused by **this peer's own outbound gate** (§1.4 PD-2),
//! **before any dial**, and the remote sees no request.
//!
//! The revision handler's grant names no `peers` (its `internal_scope`), so without a credential
//! the remote minted for us at a handshake, a `pull` from a peer we hold no session with is ours
//! to refuse. A dial would be `503 service_unavailable` (nobody answers at that peer id); the
//! gate's `403 capability_denied` is what arrives instead.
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
//! `403` arrives as `502 remote_refused`).
#![cfg(all(not(target_arch = "wasm32"), feature = "revision"))]

use std::collections::HashMap;

use entity_crypto::{IdentityKeypair, Keypair};
use entity_entity::Entity;
use entity_handler::{ExecuteOptions, HandlerResult};
use entity_peer::connection::{make_execute_fn, DispatchCeiling};
use entity_peer::{Peer, PeerBuilder};

fn peer(seed: u8) -> Peer {
    PeerBuilder::new()
        .identity_keypair(IdentityKeypair::Ed25519(Keypair::from_seed([seed; 32])))
        .build()
        .unwrap()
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
