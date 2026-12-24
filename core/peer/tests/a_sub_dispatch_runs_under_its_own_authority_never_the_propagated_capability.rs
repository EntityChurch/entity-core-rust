//! ⛔ **A sub-dispatch runs under its own authority, never the propagated
//! caller capability** (`-C` Amendment 6 row 64; §5.2 state (b); §6.8:
//! *"An implementation MUST NOT fall back to the propagated caller capability
//! to authorize a sub-dispatch that the executing handler's own grant does not
//! permit"*). Row 63's control rides here too.
//!
//! The chain is the wire's shape: a root whose declared capability is BROAD
//! (covers everything below) dispatches a deputy H whose own grant is NARROW;
//! H sub-dispatches with nothing armed.
//!
//! - **The gate:** the child H dispatches sees, as `caller_capability`, H's
//!   own grant — never the root's broad capability. Every reader of the field
//!   is then safe by construction, which is why the fix is at the builder
//!   (`make_execute_fn_marked`) and this row reads what the builder hands a
//!   child, not one reader's verdict. Before: the broad capability, unchanged
//!   down every hop (compute's `eval`/`install`/`apply`, content's substitute
//!   consult and the registry's pin gate read it as authority).
//! - H's sub-dispatched `revoke` of a marker outside its grant, and
//!   `configure` of an entry outside it → **`403 capability_denied`**, though
//!   the broad capability covers both. CONTROLS: inside its grant → `200`.
//! - **Row 63's control:** a sub-dispatch whose parent holds no handler grant
//!   and presents nothing (§5.2 state (c)) → **`403 capability_denied`**, never
//!   an undefined code; the peer's own `revoke` → `200` and its marker.
#![cfg(all(not(target_arch = "wasm32"), feature = "capability-handler"))]
// The marker probe reads the index with its synchronous `get`.
#![allow(clippy::disallowed_methods)]

use std::collections::HashMap;
use std::sync::Arc;

use entity_capability::{CapabilityToken, GrantEntry, Granter, IdScope, PathScope};
use entity_crypto::{IdentityKeypair, Keypair};
use entity_entity::Entity;
use entity_handler::{ExecuteOptions, Handler, HandlerContext, HandlerError, HandlerResult};
use entity_hash::Hash;
use entity_peer::connection::{make_execute_fn, DispatchCeiling};
use entity_peer::{Peer, PeerBuilder};

const H: &str = "app/deputy";
const PROBE: &str = "app/probe";
const SEEN_TYPE: &str = "app/probe/seen";

fn token_t() -> Hash {
    Hash::compute("test", b"row64-inside-the-deputys-grant")
}

fn token_u() -> Hash {
    Hash::compute("test", b"row64-outside-the-deputys-grant")
}

fn grant(handler: &str, resource: &str, operation: &str) -> GrantEntry {
    GrantEntry {
        readable: true,
        handlers: PathScope::new(vec![handler.into()]),
        resources: PathScope::new(vec![resource.into()]),
        operations: IdScope::new(vec![operation.into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }
}

/// H's own grant: narrow.
fn deputy_scope() -> Vec<GrantEntry> {
    vec![
        grant(
            "system/capability",
            "system/capability/policy/default",
            "configure",
        ),
        grant(
            "system/capability",
            &format!("system/capability/revocations/{}", token_t().to_hex()),
            "revoke",
        ),
        grant(PROBE, "/*/*", "look"),
    ]
}

/// H: `look` sub-dispatches the probe; `revoke`/`configure` forward its own
/// params to `system/capability`. Nothing is armed: the sub-dispatch's
/// authority is H's grant (§5.2 (b)). H answers the sub-dispatch's result.
struct Deputy;

#[async_trait::async_trait]
impl Handler for Deputy {
    async fn handle(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        let execute_fn = ctx.execute_fn.as_ref().expect("a dispatcher");
        let target = if ctx.operation == "look" {
            PROBE
        } else {
            "system/capability"
        };
        execute_fn(
            target.into(),
            ctx.operation.clone(),
            ctx.params.clone(),
            ExecuteOptions::default(),
        )
        .await
    }
    fn pattern(&self) -> &str {
        H
    }
    fn name(&self) -> &str {
        "deputy"
    }
    fn operations(&self) -> &[&str] {
        &["look", "revoke", "configure"]
    }
    fn internal_scope(&self) -> Option<Vec<GrantEntry>> {
        Some(deputy_scope())
    }
}

/// The probe: answers what the builder handed it — the content hash of its
/// `caller_capability`'s grants (`None` when absent) and whether a principal
/// was armed.
struct Probe;

fn grants_hash(c: &CapabilityToken) -> Hash {
    let v = entity_ecf::Value::Array(
        c.grants
            .iter()
            .map(|g| entity_capability::encode_grant_entry(g).unwrap())
            .collect(),
    );
    Hash::compute("grants", &entity_ecf::to_ecf(&v))
}

#[async_trait::async_trait]
impl Handler for Probe {
    async fn handle(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        let seen = ctx
            .caller_capability
            .as_ref()
            .map(|c| entity_ecf::Value::Bytes(grants_hash(c).to_bytes().to_vec()))
            .unwrap_or(entity_ecf::Value::Null);
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("caller_capability"), seen),
            (
                entity_ecf::text("principal"),
                entity_ecf::bool_val(ctx.principal_capability.is_some()),
            ),
        ]));
        Ok(HandlerResult::ok(Entity::new(SEEN_TYPE, data).unwrap()))
    }
    fn pattern(&self) -> &str {
        PROBE
    }
    fn name(&self) -> &str {
        "probe"
    }
    fn operations(&self) -> &[&str] {
        &["look"]
    }
    fn internal_scope(&self) -> Option<Vec<GrantEntry>> {
        Some(vec![grant(PROBE, "/*/*", "look")])
    }
}

fn broad(identity: Hash) -> CapabilityToken {
    CapabilityToken {
        minted_under: None,
        grants: vec![grant("/*/*", "/*/*", "*")],
        granter: Granter::Single(identity),
        grantee: identity,
        parent: None,
        created_at: 0,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    }
}

fn policy_entry(peer_pattern: &str) -> Entity {
    let entry = grant(
        "system/capability",
        "system/capability/policy/default",
        "configure",
    );
    Entity::new(
        entity_types::TYPE_CAP_POLICY_ENTRY,
        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("grants"),
                entity_ecf::Value::Array(vec![
                    entity_capability::encode_grant_entry(&entry).unwrap()
                ]),
            ),
            (
                entity_ecf::text("peer_pattern"),
                entity_ecf::text(peer_pattern),
            ),
        ])),
    )
    .unwrap()
}

fn revocation(token: Hash) -> Entity {
    Entity::new(
        "system/capability/revoke-request",
        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("token"),
            entity_ecf::Value::Bytes(token.to_bytes()),
        )])),
    )
    .unwrap()
}

fn pair(r: &HandlerResult) -> (u32, String) {
    let code = entity_handler::decode_error_entity(&r.result)
        .and_then(|(c, _)| c)
        .unwrap_or_default();
    (r.status, code)
}

fn identity(seed: u8) -> Hash {
    Keypair::from_seed([seed; 32])
        .peer_entity()
        .unwrap()
        .content_hash
}

fn peer(seed: u8) -> Peer {
    PeerBuilder::new()
        .identity_keypair(IdentityKeypair::Ed25519(Keypair::from_seed([seed; 32])))
        .handler(Arc::new(Deputy))
        .handler(Arc::new(Probe))
        .build()
        .unwrap()
}

/// H, dispatched by a root that DECLARED the broad capability — the shape a
/// wire caller's capability takes below the first hop.
async fn via_deputy_under_a_broad_caller(
    peer: &Peer,
    seed: u8,
    op: &str,
    params: Entity,
) -> HandlerResult {
    let execute_fn = make_execute_fn(
        peer.shared(),
        Some(identity(seed)),
        HashMap::new(),
        None,
        Some(broad(identity(seed))),
        DispatchCeiling::PeerRoot,
    );
    execute_fn(H.into(), op.into(), params, ExecuteOptions::default())
        .await
        .expect("H answers")
}

#[tokio::test]
async fn a_sub_dispatch_runs_under_its_own_authority_never_the_propagated_capability() {
    let seed = 0x64;
    let peer = peer(seed);
    let denied = (403, "capability_denied".to_string());

    // THE GATE: what the builder hands H's child.
    let seen = via_deputy_under_a_broad_caller(
        &peer,
        seed,
        "look",
        Entity::new("primitive/null", vec![0xf6]).unwrap(),
    )
    .await;
    assert_eq!(seen.status, 200, "the probe ran: {:?}", pair(&seen));
    let v: ciborium::Value = ciborium::from_reader(seen.result.data.as_slice()).unwrap();
    let field = |name: &str| {
        v.as_map()
            .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some(name)))
            .map(|(_, v)| v.clone())
            .unwrap()
    };
    let deputy_grant = CapabilityToken {
        grants: deputy_scope(),
        ..broad(identity(seed))
    };
    let seen_cap = field("caller_capability");
    assert_ne!(
        seen_cap.as_bytes().map(|b| b.as_slice()),
        Some(grants_hash(&broad(identity(seed))).to_bytes().as_slice()),
        "row 64: a sub-dispatched child is never handed the propagated caller capability"
    );
    assert_eq!(
        seen_cap.as_bytes().map(|b| b.as_slice()),
        Some(grants_hash(&deputy_grant).to_bytes().as_slice()),
        "row 64: its caller_capability is the sub-dispatch's authority, the dispatching \
         handler's own grant (§5.2 state (b))"
    );
    assert_eq!(
        field("principal").as_bool(),
        Some(false),
        "and nothing armed is no principal (§6.8 row 2)"
    );

    // H's sub-dispatched revoke/configure: judged on H's grant, never the broad one.
    let r = via_deputy_under_a_broad_caller(&peer, seed, "revoke", revocation(token_u())).await;
    assert_eq!(
        pair(&r),
        denied,
        "row 64: a revoke outside H's grant is refused though the caller's covers it"
    );
    let other = Keypair::from_seed([0x65; 32]).peer_id().to_string();
    let r = via_deputy_under_a_broad_caller(&peer, seed, "configure", policy_entry(&other)).await;
    assert_eq!(
        pair(&r),
        denied,
        "row 64: a configure outside H's grant is refused though the caller's covers it"
    );
    let r = via_deputy_under_a_broad_caller(&peer, seed, "revoke", revocation(token_t())).await;
    assert_eq!(
        pair(&r),
        (200, String::new()),
        "CONTROL: a revoke inside H's grant"
    );
    let r =
        via_deputy_under_a_broad_caller(&peer, seed, "configure", policy_entry("default")).await;
    assert_eq!(
        pair(&r),
        (200, String::new()),
        "CONTROL: a configure inside H's grant"
    );
}

/// Row 63: a request with NO authority at all is `403 capability_denied` —
/// go answered an undefined `missing_handler_grant` — and the peer's own
/// `revoke` is not a null capability.
#[tokio::test]
async fn row_63_no_authority_is_capability_denied_and_the_peers_own_revoke_passes() {
    let seed = 0x63;
    let peer = peer(seed);
    // §5.2 state (c): a sub-dispatch whose parent holds no handler grant and
    // presents nothing.
    let absent = make_execute_fn(
        peer.shared(),
        Some(identity(seed)),
        HashMap::new(),
        None,
        None,
        DispatchCeiling::Handler(None),
    );
    let r = absent(
        "system/capability".into(),
        "revoke".into(),
        revocation(token_u()),
        ExecuteOptions::default(),
    )
    .await
    .expect("an answer");
    assert_eq!(
        pair(&r),
        (403, "capability_denied".to_string()),
        "row 63's control: no authority at all"
    );

    let own = peer
        .execute_with_options(
            "system/capability",
            "revoke",
            revocation(token_u()),
            ExecuteOptions::default(),
        )
        .await
        .expect("revoke answers");
    assert_eq!(
        pair(&own),
        (200, String::new()),
        "row 63: the peer's own revoke passes the path check"
    );
    let marker = entity_hash::revocation_marker_path(peer.peer_id().as_str(), &token_u());
    assert!(
        peer.shared().location_index.get(&marker).is_some(),
        "and its marker is written"
    );
}
