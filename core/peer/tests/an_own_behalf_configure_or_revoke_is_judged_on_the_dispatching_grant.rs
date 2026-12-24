//! ⛔ **A handler's own-behalf `configure` and `revoke` are judged on the
//! DISPATCHING handler's grant, never refused for want of a principal** (go
//! `-09-b` G-09b-6; B-466; core §6.2 *"bounded by and minted under its own
//! grant"*; go's `CheckActPath`).
//!
//! A compiled handler H whose grant covers `system/capability` `configure` at
//! `system/capability/policy/default` and `revoke` at ONE marker path
//! sub-dispatches each with no caller — the real road: the dispatcher hands
//! the callee the grant its handler-level check ran against
//! (`HandlerContext::dispatching_grant`).
//!
//! - H configures `default` with an entry inside its grant → **200**;
//! - H configures another peer's entry → **`403 capability_denied`**;
//! - H revokes the token whose marker its grant names → **200**, the marker written;
//! - H revokes another → **`403 capability_denied`**;
//! - **CONTROL:** the peer's own `revoke` passes the path check and writes its
//!   marker (`-C` Amendment 6 row 63; this control asserted `-F` Am. 3 F13's
//!   refusal until row 63 ruled the peer's own act is no null capability).
//!
//! Before: both operations ran §6.8 row 1 on every act, so each own-behalf arm
//! was `403 capability_denied` (`NoPrincipal`)
//! before the handler's grant was read; S-15's own-behalf bound at `configure`
//! was unreachable.
#![cfg(all(not(target_arch = "wasm32"), feature = "capability-handler"))]

use std::sync::Arc;

use entity_capability::{GrantEntry, IdScope, PathScope};
use entity_crypto::{IdentityKeypair, Keypair};
use entity_entity::Entity;
use entity_handler::{
    Dispatcher as _, ExecuteOptions, Handler, HandlerContext, HandlerContextDispatcher,
    HandlerError, HandlerResult,
};
use entity_hash::Hash;
use entity_peer::PeerBuilder;

const H: &str = "app/steward";
const ANSWER_TYPE: &str = "app/steward/answer";

fn token_t() -> Hash {
    Hash::compute("test", b"g09b6-the-named-token")
}

fn token_u() -> Hash {
    Hash::compute("test", b"g09b6-another-token")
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

/// H: forwards its own params to `system/capability` under the operation its
/// request names, with no caller, and answers that sub-dispatch's pair.
struct Steward;

#[async_trait::async_trait]
impl Handler for Steward {
    async fn handle(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        let d = HandlerContextDispatcher::new(ctx).expect("a dispatcher");
        let r = d
            .execute(
                "system/capability",
                &ctx.operation,
                ctx.params.clone(),
                ExecuteOptions::default(),
            )
            .await
            .expect("system/capability answers");
        let code = entity_handler::decode_error_entity(&r.result)
            .and_then(|(c, _)| c)
            .unwrap_or_default();
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("code"), entity_ecf::text(&code)),
            (
                entity_ecf::text("status"),
                entity_ecf::Value::Integer(r.status.into()),
            ),
        ]));
        Ok(HandlerResult::ok(Entity::new(ANSWER_TYPE, data).unwrap()))
    }
    fn pattern(&self) -> &str {
        H
    }
    fn name(&self) -> &str {
        "steward"
    }
    fn operations(&self) -> &[&str] {
        &["configure", "revoke"]
    }
    fn internal_scope(&self) -> Option<Vec<GrantEntry>> {
        Some(vec![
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
        ])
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

fn answer(result: &Entity) -> (u64, String) {
    let v: ciborium::Value = ciborium::from_reader(result.data.as_slice()).unwrap();
    let field = |name: &str| {
        v.as_map()
            .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some(name)))
            .map(|(_, v)| v.clone())
            .unwrap()
    };
    (
        u64::try_from(field("status").as_integer().unwrap()).unwrap(),
        field("code").as_text().unwrap().to_string(),
    )
}

#[tokio::test]
async fn an_own_behalf_configure_or_revoke_is_judged_on_the_dispatching_grant() {
    let peer = PeerBuilder::new()
        .identity_keypair(IdentityKeypair::Ed25519(Keypair::from_seed([0x96; 32])))
        .handler(Arc::new(Steward))
        .build()
        .unwrap();
    let other = Keypair::from_seed([0x97; 32]).peer_id().to_string();
    let run = |op: &'static str, params: Entity| {
        let peer = &peer;
        async move {
            let r = peer
                .execute_with_options(H, op, params, ExecuteOptions::default())
                .await
                .expect("H answers");
            assert_eq!(r.status, 200, "H ran: {:?}", r.result);
            answer(&r.result)
        }
    };
    let denied = (403, "capability_denied".to_string());

    assert_eq!(
        run("configure", policy_entry("default")).await,
        (200, String::new()),
        "an own-behalf configure inside H's grant is admitted, its entry bounded by it"
    );
    assert_eq!(
        run("configure", policy_entry(&other)).await,
        denied,
        "an own-behalf configure of an entry H's grant does not cover"
    );

    let named = run("revoke", revocation(token_t())).await;
    assert_eq!(
        named,
        (200, String::new()),
        "an own-behalf revoke at the marker H's grant names writes it (a revoke of a hash \
         this peer cannot resolve records a marker, S-7 rev 12)"
    );
    assert_eq!(
        run("revoke", revocation(token_u())).await,
        denied,
        "an own-behalf revoke at a marker H's grant does not name"
    );

    // CONTROL: the peer's own `revoke` passes the path check (§6.8 row 3; `-C`
    // Am. 6 row 63) — the own-behalf arms above are judged, the peer's own act
    // is not.
    let own = peer
        .execute_with_options(
            "system/capability",
            "revoke",
            revocation(token_u()),
            ExecuteOptions::default(),
        )
        .await
        .expect("revoke answers");
    let own_code = entity_handler::decode_error_entity(&own.result)
        .and_then(|(c, _)| c)
        .unwrap_or_default();
    assert_eq!(
        (u64::from(own.status), own_code),
        (200, String::new()),
        "CONTROL (-C Am. 6 row 63): the peer's own revoke is not a null capability"
    );
}
