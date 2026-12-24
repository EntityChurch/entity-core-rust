//! ⛔ **§6.6 invariant 2's one exception, driven** (arch `-06-k` §1 row 11: *"the
//! shape-branch ban carries §6.8 item 1's absent-grant exception"*): *"a
//! compiled handler whose `requested_scope` and `internal_scope` are each
//! absent or empty and whose grant is absent is dispatched with no authority of
//! its own, because its absent grant admits nothing."*
//!
//! The arm is `declares_no_scope` in `connection.rs`'s dispatch. It had no row
//! here (keystone reported the exception driven at no seat), and `build` seeds
//! an empty grant for every registered pattern, so the arm is reached only when
//! that binding is gone — which these rows arrange. Three answers, each one
//! only its own input produces:
//!
//! - a compiled handler declaring no scope, its grant removed → **served** (the
//!   answer type only its body writes);
//! - **and its body holds no authority**: its sub-dispatch is refused `403
//!   capability_denied` — the tree's caller's authority failed (§6.6 item 2);
//! - the same handler declaring an `internal_scope` → **`403
//!   permission_denied`**, body not run (invariant 2's rule, not its exception).
//!
//! Not drivable on the wire: no wire operation installs a compiled handler.
#![cfg(not(target_arch = "wasm32"))]

use std::sync::Arc;

use entity_capability::{GrantEntry, IdScope, PathScope};
use entity_crypto::{IdentityKeypair, Keypair};
use entity_entity::Entity;
use entity_handler::{
    Dispatcher as _, ExecuteOptions, Handler, HandlerContext, HandlerContextDispatcher,
    HandlerError, HandlerResult,
};
use entity_peer::PeerBuilder;

const BARE: &str = "app/scopeless";
const OPERATION: &str = "probe";
const ANSWER_TYPE: &str = "app/scopeless/answer";

/// A compiled handler whose body reads one tree path through its own
/// sub-dispatch and answers with that sub-dispatch's status.
struct Probe {
    scope: Option<Vec<GrantEntry>>,
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl Handler for Probe {
    async fn handle(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        let inner = match HandlerContextDispatcher::new(ctx) {
            Some(d) => {
                let params = Entity::new(
                    "system/tree/get-params",
                    entity_ecf::to_ecf(&entity_ecf::Value::Null),
                )
                .unwrap();
                d.execute("system/tree", "get", params, ExecuteOptions::default())
                    .await
                    .map(|r| {
                        let code = entity_handler::decode_error_entity(&r.result)
                            .and_then(|(c, _)| c)
                            .unwrap_or_default();
                        (r.status, code)
                    })
                    .unwrap_or((0, "no answer".into()))
            }
            None => (0, "no dispatcher".into()),
        };
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("inner"),
                entity_ecf::Value::Integer(ciborium::value::Integer::from(inner.0)),
            ),
            (entity_ecf::text("code"), entity_ecf::text(&inner.1)),
        ]));
        Ok(HandlerResult::ok(Entity::new(ANSWER_TYPE, data).unwrap()))
    }
    fn pattern(&self) -> &str {
        BARE
    }
    fn name(&self) -> &str {
        "scopeless"
    }
    fn operations(&self) -> &[&str] {
        &[OPERATION]
    }
    fn internal_scope(&self) -> Option<Vec<GrantEntry>> {
        self.scope.clone()
    }
}

fn tree_get() -> Vec<GrantEntry> {
    vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec!["/*/*".into()]),
        operations: IdScope::new(vec!["get".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }]
}

/// Build a peer with [`Probe`], remove its seeded grant, and dispatch once.
async fn dispatch_with_grant_removed(scope: Option<Vec<GrantEntry>>, seed: u8) -> (u32, Entity) {
    let peer = PeerBuilder::new()
        .identity_keypair(IdentityKeypair::Ed25519(Keypair::from_seed([seed; 32])))
        .handler(Arc::new(Probe { scope }))
        .build()
        .unwrap();
    let pid = peer.peer_id().to_string();
    let grant = format!("/{pid}/system/capability/grants/{BARE}");
    let (removed, cascade) = peer
        .pipeline()
        .remove_async(&grant, entity_store::EmitContext::default())
        .await;
    assert!(
        removed.is_some() && cascade.binding_committed,
        "build seeded a grant at {grant}; the row removes it"
    );
    let params = Entity::new(
        "app/scopeless/request",
        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![])),
    )
    .unwrap();
    let r = peer
        .execute_with_options(BARE, OPERATION, params, ExecuteOptions::default())
        .await
        .expect("dispatch returns a result");
    (r.status, r.result)
}

/// The sub-dispatch's `(status, code)`, as the body recorded it.
fn inner_pair(answer: &Entity) -> (u64, String) {
    let v: ciborium::Value = ciborium::from_reader(answer.data.as_slice()).unwrap();
    let field = |name: &str| {
        v.as_map()
            .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some(name)))
            .map(|(_, v)| v.clone())
            .expect("the answer carries the inner pair")
    };
    (
        u64::try_from(field("inner").as_integer().unwrap()).unwrap(),
        field("code").as_text().unwrap().to_string(),
    )
}

#[tokio::test(flavor = "current_thread")]
async fn a_compiled_handler_declaring_no_scope_is_served_without_its_grant_and_holds_nothing() {
    let (status, answer) = dispatch_with_grant_removed(None, 0x71).await;
    assert_eq!(
        (status, answer.entity_type.as_str()),
        (200, ANSWER_TYPE),
        "§6.8 item 1: the compiled handler is dispatched with no authority of its own ({:?})",
        entity_handler::decode_error_entity(&answer)
    );
    let (status, code) = inner_pair(&answer);
    assert_eq!(
        (status, code.as_str()),
        (403, "capability_denied"),
        "…and its absent grant admits nothing: its sub-dispatch is refused — as the \
         tree's CALLER, whose authority failed (§6.6 item 2), not `permission_denied`"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_compiled_handler_declaring_a_scope_is_refused_without_its_grant() {
    let (status, answer) = dispatch_with_grant_removed(Some(tree_get()), 0x72).await;
    let code = entity_handler::decode_error_entity(&answer).and_then(|(c, _)| c);
    assert_eq!(
        (status, code.as_deref()),
        (403, Some("permission_denied")),
        "invariant 2's rule, not its exception: a handler that declares a scope is \
         not dispatched without its grant"
    );
    assert_ne!(answer.entity_type, ANSWER_TYPE, "the body did not run");
}
