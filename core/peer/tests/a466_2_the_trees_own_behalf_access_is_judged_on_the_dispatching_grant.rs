//! ⛔ **The tree judges a handler's own-behalf access on the DISPATCHING
//! handler's grant, never on `system/tree`'s own** (core §6.8 row 2; arch
//! `-09-d` §3, ruling `A-466-2`; go `-09-e` G-09e-12; go's `CheckActPath`).
//!
//! A compiled handler R whose grant covers `system/tree` `get` at
//! `system/tree/open/*` ONLY sub-dispatches a `get` with no caller and no
//! `resource` — the suffix form, whose path §5.2's resource dimension at the
//! seam does not judge, so the tree's own check is the only one that sees it:
//!
//! - R reads `system/tree/sec/x`, outside its grant → **`403
//!   capability_denied`**, and the bytes bound there do not reach it;
//! - **CONTROL:** R reads `system/tree/open/x`, inside its grant → **`200`**,
//!   the entity bound there;
//! - **CONTROL (row 3):** the peer's own read of `system/tree/sec/x` → `200`.
//!
//! Before: row 2 read `ctx.handler_grant`, the TREE's own grant (every path),
//! so R read the secret — any handler borrowed the tree's authority by
//! sub-dispatching, the confused deputy row 2 forbids.
#![cfg(not(target_arch = "wasm32"))]

use std::sync::Arc;

use entity_capability::{GrantEntry, IdScope, PathScope, ResourceTarget};
use entity_crypto::{IdentityKeypair, Keypair};
use entity_entity::Entity;
use entity_handler::{
    Dispatcher as _, ExecuteOptions, Handler, HandlerContext, HandlerContextDispatcher,
    HandlerError, HandlerResult,
};
use entity_peer::{Peer, PeerBuilder};

const R: &str = "app/reader";
const ANSWER_TYPE: &str = "app/reader/answer";

/// R: reads `system/tree/{suffix}` on its own behalf — no caller, no
/// `resource` — and answers that sub-dispatch's status, code and result bytes.
struct Reader;

#[async_trait::async_trait]
impl Handler for Reader {
    async fn handle(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        let suffix: String = ciborium::from_reader(ctx.params.data.as_slice()).unwrap();
        let params = Entity::new(
            "system/tree/get-request",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![])),
        )
        .unwrap();
        let d = HandlerContextDispatcher::new(ctx).expect("a dispatcher");
        let r = d
            .execute(
                &format!("system/tree/{suffix}"),
                "get",
                params,
                ExecuteOptions::default(),
            )
            .await
            .expect("system/tree answers");
        let code = entity_handler::decode_error_entity(&r.result)
            .and_then(|(c, _)| c)
            .unwrap_or_default();
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("body"),
                entity_ecf::Value::Bytes(r.result.data.clone()),
            ),
            (entity_ecf::text("code"), entity_ecf::text(&code)),
            (
                entity_ecf::text("status"),
                entity_ecf::Value::Integer(r.status.into()),
            ),
        ]));
        Ok(HandlerResult::ok(Entity::new(ANSWER_TYPE, data).unwrap()))
    }
    fn pattern(&self) -> &str {
        R
    }
    fn name(&self) -> &str {
        "reader"
    }
    fn operations(&self) -> &[&str] {
        &["read"]
    }
    fn internal_scope(&self) -> Option<Vec<GrantEntry>> {
        Some(vec![GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["system/tree".into()]),
            resources: PathScope::new(vec!["system/tree/open/*".into()]),
            operations: IdScope::new(vec!["get".into()]),
            peers: None,
            constraints: None,
            allowances: None,
        }])
    }
}

fn body(tag: &str) -> Entity {
    Entity::new("app/a466/body", entity_ecf::to_ecf(&entity_ecf::text(tag))).unwrap()
}

/// The peer's own `put` (§6.8 row 3) of `entity` at `path`.
async fn seed(peer: &Peer, path: &str, entity: &Entity) {
    let data: ciborium::Value = ciborium::from_reader(entity.data.as_slice()).unwrap();
    let params = Entity::new(
        entity_types::TYPE_TREE_PUT_REQ,
        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("entity"),
            entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("content_hash"),
                    entity_ecf::Value::Bytes(entity.content_hash.to_bytes().to_vec()),
                ),
                (entity_ecf::text("data"), data),
                (
                    entity_ecf::text("type"),
                    entity_ecf::text(&entity.entity_type),
                ),
            ]),
        )])),
    )
    .unwrap();
    let r = peer
        .execute_with_options(
            "system/tree",
            "put",
            params,
            ExecuteOptions {
                resource: Some(ResourceTarget {
                    targets: vec![format!("/{}/{path}", peer.peer_id())],
                    exclude: vec![],
                }),
                ..Default::default()
            },
        )
        .await
        .expect("the put answers");
    assert_eq!(r.status, 200, "setup: seed {path}: {:?}", r.result);
}

/// R's read of `system/tree/{suffix}`: `(status, code, result bytes)`.
async fn read_as_r(peer: &Peer, suffix: &str) -> (u64, String, Vec<u8>) {
    let r = peer
        .execute_with_options(
            R,
            "read",
            Entity::new(
                "primitive/string",
                entity_ecf::to_ecf(&entity_ecf::text(suffix)),
            )
            .unwrap(),
            ExecuteOptions::default(),
        )
        .await
        .expect("R answers");
    assert_eq!(r.status, 200, "R ran: {:?}", r.result);
    let v: ciborium::Value = ciborium::from_reader(r.result.data.as_slice()).unwrap();
    let field = |name: &str| {
        v.as_map()
            .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some(name)))
            .map(|(_, v)| v.clone())
            .unwrap()
    };
    (
        u64::try_from(field("status").as_integer().unwrap()).unwrap(),
        field("code").as_text().unwrap().to_string(),
        field("body").as_bytes().unwrap().clone(),
    )
}

#[tokio::test]
async fn a_handlers_own_behalf_tree_read_is_judged_on_its_own_grant_not_the_trees() {
    let peer = PeerBuilder::new()
        .identity_keypair(IdentityKeypair::Ed25519(Keypair::from_seed([0xa4; 32])))
        .handler(Arc::new(Reader))
        .build()
        .unwrap();
    let secret = body("secret");
    let open = body("open");
    seed(&peer, "system/tree/sec/x", &secret).await;
    seed(&peer, "system/tree/open/x", &open).await;

    // CONTROL (row 3): the secret is bound, and the peer itself reads it.
    let own = peer
        .execute_with_options(
            "system/tree/sec/x",
            "get",
            Entity::new(
                "system/tree/get-request",
                entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![])),
            )
            .unwrap(),
            ExecuteOptions::default(),
        )
        .await
        .expect("the peer's own get answers");
    assert_eq!(
        (own.status, own.result.content_hash),
        (200, secret.content_hash),
        "CONTROL (row 3): the peer's own read of the secret path is admitted"
    );

    // CONTROL: inside R's grant, R reads the entity bound there.
    let (status, code, bytes) = read_as_r(&peer, "open/x").await;
    assert_eq!(
        (status, code.as_str()),
        (200, ""),
        "CONTROL: an own-behalf read inside the dispatching handler's grant is admitted"
    );
    assert_eq!(bytes, open.data, "and answers the entity bound there");

    // The row: outside R's grant — the tree's own grant covers it, R's does not.
    let (status, code, bytes) = read_as_r(&peer, "sec/x").await;
    assert_eq!(
        (status, code.as_str()),
        (403, "capability_denied"),
        "an own-behalf read outside the DISPATCHING handler's grant is refused (§6.8 row 2, \
         A-466-2) — judging it on system/tree's own grant lends R the tree's authority"
    );
    assert_ne!(bytes, secret.data, "and the secret's bytes do not reach R");
}
