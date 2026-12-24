//! ⛔ **-F Amendment 5 row F-17: a `register` a handler makes on its own
//! behalf mints under the authority its access runs under** (§6.8 row 2: the
//! executing handler's own grant), never under a null read as the peer's own
//! act, and never refused for want of a principal.
//!
//! A compiled handler H (`app/registrar`) whose grant covers
//! `system/handler:register` at `system/handler/app/p/*` and nothing else is
//! dispatched by the peer, and its body sub-dispatches `register` with no
//! caller — the real road: the dispatcher hands the callee the grant its
//! handler-level check ran against (`HandlerContext::dispatching_grant`).
//!
//! - H registers a handler requesting `system/tree` `get` on `app/*` →
//!   **`403 scope_exceeds_authority`**, nothing installed (rule 1 against H's
//!   grant);
//! - H registers one requesting nothing → installed, its grant **minted under
//!   H's grant** (rule 3), so it ends with H's authority;
//! - **CONTROL:** the peer's own act registers the wide handler → installed,
//!   its grant carrying no `minted_under`.
//!
//! Before: the sub-dispatch reached `register` with no principal and was
//! refused `403 capability_denied` whatever it asked for. **Mutation,
//! measured:** `register` reading no `dispatching_grant` → the first row
//! answers `capability_denied` and the second `403`.
#![cfg(all(not(target_arch = "wasm32"), feature = "handlers"))]

use std::sync::Arc;

use entity_capability::{GrantEntry, IdScope, PathScope, ResourceTarget};
use entity_crypto::{IdentityKeypair, Keypair};
use entity_entity::Entity;
use entity_handler::{
    Dispatcher as _, ExecuteOptions, Handler, HandlerContext, HandlerContextDispatcher,
    HandlerError, HandlerResult,
};
use entity_peer::PeerBuilder;

const H: &str = "app/registrar";
const ANSWER_TYPE: &str = "app/registrar/answer";

/// H: registers `app/p/{name}` with the `requested_scope` its request
/// carries, through its own sub-dispatch, and answers with that
/// sub-dispatch's `(status, code)`.
struct Registrar;

#[async_trait::async_trait]
impl Handler for Registrar {
    async fn handle(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        let req: ciborium::Value = ciborium::from_reader(ctx.params.data.as_slice()).unwrap();
        let name = req
            .as_map()
            .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("name")))
            .and_then(|(_, v)| v.as_text())
            .unwrap()
            .to_string();
        let d = HandlerContextDispatcher::new(ctx).expect("a dispatcher");
        let r = d
            .execute(
                "system/handler",
                "register",
                register_params(&ctx.params),
                ExecuteOptions {
                    resource: Some(ResourceTarget {
                        targets: vec![format!("system/handler/app/p/{name}")],
                        exclude: vec![],
                    }),
                    ..Default::default()
                },
            )
            .await
            .expect("register answers");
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
        "registrar"
    }
    fn operations(&self) -> &[&str] {
        &["probe"]
    }
    fn internal_scope(&self) -> Option<Vec<GrantEntry>> {
        Some(vec![GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["system/handler".into()]),
            resources: PathScope::new(vec!["system/handler/app/p/*".into()]),
            operations: IdScope::new(vec!["register".into()]),
            peers: None,
            constraints: None,
            allowances: None,
        }])
    }
}

/// `system/tree` `get` on `app/*` — beyond anything H holds.
fn wide() -> Vec<GrantEntry> {
    vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec!["app/*".into()]),
        operations: IdScope::new(vec!["get".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }]
}

/// H's request: the name to register and the scope to ask for.
fn probe(name: &str, scope: &[GrantEntry]) -> Entity {
    let mut map = vec![(entity_ecf::text("name"), entity_ecf::text(name))];
    if !scope.is_empty() {
        map.push((
            entity_ecf::text("requested_scope"),
            entity_ecf::Value::Array(
                scope
                    .iter()
                    .map(entity_capability::encode_grant_entry)
                    .collect::<Result<_, _>>()
                    .unwrap(),
            ),
        ));
    }
    Entity::new(
        "app/registrar/request",
        entity_ecf::to_ecf(&entity_ecf::Value::Map(map)),
    )
    .unwrap()
}

/// The register-request a probe asks for: a manifest, and the scope.
fn register_params(probe: &Entity) -> Entity {
    let req: ciborium::Value = ciborium::from_reader(probe.data.as_slice()).unwrap();
    let mut map = vec![(
        entity_ecf::text("manifest"),
        entity_ecf::Value::Map(vec![
            (entity_ecf::text("name"), entity_ecf::text("installed")),
            (
                entity_ecf::text("operations"),
                entity_ecf::Value::Map(vec![]),
            ),
        ]),
    )];
    if let Some((_, scope)) = req.as_map().and_then(|m| {
        m.iter()
            .find(|(k, _)| k.as_text() == Some("requested_scope"))
    }) {
        map.push((entity_ecf::text("requested_scope"), scope.clone()));
    }
    Entity::new(
        "system/handler/register-request",
        entity_ecf::to_ecf(&entity_ecf::Value::Map(map)),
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
async fn f17_a_register_a_handler_makes_on_its_own_behalf_is_bounded_by_its_grant() {
    let peer = PeerBuilder::new()
        .identity_keypair(IdentityKeypair::Ed25519(Keypair::from_seed([0x17; 32])))
        .handler(Arc::new(Registrar))
        .build()
        .unwrap();
    let pid = peer.peer_id().to_string();
    let index = peer.shared().location_index.clone();
    let store = peer.shared().content_store.clone();
    let grant_at = |pattern: &str| format!("/{pid}/system/capability/grants/{pattern}");
    let h_grant = index
        .lookup(&grant_at(H))
        .await
        .unwrap()
        .expect("build seeds H's grant");
    let minted_under_of = |pattern: String| {
        let index = index.clone();
        let store = store.clone();
        async move {
            let h = index.lookup(&pattern).await.unwrap()?;
            let grant = store.load(&h).await.unwrap().unwrap();
            Some(
                entity_capability::CapabilityToken::from_entity(&grant)
                    .unwrap()
                    .minted_under,
            )
        }
    };
    let run = |name: &'static str, scope: Vec<GrantEntry>| {
        let peer = &peer;
        async move {
            let r = peer
                .execute_with_options(H, "probe", probe(name, &scope), ExecuteOptions::default())
                .await
                .expect("H answers");
            assert_eq!(r.status, 200, "H ran: {:?}", r.result);
            answer(&r.result)
        }
    };

    // F-17: beyond H's grant.
    assert_eq!(
        run("wide", wide()).await,
        (403, "scope_exceeds_authority".to_string()),
        "F-17: bounded by H's own grant, the authority its access runs under"
    );
    assert_eq!(
        minted_under_of(grant_at("app/p/wide")).await,
        None,
        "F-17: nothing installed"
    );

    // Within H's grant: installed, and minted under H's grant.
    assert_eq!(run("narrow", vec![]).await, (200, String::new()));
    assert_eq!(
        minted_under_of(grant_at("app/p/narrow")).await,
        Some(Some(h_grant)),
        "rule 3: what H registers on its own behalf ends with H's grant"
    );

    // CONTROL: the peer's own act.
    let own = peer
        .execute_with_options(
            "system/handler",
            "register",
            register_params(&probe("own", &wide())),
            ExecuteOptions {
                resource: Some(ResourceTarget {
                    targets: vec!["system/handler/app/p/own".into()],
                    exclude: vec![],
                }),
                ..Default::default()
            },
        )
        .await
        .expect("register answers");
    assert_eq!(own.status, 200, "CONTROL: the peer's own act installs");
    assert_eq!(
        minted_under_of(grant_at("app/p/own")).await,
        Some(None),
        "CONTROL: the peer's own act carries no `minted_under`"
    );
}
