//! ⛔ **core §6.1 *No runnable body* `[MUST]`, on the wire and on the internal
//! dispatch road** (entity-core-go `-09-j` §2 rows
//! `no_body_handler_written_into_tree_501` and
//! `expression_of_a_kind_not_evaluated_501`; §3.1 items 1–2), and **a closure an
//! entity-native handler's expression evaluates to is returned as-is** (COMPUTE
//! road draft Amendment 1 §9.1, row CX-18, go
//! `compute.cx18_a_closure_as_an_entity_native_result_is_returned_as_is`).
//!
//! §6.1: *"A handler that resolves but cannot be executed here — no
//! language-native body is bound to it and it has no `expression_path`; its
//! `expression_path` names no entity; or its expression is of a kind this peer
//! cannot evaluate — answers **501 `unsupported_operation`**, after
//! `check_permission` and the handler-grant validation — so a handler with
//! neither a body nor a valid grant answers `403 permission_denied`, except one
//! with no `expression_path`, whose `requested_scope` and `internal_scope` are
//! each absent or empty, and no grant at all, whose absent grant admits nothing
//! (§6.8) and which answers `501` (the grant-scope condition)."*
//!
//! Every row asserts the `(status, code)` PAIR. The two §6.1 rows are driven on
//! BOTH roads that resolve a handler (`dispatch_request` on the wire,
//! `make_execute_fn`'s sub-dispatch in process), because the grant-scope
//! condition is one function the two roads call and a step wired into one road
//! does not run on the other.
//!
//! **Measured before the fix:** the no-body handler answered `403
//! permission_denied` on both roads (the condition asked whether a COMPILED
//! handler declared no scope, and a handler written into the tree is not
//! compiled); the expression of a kind not evaluated answered `400
//! invalid_expression`; the closure result answered `400 invalid_expression`.
#![cfg(not(target_arch = "wasm32"))]

use entity_capability::{GrantEntry, IdScope, PathScope, ResourceTarget};
use entity_ecf::Value;
use entity_entity::Entity;
use entity_handler::ExecuteOptions;
use entity_peer::{remote, transport, Peer, PeerBuilder};

/// ECF canonical order for a map's text keys (length, then bytes).
fn canonical(mut pairs: Vec<(&str, Value)>) -> Value {
    pairs.sort_by(|(a, _), (b, _)| a.len().cmp(&b.len()).then(a.as_bytes().cmp(b.as_bytes())));
    Value::Map(
        pairs
            .into_iter()
            .map(|(k, v)| (Value::Text(k.to_string()), v))
            .collect(),
    )
}

fn entity(ty: &str, data: Value) -> Entity {
    Entity::new(ty, entity_ecf::to_ecf(&data)).unwrap()
}

fn empty_params() -> Entity {
    entity("primitive/any", Value::Map(vec![]))
}

fn literal(n: i64) -> Entity {
    entity(
        "compute/literal",
        canonical(vec![("value", entity_ecf::integer(n))]),
    )
}

/// Everything on this peer, for the one client (a foreign peer, so `peers`
/// is spelled): the rows are about the handler step, so the caller's scope
/// refuses nothing.
fn everything() -> Vec<GrantEntry> {
    vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["*".into()]),
        resources: PathScope::new(vec!["*".into()]),
        operations: IdScope::new(vec!["*".into()]),
        peers: Some(IdScope::all()),
        constraints: None,
        allowances: None,
    }]
}

struct Linked {
    peer: Peer,
    client: entity_crypto::IdentityKeypair,
    pid: String,
    remote: remote::RemoteConnection,
    _server: tokio::task::JoinHandle<()>,
}

async fn linked(server_seed: u8, client_seed: u8) -> Linked {
    use transport::Connector as _;
    use transport::{MemoryConnector, MemoryListener, MemoryTransportRegistry};
    let registry = MemoryTransportRegistry::new();
    let client = entity_crypto::IdentityKeypair::Ed25519(entity_crypto::Keypair::from_seed(
        [client_seed; 32],
    ));
    let peer = PeerBuilder::new()
        .identity_keypair(entity_crypto::IdentityKeypair::Ed25519(
            entity_crypto::Keypair::from_seed([server_seed; 32]),
        ))
        .with_seed_policy(vec![(client.peer_id().to_string(), everything())])
        .build()
        .unwrap();
    let pid = peer.peer_id().to_string();
    let listener = MemoryListener::bind(pid.clone(), registry.clone()).unwrap();
    let shared = peer.shared();
    peer.start_engines(&shared);
    let server = tokio::spawn(async move {
        let _ = entity_peer::server::run(listener, shared).await;
    });
    tokio::task::yield_now().await;
    let conn = MemoryConnector::new(registry.clone())
        .connect(&format!("memory://{}", pid))
        .await
        .unwrap();
    let remote = remote::perform_connect(conn, &client, entity_hash::HASH_ALGORITHM_SHA256)
        .await
        .expect("§4.0 completes and `authenticate` is admitted");
    Linked {
        peer,
        client,
        pid,
        remote,
        _server: server,
    }
}

/// The `code` of an error body, decoded by key.
fn code_of(result: &Entity) -> Option<String> {
    entity_handler::decode_error_entity(result).and_then(|(c, _)| c)
}

impl Linked {
    /// `operation` on the handler at `bare`, sent on the wire: the status and
    /// the result entity.
    async fn wire(&self, request_id: &str, bare: &str, operation: &str) -> (u32, Entity) {
        use remote::RemoteEndpoint as _;
        let envelope = remote::build_authenticated_execute(
            &self.client,
            &self.remote.capability,
            &self.remote.auth_included,
            &std::collections::HashMap::new(),
            request_id,
            &format!("/{}/{}", self.pid, bare),
            &self.pid,
            operation,
            &empty_params(),
            None,
            None,
            None,
            entity_hash::default_hash_format(),
        )
        .expect("build execute");
        let resp = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            self.remote.dispatch_raw(
                request_id.to_string(),
                entity_wire::encode_envelope(&envelope),
            ),
        )
        .await
        .expect("§4.1: every EXECUTE receives a response")
        .expect("a response, not a transport error");
        (resp.status, resp.result)
    }

    /// `operation` on the handler at `bare`, through the peer's in-process
    /// dispatch (`make_execute_fn`, the sub-dispatch road).
    async fn local(&self, bare: &str, operation: &str) -> (u32, Entity) {
        let r = self
            .peer
            .execute_with_options(bare, operation, empty_params(), ExecuteOptions::default())
            .await
            .expect("dispatch returns a result");
        (r.status, r.result)
    }

    /// Both roads' `(status, code)` for `operation` on `bare`.
    async fn both(&self, request_id: &str, bare: &str) -> [(u32, Option<String>); 2] {
        let (ws, wr) = self.wire(request_id, bare, "compute").await;
        let (ls, lr) = self.local(bare, "compute").await;
        [(ws, code_of(&wr)), (ls, code_of(&lr))]
    }

    async fn put(&self, bare: &str, e: Entity) {
        self.peer
            .tree()
            .put_async(&format!("/{}/{}", self.pid, bare), e)
            .await
            .expect("the fixture binds");
    }

    /// `system/handler:register` an entity-native handler at `pattern` over
    /// `expression_path`, declaring no scope (a pure handler), its `compute`
    /// operation typed `primitive/any` both ways — go's
    /// `registerHandlerEmptyScope`.
    async fn register(&self, pattern: &str, expression_path: &str) {
        let op = canonical(vec![
            ("input_type", entity_ecf::text("primitive/any")),
            ("output_type", entity_ecf::text("primitive/any")),
        ]);
        let manifest = canonical(vec![
            ("expression_path", entity_ecf::text(expression_path)),
            ("name", entity_ecf::text(pattern)),
            (
                "operations",
                Value::Map(vec![(entity_ecf::text("compute"), op)]),
            ),
            ("pattern", entity_ecf::text(pattern)),
        ]);
        let request = entity(
            "system/handler/register-request",
            canonical(vec![("manifest", manifest)]),
        );
        let r = self
            .peer
            .execute_with_options(
                "system/handler",
                "register",
                request,
                ExecuteOptions {
                    resource: Some(ResourceTarget {
                        targets: vec![format!("system/handler/{pattern}")],
                        exclude: vec![],
                    }),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(r.status, 200, "fixture: register admits: {:?}", r.result);
    }
}

fn pair(s: u32, c: &str) -> (u32, Option<String>) {
    (s, Some(c.to_string()))
}

/// **`no_body_handler_written_into_tree_501`** — a `system/handler` with no
/// `expression_path` and no scope, written straight into the tree (not through
/// `register`, so no grant and no body): `501 unsupported_operation` on both
/// roads, never `403 permission_denied` (its absent grant admits nothing,
/// §6.8 item 1) and never `404` (a handler resolves). Control: before the write
/// the path answers `404 handler_not_found`. Arm: the same handler declaring an
/// `internal_scope` is still `403 permission_denied` — the condition is the
/// grant scope, not the shape.
#[tokio::test(flavor = "multi_thread")]
async fn a_handler_written_into_the_tree_with_no_body_and_no_scope_is_501_on_both_roads() {
    let link = linked(0xA1, 0xA2).await;
    let bare = "app/validate/entity-native/no-body";
    let control = link.both("nb-control", bare).await;
    assert_eq!(
        control,
        [
            pair(404, "handler_not_found"),
            pair(404, "handler_not_found")
        ],
        "control: nothing resolves at {bare} before the write"
    );

    link.put(
        bare,
        entity(
            "system/handler",
            canonical(vec![(
                "interface",
                entity_ecf::text(format!("system/handler/{bare}")),
            )]),
        ),
    )
    .await;
    assert_eq!(
        link.both("nb-main", bare).await,
        [
            pair(501, "unsupported_operation"),
            pair(501, "unsupported_operation")
        ],
        "[wire, internal]: core §6.1 No runnable body — no body, no expression_path, an \
         empty grant scope and no grant (§6.8 item 1's grant-scope condition)"
    );

    let scoped = "app/validate/entity-native/no-body-scoped";
    let internal_scope = Value::Array(vec![canonical(vec![
        (
            "handlers",
            canonical(vec![(
                "include",
                Value::Array(vec![entity_ecf::text("system/tree")]),
            )]),
        ),
        (
            "operations",
            canonical(vec![(
                "include",
                Value::Array(vec![entity_ecf::text("get")]),
            )]),
        ),
        (
            "resources",
            canonical(vec![(
                "include",
                Value::Array(vec![entity_ecf::text("/*/*")]),
            )]),
        ),
    ])]);
    link.put(
        scoped,
        entity(
            "system/handler",
            canonical(vec![
                (
                    "interface",
                    entity_ecf::text(format!("system/handler/{scoped}")),
                ),
                ("internal_scope", internal_scope),
            ]),
        ),
    )
    .await;
    assert_eq!(
        link.both("nb-scoped", scoped).await,
        [
            pair(403, "permission_denied"),
            pair(403, "permission_denied")
        ],
        "[wire, internal]: a handler declaring a scope with no grant is refused, \
         body or none (§6.8 item 1)"
    );

    // And one WITH an `expression_path`, no scope, no grant: an entity-native
    // handler, never in the exception — its grant is the only evidence its code
    // came through `register` (§6.8 item 1), so `403`, whether or not anything
    // is bound at the path.
    let native = "app/validate/entity-native/no-grant";
    link.put(&format!("{native}/expr"), literal(5)).await;
    link.put(
        native,
        entity(
            "system/handler",
            canonical(vec![
                (
                    "expression_path",
                    entity_ecf::text(format!("{native}/expr")),
                ),
                (
                    "interface",
                    entity_ecf::text(format!("system/handler/{native}")),
                ),
            ]),
        ),
    )
    .await;
    assert_eq!(
        link.both("nb-native", native).await,
        [
            pair(403, "permission_denied"),
            pair(403, "permission_denied")
        ],
        "[wire, internal]: an entity-native handler with no grant is refused (§6.8 item 1)"
    );
}

/// **`expression_of_a_kind_not_evaluated_501`** — a registered entity-native
/// handler whose `expression_path` holds an entity that is not an expression
/// (`primitive/any`): `501 unsupported_operation` on both roads, never `400
/// invalid_expression` — the caller sent no expression. Control: re-registered
/// over `literal(5)`, it answers `5`.
#[tokio::test(flavor = "multi_thread")]
async fn an_expression_of_a_kind_not_evaluated_is_501_on_both_roads() {
    let link = linked(0xA3, 0xA4).await;
    let bare = "app/validate/entity-native/kind";
    let expr = format!("{bare}/expr");
    link.put(
        &expr,
        entity(
            "primitive/any",
            canonical(vec![("note", entity_ecf::text("not an expression"))]),
        ),
    )
    .await;
    link.register(bare, &expr).await;
    assert_eq!(
        link.both("kind-main", bare).await,
        [
            pair(501, "unsupported_operation"),
            pair(501, "unsupported_operation")
        ],
        "[wire, internal]: core §6.1 No runnable body — an expression of a kind this \
         peer cannot evaluate"
    );

    let control = "app/validate/entity-native/kind-control";
    let expr = format!("{control}/expr");
    link.put(&expr, literal(5)).await;
    link.register(control, &expr).await;
    let (status, result) = link.wire("kind-control", control, "compute").await;
    assert_eq!(
        (status, result.entity_type.as_str(), result.data.clone()),
        (
            200,
            "primitive/any",
            entity_ecf::to_ecf(&entity_ecf::integer(5))
        ),
        "control: over literal(5) the handler evaluates: {:?}",
        code_of(&result)
    );
}

/// **CX-18** — an entity-native handler whose recorded expression evaluates to
/// `lambda() literal(1)`: `200` with the materialized `compute/closure`
/// entity, never `400 invalid_expression` (COMPUTE road draft Am. 1 §9.1: *"A
/// closure the evaluation returns as its result is returned as-is, as any
/// entity result is (§3.2, E1)"*). Control: the same handler over `literal(1)`
/// answers `200` with the wrapped primitive.
#[tokio::test(flavor = "multi_thread")]
async fn cx18_a_closure_as_an_entity_native_result_is_returned_as_is() {
    let link = linked(0xA5, 0xA6).await;
    let one = literal(1);
    let lambda = entity(
        "compute/lambda",
        canonical(vec![
            ("body", Value::Bytes(one.content_hash.to_bytes().to_vec())),
            ("params", Value::Array(vec![])),
        ]),
    );

    let control = "app/validate/compute-cx18/ctl";
    link.put(&format!("{control}/expr"), one.clone()).await;
    link.register(control, &format!("{control}/expr")).await;
    let (status, result) = link.wire("cx18-ctl", control, "compute").await;
    assert_eq!(
        (status, result.entity_type.as_str(), result.data.clone()),
        (
            200,
            "primitive/any",
            entity_ecf::to_ecf(&entity_ecf::integer(1))
        ),
        "control: over literal(1) the handler answers 200 with 1: {:?}",
        code_of(&result)
    );

    let main = "app/validate/compute-cx18/main";
    link.put(&format!("{main}/sub-0"), one.clone()).await;
    link.put(&format!("{main}/expr"), lambda).await;
    link.register(main, &format!("{main}/expr")).await;
    let (status, result) = link.wire("cx18-main", main, "compute").await;
    assert_eq!(
        (status, result.entity_type.as_str()),
        (200, "compute/closure"),
        "over lambda() literal(1): want 200 with the compute/closure entity, never 400 \
         invalid_expression — got {:?}",
        code_of(&result)
    );
    let data: Value = ciborium::from_reader(result.data.as_slice()).unwrap();
    let field = |k: &str| {
        data.as_map()
            .and_then(|m| m.iter().find(|(key, _)| key.as_text() == Some(k)))
            .map(|(_, v)| v.clone())
    };
    assert_eq!(
        (field("body"), field("params")),
        (
            Some(Value::Bytes(one.content_hash.to_bytes().to_vec())),
            Some(Value::Array(vec![]))
        ),
        "the closure returned closes over literal(1), no params: {data:?}"
    );
}
