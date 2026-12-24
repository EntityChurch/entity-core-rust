//! ⛔ **An entity-native handler's act on the caller's behalf is ceilinged by
//! its SERVE BOUND — its `max_scope` when declared, its grant when not — and the
//! bound is matched on its grants, never type-tested** (core 0.8.4.20 §6.1 and
//! §6.3; `-C` Amendment 10 row 70 and Amendment 9 row 65; arch `-21-i` A-21i-2).
//!
//! §6.1: *"An impure operation the expression performs on the caller's behalf
//! is §6.8 row 1: the caller's capability MUST also cover it, and the ceiling is
//! the handler's serve bound (§6.8): its `max_scope` when declared, and this same
//! grant when not."* The act is a `compute/apply` under the capability the
//! expression supplies (the E1 `caller_capability` binding).
//!
//! On the REAL road: a wire `EXECUTE` from a caller whose capability covers
//! everything, into a registered entity-native handler whose own grant G reads
//! `app/g/*` and whose `max_scope` M reads `app/m/*`; its expression is a tree
//! `get` of a target under the caller's capability, and the answer is the entity
//! bound there (admitted) or a `compute/error` (refused).
//!
//! | `max_scope` | target | expects |
//! |---|---|---|
//! | M | `app/m/x` (in M, not G) | admitted (row 70) |
//! | M | `app/g/x` (in G, not M) | refused (row 65's refused half) |
//! | none | `app/m/x` | refused: the ceiling is G |
//! | none | `app/g/x` | admitted (control) |
//!
//! Every row runs on both roads into the handler: the wire, and this peer's own
//! dispatch under the caller's capability (the handler a sub-dispatch's child),
//! because each road builds the handler's sub-dispatch function itself.
//!
//! **Measured before the fix:** rows 1 and 2 answered the other way round. Both
//! the evaluator's check on the supplied capability (`resolve_apply_capability`)
//! and the dispatch layer's ceiling on the sub-dispatch it makes read the
//! handler's grant whatever `max_scope` said, so row 1 needs both moved.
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

fn texts(items: &[&str]) -> Value {
    Value::Array(items.iter().map(|s| entity_ecf::text(*s)).collect())
}

/// One `system/tree get` scope entry over `resource`, as a manifest spells it.
fn tree_get(resource: &str) -> Value {
    canonical(vec![
        (
            "handlers",
            canonical(vec![("include", texts(&["system/tree"]))]),
        ),
        ("operations", canonical(vec![("include", texts(&["get"]))])),
        (
            "resources",
            canonical(vec![("include", texts(&[resource]))]),
        ),
    ])
}

/// The caller's capability covers everything here (a foreign peer, so `peers`
/// is spelled): it covers every target, and only the ceiling can refuse.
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

impl Linked {
    async fn put(&self, bare: &str, e: Entity) -> entity_hash::Hash {
        let h = e.content_hash;
        self.peer
            .tree()
            .put_async(&format!("/{}/{}", self.pid, bare), e)
            .await
            .expect("the fixture binds");
        h
    }

    /// Register an entity-native handler at `bare` whose expression is a tree
    /// `get` of `target` under the caller's capability. Its own grant G reads
    /// `app/g/*` and its own program; `max_scope`, when given, reads `app/m/*`.
    async fn register(&self, bare: &str, target: &str, max_scope: bool) {
        let rt = entity(
            "compute/literal",
            canonical(vec![(
                "value",
                canonical(vec![(
                    "targets",
                    texts(&[&format!("/{}/{target}", self.pid)]),
                )]),
            )]),
        );
        let cap = entity(
            "compute/lookup/scope",
            canonical(vec![("name", entity_ecf::text("caller_capability"))]),
        );
        let rt_hash = self.put(&format!("{bare}/sub-0"), rt).await;
        let cap_hash = self.put(&format!("{bare}/sub-1"), cap).await;
        let apply = entity(
            "compute/apply",
            canonical(vec![
                ("path", entity_ecf::text("system/tree")),
                ("operation", entity_ecf::text("get")),
                ("resource", Value::Bytes(rt_hash.to_bytes().to_vec())),
                ("capability", Value::Bytes(cap_hash.to_bytes().to_vec())),
            ]),
        );
        let expr = format!("{bare}/expr");
        self.put(&expr, apply).await;

        let op = canonical(vec![
            ("input_type", entity_ecf::text("primitive/any")),
            ("output_type", entity_ecf::text("primitive/any")),
        ]);
        let mut manifest = vec![
            ("expression_path", entity_ecf::text(&expr)),
            ("name", entity_ecf::text(bare)),
            (
                "operations",
                Value::Map(vec![(entity_ecf::text("compute"), op)]),
            ),
            ("pattern", entity_ecf::text(bare)),
            (
                "internal_scope",
                Value::Array(vec![tree_get("app/g/*"), tree_get(&format!("{bare}/*"))]),
            ),
        ];
        if max_scope {
            manifest.push(("max_scope", Value::Array(vec![tree_get("app/m/*")])));
        }
        let request = entity(
            "system/handler/register-request",
            canonical(vec![("manifest", canonical(manifest))]),
        );
        let r = self
            .peer
            .execute_with_options(
                "system/handler",
                "register",
                request,
                ExecuteOptions {
                    resource: Some(ResourceTarget {
                        targets: vec![format!("system/handler/{bare}")],
                        exclude: vec![],
                    }),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(r.status, 200, "fixture: register admits: {:?}", r.result);
    }

    /// `compute` on the handler at `bare`, on the wire, under the caller's
    /// capability: the status and the result.
    async fn wire(&self, request_id: &str, bare: &str) -> (u32, Entity) {
        use remote::RemoteEndpoint as _;
        let envelope = remote::build_authenticated_execute(
            &self.client,
            &self.remote.capability,
            &self.remote.auth_included,
            &std::collections::HashMap::new(),
            request_id,
            &format!("/{}/{}", self.pid, bare),
            &self.pid,
            "compute",
            &entity("primitive/any", Value::Map(vec![])),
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

    /// The same, on the in-process road: `compute` dispatched by this peer
    /// under the caller's capability as a standing principal, so the handler
    /// runs as a sub-dispatch's child and its act is that child's.
    async fn local(&self, bare: &str) -> (u32, Entity) {
        // A standing principal verifies against its signature as this peer
        // holds it (CONTINUATION §4.2): file the grant's at its invariant path.
        let shared = self.peer.shared();
        let cap = self.remote.capability.content_hash;
        for e in self.remote.auth_included.values() {
            shared.content_store.put(e.clone()).unwrap();
            let signs_the_grant =
                entity_types::SignatureData::from_entity(e).is_ok_and(|sig| sig.target == cap);
            if signs_the_grant {
                self.peer
                    .tree()
                    .put_async(
                        &entity_hash::invariant_signature_path(&self.pid, &cap),
                        e.clone(),
                    )
                    .await
                    .unwrap();
            }
        }
        let r = self
            .peer
            .execute_with_options(
                bare,
                "compute",
                entity("primitive/any", Value::Map(vec![])),
                ExecuteOptions {
                    capability: Some(self.remote.capability.clone()),
                    // The grantee's identity rides with the chain, as an
                    // envelope's author does on the wire.
                    included: self
                        .remote
                        .auth_included
                        .values()
                        .cloned()
                        .chain([self.client.peer_entity().unwrap()])
                        .collect(),
                    ..Default::default()
                },
            )
            .await
            .expect("dispatch returns a result");
        (r.status, r.result)
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_entity_native_caller_behalf_act_is_ceilinged_by_the_serve_bound() {
    let link = linked(0x65, 0x70).await;
    let in_m = link
        .put(
            "app/m/x",
            entity("app/data", entity_ecf::text("in max_scope")),
        )
        .await;
    let in_g = link
        .put(
            "app/g/x",
            entity("app/data", entity_ecf::text("in the grant")),
        )
        .await;

    // (bare, target, max_scope declared, the entity the read admits, if any)
    let rows = [
        ("app/row70/m-declared-in-m", "app/m/x", true, Some(in_m)),
        ("app/row70/m-declared-in-g", "app/g/x", true, None),
        ("app/row70/none-in-m", "app/m/x", false, None),
        ("app/row70/none-in-g", "app/g/x", false, Some(in_g)),
    ];
    let mut got = Vec::new();
    for (i, (bare, target, max_scope, _)) in rows.iter().enumerate() {
        link.register(bare, target, *max_scope).await;
        let (status, wire) = link.wire(&format!("row70-{i}"), bare).await;
        assert_eq!(status, 200, "{bare} (wire): the handler runs; {wire:?}");
        let (status, local) = link.local(bare).await;
        assert_eq!(
            status, 200,
            "{bare} (in process): the handler runs; {local:?}"
        );
        got.push([("wire", wire), ("in process", local)]);
    }
    for ((bare, target, max_scope, admits), roads) in rows.iter().zip(&got) {
        for (road, result) in roads {
            let bare = format!("{bare} [{road}]");
            match admits {
                Some(h) => assert_eq!(
                    result.content_hash,
                    *h,
                    "{bare} (max_scope declared: {max_scope}): a caller-behalf read of {target} \
                 inside the serve bound is admitted — got {} {:?}",
                    result.entity_type,
                    String::from_utf8_lossy(&result.data)
                ),
                None => assert_eq!(
                    result.entity_type,
                    "compute/error",
                    "{bare} (max_scope declared: {max_scope}): a caller-behalf read of {target} \
                 outside the serve bound is refused, though the caller covers it — got \
                 {} {:?}",
                    result.entity_type,
                    String::from_utf8_lossy(&result.data)
                ),
            }
        }
    }
}
