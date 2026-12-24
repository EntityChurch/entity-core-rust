//! ⛔ **`validate` descends what a member declares, and a failure inside a
//! member names that TOP-LEVEL member** (core §3.10, `PROPOSAL-POST-0.8.4-M`
//! DRAFT 1 M3 and §6 row VIOLATION-FIELD-1; go `-09-e` G-09e-6).
//!
//! `validate/vf-outer` declares `rec` a `validate/vf-inner` (a record,
//! `{x: primitive/uint}`), `list` an `array_of` it, `dict` a `map_of` it, and
//! `ext` a `validate/vf-derived` (which `extends` `vf-inner` and adds `y`).
//! Each arm puts ONE member wrong and expects `valid: false` with a violation
//! whose `field` is that member's name — never a dotted path:
//!
//! - **CONTROL (VIOLATION-FIELD-1's):** `rec` a string where a record is
//!   declared. Before this, `valid: true`: the check descended nothing.
//! - `rec.x` a string where `primitive/uint` is declared (the row's input);
//! - an element of `list`, a value of `dict`, and `ext`'s inherited `x`;
//! - **POSITIVE CONTROL:** every member right → `valid: true`, no violation.
//!
//! Over the wire, with the types installed by `system/tree:put` as go's row
//! installs them. Only `valid` and `field` are asserted (M3: which violations,
//! their order and `reason` are not compared).
#![cfg(all(not(target_arch = "wasm32"), feature = "type-system"))]

use std::collections::HashMap;
use std::sync::Arc;

use ciborium::Value;
use entity_capability::{GrantEntry, IdScope, PathScope, ResourceTarget};
use entity_crypto::{IdentityKeypair, Keypair};
use entity_ecf::{text, ValueExt};
use entity_entity::Entity;
use entity_hash::Hash;
use entity_peer::remote::{self, RemoteEndpoint as _};
use entity_peer::transport::{
    Connector as _, MemoryConnector, MemoryListener, MemoryTransportRegistry,
};
use entity_peer::{Peer, PeerBuilder};

const SERVER_SEED: u8 = 0xa6;
const CLIENT_SEED: u8 = 0xa7;

fn wildcard() -> Vec<(String, Vec<GrantEntry>)> {
    vec![(
        "default".to_string(),
        vec![GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["*".into()]),
            resources: PathScope::new(vec!["*".into()]),
            operations: IdScope::new(vec!["*".into()]),
            peers: Some(IdScope::all()),
            constraints: None,
            allowances: None,
        }],
    )]
}

struct Server {
    _peer: Peer,
    pid: String,
    registry: Arc<MemoryTransportRegistry>,
    task: tokio::task::JoinHandle<()>,
}

async fn start() -> Server {
    let registry = MemoryTransportRegistry::new();
    let peer = PeerBuilder::new()
        .keypair(Keypair::from_seed([SERVER_SEED; 32]))
        .with_seed_policy(wildcard())
        .build()
        .unwrap();
    let pid = peer.peer_id().to_string();
    let shared = peer.shared();
    let listener = MemoryListener::bind(pid.clone(), registry.clone()).unwrap();
    peer.start_engines(&shared);
    let task = tokio::spawn(async move {
        let _ = entity_peer::server::run(listener, shared).await;
    });
    tokio::task::yield_now().await;
    Server {
        _peer: peer,
        pid,
        registry,
        task,
    }
}

fn client() -> IdentityKeypair {
    IdentityKeypair::Ed25519(Keypair::from_seed([CLIENT_SEED; 32]))
}

async fn connect(server: &Server) -> remote::RemoteConnection {
    let conn = MemoryConnector::new(server.registry.clone())
        .connect(&format!("memory://{}", server.pid))
        .await
        .unwrap();
    remote::perform_connect(conn, &client(), entity_hash::HASH_ALGORITHM_SHA256)
        .await
        .unwrap()
}

/// One EXECUTE over the wire: `(status, result)`.
async fn execute(
    server: &Server,
    link: &remote::RemoteConnection,
    rid: &str,
    handler: &str,
    operation: &str,
    params: &Entity,
    resource: Option<String>,
) -> (u32, Entity) {
    let cap = link
        .auth_included
        .values()
        .find(|e| e.entity_type == entity_types::TYPE_CAP_TOKEN)
        .expect("the handshake granted a token")
        .clone();
    let carried: HashMap<Hash, Entity> = link.auth_included.clone();
    let rt = resource.map(|p| ResourceTarget {
        targets: vec![p],
        exclude: vec![],
    });
    let envelope = remote::build_authenticated_execute(
        &client(),
        &cap,
        &carried,
        &HashMap::new(),
        rid,
        &format!("/{}/{handler}", server.pid),
        &server.pid,
        operation,
        params,
        rt.as_ref(),
        None,
        None,
        entity_hash::default_hash_format(),
    )
    .unwrap();
    let resp = link
        .dispatch_raw(rid.to_string(), entity_wire::encode_envelope(&envelope))
        .await
        .unwrap();
    (resp.status, resp.result)
}

/// The inline `{type, data, content_hash}` an entity takes in `params`.
fn inline(e: &Entity) -> Value {
    let data: Value = ciborium::from_reader(e.data.as_slice()).unwrap();
    Value::Map(vec![
        (
            text("content_hash"),
            Value::Bytes(e.content_hash.to_bytes().to_vec()),
        ),
        (text("data"), data),
        (text("type"), text(&e.entity_type)),
    ])
}

fn spec(entries: Vec<(&str, Value)>) -> Value {
    Value::Map(entries.into_iter().map(|(k, v)| (text(k), v)).collect())
}

async fn install(server: &Server, link: &remote::RemoteConnection, def: Value) {
    let name = def
        .get("name")
        .and_then(|v| v.as_text())
        .unwrap()
        .to_string();
    let entity = Entity::new(entity_types::TYPE_TYPE, entity_ecf::to_ecf(&def)).unwrap();
    let params = Entity::new(
        entity_types::TYPE_TREE_PUT_REQ,
        entity_ecf::to_ecf(&Value::Map(vec![(text("entity"), inline(&entity))])),
    )
    .unwrap();
    let (status, result) = execute(
        server,
        link,
        &format!("install-{name}"),
        "system/tree",
        "put",
        &params,
        Some(format!("/{}/system/type/{name}", server.pid)),
    )
    .await;
    assert_eq!(status, 200, "setup: install {name}: {result:?}");
}

/// `validate` of a `validate/vf-outer` holding `data`: `(valid, fields named)`.
async fn validate(
    server: &Server,
    link: &remote::RemoteConnection,
    rid: &str,
    data: Value,
) -> (bool, Vec<String>) {
    let subject = Entity::new("validate/vf-outer", entity_ecf::to_ecf(&data)).unwrap();
    let params = Entity::new(
        entity_types::TYPE_VALIDATE_REQ,
        entity_ecf::to_ecf(&Value::Map(vec![(text("entity"), inline(&subject))])),
    )
    .unwrap();
    let (status, result) =
        execute(server, link, rid, "system/type", "validate", &params, None).await;
    assert_eq!(status, 200, "a typing verdict is a 200: {result:?}");
    assert_eq!(result.entity_type, entity_types::TYPE_VALIDATE_RES);
    let v: Value = ciborium::from_reader(result.data.as_slice()).unwrap();
    let valid = v
        .get("valid")
        .and_then(|v| v.as_bool())
        .expect("valid is a bool");
    let fields = v
        .get("violations")
        .and_then(|v| v.as_array())
        .map(|vs| {
            vs.iter()
                .map(|v| {
                    v.get("field")
                        .and_then(|f| f.as_text())
                        .unwrap()
                        .to_string()
                })
                .collect()
        })
        .unwrap_or_default();
    (valid, fields)
}

fn inner(x: Value) -> Value {
    spec(vec![("x", x)])
}

#[tokio::test]
async fn violation_field_1_a_nested_failure_names_the_top_level_member() {
    let server = start().await;
    let link = connect(&server).await;
    let uint = || spec(vec![("type_ref", text("primitive/uint"))]);
    let of = |name: &str| spec(vec![("type_ref", text(name))]);
    let optional = |mut s: Value| {
        if let Value::Map(m) = &mut s {
            m.push((text("optional"), Value::Bool(true)));
        }
        s
    };

    install(
        &server,
        &link,
        spec(vec![
            ("name", text("validate/vf-inner")),
            ("fields", spec(vec![("x", uint())])),
        ]),
    )
    .await;
    install(
        &server,
        &link,
        spec(vec![
            ("name", text("validate/vf-derived")),
            ("extends", text("validate/vf-inner")),
            (
                "fields",
                spec(vec![(
                    "y",
                    spec(vec![("type_ref", text("primitive/string"))]),
                )]),
            ),
        ]),
    )
    .await;
    install(
        &server,
        &link,
        spec(vec![
            ("name", text("validate/vf-outer")),
            (
                "fields",
                spec(vec![
                    ("rec", of("validate/vf-inner")),
                    (
                        "list",
                        optional(spec(vec![("array_of", of("validate/vf-inner"))])),
                    ),
                    (
                        "dict",
                        optional(spec(vec![("map_of", of("validate/vf-inner"))])),
                    ),
                    ("ext", optional(of("validate/vf-derived"))),
                ]),
            ),
        ]),
    )
    .await;

    let good = || inner(Value::Integer(7.into()));
    let derived_good = || spec(vec![("x", Value::Integer(1.into())), ("y", text("ok"))]);

    // POSITIVE CONTROL: every member of its declared type.
    let all_right = spec(vec![
        ("rec", good()),
        ("list", Value::Array(vec![good(), good()])),
        ("dict", spec(vec![("a.b", good())])),
        ("ext", derived_good()),
    ]);
    assert_eq!(
        validate(&server, &link, "vf-ok", all_right).await,
        (true, vec![]),
        "POSITIVE CONTROL: an entity whose every member is of its declared type is valid"
    );

    let arms: Vec<(&str, &str, Value)> = vec![
        (
            "CONTROL: the member itself not a record",
            "rec",
            spec(vec![("rec", text("not-a-record"))]),
        ),
        (
            "a member inside the record of the wrong type",
            "rec",
            spec(vec![("rec", inner(text("not-a-uint")))]),
        ),
        (
            "an array_of element of the wrong type",
            "list",
            spec(vec![
                ("rec", good()),
                ("list", Value::Array(vec![good(), inner(text("no"))])),
            ]),
        ),
        (
            "a map_of value of the wrong type, under a key holding '.'",
            "dict",
            spec(vec![
                ("rec", good()),
                ("dict", spec(vec![("a.b", inner(text("no")))])),
            ]),
        ),
        (
            "a member inherited through extends of the wrong type",
            "ext",
            spec(vec![
                ("rec", good()),
                ("ext", spec(vec![("x", text("no")), ("y", text("ok"))])),
            ]),
        ),
    ];
    for (i, (arm, member, data)) in arms.into_iter().enumerate() {
        let (valid, fields) = validate(&server, &link, &format!("vf-{i}"), data).await;
        assert!(
            !valid,
            "{arm}: valid:true; want valid:false (core §3.10, -M M3)"
        );
        assert!(
            fields.iter().any(|f| f == member),
            "{arm}: no violation names field {member:?} (got {fields:?}); the top-level \
             member's name, never a dotted path"
        );
        assert!(
            fields.iter().all(|f| f == member),
            "{arm}: a violation names another field (got {fields:?})"
        );
    }
    server.task.abort();
}
