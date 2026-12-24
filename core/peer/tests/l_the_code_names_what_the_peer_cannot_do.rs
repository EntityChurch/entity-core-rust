//! ⛔ **Core post-0.8.4 `-L` (DRAFT 1) §6 and `-K` K2's CHAIN-PASS-3, on the
//! wire, at the request path** — the satisfaction mode both proposals name.
//! Every row drives the dispatcher over a session (member types, the
//! signature step, the chain step and everything after run), asserts the
//! `(status, code)` PAIR, and carries a control on the same peer.
//!
//! | row | input | answer |
//! |---|---|---|
//! | PARAMS-FMT-1 | `params.content_hash` under `0x02` | `400 unsupported_content_hash_format`, naming its envelope |
//! | (control) | `params.content_hash` under SHA-256, not binding | `400 invalid_request` |
//! | PARAMS-FMT-2 | as -1, and `uri` not text | `400 invalid_request` (malformed wins) |
//! | PARAMS-FMT order | as -1, and the request's signature forged | `400 unsupported_content_hash_format` (member types first) |
//! | KEYTYPE-AUTHOR-1 | an ML-DSA-65 `author`, its grantee not the author | `400 unsupported_key_type`, naming its envelope |
//! | (control) | the same, the author not carried | `401 authentication_failed` |
//! | KEYTYPE-GRANTER-1 | a single-sig ML-DSA-65 granter at the leaf, the leaf expired | `400 unsupported_key_type` |
//! | (control) | an Ed25519 granter, its signature tampered | `403 capability_denied` |
//! | KEYTYPE-MULTI-1 | 2-of-3, the ML-DSA-65 signer listed first and "signed" | served |
//! | (control) | the Ed25519 co-signature removed | `403 capability_denied` |
//! | CHAIN-PASS-3 | L0's grantee under `0x02`, the leaf's granter `h'80'` | `400 unsupported_content_hash_format` |
//! | (control) | L0's grantee well-formed | `403 capability_denied` |
//! | CHAIN-PASS-3, grantee twin | L0's grantee `h'80'`, the leaf's granter under `0x02` | `400 unsupported_content_hash_format` |
//! | (control) | the leaf's granter well-formed | `403 capability_denied` |
//! | collection before pass 1 | the leaf's `expires_at: -1`, L0's `parent` under `0x02` | `400 unsupported_content_hash_format` |
//! | (control) | L0's `parent` absent | `403 capability_denied` |
//!
//! **Failed before this file's commit:** PARAMS-FMT-1 `400 invalid_request`;
//! KEYTYPE-AUTHOR-1 and -GRANTER-1 `400 verification_failed` (a label
//! `KeyType::from_label` does not know reached the wire as `Invalid` with the
//! 400 catch-all); CHAIN-PASS-3 and its two twins `403 capability_denied`
//! (a link decoded whole at collection).
#![allow(clippy::disallowed_methods)]
#![cfg(not(target_arch = "wasm32"))]

use std::collections::HashMap;
use std::sync::Arc;

use entity_capability::{
    CapabilityToken, GrantEntry, Granter, IdScope, MultiGranter, PathScope, ResourceTarget,
};
use entity_crypto::{IdentityKeypair, Keypair};
use entity_entity::{Entity, Envelope};
use entity_hash::Hash;
use entity_peer::remote::{self, RemoteEndpoint as _};
use entity_peer::transport::{
    Connector as _, MemoryConnector, MemoryListener, MemoryTransportRegistry,
};
use entity_peer::{PeerBuilder, PeerShared};

const SEEDED: &str = "l/seeded";

struct Server {
    kp: Keypair,
    pid: String,
    shared: Arc<PeerShared>,
    registry: Arc<MemoryTransportRegistry>,
    task: tokio::task::JoinHandle<()>,
}

async fn start(seed: u8) -> Server {
    let registry = MemoryTransportRegistry::new();
    let peer = PeerBuilder::new()
        .keypair(Keypair::from_seed([seed; 32]))
        .with_seed_policy(vec![(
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
        )])
        .build()
        .unwrap();
    let pid = peer.peer_id().to_string();
    let shared = peer.shared();
    let seeded = Entity::new("test/l", entity_ecf::to_ecf(&entity_ecf::text("x"))).unwrap();
    let h = shared.content_store.put(seeded).unwrap();
    shared.location_index.set(&format!("/{pid}/{SEEDED}"), h);
    let listener = MemoryListener::bind(pid.clone(), registry.clone()).unwrap();
    peer.start_engines(&shared);
    let s = shared.clone();
    let task = tokio::spawn(async move {
        let _ = entity_peer::server::run(listener, s).await;
    });
    tokio::task::yield_now().await;
    Server {
        kp: Keypair::from_seed([seed; 32]),
        pid,
        shared,
        registry,
        task,
    }
}

fn client(seed: u8) -> IdentityKeypair {
    IdentityKeypair::Ed25519(Keypair::from_seed([seed; 32]))
}

async fn connect(server: &Server, who: &IdentityKeypair) -> remote::RemoteConnection {
    let conn = MemoryConnector::new(server.registry.clone())
        .connect(&format!("memory://{}", server.pid))
        .await
        .unwrap();
    remote::perform_connect(conn, who, entity_hash::HASH_ALGORITHM_SHA256)
        .await
        .expect("handshake")
}

fn identity_of(kp: &Keypair) -> Entity {
    entity_types::PeerData {
        public_key: kp.public_key_bytes().to_vec(),
        key_type: "ed25519".into(),
    }
    .to_entity()
    .unwrap()
}

/// A `system/peer` with `key_type: "ml-dsa-65"` — allocated (§1.5), verified
/// by no peer (§7.3). Its key is ML-DSA-65's public-key width of filler.
fn ml_dsa_identity(fill: u8) -> Entity {
    entity_types::PeerData {
        public_key: vec![fill; 1952],
        key_type: "ml-dsa-65".into(),
    }
    .to_entity()
    .unwrap()
}

fn signature(target: Hash, signer: Hash, bytes: Vec<u8>) -> Entity {
    entity_types::SignatureData {
        target,
        signer,
        signature: bytes,
    }
    .to_entity()
    .unwrap()
}

fn sign(kp: &Keypair, signer: Hash, target: Hash) -> Entity {
    signature(target, signer, kp.sign(&target.to_bytes()).to_vec())
}

/// A signature "by" an identity whose key type nothing verifies: ML-DSA-65's
/// signature width of filler.
fn garbage_signature(target: Hash, signer: Hash) -> Entity {
    signature(target, signer, vec![0x33; 3309])
}

/// `0x02` with a 64-byte digest: a format code this peer does not run (go's
/// `reservedAddress`).
fn unrun_hash() -> Hash {
    Hash::new(0x02, [0x5a; 64])
}

fn unrun_bytes() -> ciborium::Value {
    ciborium::Value::Bytes(unrun_hash().to_bytes())
}

/// Bytes that are no `system/hash`: a truncated varint.
fn malformed_bytes() -> ciborium::Value {
    ciborium::Value::Bytes(vec![0x80])
}

/// Covers every handler, resource, operation and peer (`/*/*`, never bare `*`).
fn token(granter: Hash, grantee: Hash, parent: Option<Hash>) -> CapabilityToken {
    CapabilityToken {
        minted_under: None,
        grants: vec![GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["/*/*".into()]),
            resources: PathScope::new(vec!["/*/*".into()]),
            operations: IdScope::all(),
            peers: Some(IdScope::all()),
            constraints: None,
            allowances: None,
        }],
        granter: Granter::Single(granter),
        grantee,
        parent,
        created_at: entity_capability::wall_clock_ms() - 60_000,
        expires_at: Some(entity_capability::wall_clock_ms() + 3_600_000),
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    }
}

/// `t` encoded with each `(key, value)` set to the raw CBOR value (removed
/// when `None`), keys in canonical order.
fn with_raw(t: &CapabilityToken, edits: &[(&str, Option<ciborium::Value>)]) -> Entity {
    let base = t.to_entity().unwrap();
    let v: ciborium::Value = ciborium::from_reader(base.data.as_slice()).unwrap();
    let mut map = v.into_map().unwrap();
    for (key, value) in edits {
        map.retain(|(k, _)| k.as_text() != Some(key));
        if let Some(value) = value {
            map.push((ciborium::Value::Text((*key).into()), value.clone()));
        }
    }
    map.sort_by(|(a, _), (b, _)| {
        let (a, b) = (a.as_text().unwrap(), b.as_text().unwrap());
        (a.len(), a).cmp(&(b.len(), b))
    });
    let mut data = Vec::new();
    ciborium::ser::into_writer(&ciborium::Value::Map(map), &mut data).unwrap();
    Entity::new("system/capability/token", data).unwrap()
}

async fn record(server: &Server, root: &Entity) {
    entity_handler::record_issuance_async(
        &server.pid,
        root,
        server.shared.content_store.as_ref(),
        server.shared.pipeline.as_ref(),
    )
    .await
    .unwrap();
}

fn get_params() -> Entity {
    Entity::new(
        "system/tree/get-params",
        entity_ecf::to_ecf(&entity_ecf::Value::Null),
    )
    .unwrap()
}

/// A `tree:get` of the seeded path, presenting `cap` with `extra` carried and
/// `params` as given (its `content_hash` as given, whether or not it binds).
fn build(
    server: &Server,
    who: &IdentityKeypair,
    link: &remote::RemoteConnection,
    cap: &Entity,
    extra: Vec<Entity>,
    params: &Entity,
    rid: &str,
) -> Envelope {
    let extra: HashMap<Hash, Entity> = extra.into_iter().map(|e| (e.content_hash, e)).collect();
    remote::build_authenticated_execute(
        who,
        cap,
        &link.auth_included,
        &extra,
        rid,
        &format!("/{}/system/tree", server.pid),
        &server.pid,
        "get",
        params,
        Some(&ResourceTarget {
            targets: vec![format!("/{}/{SEEDED}", server.pid)],
            exclude: vec![],
        }),
        None,
        None,
        entity_hash::default_hash_format(),
    )
    .unwrap()
}

/// `env` with its root's `data` members set to raw CBOR, re-hashed, the old
/// root's signatures dropped, and `sign_root` adding what signs the new root.
fn reroot(
    env: &Envelope,
    edits: &[(&str, Vec<u8>)],
    sign_root: impl FnOnce(Hash) -> Vec<Entity>,
) -> Envelope {
    let mut data = env.root.data.clone();
    for (key, raw) in edits {
        data = entity_wire::cbor_map_set_raw(&data, key, raw).unwrap();
    }
    let root = Entity::new_with_format(
        entity_types::TYPE_EXECUTE,
        data,
        entity_hash::default_hash_format(),
    )
    .unwrap();
    let old = env.root.content_hash;
    let mut out = Envelope::new(root.clone());
    for e in env.included.values() {
        let over_old = entity_types::SignatureData::from_entity(e)
            .map(|s| s.target == old)
            .unwrap_or(false);
        if !over_old {
            out.include(e.clone());
        }
    }
    for e in sign_root(root.content_hash) {
        out.include(e);
    }
    out
}

/// A `request_id` value, as raw CBOR, for [`reroot`].
fn rid(s: &str) -> Vec<u8> {
    cbor(&ciborium::Value::Text(s.into()))
}

fn cbor(v: &ciborium::Value) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::ser::into_writer(v, &mut out).unwrap();
    out
}

/// `(status, code, the envelope name the response carries)`. The answer is
/// awaited under the envelope's own `request_id`.
async fn send(
    link: &remote::RemoteConnection,
    env: &Envelope,
) -> (u32, Option<String>, Option<Hash>) {
    let rid = entity_wire::cbor_map_get_text(&env.root.data, "request_id").expect("request_id");
    let resp = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        link.dispatch_raw(rid, entity_wire::encode_envelope(env)),
    )
    .await
    .expect("§4.1: every EXECUTE is answered")
    .expect("a response, not a transport error");
    let code = entity_handler::decode_error_entity(&resp.result).and_then(|(c, _)| c);
    (resp.status, code, resp.request)
}

fn pair(status: u32, code: &str) -> (u32, Option<String>) {
    (status, Some(code.to_string()))
}

/// A root this peer signed for `me`, recorded: the authority the `-L` L1 and
/// author rows present, so their only faults are the ones each row puts in.
async fn own_root(server: &Server, me: &IdentityKeypair) -> (Entity, Entity) {
    let local_id = server.shared.identity_hash;
    let my_id = me.peer_entity().unwrap().content_hash;
    let root = token(local_id, my_id, None).to_entity().unwrap();
    record(server, &root).await;
    let sig = sign(&server.kp, local_id, root.content_hash);
    (root, sig)
}

/// ⛔ **PARAMS-FMT-1 / -2** (go `format_agility.params_content_hash_unrun_format_400_unsupported_content_hash_format`
/// and `..._with_a_malformed_member_400_invalid_request`; core `-L` L1, §5.2
/// *How deep member types goes*). A `params` whose `content_hash` is under a
/// format this peer does not run cannot be bound: `400
/// unsupported_content_hash_format` at member types, naming its envelope.
/// **Malformed wins:** with `uri` not text as well, `400 invalid_request`.
/// **Order:** with the request's signature forged as well, still the format
/// code — member types precedes the signature step. **Control:** a SHA-256
/// `params.content_hash` that does not bind, `400 invalid_request`.
#[tokio::test]
async fn params_fmt_a_params_under_an_unrun_format_is_named_after_every_member_is_typed() {
    let server = start(0xe1).await;
    let me = client(0xe2);
    let link = connect(&server, &me).await;
    let (root, root_sig) = own_root(&server, &me).await;
    let honest = get_params();
    let params_under = |content_hash: Hash| Entity {
        content_hash,
        ..honest.clone()
    };

    // CONTROL (the served baseline): the honest params is served.
    let env = build(
        &server,
        &me,
        &link,
        &root,
        vec![root_sig.clone()],
        &honest,
        "pf-ok",
    );
    assert_eq!(send(&link, &env).await.0, 200, "fixture: served");

    // CONTROL: SHA-256, does not bind.
    let unbound = params_under(Hash::new(entity_hash::HASH_ALGORITHM_SHA256, [0x11; 32]));
    let env = build(
        &server,
        &me,
        &link,
        &root,
        vec![root_sig.clone()],
        &unbound,
        "pf-unbound",
    );
    let (s, c, _) = send(&link, &env).await;
    assert_eq!(
        (s, c),
        pair(400, "invalid_request"),
        "control: a SHA-256 params hash that does not bind is `400 invalid_request`"
    );

    // PARAMS-FMT-1.
    let unrun = params_under(unrun_hash());
    let env = build(
        &server,
        &me,
        &link,
        &root,
        vec![root_sig.clone()],
        &unrun,
        "pf-1",
    );
    let (s, c, named) = send(&link, &env).await;
    assert_eq!(
        (s, c),
        pair(400, "unsupported_content_hash_format"),
        "PARAMS-FMT-1: a params under a format this peer does not run cannot be bound (-L L1)"
    );
    assert_eq!(
        named,
        Some(entity_wire::envelope_name(&env)),
        "PARAMS-FMT-1: refused at member types, so the refusal names its envelope (§3.3)"
    );

    // PARAMS-FMT-2: malformed wins.
    let IdentityKeypair::Ed25519(my_kp) = &me else {
        unreachable!()
    };
    let my_id = me.peer_entity().unwrap().content_hash;
    let malformed_uri = reroot(
        &env,
        &[
            ("uri", cbor(&ciborium::Value::Integer(7.into()))),
            ("request_id", rid("pf-2")),
        ],
        |h| vec![sign(my_kp, my_id, h)],
    );
    let (s, c, _) = send(&link, &malformed_uri).await;
    assert_eq!(
        (s, c),
        pair(400, "invalid_request"),
        "PARAMS-FMT-2: every member is typed first, so `uri: 7` decides (malformed wins)"
    );

    // Order: the unrun params AND a forged signature over the root.
    let forged = reroot(&env, &[("request_id", rid("pf-order"))], |h| {
        vec![signature(
            h,
            me.peer_entity().unwrap().content_hash,
            vec![0x44; 64],
        )]
    });
    let (s, c, _) = send(&link, &forged).await;
    assert_eq!(
        (s, c),
        pair(400, "unsupported_content_hash_format"),
        "member types precedes the signature step (§5.2): a forged request whose params \
         is under an unrun format answers the format, not `401`"
    );
    server.task.abort();
}

/// ⛔ **KEYTYPE-AUTHOR-1** (go `security.keytype_author_unverifiable_400_unsupported_key_type`;
/// core `-L` L2, §5.2 step 2). The request's `author` is an ML-DSA-65
/// `system/peer`, "signed" under it: `400 unsupported_key_type`, after the
/// author resolves and before its signature is checked, naming its envelope.
/// ⚠ The capability's grantee is the CLIENT, not this author, so the chain
/// step would refuse it too (`403`): the answer is step 2's. **Control:** the
/// same request with the author not carried, `401 authentication_failed`.
/// **Failed before this commit** as `400 verification_failed`.
#[tokio::test]
async fn keytype_author_1_an_unverifiable_author_is_400_unsupported_key_type() {
    let server = start(0xe3).await;
    let me = client(0xe4);
    let link = connect(&server, &me).await;
    let (root, root_sig) = own_root(&server, &me).await;
    let m = ml_dsa_identity(0x21);
    let honest = build(
        &server,
        &me,
        &link,
        &root,
        vec![root_sig],
        &get_params(),
        "ka",
    );
    let author = cbor(&ciborium::Value::Bytes(m.content_hash.to_bytes()));
    // An author that is not the session's peer is a carried request, which
    // carries its deadline (§4.2a; the structure step's `400` otherwise).
    let expires = cbor(&ciborium::Value::Integer(
        (entity_capability::wall_clock_ms() + 300_000).into(),
    ));

    for (label, carried, want) in [
        (
            "CONTROL: the author not carried",
            false,
            pair(401, "authentication_failed"),
        ),
        (
            "an ML-DSA-65 author",
            true,
            pair(400, "unsupported_key_type"),
        ),
    ] {
        let env = reroot(
            &honest,
            &[
                ("author", author.clone()),
                ("request_id", rid(&format!("ka-{carried}"))),
                ("expires_at", expires.clone()),
            ],
            |h| {
                let mut v = vec![garbage_signature(h, m.content_hash)];
                if carried {
                    v.push(m.clone());
                }
                v
            },
        );
        let (s, c, named) = send(&link, &env).await;
        assert_eq!((s, c), want, "KEYTYPE-AUTHOR-1: {label}");
        assert_eq!(
            named,
            Some(entity_wire::envelope_name(&env)),
            "KEYTYPE-AUTHOR-1: {label} — a refusal after member types names its envelope"
        );
    }
    server.task.abort();
}

/// A `system/peer` whose `data` is `members`, raw: an identity no
/// `PeerData` would author.
fn raw_identity(members: Vec<(&str, ciborium::Value)>) -> Entity {
    let map = ciborium::Value::Map(
        members
            .into_iter()
            .map(|(k, v)| (ciborium::Value::Text(k.into()), v))
            .collect(),
    );
    Entity::new("system/peer", entity_ecf::to_ecf(&map)).unwrap()
}

/// ⛔ **`-C` Am. 9 row 69** (§5.2 step 2; arch `-10-s`: *never `400
/// unsupported_key_type`*). The request's `author` is a `system/peer` with no
/// `key_type`: it names no algorithm, so it is no identity this peer could
/// verify under any, and the request has no verified signer — **`401
/// authentication_failed`**, the signature step's answer. **Control:**
/// `key_type: "no-such-algorithm"` names one this peer does not run, `400
/// unsupported_key_type`. **Failed before this commit** as `400
/// verification_failed`, a code no specification defines — and so did an
/// author that is not a `system/peer` at all, until R-11i-2.
#[tokio::test]
async fn c_row_69_an_author_with_no_key_type_is_401_never_a_400() {
    let server = start(0xd1).await;
    let me = client(0xd2);
    let link = connect(&server, &me).await;
    let (root, root_sig) = own_root(&server, &me).await;
    let honest = build(
        &server,
        &me,
        &link,
        &root,
        vec![root_sig],
        &get_params(),
        "k69",
    );
    let expires = cbor(&ciborium::Value::Integer(
        (entity_capability::wall_clock_ms() + 300_000).into(),
    ));
    let key = ciborium::Value::Bytes(vec![0x21; 32]);
    for (label, author, want) in [
        (
            "no key_type",
            raw_identity(vec![("public_key", key.clone())]),
            pair(401, "authentication_failed"),
        ),
        (
            "key_type not text",
            raw_identity(vec![
                ("key_type", ciborium::Value::Integer(7.into())),
                ("public_key", key.clone()),
            ]),
            pair(401, "authentication_failed"),
        ),
        (
            "an author that is not a system/peer (the row 69 neighbour, R-11i-2)",
            Entity::new(
                "primitive/any",
                entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                    (entity_ecf::text("key_type"), entity_ecf::text("ed25519")),
                    (
                        entity_ecf::text("public_key"),
                        entity_ecf::Value::Bytes(vec![0x21; 32]),
                    ),
                ])),
            )
            .unwrap(),
            pair(401, "authentication_failed"),
        ),
        (
            "CONTROL: an algorithm this peer does not run",
            raw_identity(vec![
                (
                    "key_type",
                    ciborium::Value::Text("no-such-algorithm".into()),
                ),
                ("public_key", key.clone()),
            ]),
            pair(400, "unsupported_key_type"),
        ),
    ] {
        let env = reroot(
            &honest,
            &[
                (
                    "author",
                    cbor(&ciborium::Value::Bytes(author.content_hash.to_bytes())),
                ),
                ("request_id", rid(&format!("k69-{label}"))),
                ("expires_at", expires.clone()),
            ],
            |h| vec![garbage_signature(h, author.content_hash), author.clone()],
        );
        let (s, c, _) = send(&link, &env).await;
        assert_eq!((s, c), want, "-C row 69: {label}");
    }
    server.task.abort();
}

/// ⛔ **`-C` Am. 9 row 66** (§3.2 declares `deliver_token: system/hash` since
/// `0.8.4.11`; §5.2's member types judges every declared member). A
/// `deliver_token: 5` under a signature that does not verify is **`400
/// invalid_request`** at member types, which precedes the signature step.
/// **Control:** the same request with `deliver_token` absent, `401`. **Failed
/// before this commit** as `401`: the member was not in `DECLARED`, so it
/// skipped member types.
#[tokio::test]
async fn c_row_66_a_mistyped_deliver_token_is_a_member_types_400() {
    let server = start(0xd3).await;
    let me = client(0xd4);
    let link = connect(&server, &me).await;
    let (root, root_sig) = own_root(&server, &me).await;
    let honest = build(
        &server,
        &me,
        &link,
        &root,
        vec![root_sig],
        &get_params(),
        "k66",
    );
    let mine = me.peer_entity().unwrap().content_hash;
    for (label, token, want) in [
        ("CONTROL: absent", None, pair(401, "authentication_failed")),
        (
            "deliver_token: 5",
            Some(ciborium::Value::Integer(5.into())),
            pair(400, "invalid_request"),
        ),
        (
            "deliver_token: a bstr no hash decodes from",
            Some(malformed_bytes()),
            pair(400, "invalid_request"),
        ),
    ] {
        let mut edits = vec![("request_id", rid(&format!("k66-{label}")))];
        if let Some(t) = &token {
            edits.push(("deliver_token", cbor(t)));
        }
        let env = reroot(&honest, &edits, |h| vec![garbage_signature(h, mine)]);
        let (s, c, _) = send(&link, &env).await;
        assert_eq!((s, c), want, "-C row 66: {label}");
    }
    server.task.abort();
}

/// ⛔ **KEYTYPE-GRANTER-1** (go `security.keytype_granter_unverifiable_400_unsupported_key_type`;
/// core `-L` L2, §5.5's single-sig signature test, pass 4). This peer → `M`,
/// `M` → the client, `M` ML-DSA-65: `400 unsupported_key_type`. ⚠ The leaf is
/// EXPIRED as well — validity's `403 capability_expired`, a later step — so
/// the row fails two steps and the answer is the chain step's. **Control:**
/// the same shape under an Ed25519 `M` whose signature over the leaf is
/// tampered, `403 capability_denied`. **Failed before this commit** as `400
/// verification_failed`.
#[tokio::test]
async fn keytype_granter_1_an_unverifiable_single_sig_granter_is_400_unsupported_key_type() {
    let server = start(0xe5).await;
    let me = client(0xe6);
    let link = connect(&server, &me).await;
    let local_id = server.shared.identity_hash;
    let my_id = me.peer_entity().unwrap().content_hash;
    let now = entity_capability::wall_clock_ms();

    // CONTROL: Ed25519, tampered.
    let mid = Keypair::from_seed([0xe7; 32]);
    let mid_entity = identity_of(&mid);
    let l0 = token(local_id, mid_entity.content_hash, None)
        .to_entity()
        .unwrap();
    record(&server, &l0).await;
    let l1 = token(mid_entity.content_hash, my_id, Some(l0.content_hash))
        .to_entity()
        .unwrap();
    let mut tampered = mid.sign(&l1.content_hash.to_bytes()).to_vec();
    tampered[0] ^= 0xff;
    let env = build(
        &server,
        &me,
        &link,
        &l1,
        vec![
            mid_entity.clone(),
            l0.clone(),
            sign(&server.kp, local_id, l0.content_hash),
            signature(l1.content_hash, mid_entity.content_hash, tampered),
        ],
        &get_params(),
        "kg-ctl",
    );
    let (s, c, _) = send(&link, &env).await;
    assert_eq!(
        (s, c),
        pair(403, "capability_denied"),
        "control: an Ed25519 granter whose signature does not verify is §5.5's DENY"
    );

    // ML-DSA-65, the leaf expired too.
    let m = ml_dsa_identity(0x22);
    let l0 = token(local_id, m.content_hash, None).to_entity().unwrap();
    record(&server, &l0).await;
    let mut leaf = token(m.content_hash, my_id, Some(l0.content_hash));
    leaf.created_at = now - 120_000;
    leaf.expires_at = Some(now - 60_000);
    let l1 = leaf.to_entity().unwrap();
    let env = build(
        &server,
        &me,
        &link,
        &l1,
        vec![
            m.clone(),
            l0.clone(),
            sign(&server.kp, local_id, l0.content_hash),
            garbage_signature(l1.content_hash, m.content_hash),
        ],
        &get_params(),
        "kg",
    );
    let (s, c, named) = send(&link, &env).await;
    assert_eq!(
        (s, c),
        pair(400, "unsupported_key_type"),
        "KEYTYPE-GRANTER-1: a single-sig granter whose key_type this peer does not verify \
         (-L L2), before validity's `403 capability_expired`"
    );
    assert_eq!(named, Some(entity_wire::envelope_name(&env)));
    server.task.abort();
}

/// ⛔ **KEYTYPE-MULTI-1** (go `security.keytype_multi_granter_unverifiable_signer_not_counted`;
/// core `-L` L2, §5.5 M4). A 2-of-3 root, the ML-DSA-65 signer listed FIRST
/// with a signature "by" it carried, co-signed by this peer and the client:
/// the ML-DSA-65 signer is not counted and nothing is refused for it — served.
/// **Control:** the client's co-signature removed, `403 capability_denied`
/// (the threshold unmet). Passed before this commit; pinned here because
/// `-L` L2's single-sig arm must not reach the count.
#[tokio::test]
async fn keytype_multi_1_an_unverifiable_signer_is_not_counted_and_not_refused() {
    let server = start(0xe8).await;
    let me = client(0xe9);
    let link = connect(&server, &me).await;
    let local_id = server.shared.identity_hash;
    let my_id = me.peer_entity().unwrap().content_hash;
    let IdentityKeypair::Ed25519(my_kp) = &me else {
        unreachable!()
    };
    let m = ml_dsa_identity(0x23);
    let mut t = token(local_id, my_id, None);
    t.granter = Granter::Multi(MultiGranter {
        signers: vec![m.content_hash, local_id, my_id],
        threshold: 2,
        audience: None,
    });
    let root = t.to_entity().unwrap();
    record(&server, &root).await;

    for (label, co_signed, want_status) in [
        ("CONTROL: the client's co-signature removed", false, 403u32),
        ("met by this peer and the client", true, 200),
    ] {
        let mut extra = vec![
            m.clone(),
            garbage_signature(root.content_hash, m.content_hash),
            sign(&server.kp, local_id, root.content_hash),
        ];
        if co_signed {
            extra.push(sign(my_kp, my_id, root.content_hash));
        }
        let env = build(
            &server,
            &me,
            &link,
            &root,
            extra,
            &get_params(),
            &format!("km-{co_signed}"),
        );
        let (s, c, _) = send(&link, &env).await;
        if want_status == 200 {
            assert_eq!(s, 200, "KEYTYPE-MULTI-1: {label} — answered {s} {c:?}");
        } else {
            assert_eq!(
                (s, c),
                pair(403, "capability_denied"),
                "KEYTYPE-MULTI-1: {label}"
            );
        }
    }
    server.task.abort();
}

/// ⛔ **CHAIN-PASS-3** (go `security.chain_format_pass_precedes_a_malformed_granter_400`;
/// core `-K` K2, §5.2 *The order*). L0 (this peer's root) names a grantee
/// under `0x02`; the leaf's single-sig granter is `h'80'`, which does not
/// decode. Pass 2 (format) precedes pass 4 (where the granter is looked up):
/// `400 unsupported_content_hash_format`. **Control:** L0's grantee
/// well-formed, `403 capability_denied` — the malformed granter, refused where
/// pass 4 looks it up. **Failed before this commit** as `403`: the leaf was
/// decoded whole before the passes, and each link at collection.
#[tokio::test]
async fn chain_pass_3_the_format_pass_precedes_a_granter_that_does_not_decode() {
    let server = start(0xea).await;
    let me = client(0xeb);
    let link = connect(&server, &me).await;
    let local_id = server.shared.identity_hash;
    let my_id = me.peer_entity().unwrap().content_hash;

    for (label, l0_grantee, want) in [
        (
            "CONTROL: L0's grantee well-formed",
            ciborium::Value::Bytes(my_id.to_bytes()),
            pair(403, "capability_denied"),
        ),
        (
            "L0's grantee under an unrun format, the leaf's granter `h'80'`",
            unrun_bytes(),
            pair(400, "unsupported_content_hash_format"),
        ),
    ] {
        let l0 = with_raw(
            &token(local_id, my_id, None),
            &[("grantee", Some(l0_grantee))],
        );
        record(&server, &l0).await;
        let l1 = with_raw(
            &token(my_id, my_id, Some(l0.content_hash)),
            &[("granter", Some(malformed_bytes()))],
        );
        let env = build(
            &server,
            &me,
            &link,
            &l1,
            vec![l0.clone(), sign(&server.kp, local_id, l0.content_hash)],
            &get_params(),
            &format!("cp3-{}", label.len()),
        );
        let (s, c, _) = send(&link, &env).await;
        assert_eq!((s, c), want, "CHAIN-PASS-3: {label}");
    }
    server.task.abort();
}

/// ⛔ **CHAIN-PASS-3's grantee twin** (§5.2: *"a hash that does not decode is
/// malformed … the chain step's `403 capability_denied` for an address inside
/// the chain"*, judged where it is looked up). L0's grantee is `h'80'`; the
/// leaf's granter is under `0x02`. Pass 2 first: `400
/// unsupported_content_hash_format`. **Control:** the leaf's granter the
/// client (signed), `403 capability_denied` — L0's grantee names no granter,
/// refused at the leaf's linkage. **Failed before this commit** as `403`.
#[tokio::test]
async fn chain_pass_3_the_format_pass_precedes_a_grantee_that_does_not_decode() {
    let server = start(0xec).await;
    let me = client(0xed);
    let link = connect(&server, &me).await;
    let local_id = server.shared.identity_hash;
    let my_id = me.peer_entity().unwrap().content_hash;
    let IdentityKeypair::Ed25519(my_kp) = &me else {
        unreachable!()
    };

    let l0 = with_raw(
        &token(local_id, my_id, None),
        &[("grantee", Some(malformed_bytes()))],
    );
    record(&server, &l0).await;
    for (label, leaf_granter, want) in [
        (
            "CONTROL: the leaf's granter well-formed",
            ciborium::Value::Bytes(my_id.to_bytes()),
            pair(403, "capability_denied"),
        ),
        (
            "L0's grantee `h'80'`, the leaf's granter under an unrun format",
            unrun_bytes(),
            pair(400, "unsupported_content_hash_format"),
        ),
    ] {
        let l1 = with_raw(
            &token(my_id, my_id, Some(l0.content_hash)),
            &[("granter", Some(leaf_granter))],
        );
        let env = build(
            &server,
            &me,
            &link,
            &l1,
            vec![
                l0.clone(),
                sign(&server.kp, local_id, l0.content_hash),
                sign(my_kp, my_id, l1.content_hash),
            ],
            &get_params(),
            &format!("cp3g-{}", label.len()),
        );
        let (s, c, _) = send(&link, &env).await;
        assert_eq!((s, c), want, "CHAIN-PASS-3 grantee twin: {label}");
    }
    server.task.abort();
}

/// ⛔ **Collection precedes pass 1** (§5.2 *The order*; `-C` row 60 across
/// two links). The leaf's `expires_at` is `-1` (malformed, pass 1, `403`);
/// L0's `parent` is under `0x02` (collection, `400`). Collection first: `400
/// unsupported_content_hash_format`. **Control:** L0 a root (no `parent`),
/// `403 capability_denied`. **Failed before this commit** as `403`: the leaf's
/// time was refused when collection decoded it, before collection reached L0.
#[tokio::test]
async fn collection_precedes_pass_1_a_deeper_unrun_parent_beats_a_malformed_time() {
    let server = start(0xee).await;
    let me = client(0xef);
    let link = connect(&server, &me).await;
    let local_id = server.shared.identity_hash;
    let my_id = me.peer_entity().unwrap().content_hash;
    let IdentityKeypair::Ed25519(my_kp) = &me else {
        unreachable!()
    };

    for (label, l0_parent, want) in [
        ("CONTROL: L0 a root", None, pair(403, "capability_denied")),
        (
            "L0's parent under an unrun format",
            Some(unrun_bytes()),
            pair(400, "unsupported_content_hash_format"),
        ),
    ] {
        let l0 = with_raw(&token(local_id, my_id, None), &[("parent", l0_parent)]);
        record(&server, &l0).await;
        let l1 = with_raw(
            &token(my_id, my_id, Some(l0.content_hash)),
            &[("expires_at", Some(ciborium::Value::Integer((-1i64).into())))],
        );
        let env = build(
            &server,
            &me,
            &link,
            &l1,
            vec![
                l0.clone(),
                sign(&server.kp, local_id, l0.content_hash),
                sign(my_kp, my_id, l1.content_hash),
            ],
            &get_params(),
            &format!("cp1-{}", label.len()),
        );
        let (s, c, _) = send(&link, &env).await;
        assert_eq!((s, c), want, "collection before pass 1: {label}");
    }
    server.task.abort();
}
