//! ⛔ **No decode on the chain step reaches the wire as `400
//! verification_failed`** (core §3.3, arch R-18-2: `verification_failed` is no
//! defined code, and a catch-all MUST NOT be surfaced on an authorization path;
//! arch `-09-f` §2's sweep, owed by rust). Four routes carried
//! `ProtocolError::Invalid` out of `verify_request`, each one a member of the
//! presented authority that does not decode:
//!
//! | row | route | input | answer |
//! |---|---|---|---|
//! | VF-1 | the token decode after the chain step | this peer's root, its `grants` a text | `403 capability_denied` |
//! | VF-2 | pass 4's delegation decode, the child | a two-link chain, the leaf's `grants` a text | `403 capability_denied` |
//! | VF-2p | the same, the parent | three links, the middle link's `grants` a text | `403 capability_denied` |
//! | VF-3 | the parent granter's frame | three links, the middle granter an Ed25519 `system/peer` whose key is 31 bytes | `403 capability_denied` |
//! | VF-3k | the same | that granter's `key_type` ML-DSA-65 | `400 unsupported_key_type` (the signature step's answer, `-L` L2) |
//! | VF-4 | the leaf granter's `PeerData` decode | a `system/peer` with no `public_key` | `403 capability_denied` |
//! | VF-4p | the parent granter's `PeerData` decode | the middle granter so | `403 capability_denied` |
//!
//! Every row drives the dispatcher over a session (`tree:get` of a seeded path,
//! so §5.2 runs whole) and asserts the `(status, code)` PAIR, beside a control
//! on the same peer whose only difference is the defect: served.
//!
//! **Failed before this file's commit:** every row, as `400
//! verification_failed`.
#![allow(clippy::disallowed_methods)]
#![cfg(not(target_arch = "wasm32"))]

use std::collections::HashMap;
use std::sync::Arc;

use entity_capability::{CapabilityToken, GrantEntry, Granter, IdScope, PathScope, ResourceTarget};
use entity_crypto::{IdentityKeypair, Keypair};
use entity_entity::{Entity, Envelope};
use entity_hash::Hash;
use entity_peer::remote::{self, RemoteEndpoint as _};
use entity_peer::transport::{
    Connector as _, MemoryConnector, MemoryListener, MemoryTransportRegistry,
};
use entity_peer::{PeerBuilder, PeerShared};

const SEEDED: &str = "vf/seeded";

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
    let seeded = Entity::new("test/vf", entity_ecf::to_ecf(&entity_ecf::text("x"))).unwrap();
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

async fn connect(server: &Server, who: &IdentityKeypair) -> remote::RemoteConnection {
    let conn = MemoryConnector::new(server.registry.clone())
        .connect(&format!("memory://{}", server.pid))
        .await
        .unwrap();
    remote::perform_connect(conn, who, entity_hash::HASH_ALGORITHM_SHA256)
        .await
        .expect("handshake")
}

fn peer_entity(key_type: &str, public_key: Vec<u8>) -> Entity {
    entity_types::PeerData {
        public_key,
        key_type: key_type.into(),
    }
    .to_entity()
    .unwrap()
}

fn identity_of(kp: &Keypair) -> Entity {
    peer_entity("ed25519", kp.public_key_bytes().to_vec())
}

/// A `system/peer` with no `public_key`: it does not decode as `PeerData`.
fn peer_without_a_key() -> Entity {
    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
        entity_ecf::text("key_type"),
        entity_ecf::text("ed25519"),
    )]));
    Entity::new_with_format(
        entity_types::TYPE_PEER,
        data,
        entity_hash::HASH_ALGORITHM_SHA256,
    )
    .unwrap()
}

fn sign(kp: &Keypair, signer: Hash, target: Hash) -> Entity {
    entity_types::SignatureData {
        target,
        signer,
        signature: kp.sign(&target.to_bytes()).to_vec(),
    }
    .to_entity()
    .unwrap()
}

/// One clock reading for every token, so a child never outlives its parent by
/// the millisecond between two mints (an attenuation violation, which is not
/// what these rows are about).
fn now_ms() -> u64 {
    static NOW: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *NOW.get_or_init(entity_capability::wall_clock_ms)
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
        created_at: now_ms() - 60_000,
        expires_at: Some(now_ms() + 3_600_000),
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    }
}

/// `t` encoded, its `grants` a text when `malformed` — a token that does not
/// decode, every field the chain step reads well-formed.
fn encode(t: &CapabilityToken, malformed: bool) -> Entity {
    let base = t.to_entity().unwrap();
    if !malformed {
        return base;
    }
    let data = entity_wire::cbor_map_set_raw(&base.data, "grants", &[0x61, b'x']).unwrap();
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

/// A `tree:get` of the seeded path presenting `cap`, `extra` carried. The
/// answer's `(status, code)`.
async fn get(
    server: &Server,
    who: &IdentityKeypair,
    link: &remote::RemoteConnection,
    cap: &Entity,
    extra: Vec<Entity>,
    rid: &str,
) -> (u32, Option<String>) {
    let extra: HashMap<Hash, Entity> = extra.into_iter().map(|e| (e.content_hash, e)).collect();
    let params = Entity::new(
        "system/tree/get-params",
        entity_ecf::to_ecf(&entity_ecf::Value::Null),
    )
    .unwrap();
    let env: Envelope = remote::build_authenticated_execute(
        who,
        cap,
        &link.auth_included,
        &extra,
        rid,
        &format!("/{}/system/tree", server.pid),
        &server.pid,
        "get",
        &params,
        Some(&ResourceTarget {
            targets: vec![format!("/{}/{SEEDED}", server.pid)],
            exclude: vec![],
        }),
        None,
        None,
        entity_hash::default_hash_format(),
    )
    .unwrap();
    let resp = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        link.dispatch_raw(rid.to_string(), entity_wire::encode_envelope(&env)),
    )
    .await
    .expect("§4.1: every EXECUTE is answered")
    .expect("a response, not a transport error");
    let code = entity_handler::decode_error_entity(&resp.result).and_then(|(c, _)| c);
    (resp.status, code)
}

fn pair(status: u32, code: &str) -> (u32, Option<String>) {
    (status, Some(code.to_string()))
}

/// ⛔ **VF-1** — the token decode after the chain step (`verify_request`'s
/// `decode_token`). This peer's own recorded root, its `grants` a text: the
/// chain step reads none of `grants`, so the leaf passes it and the token
/// decode is the first reader. **Control:** the same root well-formed, served.
#[tokio::test]
async fn vf_1_a_presented_root_whose_grants_do_not_decode_is_403() {
    let server = start(0xb1).await;
    let me = IdentityKeypair::Ed25519(Keypair::from_seed([0xb2; 32]));
    let link = connect(&server, &me).await;
    let local_id = server.shared.identity_hash;
    let my_id = me.peer_entity().unwrap().content_hash;

    for (malformed, rid) in [(false, "vf1-ctl"), (true, "vf1")] {
        let root = encode(&token(local_id, my_id, None), malformed);
        record(&server, &root).await;
        let sig = sign(&server.kp, local_id, root.content_hash);
        let (s, c) = get(&server, &me, &link, &root, vec![sig], rid).await;
        if malformed {
            assert_eq!(
                (s, c),
                pair(403, "capability_denied"),
                "VF-1: a presented capability that does not decode as a token authorizes \
                 nothing — never the undefined `400 verification_failed` (§3.3, R-18-2)"
            );
        } else {
            assert_eq!(
                s, 200,
                "VF-1 control: the well-formed root is served ({c:?})"
            );
        }
    }
    server.task.abort();
}

/// The three-party chain the VF-2/3/4 rows present: L0 this peer's recorded
/// root to `mid`, then (with `outer`) L1 `mid` → `outer`, then the leaf
/// `outer`/`mid` → the client. `mid_identity`/`outer_identity` are what is
/// carried for each granter; a granter's signature is made only when it has a
/// key.
struct Chain {
    leaf: Entity,
    extra: Vec<Entity>,
}

#[allow(clippy::too_many_arguments)]
async fn chain(
    server: &Server,
    my_id: Hash,
    mid: (&Entity, Option<&Keypair>),
    outer: Option<(&Entity, Option<&Keypair>)>,
    leaf_malformed: bool,
    middle_malformed: bool,
) -> Chain {
    let local_id = server.shared.identity_hash;
    let (mid_id, mid_kp) = mid;
    let l0 = token(local_id, mid_id.content_hash, None)
        .to_entity()
        .unwrap();
    record(server, &l0).await;
    let mut extra = vec![
        mid_id.clone(),
        l0.clone(),
        sign(&server.kp, local_id, l0.content_hash),
    ];
    let leaf = match outer {
        None => {
            let leaf = encode(
                &token(mid_id.content_hash, my_id, Some(l0.content_hash)),
                leaf_malformed,
            );
            if let Some(kp) = mid_kp {
                extra.push(sign(kp, mid_id.content_hash, leaf.content_hash));
            }
            leaf
        }
        Some((outer_id, outer_kp)) => {
            let l1 = encode(
                &token(
                    mid_id.content_hash,
                    outer_id.content_hash,
                    Some(l0.content_hash),
                ),
                middle_malformed,
            );
            if let Some(kp) = mid_kp {
                extra.push(sign(kp, mid_id.content_hash, l1.content_hash));
            }
            let leaf = encode(
                &token(outer_id.content_hash, my_id, Some(l1.content_hash)),
                leaf_malformed,
            );
            if let Some(kp) = outer_kp {
                extra.push(sign(kp, outer_id.content_hash, leaf.content_hash));
            }
            extra.push(outer_id.clone());
            extra.push(l1);
            leaf
        }
    };
    Chain { leaf, extra }
}

/// ⛔ **VF-2 / VF-2p** — pass 4's delegation decode (`child cap decode`,
/// `parent cap decode`). A link whose `grants` is a text: the leaf of a
/// two-link chain (the child), then the middle link of three (the parent at
/// the leaf's step). **Control:** the same chains well-formed, served.
#[tokio::test]
async fn vf_2_a_chain_link_whose_grants_do_not_decode_is_403() {
    let server = start(0xb3).await;
    let me = IdentityKeypair::Ed25519(Keypair::from_seed([0xb4; 32]));
    let link = connect(&server, &me).await;
    let my_id = me.peer_entity().unwrap().content_hash;
    let mid_kp = Keypair::from_seed([0xb5; 32]);
    let mid = identity_of(&mid_kp);
    let outer_kp = Keypair::from_seed([0xb6; 32]);
    let outer = identity_of(&outer_kp);

    let ok = chain(&server, my_id, (&mid, Some(&mid_kp)), None, false, false).await;
    let (s, c) = get(&server, &me, &link, &ok.leaf, ok.extra, "vf2-ctl").await;
    assert_eq!(s, 200, "VF-2 control: the two-link chain is served ({c:?})");
    let bad = chain(&server, my_id, (&mid, Some(&mid_kp)), None, true, false).await;
    assert_eq!(
        get(&server, &me, &link, &bad.leaf, bad.extra, "vf2").await,
        pair(403, "capability_denied"),
        "VF-2: a chain link that does not decode authorizes nothing (§3.3, R-18-2)"
    );

    let ok = chain(
        &server,
        my_id,
        (&mid, Some(&mid_kp)),
        Some((&outer, Some(&outer_kp))),
        false,
        false,
    )
    .await;
    let (s, c) = get(&server, &me, &link, &ok.leaf, ok.extra, "vf2p-ctl").await;
    assert_eq!(
        s, 200,
        "VF-2p control: the three-link chain is served ({c:?})"
    );
    let bad = chain(
        &server,
        my_id,
        (&mid, Some(&mid_kp)),
        Some((&outer, Some(&outer_kp))),
        false,
        true,
    )
    .await;
    assert_eq!(
        get(&server, &me, &link, &bad.leaf, bad.extra, "vf2p").await,
        pair(403, "capability_denied"),
        "VF-2p: a parent link that does not decode authorizes nothing (§3.3, R-18-2)"
    );
    server.task.abort();
}

/// ⛔ **VF-3 / VF-3k** — the parent granter's frame (`frame_of`). Three links;
/// the middle link's granter, read at the leaf's delegation step (its own
/// signature is the NEXT iteration's), carried as an Ed25519 `system/peer`
/// whose key is 31 bytes — no canonical peer-id derives, so its resource
/// patterns have no frame: `403`. With its `key_type` ML-DSA-65, the key type's
/// own `400 unsupported_key_type`, the answer the signature step gives it
/// (`-L` L2). The control is VF-2p's, served.
#[tokio::test]
async fn vf_3_a_parent_granter_with_no_frame_is_403_or_its_key_types_400() {
    let server = start(0xb7).await;
    let me = IdentityKeypair::Ed25519(Keypair::from_seed([0xb8; 32]));
    let link = connect(&server, &me).await;
    let my_id = me.peer_entity().unwrap().content_hash;
    let outer_kp = Keypair::from_seed([0xb9; 32]);
    let outer = identity_of(&outer_kp);

    let short = peer_entity("ed25519", vec![0x42; 31]);
    let c3 = chain(
        &server,
        my_id,
        (&short, None),
        Some((&outer, Some(&outer_kp))),
        false,
        false,
    )
    .await;
    assert_eq!(
        get(&server, &me, &link, &c3.leaf, c3.extra, "vf3").await,
        pair(403, "capability_denied"),
        "VF-3: a granter whose canonical peer-id does not derive frames nothing — refused, \
         never the local frame and never `400 verification_failed` (§5.5a, §3.3)"
    );

    let ml_dsa = peer_entity("ml-dsa-65", vec![0x43; 1952]);
    let c3k = chain(
        &server,
        my_id,
        (&ml_dsa, None),
        Some((&outer, Some(&outer_kp))),
        false,
        false,
    )
    .await;
    assert_eq!(
        get(&server, &me, &link, &c3k.leaf, c3k.extra, "vf3k").await,
        pair(400, "unsupported_key_type"),
        "VF-3k: a granter under a key type this peer does not verify is `400 \
         unsupported_key_type` (-L L2), as the signature step answers it"
    );
    server.task.abort();
}

/// ⛔ **VF-4 / VF-4p** — a granter's `PeerData` decode: the leaf's granter (the
/// signature step), then the middle link's (the leaf's delegation step), each a
/// `system/peer` with no `public_key`. The control is VF-2's, served.
#[tokio::test]
async fn vf_4_a_granter_identity_that_does_not_decode_is_403() {
    let server = start(0xba).await;
    let me = IdentityKeypair::Ed25519(Keypair::from_seed([0xbb; 32]));
    let link = connect(&server, &me).await;
    let my_id = me.peer_entity().unwrap().content_hash;
    let keyless = peer_without_a_key();

    let c4 = chain(&server, my_id, (&keyless, None), None, false, false).await;
    assert_eq!(
        get(&server, &me, &link, &c4.leaf, c4.extra, "vf4").await,
        pair(403, "capability_denied"),
        "VF-4: a leaf granter that does not decode as a `system/peer` names no granter \
         (§3.3, R-18-2)"
    );

    let outer_kp = Keypair::from_seed([0xbc; 32]);
    let outer = identity_of(&outer_kp);
    let c4p = chain(
        &server,
        my_id,
        (&keyless, None),
        Some((&outer, Some(&outer_kp))),
        false,
        false,
    )
    .await;
    assert_eq!(
        get(&server, &me, &link, &c4p.leaf, c4p.extra, "vf4p").await,
        pair(403, "capability_denied"),
        "VF-4p: a parent granter that does not decode as a `system/peer` names no granter \
         (§3.3, R-18-2)"
    );
    server.task.abort();
}
