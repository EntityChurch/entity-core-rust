//! ⛔ **A mint revokes nothing, and a withdrawal names every root issued to
//! the identity** (post-0.8.4 -F DRAFT 1, F1 and F3; `-F` §6 rows F-1, F-2,
//! F-3 and F-5, here over the wire against a real peer).
//!
//! This file held -P's rows (`0.8.3.38`): *a token a fresh mint replaces is
//! revoked*. -F withdrew that rule — it reached past its own session (§4.0): a
//! `renew` on one session ended the token another was using, and everything
//! registered or configured under it — and the rows are INVERTED here, not
//! deleted, as `-F` §6 says. F-4 (the dialing end) is
//! `f_a_dialers_re_mint_leaves_its_earlier_reciprocal_grant_live` in
//! `core/peer/src/lib.rs`, the crate's own rendezvous seam. F-5's
//! `register`ed handler and delegated child, and F-6, are driven by go's oracle
//! against the binary (`validate-complete.sh`).

#![allow(clippy::disallowed_methods)]
#![cfg(not(target_arch = "wasm32"))]

use std::collections::HashMap;
use std::sync::Arc;

use entity_capability::{GrantEntry, IdScope, PathScope, ResourceTarget};
use entity_crypto::{IdentityKeypair, Keypair};
use entity_entity::Entity;
use entity_hash::Hash;
use entity_peer::remote::{self, RemoteEndpoint as _};
use entity_peer::transport::{
    Connector as _, MemoryConnector, MemoryListener, MemoryTransportRegistry,
};
use entity_peer::{PeerBuilder, PeerShared};
use entity_store::LocationIndex;

const SEEDED: &str = "p/seeded";

fn wide() -> Vec<GrantEntry> {
    vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["*".into()]),
        resources: PathScope::new(vec!["/*/*".into()]),
        operations: IdScope::new(vec!["*".into()]),
        peers: Some(IdScope::all()),
        constraints: None,
        allowances: None,
    }]
}

/// `tree:get` of the seeded path only — narrower than [`wide`], so a fresh
/// connect under it fails §4.2's *same scope* and mints.
fn narrow() -> Vec<GrantEntry> {
    narrow_to(&["get"])
}

/// The seeded path under `ops` — each set a different scope, so each change of
/// entry makes the next mint fresh (`-F` §6: *"R's entry changes, so each mint
/// below is fresh"*), and every set covers the `tree:get` the rows present.
fn narrow_to(ops: &[&str]) -> Vec<GrantEntry> {
    vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec![SEEDED.into()]),
        operations: IdScope::new(ops.iter().map(|o| o.to_string()).collect()),
        peers: None,
        constraints: None,
        allowances: None,
    }]
}

struct Server {
    pid: String,
    shared: Arc<PeerShared>,
    registry: Arc<MemoryTransportRegistry>,
    task: tokio::task::JoinHandle<()>,
}

async fn start(seed: u8) -> Server {
    start_on(seed, None).await
}

/// [`start`], over `index` when one is given.
async fn start_on(seed: u8, index: Option<Arc<dyn LocationIndex>>) -> Server {
    let registry = MemoryTransportRegistry::new();
    let mut builder = PeerBuilder::new()
        .keypair(Keypair::from_seed([seed; 32]))
        .with_seed_policy(vec![("default".to_string(), wide())]);
    if let Some(index) = index {
        builder = builder.location_index(index);
    }
    let peer = builder.build().unwrap();
    let pid = peer.peer_id().to_string();
    let shared = peer.shared();
    let seeded = Entity::new("test/p", entity_ecf::to_ecf(&entity_ecf::text("x"))).unwrap();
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
        pid,
        shared,
        registry,
        task,
    }
}

/// Bind the policy entry `segment` (`default`, or a remote's identity hex).
fn bind_policy(shared: &PeerShared, segment: &str, grants: Vec<GrantEntry>, ttl_ms: Option<u64>) {
    let arr: Vec<entity_ecf::Value> = grants
        .iter()
        .map(entity_capability::encode_grant_entry)
        .collect::<Result<_, _>>()
        .unwrap();
    let mut fields = vec![
        (entity_ecf::text("grants"), entity_ecf::Value::Array(arr)),
        (entity_ecf::text("peer_pattern"), entity_ecf::text(segment)),
    ];
    if let Some(ttl) = ttl_ms {
        fields.push((
            entity_ecf::text("ttl_ms"),
            entity_ecf::Value::Integer(ciborium::value::Integer::from(ttl)),
        ));
    }
    let entity = Entity::new(
        entity_types::TYPE_CAP_POLICY_ENTRY,
        entity_ecf::to_ecf(&entity_ecf::Value::Map(fields)),
    )
    .unwrap();
    let hash = shared.content_store.put(entity).unwrap();
    shared.location_index.set(
        &format!("/{}/system/capability/policy/{segment}", shared.peer_id),
        hash,
    );
}

fn client(seed: u8) -> IdentityKeypair {
    IdentityKeypair::Ed25519(Keypair::from_seed([seed; 32]))
}

async fn connect(server: &Server, kp: &IdentityKeypair) -> remote::RemoteConnection {
    let conn = MemoryConnector::new(server.registry.clone())
        .connect(&format!("memory://{}", server.pid))
        .await
        .unwrap();
    remote::perform_connect(conn, kp, entity_hash::HASH_ALGORITHM_SHA256)
        .await
        .unwrap()
}

fn token_of(link: &remote::RemoteConnection) -> (Entity, HashMap<Hash, Entity>) {
    let cap = link
        .auth_included
        .values()
        .find(|e| e.entity_type == entity_types::TYPE_CAP_TOKEN)
        .expect("the handshake granted a token")
        .clone();
    (cap, link.auth_included.clone())
}

/// `tree:get` of the seeded path over `link`, presenting `cap` with `carried`.
async fn get_under(
    server: &Server,
    kp: &IdentityKeypair,
    link: &remote::RemoteConnection,
    cap: &Entity,
    carried: &HashMap<Hash, Entity>,
    rid: &str,
) -> (u32, Option<String>) {
    let params = Entity::new(
        "system/tree/get-params",
        entity_ecf::to_ecf(&entity_ecf::Value::Null),
    )
    .unwrap();
    let envelope = remote::build_authenticated_execute(
        kp,
        cap,
        carried,
        &HashMap::new(),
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
    let resp = link
        .dispatch_raw(rid.to_string(), entity_wire::encode_envelope(&envelope))
        .await
        .unwrap();
    let code = entity_handler::decode_error_entity(&resp.result).and_then(|(c, _)| c);
    (resp.status, code)
}

fn marked(server: &Server, token: &Entity) -> bool {
    server
        .shared
        .location_index
        .get(&entity_hash::revocation_marker_path(
            &server.pid,
            &token.content_hash,
        ))
        .is_some()
}

/// The token the server's slot for `kp` names.
async fn slot(server: &Server, kp: &IdentityKeypair) -> Option<Hash> {
    let identity = kp.peer_entity().unwrap().content_hash;
    let path = format!(
        "/{}/{}",
        server.pid,
        entity_peer::session_entity::PeerSession::relative_path(&identity)
    );
    let h = server.shared.location_index.get(&path)?;
    let e = server.shared.content_store.load(&h).await.ok()??;
    entity_peer::session_entity::PeerSession::from_entity(&e)
        .ok()?
        .minted_capability
        .map(|c| c.hash)
}

/// `connect:renew` on `link` as §4.4 has it — no `author`, no `capability`,
/// §3.8's empty params — returning the delivered token and what came with it.
async fn renew(link: &remote::RemoteConnection, rid: &str) -> (Entity, HashMap<Hash, Entity>) {
    let format = link.active_hash_format();
    let params = Entity::new_with_format(
        "primitive/any",
        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![])),
        format,
    )
    .unwrap();
    let execute = entity_protocol::build_connect_execute(rid, "renew", &params, format).unwrap();
    let resp = link
        .dispatch_raw(
            rid.to_string(),
            entity_wire::encode_envelope(&entity_entity::Envelope::new(execute)),
        )
        .await
        .unwrap();
    assert_eq!(resp.status, 200, "renew is served");
    let cap = resp
        .included
        .values()
        .find(|e| e.entity_type == entity_types::TYPE_CAP_TOKEN)
        .expect("renew delivers a token")
        .clone();
    (cap, resp.included)
}

fn identity_of(kp: &IdentityKeypair) -> Hash {
    kp.peer_entity().unwrap().content_hash
}

fn recorded(server: &Server, token: &Entity) -> bool {
    server
        .shared
        .location_index
        .get(&entity_hash::issuance_record_path(
            &server.pid,
            &token.content_hash,
        ))
        == Some(token.content_hash)
}

/// F3's naming, as the server's operator reads it, sorted.
async fn named_for(server: &Server, kp: &IdentityKeypair) -> Vec<Hash> {
    let mut roots = entity_handler::issued_roots_for_async(
        &server.pid,
        &identity_of(kp),
        server.shared.content_store.as_ref(),
        server.shared.location_index.as_ref(),
    )
    .await
    .expect("every listing read")
    .into_complete()
    .expect("every record judged");
    roots.sort_by_key(|h| h.to_hex());
    roots
}

fn sorted(mut hashes: Vec<Hash>) -> Vec<Hash> {
    hashes.sort_by_key(|h| h.to_hex());
    hashes
}

/// ⛔ **F-1: a scope change leaves the earlier token live.** T1 under a wide
/// entry; the operator narrows the remote's entry; a reconnect mints T2. T1,
/// presented on that fresh session, is **admitted**: no marker, its record
/// kept, and both are named for the identity. Control: T2 is accepted, and
/// the slot (the reuse index) names it. Inverts -P §5 row 1, which asserted
/// `403 capability_revoked` here.
#[tokio::test]
async fn f1_a_scope_change_leaves_the_earlier_token_live() {
    let server = start(0xd1).await;
    let kp = client(0xd2);
    let (t1, c1) = token_of(&connect(&server, &kp).await);
    bind_policy(
        &server.shared,
        &kp.peer_entity().unwrap().content_hash.to_hex(),
        narrow(),
        None,
    );
    let link2 = connect(&server, &kp).await;
    let (t2, c2) = token_of(&link2);
    assert_ne!(t1.content_hash, t2.content_hash, "a narrowed entry mints");
    assert_eq!(
        slot(&server, &kp).await,
        Some(t2.content_hash),
        "the slot names T2"
    );
    assert_eq!(
        get_under(&server, &kp, &link2, &t1, &c1, "f1-t1").await,
        (200, None),
        "-F F1: the earlier token is admitted after a fresh mint"
    );
    assert!(!marked(&server, &t1), "-F F1: a mint writes no marker");
    assert!(
        recorded(&server, &t1),
        "-F F1: nor drops the earlier record"
    );
    assert_eq!(
        get_under(&server, &kp, &link2, &t2, &c2, "f1-t2").await,
        (200, None),
        "control: the fresh token"
    );
    assert_eq!(
        named_for(&server, &kp).await,
        sorted(vec![t1.content_hash, t2.content_hash]),
        "-F F3: both roots are named for the identity"
    );
    server.task.abort();
}

/// ⛔ **F-2: a renewal leaves the earlier token live**, by `renew` and by
/// `authenticate`. R holds T1; R's entry changes, and `renew` on the same
/// session delivers a fresh T2; it changes again, and a fresh `authenticate`
/// delivers T3. T1 is presented after each and admitted — which also drives
/// F1's *drops no record*: a dropped record would refuse it `403`. Inverts
/// -P's half-life row.
#[tokio::test]
async fn f2_a_renewal_leaves_the_earlier_token_live() {
    let server = start(0xc1).await;
    let kp = client(0xc2);
    let segment = identity_of(&kp).to_hex();
    let link = connect(&server, &kp).await;
    let (t1, c1) = token_of(&link);

    bind_policy(&server.shared, &segment, narrow_to(&["get"]), None);
    let (t2, _) = renew(&link, "f2-renew").await;
    assert_ne!(
        t1.content_hash, t2.content_hash,
        "a changed entry mints fresh"
    );
    assert_eq!(
        get_under(&server, &kp, &link, &t1, &c1, "f2-after-renew").await,
        (200, None),
        "-F F1: T1 after a renew"
    );

    bind_policy(&server.shared, &segment, narrow_to(&["get", "put"]), None);
    let link3 = connect(&server, &kp).await;
    let (t3, _) = token_of(&link3);
    assert!(
        t3.content_hash != t1.content_hash && t3.content_hash != t2.content_hash,
        "a changed entry mints fresh"
    );
    assert_eq!(
        get_under(&server, &kp, &link3, &t1, &c1, "f2-after-auth").await,
        (200, None),
        "-F F1: T1 after a fresh authenticate"
    );
    assert!(!marked(&server, &t1) && !marked(&server, &t2));
    assert_eq!(
        named_for(&server, &kp).await,
        sorted(vec![t1.content_hash, t2.content_hash, t3.content_hash]),
        "-F F3: all three are named"
    );
    server.task.abort();
}

/// ⛔ **F-3: a `renew` on one session reaches no other** (§4.0: *"a `connect`
/// operation has no effect beyond its own session"*). R holds sessions s1 and
/// s2, both under T1; R's entry changes; `renew` on s2 delivers a fresh token;
/// a request under T1 on s1 is admitted. (go's gate drives it on `plain` too.)
#[tokio::test]
async fn f3_a_renew_on_one_session_reaches_no_other() {
    let server = start(0xc3).await;
    let kp = client(0xc4);
    let s1 = connect(&server, &kp).await;
    let s2 = connect(&server, &kp).await;
    let (t1, c1) = token_of(&s1);
    assert_eq!(token_of(&s2).0.content_hash, t1.content_hash, "reused");
    bind_policy(&server.shared, &identity_of(&kp).to_hex(), narrow(), None);
    let (fresh, _) = renew(&s2, "f3-renew").await;
    assert_ne!(
        fresh.content_hash, t1.content_hash,
        "s2's renew mints fresh"
    );
    assert_eq!(
        get_under(&server, &kp, &s1, &t1, &c1, "f3-s1").await,
        (200, None),
        "-F F-3: s1's token survives a renew on s2"
    );
    server.task.abort();
}

/// ⛔ **F-5 (its handshake half): a withdrawal reaches every root.** R holds
/// T1 (`authenticate`), T2 (`renew`, fresh) and T3 (a second `authenticate`,
/// fresh). The operator writes R's entry empty, then revokes every root the
/// peer names for R: each of T1, T2, T3 is then refused **`403
/// capability_revoked`** — the pair. Under -P the slot named one of the three.
#[tokio::test]
async fn f5_a_withdrawal_names_every_root_and_each_revoke_lands() {
    let server = start(0xc5).await;
    let kp = client(0xc6);
    let segment = identity_of(&kp).to_hex();
    let link = connect(&server, &kp).await;
    let (t1, c1) = token_of(&link);
    bind_policy(&server.shared, &segment, narrow_to(&["get"]), None);
    let (t2, c2) = renew(&link, "f5-renew").await;
    bind_policy(&server.shared, &segment, narrow_to(&["get", "put"]), None);
    let link3 = connect(&server, &kp).await;
    let (t3, c3) = token_of(&link3);

    // The withdrawal: the policy write, THEN `revoke` of every root named
    // (-F F3's order — a revoke before the write can be undone by a renewal).
    bind_policy(&server.shared, &segment, vec![], None);
    let named = named_for(&server, &kp).await;
    assert_eq!(
        named,
        sorted(vec![t1.content_hash, t2.content_hash, t3.content_hash]),
        "-F F3: the records name every root issued to R"
    );
    for root in &named {
        entity_handler::write_revocation_marker_async(
            &server.pid,
            root,
            entity_capability::wall_clock_ms(),
            server.shared.content_store.as_ref(),
            server.shared.pipeline.as_ref(),
        )
        .await
        .unwrap();
    }
    for (label, cap, carried) in [("T1", &t1, &c1), ("T2", &t2, &c2), ("T3", &t3, &c3)] {
        assert_eq!(
            get_under(&server, &kp, &link3, cap, carried, &format!("f5-{label}")).await,
            (403, Some("capability_revoked".into())),
            "{label} is ended by the withdrawal"
        );
    }
    assert!(
        named_for(&server, &kp).await.is_empty(),
        "nothing left to name"
    );
    server.task.abort();
}

/// ⛔ **F3's naming reads the records BY GRANTEE, whatever minted the root,
/// and FAILS CLOSED.** A root minted for R outside the handshake (as `request`
/// mints, §6.2) is named beside the handshake's, and so is an expired one
/// (-F F10, re-taken: this row asserted the expiry filter F10 withdraws); a
/// revoked one and another identity's are not. A record whose root is not
/// stored is `Err` — it may name R — never a short list.
#[tokio::test]
async fn f3_naming_reads_the_records_by_grantee_and_reports_what_it_cannot_judge() {
    let server = start(0xc7).await;
    let kp = client(0xc8);
    let (t1, _) = token_of(&connect(&server, &kp).await);
    let granter = server.shared.identity_hash;
    let now = entity_capability::wall_clock_ms();
    let root_for = |grantee: Hash, expires_at: Option<u64>| {
        entity_capability::CapabilityToken {
            minted_under: None,
            grants: narrow(),
            granter: entity_capability::Granter::Single(granter),
            grantee,
            parent: None,
            created_at: now - 7_200_000,
            expires_at,
            not_before: None,
            delegation_caveats: None,
            nonce: Some(entity_capability::Nonce::fresh()),
        }
        .to_entity()
        .unwrap()
    };
    let record = |root: &Entity| {
        let root = root.clone();
        let shared = server.shared.clone();
        async move {
            entity_handler::record_issuance_async(
                shared.peer_id.as_str(),
                &root,
                shared.content_store.as_ref(),
                shared.pipeline.as_ref(),
            )
            .await
            .unwrap()
        }
    };
    let requested = root_for(identity_of(&kp), None);
    // An hour past its end: beyond §5.5's skew, so `Expired` under any `S`.
    let expired = root_for(identity_of(&kp), Some(now - 3_600_000));
    let revoked = root_for(identity_of(&kp), None);
    let others = root_for(identity_of(&client(0xc9)), None);
    for root in [&requested, &expired, &revoked, &others] {
        record(root).await;
    }
    entity_handler::write_revocation_marker_async(
        &server.pid,
        &revoked.content_hash,
        now,
        server.shared.content_store.as_ref(),
        server.shared.pipeline.as_ref(),
    )
    .await
    .unwrap();
    assert_eq!(
        named_for(&server, &kp).await,
        sorted(vec![
            t1.content_hash,
            requested.content_hash,
            expired.content_hash
        ]),
        "the handshake's root, the requested one and the expired one (F10); not \
         the revoked, or another identity's"
    );

    // A record whose root is not stored cannot be judged: it may be R's.
    let unstored = root_for(identity_of(&kp), None);
    server.shared.location_index.set(
        &entity_hash::issuance_record_path(&server.pid, &unstored.content_hash),
        unstored.content_hash,
    );
    // -F Am. 5 F14: it names every root it CAN judge, and reports itself
    // incomplete, naming the record it could not.
    let named = entity_handler::issued_roots_for_async(
        &server.pid,
        &identity_of(&kp),
        server.shared.content_store.as_ref(),
        server.shared.location_index.as_ref(),
    )
    .await
    .expect("every listing read");
    assert_eq!(
        sorted(named.roots().to_vec()),
        sorted(vec![
            t1.content_hash,
            requested.content_hash,
            expired.content_hash
        ]),
        "an unjudged record withholds none of the roots that were judged"
    );
    assert!(
        !named.is_complete()
            && named
                .unjudged()
                .iter()
                .any(|u| u.contains(&unstored.content_hash.to_string())),
        "an unjudged record makes the naming incomplete, and is named: {named:?}"
    );
    server.task.abort();
}

/// ⛔ **-F F-11 (Amendment 3 F10): the naming counts an expired root, in
/// process.** R holds T1 from the handshake and T2, a root recorded for R whose
/// `expires_at` is an hour behind the peer's clock — past §5.5's skew, so
/// `Expired` under any `S`. The naming for R includes both: it reads no clock,
/// so a root it skipped as expired cannot come back after a complete
/// withdrawal when the clock steps back. **Control:** after `revoke` of T2 it
/// is not named; the marker is the one filter.
///
/// **Mutation:** restore the `Validity::Expired` skip in
/// `issued_roots_for_async`; the first assert goes red.
#[tokio::test]
async fn f11_the_naming_counts_an_expired_root() {
    let server = start(0xb1).await;
    let kp = client(0xb2);
    let (t1, _) = token_of(&connect(&server, &kp).await);
    let granter = server.shared.identity_hash;
    let now = entity_capability::wall_clock_ms();
    let t2 = entity_capability::CapabilityToken {
        minted_under: None,
        grants: narrow(),
        granter: entity_capability::Granter::Single(granter),
        grantee: identity_of(&kp),
        parent: None,
        created_at: now - 7_200_000,
        expires_at: Some(now - 3_600_000),
        not_before: None,
        delegation_caveats: None,
        nonce: Some(entity_capability::Nonce::fresh()),
    }
    .to_entity()
    .unwrap();
    assert_eq!(
        entity_capability::capability_validity(
            now - 7_200_000,
            None,
            Some(now - 3_600_000),
            &entity_capability::Clocks::now(),
        ),
        entity_capability::Validity::Expired,
        "the premise: T2 is expired at the peer's clock"
    );
    entity_handler::record_issuance_async(
        server.shared.peer_id.as_str(),
        &t2,
        server.shared.content_store.as_ref(),
        server.shared.pipeline.as_ref(),
    )
    .await
    .unwrap();
    assert_eq!(
        named_for(&server, &kp).await,
        sorted(vec![t1.content_hash, t2.content_hash]),
        "F10: an expired root is named; the naming reads no clock"
    );
    entity_handler::write_revocation_marker_async(
        &server.pid,
        &t2.content_hash,
        now,
        server.shared.content_store.as_ref(),
        server.shared.pipeline.as_ref(),
    )
    .await
    .unwrap();
    assert_eq!(
        named_for(&server, &kp).await,
        vec![t1.content_hash],
        "CONTROL: a revoked root is not named"
    );
    server.task.abort();
}

/// The grants of the token R receives at a handshake while `entry` is bound
/// at R's own policy path (`None`: nothing bound there).
async fn handshake_grants_under(seed: u8, entry: Option<Entity>) -> Vec<GrantEntry> {
    let at_r = match entry {
        Some(entry) => AtR::Held(entry),
        None => AtR::Unbound,
    };
    handshake_token_under(seed, at_r).await.grants
}

/// What R's policy path is bound to.
enum AtR {
    Unbound,
    Held(Entity),
    /// Bound to a hash whose entity this peer does not hold (-F F15).
    NotHeld,
}

/// The token R's handshake delivers with its policy path as `at_r` says.
async fn handshake_token_under(seed: u8, at_r: AtR) -> entity_capability::CapabilityToken {
    let server = start(seed).await;
    let kp = client(seed.wrapping_add(1));
    let bound = match at_r {
        AtR::Unbound => None,
        AtR::Held(entry) => Some(server.shared.content_store.put(entry).unwrap()),
        AtR::NotHeld => Some(Hash::compute(
            entity_types::TYPE_CAP_POLICY_ENTRY,
            b"an entry this peer does not hold",
        )),
    };
    if let Some(h) = bound {
        server.shared.location_index.set(
            &format!(
                "/{}/system/capability/policy/{}",
                server.pid,
                identity_of(&kp).to_hex()
            ),
            h,
        );
    }
    let (token, _) = token_of(&connect(&server, &kp).await);
    server.task.abort();
    entity_capability::CapabilityToken::from_entity(&token).unwrap()
}

/// ⛔ **-F Am. 5 row F-15: a policy path bound to an entity this peer does
/// not hold is DEAD, in process, through the real handshake.** `default`
/// grants above the floor; R's path is bound to a hash not held. R receives
/// the **floor only**. **Control:** the binding removed → `default`'s grants.
/// Before: `decode_policy_grants_at` read the miss as no entry, so `default`
/// applied — losing an entry's bytes widened what R held (§1.12 P-12).
///
/// **Mutation, measured:** the miss read as `Ok(None)` again → R receives
/// `default`'s grants.
#[tokio::test]
async fn f15_a_policy_entry_bound_and_not_held_is_dead() {
    let floor = handshake_grants_under(0x60, Some(r_entry(&[], vec![]))).await;
    let control = handshake_token_under(0x62, AtR::Unbound).await.grants;
    assert!(
        control.contains(&wide()[0]) && !floor.contains(&wide()[0]),
        "CONTROL: no binding → `default`, which grants above the floor"
    );
    assert_eq!(
        handshake_token_under(0x64, AtR::NotHeld).await.grants,
        floor,
        "F15: bound and not held matches and grants the floor alone"
    );
}

/// ⛔ **-F Am. 5 row F-16: a dead entry's `ttl_ms` that does not decode is
/// ABSENT, in process.** R's entry is stored with `ttl_ms` a text string: R
/// receives the floor only, its token with **no `expires_at`**. **Control**
/// (go's finding: check it, not only the row): `ttl_ms` `60000` beside
/// `grants` that are not an array → the floor, and `expires_at` =
/// `created_at` + 60000 — a field of a dead entry that still reads is kept
/// (§4.4), by member, never dropped with the entry.
#[tokio::test]
async fn f16_a_dead_entrys_ttl_ms_that_does_not_decode_is_absent() {
    let floor = handshake_grants_under(0x66, Some(r_entry(&[], vec![]))).await;
    let text_ttl = r_entry(
        &narrow(),
        vec![(entity_ecf::text("ttl_ms"), entity_ecf::text("60000"))],
    );
    let token = handshake_token_under(0x68, AtR::Held(text_ttl)).await;
    assert_eq!(
        (token.grants, token.expires_at),
        (floor.clone(), None),
        "F16: the floor, and no lifetime from a `ttl_ms` that does not decode"
    );
    let grants_not_an_array = Entity::new(
        entity_types::TYPE_CAP_POLICY_ENTRY,
        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("grants"), entity_ecf::text("not an array")),
            (
                entity_ecf::text("ttl_ms"),
                entity_ecf::Value::Integer(60_000.into()),
            ),
        ])),
    )
    .unwrap();
    let token = handshake_token_under(0x6a, AtR::Held(grants_not_an_array)).await;
    assert_eq!(
        (token.grants, token.expires_at),
        (floor, Some(token.created_at + 60_000)),
        "CONTROL: a dead entry's `ttl_ms` that reads still sets the lifetime"
    );
}

/// A policy entry for R carrying `grants` and the extra `fields`.
fn r_entry(grants: &[GrantEntry], fields: Vec<(entity_ecf::Value, entity_ecf::Value)>) -> Entity {
    let arr: Vec<entity_ecf::Value> = grants
        .iter()
        .map(entity_capability::encode_grant_entry)
        .collect::<Result<_, _>>()
        .unwrap();
    let mut map = vec![(entity_ecf::text("grants"), entity_ecf::Value::Array(arr))];
    map.extend(fields);
    Entity::new(
        entity_types::TYPE_CAP_POLICY_ENTRY,
        entity_ecf::to_ecf(&entity_ecf::Value::Map(map)),
    )
    .unwrap()
}

/// ⛔ **-F F-12 (Amendment 3 F12): a policy entry that does not decode is
/// DEAD, in process, through the real handshake.** `default` grants above the
/// floor ([`wide`]); R's entry is stored with `minted_under` a text string. R
/// receives the **floor only** — exactly what an empty entry (the withdrawal
/// form) gives. **Control:** R's entry removed → `default`'s grants.
///
/// The handshake's reader took that entry as LIVE, its grants applied with
/// the authority it rests on unread; and a wrong type, bad CBOR or a missing
/// `grants` as ABSENT, so `default` applied. Each is a row here, and so is
/// `minted_under: null`, which is absent (§1.3): the entry is live and its own
/// grants apply.
///
/// **Mutation:** restore the handshake decoder's `.ok()` read of
/// `minted_under`; the first case goes red (R receives `narrow`).
#[tokio::test]
async fn f12_a_policy_entry_that_does_not_decode_is_dead() {
    let floor = handshake_grants_under(0x40, Some(r_entry(&[], vec![]))).await;
    let fallback = handshake_grants_under(0x42, None).await;
    assert!(
        fallback.contains(&wide()[0]) && !floor.contains(&wide()[0]),
        "the premise: `default` grants above the floor, and an empty entry suppresses it"
    );

    let text_minted_under = r_entry(
        &narrow(),
        vec![(
            entity_ecf::text("minted_under"),
            entity_ecf::text("not a hash"),
        )],
    );
    let wrong_type = Entity::new(
        "app/not-a-policy-entry",
        r_entry(&narrow(), vec![]).data.clone(),
    )
    .unwrap();
    let bad_cbor = Entity::new(entity_types::TYPE_CAP_POLICY_ENTRY, vec![0xff, 0x00]).unwrap();
    let no_grants = Entity::new(
        entity_types::TYPE_CAP_POLICY_ENTRY,
        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("peer_pattern"),
            entity_ecf::text("x"),
        )])),
    )
    .unwrap();
    for (seed, what, entry) in [
        (0x44, "`minted_under` a text string", text_minted_under),
        (0x46, "another type at the policy path", wrong_type),
        (0x48, "data that is not CBOR", bad_cbor),
        (0x4a, "no `grants`", no_grants),
    ] {
        assert_eq!(
            handshake_grants_under(seed, Some(entry)).await,
            floor,
            "F12: {what} is a DEAD entry — the floor only, never its own grants and \
             never `default`'s"
        );
    }

    let null_minted_under = r_entry(
        &narrow(),
        vec![(entity_ecf::text("minted_under"), entity_ecf::Value::Null)],
    );
    let live = handshake_grants_under(0x4c, Some(null_minted_under)).await;
    assert!(
        live.contains(&narrow()[0]) && !live.contains(&wide()[0]),
        "`minted_under: null` is absent (§1.3): the entry is live and grants its own"
    );
}

/// Reuse is not replacement: an unchanged entry hands back the slot's token,
/// and nothing is revoked — so a second session to the same remote keeps
/// working.
#[tokio::test]
async fn a_reused_token_is_not_revoked() {
    let server = start(0xd3).await;
    let kp = client(0xd4);
    let (t1, _) = token_of(&connect(&server, &kp).await);
    let link2 = connect(&server, &kp).await;
    let (t2, c2) = token_of(&link2);
    assert_eq!(
        t1.content_hash, t2.content_hash,
        "§4.2: the token is reused"
    );
    assert!(!marked(&server, &t1), "a reused token carries no marker");
    assert_eq!(
        get_under(&server, &kp, &link2, &t1, &c2, "p-reused").await,
        (200, None)
    );
    server.task.abort();
}

/// An expired token is re-minted, and nothing marks it: T1 expires under a
/// short `ttl_ms`, the reconnect mints T2, and the slot names T2.
#[tokio::test]
async fn an_expired_token_is_re_minted_and_takes_no_marker() {
    let server = start(0xd5).await;
    bind_policy(&server.shared, "default", wide(), Some(150));
    let kp = client(0xd6);
    let (t1, _) = token_of(&connect(&server, &kp).await);
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let (t2, _) = token_of(&connect(&server, &kp).await);
    assert_ne!(
        t1.content_hash, t2.content_hash,
        "an expired token is re-minted"
    );
    assert!(!marked(&server, &t1), "a mint writes no marker");
    assert_eq!(slot(&server, &kp).await, Some(t2.content_hash));
    server.task.abort();
}

/// An in-memory index whose waiting reads of a session row WAIT, as SQLite's
/// and IndexedDB's do. In memory they answer at once, the mint never suspends
/// between its read of the slot and its write, and the B1 row below stayed
/// green with the slot lock deleted — it measured nothing.
struct WaitingIndex(entity_store::MemoryLocationIndex);

impl LocationIndex for WaitingIndex {
    fn set(&self, path: &str, hash: Hash) {
        self.0.set(path, hash)
    }
    fn get(&self, path: &str) -> Option<Hash> {
        self.0.get(path)
    }
    fn has(&self, path: &str) -> bool {
        self.0.has(path)
    }
    fn remove(&self, path: &str) -> Option<Hash> {
        self.0.remove(path)
    }
    fn list(&self, prefix: &str) -> Vec<entity_store::LocationEntry> {
        self.0.list(prefix)
    }
    fn len_prefix(&self, prefix: &str) -> usize {
        self.0.len_prefix(prefix)
    }
    fn lookup<'a>(&'a self, path: &'a str) -> entity_store::IndexFuture<'a, Option<Hash>> {
        Box::pin(async move {
            if path.contains("/system/peer/session/") {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            Ok(self.0.get(path))
        })
    }
    fn probe<'a>(&'a self, path: &'a str) -> entity_store::IndexFuture<'a, bool> {
        Box::pin(async move { Ok(self.0.has(path)) })
    }
    fn scan<'a>(
        &'a self,
        prefix: &'a str,
        after: Option<&'a str>,
        limit: usize,
    ) -> entity_store::IndexFuture<'a, entity_store::ScanPage> {
        self.0.scan(prefix, after, limit)
    }
}

/// ⛔ **Concurrent authenticates for one identity: every token delivered is
/// honored, and the slot names one of them.** Eight first connects at once, on
/// a multi-threaded server whose session reads wait. Until -F this row
/// (-B B1-a) asserted exactly ONE honored and every other refused `403
/// capability_revoked`; a mint now revokes nothing (F1), so every delivered
/// token is admitted and every one is named for the identity (F3).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_authenticates_for_one_identity_leave_every_token_honored() {
    let server = Arc::new(
        start_on(
            0xd7,
            Some(Arc::new(WaitingIndex(
                entity_store::MemoryLocationIndex::new(),
            ))),
        )
        .await,
    );
    let kp = Arc::new(client(0xd8));
    let dials: Vec<_> = (0..8)
        .map(|_| {
            let (server, kp) = (server.clone(), kp.clone());
            tokio::spawn(async move { connect(&server, &kp).await })
        })
        .collect();
    let mut links = Vec::new();
    for d in dials {
        links.push(d.await.unwrap());
    }
    let mut delivered: HashMap<Hash, (Entity, HashMap<Hash, Entity>)> = HashMap::new();
    for link in &links {
        let (cap, carried) = token_of(link);
        delivered.entry(cap.content_hash).or_insert((cap, carried));
    }
    for (i, (cap, carried)) in delivered.values().enumerate() {
        assert_eq!(
            get_under(&server, &kp, &links[0], cap, carried, &format!("b1-{i}")).await,
            (200, None),
            "-F F1: every delivered token is honored"
        );
    }
    let named = named_for(&server, &kp).await;
    assert_eq!(
        named,
        sorted(delivered.keys().copied().collect()),
        "-F F3: every delivered token is named"
    );
    let in_slot = slot(&server, &kp).await.expect("the slot names a token");
    assert!(delivered.contains_key(&in_slot), "one the server delivered");
    server.task.abort();
}

/// An index whose waiting `lookup`s under one prefix are refused once `allow`
/// of them have answered; `probe` and the synchronous reads always answer. A
/// write's previous-binding read is a `lookup` (§6.7.6 item 3: a binding the
/// index cannot read is refused before the write), so this refuses the WRITE
/// at that path while the mint's own earlier reads still answer.
struct RefusesUnder {
    inner: entity_store::MemoryLocationIndex,
    rule: std::sync::Mutex<Option<(String, usize)>>,
}

impl RefusesUnder {
    fn new() -> Self {
        Self {
            inner: entity_store::MemoryLocationIndex::new(),
            rule: std::sync::Mutex::new(None),
        }
    }
    fn arm(&self, prefix: String, allow: usize) {
        *self.rule.lock().unwrap() = Some((prefix, allow));
    }
}

impl LocationIndex for RefusesUnder {
    fn set(&self, path: &str, hash: Hash) {
        self.inner.set(path, hash)
    }
    fn get(&self, path: &str) -> Option<Hash> {
        self.inner.get(path)
    }
    fn has(&self, path: &str) -> bool {
        self.inner.has(path)
    }
    fn remove(&self, path: &str) -> Option<Hash> {
        self.inner.remove(path)
    }
    fn list(&self, prefix: &str) -> Vec<entity_store::LocationEntry> {
        self.inner.list(prefix)
    }
    fn len_prefix(&self, prefix: &str) -> usize {
        self.inner.len_prefix(prefix)
    }
    fn lookup<'a>(&'a self, path: &'a str) -> entity_store::IndexFuture<'a, Option<Hash>> {
        let refused = {
            let mut rule = self.rule.lock().unwrap();
            match rule.as_mut() {
                Some((prefix, allow)) if path.starts_with(prefix.as_str()) => {
                    if *allow == 0 {
                        true
                    } else {
                        *allow -= 1;
                        false
                    }
                }
                _ => false,
            }
        };
        let answer = if refused {
            Err(entity_store::StoreError::Internal(
                "refused under the armed prefix (a test double)".into(),
            ))
        } else {
            Ok(self.inner.get(path))
        };
        Box::pin(async move { answer })
    }
    fn probe<'a>(&'a self, path: &'a str) -> entity_store::IndexFuture<'a, bool> {
        self.inner.probe(path)
    }
    fn scan<'a>(
        &'a self,
        prefix: &'a str,
        after: Option<&'a str>,
        limit: usize,
    ) -> entity_store::IndexFuture<'a, entity_store::ScanPage> {
        self.inner.scan(prefix, after, limit)
    }
}

fn issued(server: &Server) -> usize {
    server
        .shared
        .location_index
        .list(&format!("/{}/system/capability/issued/", server.pid))
        .len()
}

/// ⛔ **A fresh mint WRITES NO MARKER** (-F F1): with every write under the
/// revocation prefix refused, a narrowed entry's reconnect still mints and is
/// delivered, T1 stays unmarked, and T1 and T2 are both recorded. Under -P
/// this arm failed the mint (its marker was the mint's last write).
#[tokio::test]
async fn a_fresh_mint_writes_no_marker() {
    let index = Arc::new(RefusesUnder::new());
    let server = start_on(0xe3, Some(index.clone())).await;
    let kp = client(0xe4);
    let (t1, _) = token_of(&connect(&server, &kp).await);
    bind_policy(&server.shared, &identity_of(&kp).to_hex(), narrow(), None);
    index.arm(format!("/{}/system/capability/revocations/", server.pid), 0);
    let (t2, _) = token_of(&connect(&server, &kp).await);
    assert_ne!(t1.content_hash, t2.content_hash, "a narrowed entry mints");
    assert!(!marked(&server, &t1), "T1 is not revoked");
    assert!(recorded(&server, &t1) && recorded(&server, &t2));
    server.task.abort();
}

/// ⛔ **`-29-h` (K-29b-2): a mint whose step fails leaves the state before
/// it** — go `-29-c` §2, R-29c-2. The remote holds T1; its entry is narrowed,
/// so the next connect mints, and the slot's write is refused: T2's record is
/// dropped, the slot still names T1, T1 carries no marker, and no fresh
/// issuance record stays bound. (-P's second arm, a refused marker, went with
/// the marker: `a_fresh_mint_writes_no_marker`.)
#[tokio::test]
async fn a_mint_that_fails_leaves_the_state_before_it() {
    for (label, prefix_of, allow) in [(
        "the slot write fails",
        Box::new(|pid: &str, kp: &IdentityKeypair| {
            format!(
                "/{pid}/{}",
                entity_peer::session_entity::PeerSession::relative_path(
                    &kp.peer_entity().unwrap().content_hash
                )
            )
        }) as Box<dyn Fn(&str, &IdentityKeypair) -> String>,
        1usize,
    )] {
        let index = Arc::new(RefusesUnder::new());
        let server = start_on(0xe1, Some(index.clone())).await;
        let kp = client(0xe2);
        let (t1, _) = token_of(&connect(&server, &kp).await);
        bind_policy(
            &server.shared,
            &kp.peer_entity().unwrap().content_hash.to_hex(),
            narrow(),
            None,
        );
        let records_before = issued(&server);
        index.arm(prefix_of(&server.pid, &kp), allow);

        let dial = MemoryConnector::new(server.registry.clone())
            .connect(&format!("memory://{}", server.pid))
            .await
            .expect("transport");
        let refused = remote::perform_connect(dial, &kp, entity_hash::HASH_ALGORITHM_SHA256).await;
        assert!(
            refused.is_err(),
            "{label}: the mint fails, nothing delivered"
        );

        assert_eq!(
            slot(&server, &kp).await,
            Some(t1.content_hash),
            "{label}: the slot still names T1"
        );
        assert!(!marked(&server, &t1), "{label}: T1 is not revoked");
        assert_eq!(
            issued(&server),
            records_before,
            "{label}: no fresh issuance record stays bound"
        );
        server.task.abort();
    }
}

/// ⛔ **-F row F-14 (d): an entity at an authority home whose `data` is not a
/// map is UNJUDGED, so the naming is incomplete** (`-F` §15.3, ruled at the
/// fold of 0.8.4.10, arch `-08-i` §1 row 4: *"does not decode is your
/// decoder's verdict, and a withdrawal's completeness does not rest on the
/// decoder being right"*). R holds T1 from the handshake, recorded; an entity
/// whose `data` is a CBOR text string is bound at a policy path. The naming
/// for R **includes T1 and reports itself incomplete**, naming the path —
/// whatever the entity's type: a policy entry's, and one of a type that
/// declares no `minted_under`, which this tree read as naming no root.
/// **Control:** before the bind, the naming is complete.
///
/// **Mutation:** in `stored_minted_under`, read a non-map entity of an
/// undeclaring type as carrying no link (`Ok(None)`); the second arm goes red.
#[tokio::test]
async fn f14_d_an_entity_at_a_home_that_is_not_a_map_leaves_the_naming_incomplete() {
    for (seed, entity_type) in [
        (0xd1u8, entity_types::TYPE_CAP_POLICY_ENTRY),
        (0xd3u8, "app/note"),
    ] {
        let server = start(seed).await;
        let kp = client(seed + 1);
        let (t1, _) = token_of(&connect(&server, &kp).await);
        assert_eq!(
            named_for(&server, &kp).await,
            vec![t1.content_hash],
            "control ({entity_type}): before the bind the naming is complete and names T1"
        );

        let junk = Entity::new(
            entity_type,
            entity_ecf::to_ecf(&entity_ecf::text("not a map")),
        )
        .unwrap();
        let hash = server.shared.content_store.put(junk).unwrap();
        let path = format!("/{}/system/capability/policy/junk", server.pid);
        server.shared.location_index.set(&path, hash);

        let named = entity_handler::issued_roots_for_async(
            &server.pid,
            &identity_of(&kp),
            server.shared.content_store.as_ref(),
            server.shared.location_index.as_ref(),
        )
        .await
        .expect("every listing read");
        assert_eq!(
            named.roots(),
            [t1.content_hash],
            "({entity_type}) the entry it cannot judge withholds no root it judged"
        );
        assert!(
            !named.is_complete() && named.unjudged().iter().any(|u| u.contains(&path)),
            "⛔ ({entity_type}) an entity at an authority home whose data is not a map is \
             unjudged, and the naming says so: {named:?}"
        );
        server.task.abort();
    }
}

/// ⛔ **Rule 3 at the handshake reads every `minted_under` hop, and every
/// link's validity** (core §6.2 *Mints at a caller's request* rule 3, §4.4:
/// *"an entry … whose `minted_under` chain has a link that is not valid or is
/// revoked … grants nothing"*; A-21h-1, arch `-21-h` §1). R's entry is minted
/// under G2, which was minted on a handler's own behalf under G1, itself minted
/// under C. The handshake read `has` + `is_revoked` over G2 alone, so neither
/// C's revocation nor C past its `expires_at` reached it. Through the real
/// handshake: **control** — every link live, R receives the entry's `narrow`;
/// C revoked → the floor; C expired → the floor.
///
/// **Mutation:** the handshake's own `has` + `is_revoked` read restored → both
/// dead cases receive `narrow`.
#[tokio::test]
async fn a_handshake_entry_dies_with_the_caller_its_authority_was_minted_under() {
    async fn grants(seed: u8, c_expires_at: Option<u64>, revoke_c: bool) -> Vec<GrantEntry> {
        let server = start(seed).await;
        let kp = client(seed.wrapping_add(1));
        let now = entity_capability::wall_clock_ms();
        let identity = server.shared.identity_hash;
        let token = |grantee: Hash, minted_under: Option<Hash>, expires_at: Option<u64>| {
            entity_capability::CapabilityToken {
                minted_under,
                grants: vec![],
                granter: entity_capability::Granter::Single(identity),
                grantee,
                parent: None,
                created_at: now - 7_200_000,
                expires_at,
                not_before: None,
                delegation_caveats: None,
                nonce: Some(entity_capability::Nonce::fresh()),
            }
            .to_entity()
            .unwrap()
        };
        let cs = server.shared.content_store.clone();
        let c = cs
            .put(token(
                Hash::compute("system/peer", b"C"),
                None,
                c_expires_at,
            ))
            .unwrap();
        let g1 = cs.put(token(identity, Some(c), None)).unwrap();
        let g2 = cs.put(token(identity, Some(g1), None)).unwrap();
        if revoke_c {
            entity_handler::write_revocation_marker_async(
                &server.pid,
                &c,
                now,
                server.shared.content_store.as_ref(),
                server.shared.pipeline.as_ref(),
            )
            .await
            .unwrap();
        }
        let entry = r_entry(
            &narrow(),
            vec![(
                entity_ecf::text("minted_under"),
                entity_ecf::Value::Bytes(g2.to_bytes().to_vec()),
            )],
        );
        let h = cs.put(entry).unwrap();
        server.shared.location_index.set(
            &format!(
                "/{}/system/capability/policy/{}",
                server.pid,
                identity_of(&kp).to_hex()
            ),
            h,
        );
        let (token, _) = token_of(&connect(&server, &kp).await);
        server.task.abort();
        entity_capability::CapabilityToken::from_entity(&token)
            .unwrap()
            .grants
    }

    let live = grants(0x70, None, false).await;
    assert!(
        live.contains(&narrow()[0]) && !live.contains(&wide()[0]),
        "CONTROL: every link live, R receives its entry's grants"
    );
    let floor = handshake_grants_under(0x72, Some(r_entry(&[], vec![]))).await;
    let past = entity_capability::wall_clock_ms() - 3_600_000;
    for (seed, what, expires, revoke) in [
        (0x74, "C revoked", None, true),
        (0x76, "C past its `expires_at`", Some(past), false),
    ] {
        assert_eq!(
            grants(seed, expires, revoke).await,
            floor,
            "⛔ rule 3: {what}, two `minted_under` hops above R's entry, and the handshake \
             still minted the entry's grants"
        );
    }
}
