//! ⭐⭐ **K-6's checks on a real peer** (keeping §8.8, §9.5): `KEEP-ONE-2`, `-3`, `-4`, `-6` and `-7`, the
//! keeper's own root (§9.3), and a caller
//! whose capability covers the kind's pass keeping a subject on another peer.
//!
//! The kind here is `probe`: its pass would write under `/{keeper}/kept-probe/{subject}/`, so `keep`
//! checks the caller may `put` there.

use std::sync::Arc;

use entity_capability::{GrantEntry, IdScope, PathScope};
use entity_peer::transport::{Connector, MemoryConnector, MemoryListener, MemoryTransportRegistry};
use entity_peer::PeerConfig;
use entity_sdk::{PeerContext, PeerContextBuilder};
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_dispatch::op_error::OpError;
use entity_sdk_keep::record::Declaration;
use entity_sdk_keep::{armed, declaration_path, drop, install_on, keep, unarmed, KindRule, Need};
use entity_sdk_port::port::DirectPeer;

fn keypair(seed: u8) -> entity_crypto::Keypair {
    entity_crypto::Keypair::from_seed([seed; 32])
}

fn pid(seed: u8) -> String {
    entity_crypto::IdentityKeypair::Ed25519(keypair(seed))
        .peer_id()
        .to_string()
}

fn entry(handler: &str, ops: &[&str], resources: Vec<String>) -> GrantEntry {
    GrantEntry {
        readable: true,
        handlers: PathScope::new(vec![handler.into()]),
        resources: PathScope::new(resources),
        operations: IdScope::new(ops.iter().map(|s| s.to_string()).collect()),
        peers: None,
        constraints: None,
        allowances: None,
    }
}

fn peer(
    seed: u8,
    dials: &Arc<MemoryTransportRegistry>,
    policy: Vec<(String, Vec<GrantEntry>)>,
) -> Arc<PeerContext> {
    let ctx = Arc::new(
        PeerContextBuilder::new()
            .keypair(keypair(seed))
            .config(PeerConfig {
                debug_open_grants: false,
                ..PeerConfig::default()
            })
            .connector(Arc::new(MemoryConnector::new(dials.clone())) as Arc<dyn Connector>)
            .with_seed_policy(policy)
            .build()
            .expect("the peer builds"),
    );
    ctx.start_engines();
    ctx
}

const PROBE: KindRule = KindRule {
    kind: "probe",
    needs: |keeper, subject, _from| {
        vec![Need {
            handler: "system/tree".into(),
            operation: "put".into(),
            resource: format!("/{keeper}/kept-probe/{subject}/*"),
        }]
    },
    scope: |keeper| {
        vec![Need {
            handler: "system/tree".into(),
            operation: "put".into(),
            resource: format!("/{keeper}/kept-probe/*"),
        }]
    },
};

struct Keeper {
    ctx: Arc<PeerContext>,
    me: String,
    to_keeper: Arc<MemoryTransportRegistry>,
    _keep: Vec<Box<dyn std::any::Any + Send>>,
}

async fn keeper(seed: u8, callers: Vec<(u8, Vec<GrantEntry>)>) -> Keeper {
    let (to_keeper, back) = (
        MemoryTransportRegistry::new(),
        MemoryTransportRegistry::new(),
    );
    let me = pid(seed);
    let ctx = peer(
        seed,
        &back,
        callers.into_iter().map(|(s, g)| (pid(s), g)).collect(),
    );
    let handler = install_on(&ctx, vec![PROBE], None).await.expect("app/keep");
    let listener = MemoryListener::bind(me.clone(), to_keeper.clone()).unwrap();
    let serving = ctx.serve(listener);
    tokio::spawn(async move {
        let _ = serving.await;
    });
    Keeper {
        ctx,
        me,
        to_keeper,
        _keep: vec![Box::new(handler)],
    }
}

impl Keeper {
    fn own(&self) -> DispatchHandle {
        DispatchHandle::Direct(self.ctx.clone())
    }
    fn armed(&self) -> Vec<(String, Declaration)> {
        armed(&DirectPeer::new(self.ctx.clone()), "probe")
    }
    fn unarmed(&self) -> Vec<(String, Declaration)> {
        unarmed(&DirectPeer::new(self.ctx.clone()), "probe")
    }
    async fn caller(&self, seed: u8) -> DispatchHandle {
        let p = peer(seed, &self.to_keeper, vec![]);
        p.connect_to(&format!("memory://{}", self.me))
            .await
            .expect("reaches the keeper");
        DispatchHandle::Direct(p)
    }
}

fn may_keep(keeper: &str) -> GrantEntry {
    entry(
        "app/keep",
        &["keep", "drop"],
        vec![format!("/{keeper}/keeps/*")],
    )
}

fn may_put_probes(keeper: &str) -> GrantEntry {
    entry(
        "system/tree",
        &["put"],
        vec![format!("/{keeper}/kept-probe/*")],
    )
}

/// ⭐ `KEEP-ONE-4`: the keeper's own keep, twice, binds one record; `drop` removes it.
///
/// Falsify: `keep` minting a fresh `since` on a repeat, or a fresh root on the keeper's own repeat ⇒
/// the second record differs, RED.
#[tokio::test(flavor = "multi_thread")]
async fn keep_one_4_a_keep_twice_is_one_record_and_drop_removes_it() {
    let k = keeper(1, vec![]).await;
    keep(&k.own(), &k.me, "probe", "alpha", "2KSource", Some("typed"))
        .await
        .expect("kept");
    let first = k.armed();
    assert_eq!(first.len(), 1, "one declaration armed");
    let (path, d) = &first[0];
    assert_eq!(path, &declaration_path(&k.me, "probe", "alpha", "2KSource"));
    assert_eq!(d.via.as_deref(), Some("typed"));

    keep(&k.own(), &k.me, "probe", "alpha", "2KSource", None)
        .await
        .expect("kept again");
    let second = k.armed();
    assert_eq!(second, first, "a repeat binds the same record");

    drop(&k.own(), &k.me, "probe", "alpha", "2KSource")
        .await
        .expect("dropped");
    assert!(k.armed().is_empty());
    assert!(k.ctx.store().get(path).is_none());
}

/// ⭐⭐ `KEEP-ONE-7` (§9.4): `keep`, then `drop`; a caller with `put` on the path binds the dropped record
/// again, and everything that stood beside it: **nothing arms**.
///
/// Falsify: [`armed`] arming any well-formed record at its path (what a signature beside it amounts
/// to after a replay, §9.5's mutation) ⇒ RED, measured.
#[tokio::test(flavor = "multi_thread")]
async fn keep_one_7_a_dropped_record_bound_again_arms_nothing() {
    let k = keeper(8, vec![]).await;
    keep(&k.own(), &k.me, "probe", "zeta", "2KSource", None)
        .await
        .expect("kept");
    let path = declaration_path(&k.me, "probe", "zeta", "2KSource");
    let record = k.ctx.store().get(&path).expect("bound");
    drop(&k.own(), &k.me, "probe", "zeta", "2KSource")
        .await
        .expect("dropped");
    k.own().put(path.clone(), record).await.expect("replayed");
    assert!(
        k.ctx.store().get(&path).is_some(),
        "the record is bound again"
    );
    assert!(k.armed().is_empty(), "and arms nothing");
    assert_eq!(
        k.unarmed().into_iter().map(|(p, _)| p).collect::<Vec<_>>(),
        vec![path],
        "a status can name it as not kept"
    );
}

/// ⭐ §9.3: the keeper's own keep names a root capability the keeper issued itself (no parent, the
/// keeper both granter and grantee), never its identity hash.
///
/// Falsify: `authority` the identity hash ⇒ nothing in the content store decodes as a token, RED.
#[tokio::test(flavor = "multi_thread")]
async fn the_keepers_own_keep_names_a_root_it_issued_itself() {
    let k = keeper(10, vec![]).await;
    keep(&k.own(), &k.me, "probe", "eta", "2KSource", None)
        .await
        .expect("kept");
    let (_, d) = k.armed().remove(0);
    let token = k
        .own()
        .content_get(&d.authority)
        .map(|e| entity_capability::CapabilityToken::from_entity(&e).expect("a token"))
        .expect("the authority is held");
    let me = entity_crypto::IdentityKeypair::Ed25519(keypair(10)).peer_identity_hash();
    assert!(token.parent.is_none());
    assert_eq!(token.grantee, me);
    assert!(matches!(token.granter, entity_capability::Granter::Single(g) if g == me));
}

/// ⭐⭐ `KEEP-ONE-2`: a record planted at a `keeps/` path by a tree `put` arms nothing, even a
/// well-formed declaration naming a real authority.
///
/// Falsify: [`armed`] not reading the mark ⇒ the planted record is armed, RED.
#[tokio::test(flavor = "multi_thread")]
async fn keep_one_2_a_planted_record_arms_nothing() {
    let k = keeper(2, vec![]).await;
    let planted = Declaration {
        kind: "probe".into(),
        subject: "beta".into(),
        from: "2KSource".into(),
        authority: entity_hash::Hash::compute("test/authority", b"someone else's"),
        via: None,
        since: 1,
    };
    let at = planted.path(&k.me);
    k.own()
        .put(at.clone(), planted.to_entity().unwrap())
        .await
        .expect("planted");
    assert!(k.ctx.store().get(&at).is_some(), "the record is bound");
    assert!(k.armed().is_empty(), "and arms nothing");

    // Nor does a signature beside it, by anyone.
    let other = entity_crypto::IdentityKeypair::Ed25519(keypair(9));
    let forged = entity_types::SignatureData {
        target: planted.to_entity().unwrap().content_hash,
        signer: other.peer_identity_hash(),
        signature: other.sign(&planted.to_entity().unwrap().content_hash.to_bytes()),
    }
    .to_entity()
    .unwrap();
    k.own()
        .put(format!("{at}/signed"), forged)
        .await
        .expect("planted");
    assert!(k.armed().is_empty(), "a signature is no mark");
}

/// `KEEP-ONE-6`: a declaration whose data names another subject than its path arms nothing.
#[tokio::test(flavor = "multi_thread")]
async fn keep_one_6_a_mismatched_record_arms_nothing() {
    let k = keeper(3, vec![]).await;
    keep(&k.own(), &k.me, "probe", "gamma", "2KSource", None)
        .await
        .expect("kept");
    let (path, d) = k.armed().remove(0);
    let moved = declaration_path(&k.me, "probe", "delta", "2KSource");
    let e = d.to_entity().unwrap();
    // The same bytes, so the same hash the keeper marked, at another path.
    k.own().put(moved.clone(), e).await.unwrap();
    let armed: Vec<String> = k.armed().into_iter().map(|(p, _)| p).collect();
    assert_eq!(armed, vec![path], "only the record at its own path");
}

/// ⭐⭐ `KEEP-ONE-3`: a caller that may call `keep` but whose capability does not cover the kind's
/// pass is refused `403 capability_denied`, and nothing is written. A caller whose capability covers
/// it keeps, and its capability is the declaration's `authority`.
///
/// Falsify: the door's `check_caller_path` skipped ⇒ the first caller keeps, RED.
#[tokio::test(flavor = "multi_thread")]
async fn keep_one_3_a_caller_must_cover_the_kinds_pass() {
    let kp = pid(4);
    let k = keeper(
        4,
        vec![
            (5, vec![may_keep(&kp)]),
            (6, vec![may_keep(&kp), may_put_probes(&kp)]),
        ],
    )
    .await;

    let short = k.caller(5).await;
    match keep(&short, &k.me, "probe", "epsilon", "2KSource", None).await {
        Err(OpError::Answered {
            status: 403, code, ..
        }) => assert_eq!(code.as_deref(), Some("capability_denied")),
        other => panic!("expected 403 capability_denied, got {other:?}"),
    }
    assert!(k
        .ctx
        .store()
        .get(&declaration_path(&k.me, "probe", "epsilon", "2KSource"))
        .is_none());

    let covered = k.caller(6).await;
    keep(&covered, &k.me, "probe", "epsilon", "2KSource", None)
        .await
        .expect("kept");
    let armed = k.armed();
    assert_eq!(armed.len(), 1);
    let own_identity = entity_crypto::IdentityKeypair::Ed25519(keypair(4)).peer_identity_hash();
    assert_ne!(
        armed[0].1.authority, own_identity,
        "the caller's capability, not the keeper's own"
    );
}

/// An unregistered kind is `400`, and nothing is written.
#[tokio::test(flavor = "multi_thread")]
async fn a_kind_the_keeper_does_not_keep_is_refused() {
    let k = keeper(7, vec![]).await;
    match keep(&k.own(), &k.me, "nonesuch", "x", "2KSource", None).await {
        Err(OpError::Answered { status: 400, .. }) => {}
        other => panic!("expected 400, got {other:?}"),
    }
    assert!(k
        .ctx
        .store()
        .get(&declaration_path(&k.me, "nonesuch", "x", "2KSource"))
        .is_none());
}
