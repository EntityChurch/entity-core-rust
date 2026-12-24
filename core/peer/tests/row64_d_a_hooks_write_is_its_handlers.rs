//! ⛔ **Row 64 arm (d): a write a handler's own code makes is the handler's**
//! (core `-C` Amendment 8 §14, ⛔ security; arch `-10-c` ①, G-10c-R1).
//!
//! > *"Only the peer's own code is peer-level. Code a handler runs — a hook, a
//! > sweep, a timer, a recovery, at startup or later — is that handler's,
//! > whether or not it dispatches, and its writes are *Autonomous writes* under
//! > its grant `[MUST]`."*
//!
//! | arm | input | expected | control |
//! |---|---|---|---|
//! | **(d)** | a handler's own code, run with no caller and no dispatch, writes a path its grant does not cover | **refused**; nothing is written at the path | the same write under a grant that covers it → written, attributed to the handler's grant |
//!
//! Every row drives the REAL road: the peer as `PeerBuilder` wires it, the hook
//! fired by an ordinary write, never a hand-built hook or context ("a row that
//! calls the checked function directly cannot witness the call site"). The
//! refusal arm replaces the handler's installed grant with a validly signed
//! self-grant that does not cover the hook's write — the grant the dispatcher
//! would load, judged by the same ladder — so the refusal is the path check,
//! not a broken grant. Before the fix every hook wrote through the peer's own
//! pipeline and every refusal arm below answered *written*.

#![cfg(all(
    not(target_arch = "wasm32"),
    feature = "identity",
    feature = "role",
    feature = "revision",
    feature = "history",
    feature = "clock",
    feature = "subscription",
    feature = "network"
))]
// Rows build fixtures with the synchronous writes.
#![allow(clippy::disallowed_methods)]

use std::sync::{Arc, Mutex};

use entity_capability::{CapabilityToken, GrantEntry, Granter, IdScope, PathScope};
use entity_crypto::Keypair;
use entity_entity::Entity;
use entity_handler::ExecuteOptions;
use entity_hash::Hash;
use entity_peer::{Peer, PeerBuilder};
use entity_store::EmitContext;

/// What the binding stream saw: each write's path, whether it bound, and the
/// handler grant its context names.
type Seen = Arc<Mutex<Vec<(String, bool, Option<Hash>)>>>;

struct World {
    peer: Peer,
    kp: Keypair,
    seen: Seen,
}

impl World {
    fn new(seed: u8) -> Self {
        let seen: Seen = Arc::new(Mutex::new(Vec::new()));
        let sink = seen.clone();
        let peer = PeerBuilder::new()
            .keypair(Keypair::from_seed([seed; 32]))
            .own_state(entity_peer::local_files::OwnState::nothing_on_disk())
            .with_binding_hook("row64d/observer", move |event| {
                sink.lock().unwrap().push((
                    event.path.clone(),
                    event.new_hash.is_some(),
                    event.context.as_ref().and_then(|c| c.handler_grant),
                ));
            })
            .build()
            .unwrap();
        Self {
            peer,
            kp: Keypair::from_seed([seed; 32]),
            seen,
        }
    }

    fn pid(&self) -> String {
        self.peer.peer_id().to_string()
    }

    fn p(&self, rel: &str) -> String {
        format!("/{}/{}", self.pid(), rel)
    }

    fn identity(&self) -> Hash {
        self.kp.peer_entity().unwrap().content_hash
    }

    fn grant_path(&self, bare_pattern: &str) -> String {
        self.p(&format!("system/capability/grants/{bare_pattern}"))
    }

    /// The handler grant bound for `bare_pattern` now.
    async fn grant_of(&self, bare_pattern: &str) -> Hash {
        self.lookup(&self.grant_path(bare_pattern))
            .await
            .unwrap_or_else(|| panic!("{bare_pattern} holds a grant"))
    }

    async fn lookup(&self, path: &str) -> Option<Hash> {
        self.peer
            .shared()
            .location_index
            .lookup(path)
            .await
            .unwrap()
    }

    /// Bind `entity` at `path` through the peer's own pipeline — the write that
    /// fires the hook under test. Its author is not the subject of any row.
    async fn write(&self, path: &str, entity: Entity) -> Hash {
        let shared = self.peer.shared();
        let h = shared.content_store.put(entity).unwrap();
        let cascade = shared
            .pipeline
            .set_async(path, h, EmitContext::default())
            .await;
        assert!(cascade.binding_committed, "the trigger write binds: {path}");
        h
    }

    /// ⛔ **Replace `bare_pattern`'s grant with a VALID one over `grants`**: a
    /// self-grant this peer signs, its signature at the §3.5 pointer and its
    /// issuance recorded, exactly as `create_handler_grant` installs one — so
    /// the ladder admits it and only the path check can refuse.
    async fn install_grant(&self, bare_pattern: &str, grants: Vec<GrantEntry>) -> Hash {
        let shared = self.peer.shared();
        let cap = CapabilityToken {
            minted_under: None,
            grants,
            granter: Granter::Single(self.identity()),
            grantee: self.identity(),
            parent: None,
            created_at: 0,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: Some(entity_capability::Nonce::fresh()),
        }
        .to_entity()
        .unwrap();
        shared.content_store.put(cap.clone()).unwrap();
        entity_handler::record_issuance_async(
            self.peer.peer_id().as_str(),
            &cap,
            shared.content_store.as_ref(),
            shared.pipeline.as_ref(),
        )
        .await
        .unwrap();
        let sig = entity_types::SignatureData {
            target: cap.content_hash,
            signer: self.identity(),
            signature: self.kp.sign(&cap.content_hash.to_bytes()).to_vec(),
        }
        .to_entity()
        .unwrap();
        let sh = shared.content_store.put(sig).unwrap();
        shared.location_index.set(
            &entity_hash::invariant_signature_path(self.kp.peer_id().as_str(), &cap.content_hash),
            sh,
        );
        shared
            .location_index
            .set(&self.grant_path(bare_pattern), cap.content_hash);
        assert_eq!(self.grant_of(bare_pattern).await, cap.content_hash);
        cap.content_hash
    }

    /// A grant that covers a tree `put` under `app/elsewhere/*` only: valid,
    /// and covering nothing any hook below writes.
    async fn narrow(&self, bare_pattern: &str) -> Hash {
        self.install_grant(
            bare_pattern,
            vec![entry("system/tree", &["app/elsewhere/*"], &["put"])],
        )
        .await
    }

    /// The handler grant the binding stream saw on the bind of `path`.
    fn attributed(&self, path: &str) -> Vec<Option<Hash>> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|(p, bound, _)| p == path && *bound)
            .map(|(_, _, g)| *g)
            .collect()
    }
}

fn entry(handler: &str, resources: &[&str], ops: &[&str]) -> GrantEntry {
    GrantEntry {
        readable: true,
        handlers: PathScope::new(vec![handler.into()]),
        resources: PathScope::new(resources.iter().map(|r| r.to_string()).collect()),
        operations: IdScope::new(ops.iter().map(|o| o.to_string()).collect()),
        peers: None,
        constraints: None,
        allowances: None,
    }
}

fn doc(body: &str) -> Entity {
    Entity::new("test/doc", entity_ecf::to_ecf(&entity_ecf::text(body))).unwrap()
}

fn map(entity_type: &str, fields: Vec<(&str, entity_ecf::Value)>) -> Entity {
    Entity::new(
        entity_type,
        entity_ecf::to_ecf(&entity_ecf::Value::Map(
            fields
                .into_iter()
                .map(|(k, v)| (entity_ecf::text(k), v))
                .collect(),
        )),
    )
    .unwrap()
}

// ---------------------------------------------------------------------------
// ROLE — the exclusion sweep (go's "ROLE's exclusion sweep")
// ---------------------------------------------------------------------------

/// A role-derived token slot for `(ctx, peer_hex)` and the exclusion that
/// sweeps it. Returns `(slot path, the token's marker path)`.
async fn role_fixture(w: &World) -> (String, String) {
    // The sweep marks what is a capability token (and only unbinds anything
    // else), so the slot holds one.
    let token_entity = CapabilityToken {
        minted_under: None,
        grants: vec![entry("system/tree", &["app/team/*"], &["get"])],
        granter: Granter::Single(w.identity()),
        grantee: Hash::compute("test/doc", b"a member"),
        parent: None,
        created_at: 0,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: Some(entity_capability::Nonce::fresh()),
    }
    .to_entity()
    .unwrap();
    let token = w.peer.shared().content_store.put(token_entity).unwrap();
    let slot = w.p(&format!(
        "system/capability/grants/role-derived/team/{}/{}",
        "ab".repeat(33),
        token.to_hex()
    ));
    w.peer.shared().location_index.set(&slot, token);
    (slot, entity_hash::revocation_marker_path(&w.pid(), &token))
}

async fn exclude(w: &World) {
    w.write(
        &w.p(&format!("system/role/team/excluded/{}", "ab".repeat(33))),
        map(
            entity_types::TYPE_ROLE_EXCLUSION,
            vec![("reason", entity_ecf::text("x"))],
        ),
    )
    .await;
}

#[tokio::test]
async fn d_role_the_exclusion_sweep_marks_and_unbinds_under_roles_grant() {
    let w = World::new(41);
    let (slot, marker) = role_fixture(&w).await;
    let grant = w.grant_of("system/role").await;
    exclude(&w).await;
    assert!(
        w.lookup(&marker).await.is_some(),
        "the sweep marked the token"
    );
    assert!(w.lookup(&slot).await.is_none(), "and unbound its slot");
    assert_eq!(
        w.attributed(&marker),
        vec![Some(grant)],
        "the marker is attributed to ROLE's grant, not the peer"
    );
}

#[tokio::test]
async fn d_role_a_sweep_outside_roles_grant_writes_nothing() {
    let w = World::new(42);
    let (slot, marker) = role_fixture(&w).await;
    w.narrow("system/role").await;
    exclude(&w).await;
    assert!(
        w.lookup(&marker).await.is_none(),
        "a marker ROLE's grant does not cover is not written"
    );
    assert!(
        w.lookup(&slot).await.is_some(),
        "and the slot stays: a marker that did not land unbinds nothing"
    );
}

// ---------------------------------------------------------------------------
// IDENTITY — the peer_config link cascade (go's `cascadePeerConfigLink`)
// ---------------------------------------------------------------------------

/// A granted controller cap indexed under a link that does not resolve, so
/// the cascade judges it dead on the next marker. Returns `(index path, the
/// cap's marker path)`.
fn identity_fixture(w: &World) -> (String, String) {
    let cap = w
        .peer
        .shared()
        .content_store
        .put(doc("a controller cap"))
        .unwrap();
    let dead_link = Hash::compute("test/doc", b"a link nothing holds");
    let index = w.p(&format!(
        "system/identity/granted-controller-caps/{}/{}",
        dead_link.to_hex(),
        cap.to_hex()
    ));
    w.peer.shared().location_index.set(&index, cap);
    (index, entity_hash::revocation_marker_path(&w.pid(), &cap))
}

/// Any revocation marker bound in this peer's namespace fires the cascade.
async fn some_marker(w: &World) {
    let other = Hash::compute("test/doc", b"some revoked token");
    w.write(
        &entity_hash::revocation_marker_path(&w.pid(), &other),
        map(
            "system/capability/revocation",
            vec![
                ("token", entity_ecf::Value::Bytes(other.to_bytes().to_vec())),
                ("revoked_at", entity_ecf::uinteger(1)),
            ],
        ),
    )
    .await;
}

#[tokio::test]
async fn d_identity_the_link_cascade_marks_under_identitys_grant() {
    let w = World::new(43);
    let (index, marker) = identity_fixture(&w);
    let grant = w.grant_of("system/identity").await;
    some_marker(&w).await;
    assert!(
        w.lookup(&marker).await.is_some(),
        "the cascade marked the cap"
    );
    assert!(w.lookup(&index).await.is_none(), "and unindexed it");
    assert_eq!(
        w.attributed(&marker),
        vec![Some(grant)],
        "the marker is attributed to IDENTITY's grant, not the peer"
    );
}

#[tokio::test]
async fn d_identity_a_cascade_outside_identitys_grant_writes_nothing() {
    let w = World::new(44);
    let (index, marker) = identity_fixture(&w);
    w.narrow("system/identity").await;
    some_marker(&w).await;
    assert!(
        w.lookup(&marker).await.is_none(),
        "a marker IDENTITY's grant does not cover is not written"
    );
    assert!(
        w.lookup(&index).await.is_some(),
        "and the index entry stays"
    );
}

// ---------------------------------------------------------------------------
// CLOCK — the clock engine's advance
// ---------------------------------------------------------------------------

/// The default mode writes no state; `logical` advances a counter per write.
async fn clock_fixture(w: &World) -> String {
    w.write(
        &w.p("system/clock/config"),
        map(
            "system/clock/config",
            vec![("mode", entity_ecf::text("logical"))],
        ),
    )
    .await;
    w.p("system/clock/logical")
}

#[tokio::test]
async fn d_clock_the_advance_is_written_under_clocks_grant() {
    let w = World::new(45);
    let logical = clock_fixture(&w).await;
    let grant = w.grant_of("system/clock").await;
    let before = w.lookup(&logical).await;
    w.write(&w.p("app/data/one"), doc("one")).await;
    let after = w.lookup(&logical).await;
    assert!(after.is_some() && after != before, "the clock advanced");
    assert_eq!(
        w.attributed(&logical).last().copied().flatten(),
        Some(grant),
        "the advance is attributed to CLOCK's grant"
    );
}

#[tokio::test]
async fn d_clock_an_advance_outside_clocks_grant_writes_nothing() {
    let w = World::new(46);
    let logical = clock_fixture(&w).await;
    w.narrow("system/clock").await;
    let before = w.lookup(&logical).await;
    let data = w.p("app/data/one");
    w.write(&data, doc("one")).await;
    assert_eq!(
        w.lookup(&logical).await,
        before,
        "a clock state CLOCK's grant does not cover is not written"
    );
    assert!(
        w.lookup(&data).await.is_some(),
        "the write that fired it stays"
    );
}

// ---------------------------------------------------------------------------
// HISTORY — the transition recorder
// ---------------------------------------------------------------------------

async fn history_fixture(w: &World) -> (String, String) {
    w.write(
        &w.p("system/history/config/app"),
        map(
            entity_types::TYPE_HISTORY_CONFIG,
            vec![
                ("pattern", entity_ecf::text("app/hist/*")),
                ("enabled", entity_ecf::bool_val(true)),
            ],
        ),
    )
    .await;
    let data = w.p("app/hist/one");
    let head = format!("/{}/system/history/head{}", w.pid(), data);
    (data, head)
}

#[tokio::test]
async fn d_history_a_transition_is_recorded_under_historys_grant() {
    let w = World::new(47);
    let (data, head) = history_fixture(&w).await;
    let grant = w.grant_of("system/history").await;
    w.write(&data, doc("one")).await;
    assert!(
        w.lookup(&head).await.is_some(),
        "the transition was recorded"
    );
    assert_eq!(
        w.attributed(&head),
        vec![Some(grant)],
        "the head is attributed to HISTORY's grant"
    );
}

#[tokio::test]
async fn d_history_a_transition_outside_historys_grant_is_not_recorded() {
    let w = World::new(48);
    let (data, head) = history_fixture(&w).await;
    w.narrow("system/history").await;
    w.write(&data, doc("one")).await;
    assert!(
        w.lookup(&head).await.is_none(),
        "a head HISTORY's grant does not cover is not written"
    );
}

// ---------------------------------------------------------------------------
// REVISION — auto-version, and the config coordination hook; the TREE's
// root tracker feeds the first
// ---------------------------------------------------------------------------

const REV_PREFIX: &str = "app/rev/";

/// Turn auto-version on for [`REV_PREFIX`] through `system/revision:config`,
/// the peer's own act. Returns the prefix's head path.
async fn revision_fixture(w: &World) -> String {
    let params = map(
        "system/revision/config-params",
        vec![
            ("action", entity_ecf::text("set")),
            ("name", entity_ecf::text("rev")),
            (
                "config",
                entity_ecf::Value::Map(vec![
                    (entity_ecf::text("auto_version"), entity_ecf::bool_val(true)),
                    (entity_ecf::text("prefix"), entity_ecf::text(REV_PREFIX)),
                ]),
            ),
        ],
    );
    let r = w
        .peer
        .execute_with_options(
            "system/revision",
            "config",
            params,
            ExecuteOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(r.status, 200, "auto-version is configured");
    format!(
        "/{}/system/revision/{}/head",
        w.pid(),
        entity_revision::prefix_hash(&entity_revision::resolve_prefix(REV_PREFIX, &w.pid()))
    )
}

#[tokio::test]
async fn d_revision_auto_version_advances_head_under_revisions_grant() {
    let w = World::new(49);
    let head = revision_fixture(&w).await;
    let grant = w.grant_of("system/revision").await;
    w.write(&w.p("app/rev/f"), doc("one")).await;
    assert!(
        w.lookup(&head).await.is_some(),
        "auto-version advanced head"
    );
    assert_eq!(
        w.attributed(&head).last().copied().flatten(),
        Some(grant),
        "the head is attributed to REVISION's grant"
    );
}

#[tokio::test]
async fn d_revision_auto_version_outside_revisions_grant_advances_nothing() {
    let w = World::new(50);
    let head = revision_fixture(&w).await;
    let before = w.lookup(&head).await;
    w.narrow("system/revision").await;
    w.write(&w.p("app/rev/f"), doc("one")).await;
    assert_eq!(
        w.lookup(&head).await,
        before,
        "a head REVISION's grant does not cover is not written"
    );
}

/// ⛔ **A refused head is a refusal, not a lost race** (go `-10-e` §5). The
/// head CAS under a grant that does not cover it is `CasError::Refused`; read
/// as a race it was retried 64 times and halted `500 internal_error` "lost 64
/// CAS races". The trigger's cascade carries REVISION's halt with the
/// refusal's own pair. Red with the `Refused` arm in `auto_version_once_async`
/// folded back into the retry.
#[tokio::test]
async fn d_revision_a_refused_head_halts_with_its_refusal_not_as_lost_races() {
    let w = World::new(54);
    revision_fixture(&w).await;
    w.narrow("system/revision").await;
    let shared = w.peer.shared();
    let h = shared.content_store.put(doc("one")).unwrap();
    let cascade = shared
        .pipeline
        .set_async(&w.p("app/rev/f"), h, EmitContext::default())
        .await;
    assert!(cascade.binding_committed, "the trigger write binds");
    let halt = cascade
        .consumers_halted
        .iter()
        .chain(cascade.consumers_errored.iter())
        .find(|h| h.consumer_name.contains("revision"))
        .unwrap_or_else(|| panic!("REVISION halted the cascade: {cascade:?}"));
    assert_eq!(
        (halt.error_code, halt.wire_code.as_str()),
        (403, "permission_denied"),
        "⛔ a refused head halted as something else: {}",
        halt.error_message
    );
}

/// A prefix config written straight into the tree: the coordination hook
/// keeps its tracking config.
async fn config_by_put(w: &World) -> String {
    let prefix = format!("/{}/app/cfg/", w.pid());
    w.write(
        &format!(
            "/{}/system/revision/{}/config",
            w.pid(),
            entity_revision::prefix_hash(&prefix)
        ),
        map(
            "system/revision/config",
            vec![
                ("auto_version", entity_ecf::bool_val(true)),
                ("prefix", entity_ecf::text(&prefix)),
            ],
        ),
    )
    .await;
    entity_revision::engine::tracking_config_path_for(&w.pid(), &prefix)
}

#[tokio::test]
async fn d_revision_the_config_hook_keeps_the_tracking_config_under_revisions_grant() {
    let w = World::new(51);
    let grant = w.grant_of("system/revision").await;
    let tracking = config_by_put(&w).await;
    assert!(
        w.lookup(&tracking).await.is_some(),
        "the hook wrote the tracking config"
    );
    assert_eq!(
        w.attributed(&tracking),
        vec![Some(grant)],
        "attributed to REVISION's grant"
    );
}

#[tokio::test]
async fn d_revision_a_tracking_config_outside_revisions_grant_is_not_written() {
    let w = World::new(52);
    w.narrow("system/revision").await;
    let tracking = config_by_put(&w).await;
    assert!(
        w.lookup(&tracking).await.is_none(),
        "a tracking config REVISION's grant does not cover is not written"
    );
}

#[tokio::test]
async fn d_tree_the_root_tracker_records_under_the_trees_grant() {
    let w = World::new(53);
    revision_fixture(&w).await;
    let grant = w.grant_of("system/tree").await;
    w.write(&w.p("app/rev/f"), doc("one")).await;
    let roots: Vec<(String, Option<Hash>)> = w
        .seen
        .lock()
        .unwrap()
        .iter()
        .filter(|(p, bound, _)| *bound && p.contains("/system/tree/root/"))
        .map(|(p, _, g)| (p.clone(), *g))
        .collect();
    assert!(!roots.is_empty(), "the tracker recorded a root");
    assert!(
        roots.iter().all(|(_, g)| *g == Some(grant)),
        "every root write is attributed to the tree's grant: {roots:?}"
    );
}

#[tokio::test]
async fn d_tree_a_root_outside_the_trees_grant_is_not_recorded() {
    let w = World::new(54);
    revision_fixture(&w).await;
    w.narrow("system/tree").await;
    w.seen.lock().unwrap().clear();
    w.write(&w.p("app/rev/f"), doc("one")).await;
    let roots: Vec<String> = w
        .seen
        .lock()
        .unwrap()
        .iter()
        .filter(|(p, bound, _)| *bound && p.contains("/system/tree/root/"))
        .map(|(p, _, _)| p.clone())
        .collect();
    assert!(
        roots.is_empty(),
        "a root the tree's grant does not cover is not written: {roots:?}"
    );
}

// ---------------------------------------------------------------------------
// SUBSCRIPTION — the notifier's §4.7 lost marker (go/py "the subscription
// engine's lost markers")
// ---------------------------------------------------------------------------

/// Arm a subscription on `app/sub/*` whose deliver token this peer does not
/// hold, so a matching write makes the notifier bind a §4.7 lost marker and
/// end it. Armed through the engine's own `register` — the subject is the
/// marker's authority, not `subscribe`'s judgement.
fn subscription_fixture(w: &World) -> String {
    let engine = w.peer.subscription_engine().expect("a subscription engine");
    engine.register(entity_subscription::engine::SubscriptionData {
        subscription_id: "row64d".into(),
        pattern: w.p("app/sub/*"),
        events: vec!["created".into(), "updated".into(), "deleted".into()],
        deliver_uri: format!("entity://{}/system/inbox/sub", w.pid()),
        deliver_operation: "receive".into(),
        subscriber_identity: w.identity(),
        deliver_token: Hash::compute("test/doc", b"a token nobody holds"),
        created_at: 0,
        limits: None,
        include_payload: false,
        subscriber_capability: None,
        disclosure: None,
    });
    w.p("system/runtime/chain-errors/lost/")
}

/// The trigger, in a chain, so the marker's path names it.
async fn sub_trigger(w: &World) {
    let shared = w.peer.shared();
    let h = shared.content_store.put(doc("one")).unwrap();
    let ctx = EmitContext {
        chain_id: Some("row64d-chain".into()),
        ..Default::default()
    };
    let cascade = shared.pipeline.set_async(&w.p("app/sub/one"), h, ctx).await;
    assert!(cascade.binding_committed, "the trigger write binds");
}

fn bound_under(w: &World, prefix: &str) -> Vec<(String, Option<Hash>)> {
    w.seen
        .lock()
        .unwrap()
        .iter()
        .filter(|(p, bound, _)| *bound && p.starts_with(prefix))
        .map(|(p, _, g)| (p.clone(), *g))
        .collect()
}

#[tokio::test]
async fn d_subscription_a_lost_marker_is_written_under_subscriptions_grant() {
    let w = World::new(55);
    let lost = subscription_fixture(&w);
    let grant = w.grant_of("system/subscription").await;
    sub_trigger(&w).await;
    let markers = bound_under(&w, &lost);
    assert_eq!(
        markers.len(),
        1,
        "the notifier bound one lost marker: {markers:?}"
    );
    assert_eq!(
        markers[0].1,
        Some(grant),
        "the marker is attributed to SUBSCRIPTION's grant"
    );
}

#[tokio::test]
async fn d_subscription_a_lost_marker_outside_subscriptions_grant_is_not_written() {
    let w = World::new(56);
    let lost = subscription_fixture(&w);
    w.narrow("system/subscription").await;
    sub_trigger(&w).await;
    assert_eq!(
        bound_under(&w, &lost),
        vec![],
        "a marker SUBSCRIPTION's grant does not cover is not written"
    );
    assert!(
        w.lookup(&w.p("app/sub/one")).await.is_some(),
        "the write that fired it stays"
    );
}

// ---------------------------------------------------------------------------
// LOCAL-FILES — the watcher's flush
// ---------------------------------------------------------------------------

/// A root over a directory holding `ok` and `f`, its watcher started: the
/// seed flush binds both. Returns the two file records' paths.
#[cfg(feature = "local-files")]
async fn watcher_fixture(w: &World, dir: &std::path::Path) -> (String, String) {
    watcher_fixture_at(w, dir, "r").await
}

/// [`watcher_fixture`] with the root named; its prefix is `host/filesystem/{name}/` (§8.1).
#[cfg(feature = "local-files")]
async fn watcher_fixture_at(w: &World, dir: &std::path::Path, name: &str) -> (String, String) {
    let prefix = entity_local_files::config::root_prefix(name);
    std::fs::write(dir.join("ok"), b"ok").unwrap();
    std::fs::write(dir.join("f"), b"f").unwrap();
    let lf = w.peer.local_files_handler();
    lf.add_root_async(
        name,
        entity_local_files::RootConfigData {
            filesystem_root: dir.to_string_lossy().into_owned(),
            read_only: false,
            exclude: vec![],
            include: vec![],
            publish_descriptors: false,
        },
    )
    .await
    .unwrap();
    lf.start_watcher(name, 10).await.unwrap();
    (w.p(&format!("{prefix}ok")), w.p(&format!("{prefix}f")))
}

#[cfg(feature = "local-files")]
async fn eventually_bound(w: &World, path: &str) -> bool {
    for _ in 0..200 {
        if w.lookup(path).await.is_some() {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    false
}

#[cfg(feature = "local-files")]
#[tokio::test]
async fn d_local_files_the_watcher_flushes_under_local_files_grant() {
    let w = World::new(57);
    let grant = w.grant_of("host/filesystem").await;
    let dir = tempfile::tempdir().unwrap();
    let (ok, f) = watcher_fixture(&w, &dir.path().canonicalize().unwrap()).await;
    assert!(eventually_bound(&w, &ok).await && eventually_bound(&w, &f).await);
    assert_eq!(
        w.attributed(&f),
        vec![Some(grant)],
        "the flush is attributed to LOCAL-FILES' grant"
    );
}

/// ⭐ The barrier: the narrowed grant still covers `ok2`, so its binding proves
/// the flush ran; `g`, in the same flush, is the write the grant refuses.
///
/// ⚠ Re-taken under LF-2: a root the grant does not cover is not MOUNTED
/// (`d_local_files_a_root_outside_the_grant_is_not_mounted`), so the per-write
/// refusal is reached only by a grant narrowed while the root is mounted —
/// mounted under the default grant here, then narrowed.
#[cfg(feature = "local-files")]
#[tokio::test]
async fn d_local_files_a_flush_outside_local_files_grant_binds_nothing() {
    let w = World::new(58);
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let (ok, _) = watcher_fixture(&w, &root).await;
    assert!(
        eventually_bound(&w, &ok).await,
        "mounted under the default grant"
    );
    w.install_grant(
        "host/filesystem",
        vec![entry("system/tree", &["host/filesystem/r/ok2"], &["put"])],
    )
    .await;
    std::fs::write(root.join("ok2"), b"ok2").unwrap();
    std::fs::write(root.join("g"), b"g").unwrap();
    assert!(
        eventually_bound(&w, &w.p("host/filesystem/r/ok2")).await,
        "the barrier: the covered file bound"
    );
    assert!(
        w.lookup(&w.p("host/filesystem/r/g")).await.is_none(),
        "a file record LOCAL-FILES' grant does not cover is not written"
    );
}

/// ⛔ FILES Am. 14 A14-7 mounts a root at a person's folder, `files/{id}/`,
/// and the bridge writes there under its own grant (our `-10-s` R-10s-1). The
/// peer's DEFAULT grant, as `PeerBuilder` mints it, covers that flush and the
/// first-index declaration written beside each entry (A14-7).
#[cfg(feature = "local-files")]
#[tokio::test]
#[ignore = "withdrawn row: a folder is never a root (arch -13-n; HOST-FILESYSTEM proposal Am. 4 §15.1, FILES Am. 19). Held, not deleted, for the root-folder link (G-13q-1, §15.3) to re-take or retire"]
async fn d_local_files_a_root_at_a_persons_folder_flushes_under_local_files_grant() {
    let w = World::new(60);
    let grant = w.grant_of("host/filesystem").await;
    let dir = tempfile::tempdir().unwrap();
    let (ok, f) = watcher_fixture_at(&w, &dir.path().canonicalize().unwrap(), "f1").await;
    assert!(
        eventually_bound(&w, &ok).await && eventually_bound(&w, &f).await,
        "a root at files/{{id}}/ binds its files under the default grant"
    );
    assert_eq!(
        w.attributed(&f),
        vec![Some(grant)],
        "the flush is attributed to LOCAL-FILES' grant"
    );
    let folder = w.p("files/f1/.folder/");
    let mut declared = false;
    for _ in 0..200 {
        declared = w
            .seen
            .lock()
            .unwrap()
            .iter()
            .any(|(p, bound, g)| p.starts_with(&folder) && *bound && *g == Some(grant));
        if declared {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(
        declared,
        "the first-index declaration beside the entry is written under the same grant"
    );
}

/// ⛔ `LF-ROOT-COVER-1` (LF-2 `[MUST]`), on the peer's real grant: **a root whose prefix the
/// handler's grant does not cover is not mounted.** Under 0.1 every root is `host/filesystem/{root}/`
/// (§8.1), which the DEFAULT grant covers, so the uncovered case is a grant NARROWED to some roots (a
/// stored grant from before a root existed, or an operator's). Under a grant covering `c` only: adding
/// `o` answers `Err` naming its prefix; it has no watcher; nothing under it is bound; its watcher
/// configuration reads `status: "error"` naming the prefix; and a reload still does not mount it.
/// ⚠ An absence, so its barrier is the covered root binding, then more windows. The disk half is
/// `a_tree_write_names_a_hash.rs`'s.
///
/// CONTROL: the grant extended to `host/filesystem/*` and the roots reloaded → mounted, and its file
/// binds.
///
/// Mutation: `mount_refusal` answering `None` → RED (mounted, bound). Re-taken from `local/files`'s
/// `notes/o/` row: the nested-root half (`o2` inside `o`) is gone, since two roots cannot nest.
#[cfg(feature = "local-files")]
#[tokio::test]
async fn d_local_files_a_root_outside_the_grant_is_not_mounted() {
    let w = World::new(61);
    let lf = w.peer.local_files_handler().clone();
    let narrowed = |roots: &[&str]| {
        let paths: Vec<String> = roots
            .iter()
            .map(|r| format!("host/filesystem/{r}/*"))
            .collect();
        let paths: Vec<&str> = paths.iter().map(String::as_str).collect();
        vec![
            entry("system/tree", &paths, &["get", "put"]),
            entry("system/subscription", &paths, &["subscribe", "unsubscribe"]),
            entry(
                "system/tree",
                &["system/config/host/filesystem/root/*"],
                &["get"],
            ),
            entry(
                "system/tree",
                &["system/config/host/filesystem/watch/*"],
                &["get", "put"],
            ),
        ]
    };
    w.install_grant("host/filesystem", narrowed(&["c"])).await;
    let covered = tempfile::tempdir().unwrap();
    let (c_ok, _) = watcher_fixture_at(&w, &covered.path().canonicalize().unwrap(), "c").await;
    assert!(
        eventually_bound(&w, &c_ok).await,
        "the barrier: the covered root bound"
    );

    let outside = tempfile::tempdir().unwrap();
    let o_dir = outside.path().canonicalize().unwrap();
    std::fs::write(o_dir.join("ok"), b"ok").unwrap();
    let refused = lf
        .add_root_async(
            "o",
            entity_local_files::RootConfigData {
                filesystem_root: o_dir.to_string_lossy().into_owned(),
                read_only: false,
                exclude: vec![],
                include: vec![],
                publish_descriptors: false,
            },
        )
        .await
        .expect_err("a root outside the grant is not mounted");
    assert!(
        refused.contains("\"host/filesystem/o/\""),
        "names the prefix: {refused}"
    );
    assert!(
        lf.start_watcher("o", 10).await.is_err(),
        "an unmounted root has no watcher to start"
    );
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(
        w.lookup(&w.p("host/filesystem/o/ok")).await.is_none(),
        "nothing under an unmounted root is bound"
    );
    let status = w
        .lookup(&w.p("system/config/host/filesystem/watch/o"))
        .await
        .expect("the watcher configuration says why");
    let status = w
        .peer
        .shared()
        .content_store
        .load(&status)
        .await
        .unwrap()
        .unwrap();
    let v: ciborium::Value = ciborium::from_reader(status.data.as_slice()).unwrap();
    let field = |k: &str| {
        v.as_map()
            .unwrap()
            .iter()
            .find(|(key, _)| key.as_text() == Some(k))
            .and_then(|(_, v)| v.as_text().map(str::to_string))
    };
    assert_eq!(field("status").as_deref(), Some("error"));
    assert!(
        field("error_message").is_some_and(|m| m.contains("\"host/filesystem/o/\"")),
        "the status names the prefix: {:?}",
        field("error_message")
    );

    // The restart road: its config is kept, and a reload under the same grant still does not
    // mount it. The mount itself is the observation (a mounted root's flush would be refused per
    // write by the same grant, so `ok` staying unbound holds either way).
    lf.load_async().await.unwrap();
    assert!(
        lf.start_watcher("o", 10).await.is_err(),
        "a reload mounts no root the grant does not cover"
    );

    // CONTROL: the handler's declared scope, which covers every root, and the roots reloaded.
    let grants = entity_handler::Handler::internal_scope(lf.as_ref()).unwrap();
    w.install_grant("host/filesystem", grants).await;
    lf.load_async().await.unwrap();
    assert!(
        eventually_bound(&w, &w.p("host/filesystem/o/ok")).await,
        "control: under a grant that covers it, the root is mounted and its file binds"
    );
}

// ---------------------------------------------------------------------------
// NETWORK — the backoff timer's dispatch (`PeerLink::own_code_execute`)
// ---------------------------------------------------------------------------

/// The road the backoff timer dispatches its paced `advance` by, on the
/// peer's own link. Its call site is pinned by the network crate's
/// `the_backoff_timer_dispatches_as_the_handlers_own_code`.
async fn timer_advance(w: &World) -> (u32, Option<String>) {
    use entity_network::PeerLink as _;
    let link = entity_peer::network_link::PeerNetworkLink::new(w.peer.shared());
    let backoff = w.p("system/network/peers/somebody/on-reconnect-backoff");
    let params = map(
        "system/continuation/advance-request",
        vec![(
            "result",
            entity_ecf::Value::Bytes(entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![]))),
        )],
    );
    let r = link
        .own_code_execute(
            "system/continuation",
            "advance",
            params,
            ExecuteOptions {
                resource: Some(entity_capability::ResourceTarget {
                    targets: vec![backoff],
                    exclude: vec![],
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let code = entity_handler::decode_error_entity(&r.result).and_then(|(c, _)| c);
    (r.status, code)
}

#[tokio::test]
async fn d_network_the_timers_advance_passes_the_networks_grant() {
    let w = World::new(59);
    let (status, code) = timer_advance(&w).await;
    assert_ne!(
        status, 403,
        "the network grant covers its own backoff advance: ({status}, {code:?})"
    );
}

#[tokio::test]
async fn d_network_the_timers_advance_outside_the_networks_grant_is_refused() {
    let w = World::new(60);
    w.narrow("system/network").await;
    let (status, code) = timer_advance(&w).await;
    assert_eq!(
        status, 403,
        "an advance the network grant does not cover is refused at its ceiling, \
         never run as the peer: ({status}, {code:?})"
    );
}

// ---------------------------------------------------------------------------
// IDENTITY — the arrival pass (go's `runArrivalCapEffects` neighbour): a cert
// that does not verify is refused and unbound
// ---------------------------------------------------------------------------

/// An identity cert that verifies under nothing, bound at a cert path and
/// announced as the tree's put road announces a binding put
/// (`merge_committed_async`). Returns its path.
async fn arrival_fixture(w: &World) -> String {
    let cert = entity_attestation::AttestationData {
        attesting: Hash::compute("test/doc", b"an unknown quorum"),
        attested: Hash::compute("test/doc", b"an unknown key"),
        properties: vec![(entity_ecf::text("kind"), entity_ecf::text("identity-cert"))],
        supersedes: None,
        not_before: None,
        expires_at: None,
    }
    .to_entity()
    .unwrap();
    let path = w.p(&format!(
        "system/identity/internal/cert/{}",
        cert.content_hash.to_hex()
    ));
    let h = w.write(&path, cert).await;
    w.peer
        .shared()
        .pipeline
        .merge_committed_async(&[(path.clone(), h)])
        .await;
    path
}

#[tokio::test]
async fn d_identity_the_arrival_pass_unbinds_a_refused_cert_under_identitys_grant() {
    let w = World::new(61);
    let grant = w.grant_of("system/identity").await;
    let path = arrival_fixture(&w).await;
    assert!(
        w.lookup(&path).await.is_none(),
        "the refused cert was unbound"
    );
    let unbinds: Vec<Option<Hash>> = w
        .seen
        .lock()
        .unwrap()
        .iter()
        .filter(|(p, bound, _)| *p == path && !*bound)
        .map(|(_, _, g)| *g)
        .collect();
    assert_eq!(
        unbinds,
        vec![Some(grant)],
        "the unbind is attributed to IDENTITY's grant"
    );
}

#[tokio::test]
async fn d_identity_an_arrival_unbind_outside_identitys_grant_is_refused() {
    let w = World::new(62);
    w.narrow("system/identity").await;
    let path = arrival_fixture(&w).await;
    assert!(
        w.lookup(&path).await.is_some(),
        "an unbind IDENTITY's grant does not cover is not made"
    );
}
