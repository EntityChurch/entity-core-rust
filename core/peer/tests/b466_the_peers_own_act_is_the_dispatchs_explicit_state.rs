//! ⛔ **B-466 (arch `-08-u` §3, R-08u-3): the peer's own act is an explicit
//! state of the dispatch, never inferred from the author or from the absence
//! of a principal** (core §5.2: the dispatch authority is three-valued and
//! *"supplied explicitly, never inferred"*; §6.2 *Mints at a caller's
//! request*: *"They are an explicit state of the dispatch, never a null
//! capability … A handler that mints on its own behalf is not the peer's own
//! act: its mint is bounded by and minted under its own grant"*).
//!
//! Every row drives the dispatcher's own roads — `Peer::execute_with_options`
//! (a peer-root dispatch, optionally armed with a principal) and a compiled
//! handler's in-process sub-dispatch (`make_execute_fn_marked`'s local
//! branch, which hands the callee the dispatching grant) — never a
//! hand-built context. Each refusal row is paired with a control on the same
//! fixture.
//!
//! | row | before the fix | after |
//! |---|---|---|
//! | `keep`, a handler's own sub-dispatch, the target unreadable to it | `200`: the author is this peer, so the unbounded road | `403 capability_denied` |
//! | `keep` authored by this peer's identity, presenting a capability (go's F17 shape) | `200` | `403 capability_denied` |
//! | `configure` at an in-process principal's request | entry stored with no `minted_under` | `minted_under` = the principal's hash |
//! | `register` at an in-process principal's request | `403 capability_denied` (no hash to name) | installed, `minted_under` = the principal's hash |
//! | `request` by a handler on its own behalf under a wider propagated caller capability | `200`: bounded by the propagated (attribution) capability | `403 scope_exceeds_authority`: bounded by its own grant |
//! | `request` at an in-process principal's request | `401 authentication_failed` | bounded by the principal |
//! | tree `diff` of two stored snapshots, a handler's own sub-dispatch | `200`: row 2 read as the peer's own act, *"any blob the store holds"* | `404 snapshot_not_found` |

#![cfg(all(not(target_arch = "wasm32"), feature = "handlers"))]
// Rows build fixtures with the synchronous writes.
#![allow(clippy::disallowed_methods)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use entity_capability::{CapabilityToken, GrantEntry, Granter, IdScope, PathScope, ResourceTarget};
use entity_crypto::Keypair;
use entity_entity::Entity;
use entity_handler::{ExecuteOptions, Handler, HandlerContext, HandlerError, HandlerResult};
use entity_hash::Hash;
use entity_peer::{Peer, PeerBuilder};

const DEPUTY: &str = "app/deputy";

/// One sub-dispatch a [`Deputy`] makes on its own behalf (no principal armed).
struct Plan {
    handler: String,
    operation: String,
    params: Entity,
    resource: Option<String>,
}

/// A compiled handler holding the grant its `internal_scope` declares, whose
/// one operation makes the planned sub-dispatch and keeps its answer.
struct Deputy {
    scope: Vec<GrantEntry>,
    plan: Mutex<Option<Plan>>,
    answer: Mutex<Option<HandlerResult>>,
}

impl Deputy {
    fn new(scope: Vec<GrantEntry>) -> Arc<Self> {
        Arc::new(Self {
            scope,
            plan: Mutex::new(None),
            answer: Mutex::new(None),
        })
    }
}

#[async_trait::async_trait]
impl Handler for Deputy {
    async fn handle(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        let plan = self.plan.lock().unwrap().take().expect("a plan");
        let execute_fn = ctx.execute_fn.as_ref().expect("a dispatcher");
        let r = execute_fn(
            plan.handler,
            plan.operation,
            plan.params,
            ExecuteOptions {
                resource: plan.resource.map(|t| ResourceTarget {
                    targets: vec![t],
                    exclude: vec![],
                }),
                ..Default::default()
            },
        )
        .await?;
        *self.answer.lock().unwrap() = Some(r);
        Ok(HandlerResult::ok(
            Entity::new("primitive/null", vec![0xf6]).unwrap(),
        ))
    }
    fn pattern(&self) -> &str {
        DEPUTY
    }
    fn name(&self) -> &str {
        "deputy"
    }
    fn operations(&self) -> &[&str] {
        &["probe"]
    }
    fn internal_scope(&self) -> Option<Vec<GrantEntry>> {
        Some(self.scope.clone())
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

fn pair(r: &HandlerResult) -> (u32, String) {
    let code = entity_handler::decode_error_entity(&r.result)
        .and_then(|(c, _)| c)
        .unwrap_or_default();
    (r.status, code)
}

struct World {
    peer: Peer,
    kp: Keypair,
    deputy: Arc<Deputy>,
}

impl World {
    fn new(seed: u8, deputy_scope: Vec<GrantEntry>) -> Self {
        let deputy = Deputy::new(deputy_scope);
        let peer = PeerBuilder::new()
            .keypair(Keypair::from_seed([seed; 32]))
            .handler(deputy.clone())
            .build()
            .unwrap();
        Self {
            peer,
            kp: Keypair::from_seed([seed; 32]),
            deputy,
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
    /// Bind a fresh entity at `rel`; returns its hash.
    fn bind(&self, rel: &str, body: &str) -> Hash {
        let shared = self.peer.shared();
        let e = Entity::new("test/doc", entity_ecf::to_ecf(&entity_ecf::text(body))).unwrap();
        let h = shared.content_store.put(e).unwrap();
        shared.location_index.set(&self.p(rel), h);
        h
    }
    /// A capability THIS peer issued to itself over `grants`, persisted as a
    /// production mint persists one (signature at its pointer, the issuance
    /// record): a standing principal that verifies.
    async fn mine(&self, grants: Vec<GrantEntry>) -> Entity {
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
        cap
    }
    /// The deputy's sub-dispatch, the deputy itself dispatched by the peer
    /// (a peer-root road: no principal, no attribution capability).
    async fn via_deputy(&self, plan: Plan) -> (u32, String) {
        self.via_deputy_attributed(plan, None).await
    }
    /// [`Self::via_deputy`], the chain carrying `attribution` as its
    /// propagated caller capability — what a wire caller's capability becomes
    /// below the first hop (§6.8 *Context propagation*).
    async fn via_deputy_attributed(
        &self,
        plan: Plan,
        attribution: Option<CapabilityToken>,
    ) -> (u32, String) {
        *self.deputy.plan.lock().unwrap() = Some(plan);
        let execute_fn = entity_peer::connection::make_execute_fn(
            self.peer.shared(),
            Some(self.identity()),
            HashMap::new(),
            None,
            attribution,
            entity_peer::connection::DispatchCeiling::PeerRoot,
        );
        let r = execute_fn(
            DEPUTY.into(),
            "probe".into(),
            Entity::new("primitive/null", vec![0xf6]).unwrap(),
            ExecuteOptions::default(),
        )
        .await
        .expect("the deputy answers");
        assert_eq!(r.status, 200, "the deputy ran: {:?}", pair(&r));
        pair(
            &self
                .deputy
                .answer
                .lock()
                .unwrap()
                .take()
                .expect("the deputy's sub-dispatch answered"),
        )
    }
}

/// A keep-request for `signer`'s signature over `target` (bare maps).
fn keep_request(signer: &Keypair, target: Hash) -> Entity {
    let sig = entity_types::SignatureData {
        target,
        signer: signer.peer_entity().unwrap().content_hash,
        signature: signer.sign(&target.to_bytes()).to_vec(),
    }
    .to_entity()
    .unwrap();
    let identity = signer.peer_entity().unwrap();
    let bare =
        |e: &Entity| -> ciborium::Value { ciborium::from_reader(e.data.as_slice()).unwrap() };
    Entity::new(
        "system/signature/keep-request",
        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("identity"), bare(&identity)),
            (entity_ecf::text("signature"), bare(&sig)),
        ])),
    )
    .unwrap()
}

/// ⛔ **`keep` by a handler on its own behalf is a caller's `keep`, bounded by
/// its grant** — never the peer's own because the chain's author is this
/// peer. The deputy holds `keep` over `app/secret/*` and NO read there: its
/// keep of the peer's own signature over a target bound at `app/secret/t` is
/// refused at the reach check, `403 capability_denied`. Before the fix
/// `is_remote` read the author (this peer's), took the unbounded local road
/// and kept it: `200`. CONTROL: a deputy whose grant also reads `app/secret/*`
/// keeps it.
#[tokio::test]
async fn b466_a_handlers_sub_dispatched_keep_is_bounded_by_its_grant() {
    let keep_only = vec![entry("system/signature", &["app/secret/*"], &["keep"])];
    let w = World::new(0xB1, keep_only.clone());
    let t = w.bind("app/secret/t", "t");
    let plan = |w: &World| Plan {
        handler: "system/signature".into(),
        operation: "keep".into(),
        params: keep_request(&w.kp, t),
        resource: Some(w.p("app/secret/t")),
    };
    assert_eq!(
        w.via_deputy(plan(&w)).await,
        (403, "capability_denied".to_string()),
        "a handler's own keep at a path its grant cannot read"
    );

    let mut reads = keep_only;
    reads.push(entry("system/tree", &["app/secret/*"], &["get"]));
    let w = World::new(0xB1, reads);
    w.bind("app/secret/t", "t");
    assert_eq!(
        w.via_deputy(plan(&w)).await,
        (200, String::new()),
        "CONTROL: its grant reads the path"
    );
}

/// ⛔ **go's F17 shape at `keep`: a request authored by this peer's own
/// identity that PRESENTS A CAPABILITY is that capability's request, not the
/// peer's own act** (§6.2: *"a presented capability is always a caller's
/// request"*). `Peer::execute_with_options` armed with X — `keep` on
/// `app/secret/*`, no read — is refused `403 capability_denied`. Before the
/// fix: `200`, kept on the unbounded road. CONTROL: X reading the path keeps
/// it; and the peer's own act (nothing presented) keeps it unbounded.
#[tokio::test]
async fn b466_a_keep_authored_by_this_peer_presenting_a_capability_is_bounded_by_it() {
    let w = World::new(0xB2, vec![]);
    let t = w.bind("app/secret/t", "t");
    let keep = |cap: Option<Entity>| {
        let w = &w;
        async move {
            let r = w
                .peer
                .execute_with_options(
                    "system/signature",
                    "keep",
                    keep_request(&w.kp, t),
                    ExecuteOptions {
                        capability: cap,
                        resource: Some(ResourceTarget {
                            targets: vec![w.p("app/secret/t")],
                            exclude: vec![],
                        }),
                        ..Default::default()
                    },
                )
                .await
                .expect("keep answers");
            pair(&r)
        }
    };
    let keep_only = w
        .mine(vec![entry(
            "system/signature",
            &["app/secret/*"],
            &["keep"],
        )])
        .await;
    assert_eq!(
        keep(Some(keep_only)).await,
        (403, "capability_denied".to_string()),
        "authored by this peer, presenting a capability that cannot read the path"
    );
    let reads = w
        .mine(vec![
            entry("system/signature", &["app/secret/*"], &["keep"]),
            entry("system/tree", &["app/secret/*"], &["get"]),
        ])
        .await;
    assert_eq!(
        keep(Some(reads)).await,
        (200, String::new()),
        "CONTROL: the presented capability reads the path"
    );
    assert_eq!(
        keep(None).await,
        (200, String::new()),
        "CONTROL: the peer's own keep is bounded by nothing"
    );
}

/// The stored policy entry at `policy/{pattern}`: its `minted_under`.
async fn policy_minted_under(w: &World, pattern: &str) -> Option<Option<Hash>> {
    let shared = w.peer.shared();
    let h = shared
        .location_index
        .lookup(&w.p(&format!("system/capability/policy/{pattern}")))
        .await
        .unwrap()?;
    let e = shared.content_store.load(&h).await.unwrap().unwrap();
    let v: ciborium::Value = ciborium::from_reader(e.data.as_slice()).unwrap();
    Some(
        v.as_map()
            .unwrap()
            .iter()
            .find(|(k, _)| k.as_text() == Some("minted_under"))
            .and_then(|(_, v)| v.as_bytes())
            .map(|b| Hash::from_bytes(b).unwrap()),
    )
}

fn policy_entry(pattern: &str, grants: &[GrantEntry]) -> Entity {
    Entity::new(
        "system/capability/policy-entry",
        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("grants"),
                entity_ecf::Value::Array(
                    grants
                        .iter()
                        .map(entity_capability::encode_grant_entry)
                        .collect::<Result<_, _>>()
                        .unwrap(),
                ),
            ),
            (entity_ecf::text("peer_pattern"), entity_ecf::text(pattern)),
        ])),
    )
    .unwrap()
}

/// ⛔ **A `configure` at an in-process principal's request records that
/// principal as `minted_under`** (§6.2 rule 3) — the dispatcher carries the
/// principal's hash on the in-process road. Before the fix the in-process
/// dispatch carried no `capability_hash`, and `configure` stored the entry
/// bounded in scope and minted under NOTHING, so revoking the configurer's
/// token left it granting at every later handshake. Also the F17 shape: the
/// request is authored by this peer's own identity and presents X, so it is
/// X's request (rule 1 holds it: beyond X → `403 scope_exceeds_authority`).
/// CONTROL: the peer's own act stores no `minted_under`.
#[tokio::test]
async fn b466_configure_at_an_in_process_principals_request_is_minted_under_it() {
    let w = World::new(0xB3, vec![]);
    let other = Keypair::from_seed([0xC3; 32]).peer_id().to_string();
    // X covers the path `configure` writes (F2) as well as what the entry grants.
    let x = w
        .mine(vec![
            entry("system/tree", &["app/*"], &["get"]),
            entry(
                "system/capability",
                &["system/capability/policy/*"],
                &["configure"],
            ),
        ])
        .await;
    // ⛔ G-09b-6: a principal that does not cover the policy path is refused there,
    // even on the peer's own dispatch. This fixture once gave X no `configure` at
    // all and passed, because `peer_root` skipped F2's path check whatever
    // principal the dispatch presented.
    let no_configure = w
        .mine(vec![entry("system/tree", &["app/*"], &["get"])])
        .await;
    let configure = |pattern: String, grants: Vec<GrantEntry>, cap: Option<Entity>| {
        let w = &w;
        async move {
            let r = w
                .peer
                .execute_with_options(
                    "system/capability",
                    "configure",
                    policy_entry(&pattern, &grants),
                    ExecuteOptions {
                        capability: cap,
                        ..Default::default()
                    },
                )
                .await
                .expect("configure answers");
            pair(&r)
        }
    };
    assert_eq!(
        configure(
            other.clone(),
            vec![entry("system/tree", &["app/x/*"], &["get"])],
            Some(x.clone())
        )
        .await,
        (200, String::new())
    );
    assert_eq!(
        policy_minted_under(&w, &other).await,
        Some(Some(x.content_hash)),
        "rule 3: the entry is minted under the presented capability"
    );
    let unwritten = Keypair::from_seed([0xC5; 32]).peer_id().to_string();
    assert_eq!(
        configure(
            unwritten.clone(),
            vec![entry("system/tree", &["app/x/*"], &["get"])],
            Some(no_configure)
        )
        .await,
        (403, "capability_denied".to_string()),
        "F2: a presented capability that does not cover the policy path writes nothing"
    );
    assert_eq!(
        policy_minted_under(&w, &unwritten).await,
        None,
        "nothing stored"
    );
    assert_eq!(
        configure(
            other.clone(),
            vec![entry("system/tree", &["data/*"], &["get"])],
            Some(x.clone())
        )
        .await,
        (403, "scope_exceeds_authority".to_string()),
        "rule 1: authored by this peer, presenting X, bounded by X"
    );
    let own = Keypair::from_seed([0xC4; 32]).peer_id().to_string();
    assert_eq!(
        configure(
            own.clone(),
            vec![entry("system/tree", &["data/*"], &["get"])],
            None
        )
        .await,
        (200, String::new())
    );
    assert_eq!(
        policy_minted_under(&w, &own).await,
        Some(None),
        "CONTROL: the peer's own act carries no minted_under"
    );
}

/// ⛔ **A `register` at an in-process principal's request installs, minted
/// under that principal** (§6.2 rule 3; arch `-08-u` §3, rust's row: *"carry
/// the authority on the in-process dispatch"*). Before the fix `register`
/// found a principal with no hash to name and refused, `403
/// capability_denied`.
#[tokio::test]
async fn b466_register_at_an_in_process_principals_request_is_minted_under_it() {
    let w = World::new(0xB4, vec![]);
    let x = w
        .mine(vec![entry(
            "system/handler",
            &["system/handler/app/p/*"],
            &["register"],
        )])
        .await;
    let params = Entity::new(
        "system/handler/register-request",
        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("manifest"),
            entity_ecf::Value::Map(vec![
                (entity_ecf::text("name"), entity_ecf::text("installed")),
                (
                    entity_ecf::text("operations"),
                    entity_ecf::Value::Map(vec![]),
                ),
            ]),
        )])),
    )
    .unwrap();
    let r = w
        .peer
        .execute_with_options(
            "system/handler",
            "register",
            params,
            ExecuteOptions {
                capability: Some(x.clone()),
                resource: Some(ResourceTarget {
                    targets: vec!["system/handler/app/p/x".into()],
                    exclude: vec![],
                }),
                ..Default::default()
            },
        )
        .await
        .expect("register answers");
    assert_eq!(pair(&r), (200, String::new()), "installed at X's request");
    let shared = w.peer.shared();
    let grant = shared
        .location_index
        .lookup(&w.p("system/capability/grants/app/p/x"))
        .await
        .unwrap()
        .expect("the grant is bound");
    let grant = shared.content_store.load(&grant).await.unwrap().unwrap();
    assert_eq!(
        CapabilityToken::from_entity(&grant).unwrap().minted_under,
        Some(x.content_hash),
        "rule 3: minted under the in-process principal"
    );
}

fn capability_request(grants: &[GrantEntry]) -> Entity {
    Entity::new(
        "system/capability/request",
        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("grants"),
            entity_ecf::Value::Array(
                grants
                    .iter()
                    .map(entity_capability::encode_grant_entry)
                    .collect::<Result<_, _>>()
                    .unwrap(),
            ),
        )])),
    )
    .unwrap()
}

/// ⛔ **`request` attenuates from the authority the act runs under, never the
/// propagated caller capability** (§6.8: *"Propagated caller capability is not
/// a dispatch gate"*; §6.2). The chain carries a wide attribution capability;
/// the deputy holds `request` and nothing else, and asks for `system/tree`
/// `get` on `app/*` on its own behalf → `403 scope_exceeds_authority`. Before
/// the fix the mint was bounded by the propagated capability and succeeded:
/// `200`. CONTROL: a request within the deputy's own grant is minted. And an
/// in-process principal is the floor: beyond it `403 scope_exceeds_authority`,
/// where the fix-less handler, reading the absent attribution field, answered
/// `401 authentication_failed`.
#[tokio::test]
async fn b466_request_is_bounded_by_the_acts_authority_not_the_propagated_capability() {
    let request_only = vec![entry("system/capability", &["/*/*"], &["request"])];
    let w = World::new(0xB5, request_only.clone());
    // The ceiling for this peer's own identity is wide, so only the floor
    // decides (§6.2 request step 3).
    let wide = vec![GrantEntry {
        readable: true,
        handlers: PathScope::all(),
        resources: PathScope::new(vec!["/*/*".into()]),
        operations: IdScope::all(),
        peers: None,
        constraints: None,
        allowances: None,
    }];
    // Under the hex form, the one `request` reads first (§3.6).
    let hex: String = w
        .identity()
        .to_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let r = w
        .peer
        .execute("system/capability", "configure", policy_entry(&hex, &wide))
        .await
        .unwrap();
    assert_eq!(pair(&r), (200, String::new()), "the policy ceiling");
    let attribution = CapabilityToken {
        minted_under: None,
        grants: wide,
        granter: Granter::Single(w.identity()),
        grantee: w.identity(),
        parent: None,
        created_at: 0,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    };
    let plan = |grants: Vec<GrantEntry>| Plan {
        handler: "system/capability".into(),
        operation: "request".into(),
        params: capability_request(&grants),
        resource: None,
    };
    assert_eq!(
        w.via_deputy_attributed(
            plan(vec![entry("system/tree", &["app/*"], &["get"])]),
            Some(attribution.clone())
        )
        .await,
        (403, "scope_exceeds_authority".to_string()),
        "beyond the deputy's own grant, inside the propagated capability"
    );
    assert_eq!(
        w.via_deputy_attributed(plan(request_only.clone()), Some(attribution))
            .await,
        (200, String::new()),
        "CONTROL: within the deputy's own grant"
    );

    let x = w
        .mine(vec![entry("system/tree", &["app/x/*"], &["get"])])
        .await;
    let r = w
        .peer
        .execute_with_options(
            "system/capability",
            "request",
            capability_request(&[entry("system/tree", &["app/*"], &["get"])]),
            ExecuteOptions {
                capability: Some(x),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        pair(&r),
        (403, "scope_exceeds_authority".to_string()),
        "an in-process principal is the floor"
    );
}

/// A legacy flat snapshot entity binding `a` to `h`, held in the store.
fn stored_snapshot(w: &World, h: Hash) -> Hash {
    let e = Entity::new(
        entity_types::TYPE_TREE_SNAPSHOT,
        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("bindings"),
            entity_ecf::Value::Map(vec![(
                entity_ecf::text("a"),
                entity_ecf::Value::Bytes(h.to_bytes().to_vec()),
            )]),
        )])),
    )
    .unwrap();
    w.peer.shared().content_store.put(e).unwrap()
}

fn diff_params(base: Hash, target: Hash) -> Entity {
    Entity::new(
        "system/tree/diff-request",
        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("base"),
                entity_ecf::Value::Bytes(base.to_bytes().to_vec()),
            ),
            (
                entity_ecf::text("target"),
                entity_ecf::Value::Bytes(target.to_bytes().to_vec()),
            ),
        ])),
    )
    .unwrap()
}

/// ⛔ **A handler's own-behalf tree access is §6.8 row 2, which core -L
/// judges** — *"every readable in this rule is judged under the executing
/// handler's own grant: admitting any blob the store holds is wider than that
/// grant"* — never the peer's own act. A deputy diffs two snapshots the store
/// holds that nothing supplied and no prefix anchors → `404
/// snapshot_not_found`, the bytes a snapshot not held gets. Before the fix
/// `admission_applies` read *no principal* as the peer's own act and loaded
/// both from the store: `200`. CONTROL: the peer's own diff (row 3, not
/// judged) reads them.
#[tokio::test]
async fn b466_a_handlers_own_behalf_tree_diff_is_judged_not_read_as_the_peers_act() {
    let w = World::new(0xB6, vec![entry("system/tree", &["/*/*"], &["diff"])]);
    let one = w.bind("app/s/a", "one");
    let two = w.bind("app/s/b", "two");
    let base = stored_snapshot(&w, one);
    let target = stored_snapshot(&w, two);
    assert_eq!(
        w.via_deputy(Plan {
            handler: "system/tree".into(),
            operation: "diff".into(),
            params: diff_params(base, target),
            resource: None,
        })
        .await,
        (404, "snapshot_not_found".to_string()),
        "a deputy's own-behalf diff admits nothing the store merely holds"
    );
    let r = w
        .peer
        .execute("system/tree", "diff", diff_params(base, target))
        .await
        .unwrap();
    assert_eq!(
        pair(&r),
        (200, String::new()),
        "CONTROL: the peer's own diff"
    );
}
