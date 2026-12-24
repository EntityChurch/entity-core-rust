//! ⛔ **Code that arrives as data runs with no authority, and an installation
//! runs the expression it audited** (`EXTENSION-COMPUTE` proposal DRAFT 1,
//! K1–K3, rows CX-1…CX-9), and **the content-store allowance is `true` and
//! `install` admits what it allows** (C1, C2, rows CR-4, CR-5), and **a
//! closure's authority follows its road, never its bytes, and a memo never
//! crosses an authority** (COMPUTE road-and-memo DRAFT 1 R1, R2: rows CX-11,
//! CX-13…CX-16).
//!
//! In process at the evaluating peer, the satisfaction mode both proposals
//! allow: `install` and `eval` through [`Handler::handle`], and a dependency
//! change through the engine's [`SyncTreeHook`] — the pipeline calls the same
//! function on a tree write. Every program node is bound at a path the
//! installer's grant may `get` (A-67 §15.4), and so is every node of the
//! code that arrives as data: before K2 that is exactly what let it run.
//!
//! Each row names its control; each failed before the fix it is about —
//! except CX-11, CX-15 and CX-16, which held here before R1 and R2 (this
//! evaluator never applied tree-read code's own sub-expressions, and keeps no
//! memo): they pin that, and a mutation puts each defect back.

#![allow(clippy::disallowed_methods)]

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use ciborium::Value;
use entity_capability::{CapabilityToken, GrantEntry, Granter, IdScope, PathScope, ResourceTarget};
use entity_compute::types::*;
use entity_compute::{engine::ComputeEngine, ComputeHandler};
use entity_ecf::ValueExt;
use entity_entity::Entity;
use entity_handler::{Bounds, Handler, HandlerContext, HandlerResult};
use entity_hash::Hash;
use entity_store::{
    ChangeType, ContentStore, ExecutionContext, LocationIndex, MemoryContentStore,
    MemoryLocationIndex, SyncTreeHook, TreeChangeEvent,
};

/// One peer: its keypair, stores, compute engine and handler.
struct Peer {
    kp: entity_crypto::Keypair,
    pid: String,
    identity: Entity,
    installer: Entity,
    cs: Arc<dyn ContentStore>,
    li: Arc<dyn LocationIndex>,
    engine: Arc<ComputeEngine>,
    handler: ComputeHandler,
}

fn entry(handlers: &[&str], ops: &[&str], resources: &[&str]) -> GrantEntry {
    GrantEntry {
        readable: true,
        handlers: PathScope::new(handlers.iter().map(|s| s.to_string()).collect()),
        resources: PathScope::new(resources.iter().map(|s| s.to_string()).collect()),
        operations: IdScope::new(ops.iter().map(|s| s.to_string()).collect()),
        peers: None,
        constraints: None,
        allowances: None,
    }
}

/// `entry` carrying `allowances.content_store_access: value`.
fn allowing(mut e: GrantEntry, value: Value) -> GrantEntry {
    let mut a = BTreeMap::new();
    a.insert("content_store_access".to_string(), value);
    e.allowances = Some(a);
    e
}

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

fn h(hash: Hash) -> Value {
    Value::Bytes(hash.to_bytes().to_vec())
}

fn code_of(e: &Entity) -> Option<String> {
    decode_data(e).and_then(|d| data_str(&d, "code"))
}

fn value_of(e: &Entity) -> Option<Value> {
    decode_data(e).and_then(|d| d.get("value").cloned())
}

impl Peer {
    fn new() -> Self {
        let kp = entity_crypto::Keypair::from_seed([0x11; 32]);
        let pid = kp.peer_id().as_str().to_string();
        let identity = kp.peer_entity().unwrap();
        let installer = entity_crypto::Keypair::from_seed([0x12; 32])
            .peer_entity()
            .unwrap();
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        cs.put(identity.clone()).unwrap();
        cs.put(installer.clone()).unwrap();
        // This peer's signer, as the peer wires it (binding-admission §20.1).
        let signer = Arc::new(
            entity_handler::ArmSigner::new(entity_crypto::IdentityKeypair::Ed25519(
                entity_crypto::Keypair::from_seed([0x11; 32]),
            ))
            .unwrap(),
        );
        let engine = Arc::new(
            ComputeEngine::new(
                cs.clone(),
                entity_store::Unhooked::over(li.clone()),
                pid.clone(),
                identity.content_hash,
            )
            .with_arm_signer(signer.clone()),
        );
        let handler = ComputeHandler::new(cs.clone(), li.clone(), pid.clone())
            .with_engine(engine.clone())
            .with_arm_signer(signer);
        Self {
            kp,
            pid,
            identity,
            installer,
            cs,
            li,
            engine,
            handler,
        }
    }

    fn q(&self, path: &str) -> String {
        if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{}/{}", self.pid, path)
        }
    }

    /// Bind `entity` at `path` (no trigger).
    fn bind(&self, path: &str, entity: Entity) -> Hash {
        let hash = self.cs.put(entity).unwrap();
        self.li.set(&self.q(path), hash);
        hash
    }

    /// A program node: held, and bound where a grant reading `/*/*` may
    /// `get` it.
    fn node(&self, ty: &str, data: Value) -> Hash {
        let e = Entity::new(ty, entity_ecf::to_ecf(&data)).unwrap();
        let hash = e.content_hash;
        self.bind(&format!("app/program/{}", hash.to_hex()), e);
        hash
    }

    fn expr(ty: &str, data: Value) -> Entity {
        Entity::new(ty, entity_ecf::to_ecf(&data)).unwrap()
    }

    fn literal(&self, v: Value) -> Hash {
        self.node(TYPE_LITERAL, canonical(vec![("value", v)]))
    }

    fn tree(path: &str) -> Entity {
        Self::expr(
            TYPE_LOOKUP_TREE,
            canonical(vec![("path", entity_ecf::text(path))]),
        )
    }

    fn lit(v: Value) -> Entity {
        Self::expr(TYPE_LITERAL, canonical(vec![("value", v)]))
    }

    /// `store(path, literal(1))` — the builtin, as an apply.
    fn store_one(&self, path: &str) -> Entity {
        let path = self.literal(entity_ecf::text(path));
        let one = self.literal(entity_ecf::integer(1));
        Self::expr(
            TYPE_APPLY,
            canonical(vec![
                (
                    "args",
                    canonical(vec![("path", h(path)), ("value", h(one))]),
                ),
                ("operation", entity_ecf::text("eval")),
                (
                    "path",
                    entity_ecf::text(entity_compute::builtins::BUILTIN_STORE),
                ),
            ]),
        )
    }

    fn lambda(params: &[&str], body: Hash) -> Entity {
        Self::expr(
            TYPE_LAMBDA,
            canonical(vec![
                ("body", h(body)),
                (
                    "params",
                    Value::Array(params.iter().map(|p| entity_ecf::text(*p)).collect()),
                ),
            ]),
        )
    }

    fn apply_closure(f: Hash, args: Vec<(&str, Value)>) -> Entity {
        Self::expr(
            TYPE_APPLY,
            canonical(vec![("args", canonical(args)), ("fn", h(f))]),
        )
    }

    /// An installation grant this peer issued (its root, signed, its -K
    /// issuance record bound), so a re-evaluation verifies it here: `grants`
    /// in order.
    fn token(&self, grants: Vec<GrantEntry>) -> (CapabilityToken, Entity, Entity) {
        let token = CapabilityToken {
            minted_under: None,
            grants,
            granter: Granter::Single(self.identity.content_hash),
            grantee: self.installer.content_hash,
            parent: None,
            created_at: 0,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        };
        let link = token.to_entity().unwrap();
        let sig = entity_types::SignatureData {
            target: link.content_hash,
            signer: self.identity.content_hash,
            signature: self.kp.sign(&link.content_hash.to_bytes()).to_vec(),
        }
        .to_entity()
        .unwrap();
        let sig_h = self.cs.put(sig.clone()).unwrap();
        self.cs.put(link.clone()).unwrap();
        self.li.set(
            &entity_hash::invariant_signature_path(&self.pid, &link.content_hash),
            sig_h,
        );
        self.li.set(
            &entity_hash::issuance_record_path(&self.pid, &link.content_hash),
            link.content_hash,
        );
        (token, link, sig)
    }

    /// The installer's usual authority: install at `root`, read and write
    /// the whole tree, and dispatch compute's builtins (a `store` is one).
    fn installer_grants(root: &str) -> Vec<GrantEntry> {
        vec![
            entry(&["system/compute"], &["install"], &[root]),
            entry(&["system/tree"], &["get", "put"], &["/*/*"]),
            entry(&["system/compute/builtins/*"], &["eval"], &["/*/*"]),
        ]
    }

    fn ctx(&self, operation: &str, target: &str) -> HandlerContext {
        let execute = Entity::new(
            "system/protocol/execute",
            entity_ecf::to_ecf(&canonical(vec![
                ("operation", entity_ecf::text(operation)),
                ("uri", entity_ecf::text("entity://test/system/compute")),
            ])),
        )
        .unwrap();
        let wildcard = CapabilityToken {
            minted_under: None,
            grants: entity_capability::wildcard_handler_grant(),
            granter: Granter::Single(self.identity.content_hash),
            grantee: self.identity.content_hash,
            parent: None,
            created_at: 0,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        };
        HandlerContext {
            open_connection_only: false,
            handler_grant: Some(wildcard.clone()),
            caller_capability: None,
            principal_capability: None,
            serve_bound: Some(entity_capability::ServeBound::for_handler(
                Some(vec![entry(&["system/tree"], &["get", "put"], &["/*/*"])]),
                &wildcard,
            )),
            peer_root: false,
            execute,
            params: Entity::new("primitive/map", entity_ecf::to_ecf(&Value::Map(vec![]))).unwrap(),
            pattern: format!("/{}/system/compute", self.pid),
            suffix: String::new(),
            resource_target: Some(ResourceTarget {
                targets: vec![target.to_string()],
                exclude: vec![],
            }),
            author: Some(self.installer.content_hash),
            session_peer_id: None,
            request_id: format!("req-{operation}-{target}"),
            operation: operation.to_string(),
            execute_fn: None,
            included: HashMap::new(),
            matching_grant: None,
            passing_grants: Vec::new(),
            capability_hash: None,
            handler_grant_hash: None,
            dispatching_grant: None,
            bounds: None,
            is_external: false,
            reactive_trigger: false,
            admit_carried: None,
        }
    }

    /// `install` the expression at `root` under a token of `grants`, whose
    /// FIRST entry is the one dispatch matched (as the dispatcher hands it).
    async fn install_under(&self, root: &str, grants: Vec<GrantEntry>) -> HandlerResult {
        self.install_asking(root, grants, vec![]).await
    }

    /// `install_under`, its params `params` — `content_store_access: true` to ask
    /// for the content-store tier (companion DRAFT 3 §2). Dispatch hands every
    /// entry of `grants` that passes `system/compute` `install`, in order.
    async fn install_asking(
        &self,
        root: &str,
        grants: Vec<GrantEntry>,
        params: Vec<(&str, Value)>,
    ) -> HandlerResult {
        let passing: Vec<GrantEntry> = grants
            .iter()
            .filter(|g| {
                g.handlers.include.iter().any(|h| h == "system/compute")
                    && g.operations.include.iter().any(|o| o == "install")
            })
            .cloned()
            .collect();
        let (token, link, sig) = self.token(grants);
        let mut ctx = self.ctx("install", root);
        ctx.caller_capability = Some(token);
        ctx.capability_hash = Some(link.content_hash);
        ctx.matching_grant = passing.first().cloned();
        ctx.passing_grants = passing;
        ctx.params = Entity::new("primitive/map", entity_ecf::to_ecf(&canonical(params))).unwrap();
        for e in [&link, &self.identity, &sig] {
            ctx.included.insert(e.content_hash, e.clone());
        }
        self.handler.handle(&ctx).await.expect("install answers")
    }

    async fn install(&self, root: &str) {
        let r = self.install_under(root, Self::installer_grants(root)).await;
        assert_eq!(r.status, 200, "control: install admits: {:?}", r.result);
    }

    /// `eval` of the expression at `path` under a capability that reads and
    /// writes the whole tree (and a budget of `budget` operations).
    async fn eval_with_budget(&self, path: &str, budget: Option<u64>) -> Entity {
        // The entry dispatch matched (`system/compute` `eval`, carrying the
        // budget), and the tree the expression reads and writes.
        let mut matched = entry(&["system/compute"], &["eval"], &["/*/*"]);
        if let Some(n) = budget {
            let mut compute = BTreeMap::new();
            compute.insert(
                "system/compute".to_string(),
                canonical(vec![(
                    "max_compute_operations",
                    entity_ecf::integer(n as i64),
                )]),
            );
            matched.constraints = Some(compute);
        }
        let tree = entry(&["system/tree"], &["get", "put"], &["/*/*"]);
        self.eval_under(path, self.installer.content_hash, matched, tree, budget)
            .await
    }

    /// `eval` of the expression at `path` by the principal `grantee`, under a
    /// capability whose entries are `matched` (the one dispatch matched) and
    /// `tree` — on this peer's one handler, so whatever it keeps between
    /// evaluations is kept here too.
    ///
    /// ⚠ It names `content_store_access: true` exactly when `matched` carries
    /// the allowance: the rows that call it are about what a frame or a memo
    /// lets through, not about the ask (companion DRAFT 3 §2), whose rows
    /// drive [`Self::eval_passing`].
    async fn eval_under(
        &self,
        path: &str,
        grantee: Hash,
        matched: GrantEntry,
        tree: GrantEntry,
        budget: Option<u64>,
    ) -> Entity {
        let asks = matched
            .allowances
            .as_ref()
            .and_then(|a| a.get("content_store_access"))
            == Some(&Value::Bool(true));
        let params = if asks {
            vec![("content_store_access", Value::Bool(true))]
        } else {
            vec![]
        };
        let r = self
            .eval_passing(path, grantee, vec![matched], tree, params, budget)
            .await;
        assert_eq!(r.status, 200, "eval answers 200: {:?}", r.result);
        r.result
    }

    /// `eval` of the expression at `path` by `grantee`, under a capability
    /// whose entries are `passing` — every one an entry dispatch passed, in
    /// order — then `tree`; its params `params` and `bounds.budget` `budget`.
    async fn eval_passing(
        &self,
        path: &str,
        grantee: Hash,
        passing: Vec<GrantEntry>,
        tree: GrantEntry,
        params: Vec<(&str, Value)>,
        budget: Option<u64>,
    ) -> HandlerResult {
        let mut grants = passing.clone();
        grants.push(tree);
        let token = CapabilityToken {
            minted_under: None,
            grants,
            granter: Granter::Single(self.identity.content_hash),
            grantee,
            parent: None,
            created_at: 0,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        };
        let mut ctx = self.ctx("eval", path);
        ctx.caller_capability = Some(token);
        ctx.matching_grant = passing.first().cloned();
        ctx.passing_grants = passing;
        ctx.params = Entity::new("primitive/map", entity_ecf::to_ecf(&canonical(params))).unwrap();
        ctx.bounds = budget.map(|n| Bounds {
            budget: Some(n),
            ..Default::default()
        });
        self.handler.handle(&ctx).await.expect("eval answers")
    }

    async fn eval(&self, path: &str) -> Entity {
        self.eval_with_budget(path, None).await
    }

    /// A tree write at `path` reaching the reactive engine, as the
    /// pipeline delivers it.
    async fn fire(&self, path: &str) {
        let q = self.q(path);
        let hash = self.li.get(&q).expect("fire: bound");
        let event = TreeChangeEvent {
            path: q,
            hash,
            previous_hash: None,
            new_hash: Some(hash),
            change_type: ChangeType::Modified,
            context: None,
        };
        self.engine
            .on_tree_change_async(&event, &mut ExecutionContext::default())
            .await
            .expect("the cascade completes");
    }

    /// Rebind `path` to `entity` and fire the change.
    async fn write(&self, path: &str, entity: Entity) {
        self.bind(path, entity);
        self.fire(path).await;
    }

    async fn at(&self, path: &str) -> Option<Entity> {
        let hash = self.li.get(&self.q(path))?;
        self.cs.load(&hash).await.unwrap()
    }

    async fn status_of(&self, root: &str) -> String {
        let path = format!(
            "system/compute/processes/{}",
            entity_compute::walker::deterministic_id(root)
        );
        let e = self.at(&path).await.expect("the subgraph is bound");
        data_str(&decode_data(&e).unwrap(), "status").unwrap()
    }
}

// ---------------------------------------------------------------------------
// K1 — an installation runs the expression install audited
// ---------------------------------------------------------------------------

/// **CX-1 rebound root.** Install `R = lookup/tree(D)`; bind `R` to
/// `literal(7)`: the result path holds `compute/error{root_expression_changed}`
/// and the subgraph is `frozen`, with no write to `D` needed. Control: change
/// `D` without rebinding `R` and the result follows `D`.
#[tokio::test(flavor = "multi_thread")]
async fn cx_1_a_rebound_root_freezes_root_expression_changed() {
    let p = Peer::new();
    p.bind("app/cx1/d", Peer::lit(entity_ecf::integer(1)));
    p.bind("app/cx1/r", Peer::tree("app/cx1/d"));
    p.install("app/cx1/r").await;

    // Control: the dependency drives the result.
    p.write("app/cx1/d", Peer::lit(entity_ecf::integer(2)))
        .await;
    let result = p.at("app/cx1/r/result").await.expect("control: a result");
    assert_eq!(
        value_of(&result),
        Some(entity_ecf::integer(2)),
        "control: {result:?}"
    );

    // The rebinding alone: no write to D.
    p.write("app/cx1/r", Peer::lit(entity_ecf::integer(7)))
        .await;
    let result = p.at("app/cx1/r/result").await.expect("a result");
    assert_eq!(
        (result.entity_type.as_str(), code_of(&result).as_deref()),
        (TYPE_ERROR, Some("root_expression_changed")),
        "{result:?}"
    );
    assert_eq!(p.status_of("app/cx1/r").await, "frozen");
}

/// **CX-2 rebound root that writes.** As CX-1, `R` rebound to
/// `store(W, literal(1))`, `W` covered by the grant's `put`: `W` is unwritten,
/// CX-1's outcome — and stays unwritten when the old trigger, `D`, fires.
/// Control: re-install `R` and `W` is written (the installer chose it).
#[tokio::test(flavor = "multi_thread")]
async fn cx_2_a_rebound_root_that_writes_writes_nothing() {
    let p = Peer::new();
    p.bind("app/cx2/d", Peer::lit(entity_ecf::integer(1)));
    p.bind("app/cx2/r", Peer::tree("app/cx2/d"));
    p.install("app/cx2/r").await;

    let store = p.store_one("app/cx2/w");
    p.write("app/cx2/r", store).await;
    p.write("app/cx2/d", Peer::lit(entity_ecf::integer(2)))
        .await;
    assert!(
        p.at("app/cx2/w").await.is_none(),
        "a rebound root's store ran under the installation grant"
    );
    let result = p.at("app/cx2/r/result").await.expect("a result");
    assert_eq!(
        code_of(&result).as_deref(),
        Some("root_expression_changed"),
        "{result:?}"
    );

    // Control: re-installation audits the new root, and then it runs.
    p.install("app/cx2/r").await;
    assert_eq!(p.status_of("app/cx2/r").await, "active");
    p.fire("app/cx2/r").await;
    assert!(
        p.at("app/cx2/w").await.is_some(),
        "control: the re-installed store writes"
    );
}

// ---------------------------------------------------------------------------
// K2 — an expression read through the tree runs with no authority
// ---------------------------------------------------------------------------

/// **CX-3 tree-reached write.** Install `R = lookup/tree(P)`; `P` holds
/// `store(W, literal(1))`, `W` covered: `W` is unwritten and the result path
/// holds `compute/error{not_found}` (the store's arguments are referenced by
/// hash, and a frame without authority resolves none it did not create).
/// Control: `P` holds `literal(5)` and the result is `5`.
#[tokio::test(flavor = "multi_thread")]
async fn cx_3_a_tree_reached_write_writes_nothing() {
    let p = Peer::new();
    p.bind("app/cx3/p", Peer::lit(entity_ecf::integer(5)));
    p.bind("app/cx3/r", Peer::tree("app/cx3/p"));
    p.install("app/cx3/r").await;

    p.fire("app/cx3/p").await;
    let result = p.at("app/cx3/r/result").await.expect("control: a result");
    assert_eq!(
        value_of(&result),
        Some(entity_ecf::integer(5)),
        "control: {result:?}"
    );

    let store = p.store_one("app/cx3/w");
    p.write("app/cx3/p", store).await;
    assert!(
        p.at("app/cx3/w").await.is_none(),
        "code behind a tree read wrote under the installation grant"
    );
    let result = p.at("app/cx3/r/result").await.expect("a result");
    assert_eq!(
        (result.entity_type.as_str(), code_of(&result).as_deref()),
        (TYPE_ERROR, Some("not_found")),
        "{result:?}"
    );
}

/// **CX-4 / CX-5 shared body**: install `R = lookup/tree(P)`; `P` holds
/// `lookup/tree(S)`, `S` covered by the grant and holding a non-compute
/// entity. The result is `compute/error{permission_denied}` and `S`'s value
/// appears nowhere. Control: `R2 = lookup/tree(S)` is `S`'s value.
async fn tree_reached_read(p: &Peer, at: &str, reader: &str) {
    let secret = Entity::new(
        "app/secret",
        entity_ecf::to_ecf(&canonical(vec![("pin", entity_ecf::text("4711"))])),
    )
    .unwrap();
    let secret_h = p.bind(&format!("{at}/s"), secret);

    // Control: the installer's own read of S.
    p.bind(&format!("{at}/r2"), Peer::tree(&format!("{at}/s")));
    p.install(&format!("{at}/r2")).await;
    p.fire(&format!("{at}/s")).await;
    assert_eq!(
        p.li.get(&p.q(&format!("{at}/r2/result"))),
        Some(secret_h),
        "control: the installer reads S"
    );

    p.bind(reader, Peer::lit(entity_ecf::integer(0)));
    p.bind(&format!("{at}/r"), Peer::tree(reader));
    p.install(&format!("{at}/r")).await;
    p.write(reader, Peer::tree(&format!("{at}/s"))).await;
    let result = p.at(&format!("{at}/r/result")).await.expect("a result");
    assert_ne!(
        result.content_hash, secret_h,
        "S's value reached R's result"
    );
    assert_eq!(
        (result.entity_type.as_str(), code_of(&result).as_deref()),
        (TYPE_ERROR, Some("permission_denied")),
        "{result:?}"
    );
}

/// **CX-4 tree-reached read.**
#[tokio::test(flavor = "multi_thread")]
async fn cx_4_a_tree_reached_read_is_permission_denied() {
    let p = Peer::new();
    tree_reached_read(&p, "app/cx4", "app/cx4/p").await;
}

/// **CX-5 another peer's expression**: as CX-4, with `P = /{other-peer}/x`
/// in the local tree (a path kept current from another peer, §7.5).
#[tokio::test(flavor = "multi_thread")]
async fn cx_5_another_peers_expression_is_permission_denied() {
    let p = Peer::new();
    let other = entity_crypto::Keypair::from_seed([0x33; 32])
        .peer_id()
        .as_str()
        .to_string();
    tree_reached_read(&p, "app/cx5", &format!("/{other}/x")).await;
}

/// **CX-6 explicit `eval`.** The caller evaluates `E = lookup/tree(P)`; `P`
/// holds `store(W, literal(1))`; the caller's capability covers `W`: `200`,
/// `compute/error{not_found}`, `W` unwritten. Control: the caller evaluates
/// `P` itself and `W` is written (the caller named it).
#[tokio::test(flavor = "multi_thread")]
async fn cx_6_explicit_eval_of_a_tree_reached_write_writes_nothing() {
    let p = Peer::new();
    let store = p.store_one("app/cx6/w");
    p.bind("app/cx6/p", store);
    p.bind("app/cx6/e", Peer::tree("app/cx6/p"));

    let result = p.eval("app/cx6/e").await;
    assert!(
        p.at("app/cx6/w").await.is_none(),
        "code behind a tree read wrote under the caller's capability"
    );
    assert_eq!(
        (result.entity_type.as_str(), code_of(&result).as_deref()),
        (TYPE_ERROR, Some("not_found")),
        "{result:?}"
    );

    p.eval("app/cx6/p").await;
    assert!(
        p.at("app/cx6/w").await.is_some(),
        "control: the caller's own store writes"
    );
}

/// **CX-7 the reader's scope.** The caller evaluates `let s = literal(42) in
/// lookup/tree(P)`; `P` holds `lookup/scope("s")`: `compute/error{not_found}`
/// (no binding `s`). Control: `P` holds `literal(1)` and the result is `1`.
#[tokio::test(flavor = "multi_thread")]
async fn cx_7_tree_reached_code_does_not_see_the_readers_scope() {
    let p = Peer::new();
    let forty_two = p.literal(entity_ecf::integer(42));
    let read = p.node(
        TYPE_LOOKUP_TREE,
        canonical(vec![("path", entity_ecf::text("app/cx7/p"))]),
    );
    let binding = canonical(vec![
        ("name", entity_ecf::text("s")),
        ("value", h(forty_two)),
    ]);
    p.bind(
        "app/cx7/e",
        Peer::expr(
            TYPE_LET,
            canonical(vec![
                ("bindings", Value::Array(vec![binding])),
                ("body", h(read)),
            ]),
        ),
    );

    p.bind("app/cx7/p", Peer::lit(entity_ecf::integer(1)));
    let result = p.eval("app/cx7/e").await;
    assert_eq!(
        value_of(&result),
        Some(entity_ecf::integer(1)),
        "control: {result:?}"
    );

    p.bind(
        "app/cx7/p",
        Peer::expr(
            TYPE_LOOKUP_SCOPE,
            canonical(vec![("name", entity_ecf::text("s"))]),
        ),
    );
    let result = p.eval("app/cx7/e").await;
    assert_eq!(
        (result.entity_type.as_str(), code_of(&result).as_deref()),
        (TYPE_ERROR, Some("not_found")),
        "tree-read code returned the reader's binding: {result:?}"
    );
}

// ---------------------------------------------------------------------------
// K3 — a closure runs with authority only if this evaluation built it
// ---------------------------------------------------------------------------

/// **CX-8 a closure from the tree.** The caller evaluates `apply(fn:
/// lookup/tree(P), args: {})`; `P` holds a `compute/lambda` with no params
/// whose body is `store(W, literal(1))`: `W` unwritten, an error value
/// (`not_found`: the body does not resolve without authority). Control: the
/// same lambda reached by hash from `E` writes `W`.
#[tokio::test(flavor = "multi_thread")]
async fn cx_8_a_closure_from_the_tree_runs_with_no_authority() {
    let p = Peer::new();
    let store = p.store_one("app/cx8/w");
    let store_h = p.node(&store.entity_type.clone(), decode_data(&store).unwrap());
    let lambda = Peer::lambda(&[], store_h);
    p.bind("app/cx8/p", lambda.clone());
    let read = p.node(
        TYPE_LOOKUP_TREE,
        canonical(vec![("path", entity_ecf::text("app/cx8/p"))]),
    );
    p.bind("app/cx8/e", Peer::apply_closure(read, vec![]));

    let result = p.eval("app/cx8/e").await;
    assert!(
        p.at("app/cx8/w").await.is_none(),
        "a closure read from the tree ran under the caller's capability"
    );
    assert_eq!(
        (result.entity_type.as_str(), code_of(&result).as_deref()),
        (TYPE_ERROR, Some("not_found")),
        "{result:?}"
    );

    // Control: the lambda reached by hash is supplied code.
    let by_hash = p.node(TYPE_LAMBDA, decode_data(&lambda).unwrap());
    p.bind("app/cx8/e2", Peer::apply_closure(by_hash, vec![]));
    p.eval("app/cx8/e2").await;
    assert!(
        p.at("app/cx8/w").await.is_some(),
        "control: the lambda reached by hash writes"
    );
}

/// **CX-9 self-application.** `GUIDE-COMPUTE` §3.4's `fib`, by
/// self-application — every reference by hash or scope, so the whole program
/// is supplied code: no depth error. The road §4 G teaches works at depth (it
/// needs K3's road: a lambda built with authority keeps it when applied
/// through `self`).
///
/// ⚠ **Re-taken 2026-12-14 for core `-P` DRAFT 4 §1a.** This row ran `n = 20`
/// (the guide's example is `n = 10`), which needs more than the peer default of
/// 100,000 operations, and got them from an entry carrying
/// `max_compute_operations: 5000000`: the escalation §1a forbids, which now
/// reads as the default. So the property runs at `n = 15` (`610`) under the
/// default, and `n = 20` under that entry is pinned as `budget_exhausted`.
#[tokio::test(flavor = "multi_thread")]
async fn cx_9_self_application_runs_at_depth() {
    let p = Peer::new();
    let scope = |name: &str| {
        p.node(
            TYPE_LOOKUP_SCOPE,
            canonical(vec![("name", entity_ecf::text(name))]),
        )
    };
    let op = |ty: &str, op: &str, l: Hash, r: Hash| {
        p.node(
            ty,
            canonical(vec![
                ("left", h(l)),
                ("op", entity_ecf::text(op)),
                ("right", h(r)),
            ]),
        )
    };
    let n = scope("n");
    let me = scope("self");
    let one = p.literal(entity_ecf::integer(1));
    let two = p.literal(entity_ecf::integer(2));
    let cond = op(TYPE_COMPARE, "lte", n, one);
    let n1 = op(TYPE_ARITHMETIC, "sub", n, one);
    let n2 = op(TYPE_ARITHMETIC, "sub", n, two);
    let call = |arg: Hash| {
        let e = Peer::apply_closure(me, vec![("n", h(arg)), ("self", h(me))]);
        p.node(TYPE_APPLY, decode_data(&e).unwrap())
    };
    let sum = op(TYPE_ARITHMETIC, "add", call(n1), call(n2));
    let body = p.node(
        TYPE_IF,
        canonical(vec![
            ("condition", h(cond)),
            ("else", h(sum)),
            ("then", h(n)),
        ]),
    );
    let fib = p.node(
        TYPE_LAMBDA,
        decode_data(&Peer::lambda(&["self", "n"], body)).unwrap(),
    );
    let f = scope("f");
    let program = |at: &str, n: i64| {
        let n = p.literal(entity_ecf::integer(n));
        let run = Peer::apply_closure(f, vec![("n", h(n)), ("self", h(f))]);
        let run = p.node(TYPE_APPLY, decode_data(&run).unwrap());
        p.bind(
            at,
            Peer::expr(
                TYPE_LET,
                canonical(vec![
                    (
                        "bindings",
                        Value::Array(vec![canonical(vec![
                            ("name", entity_ecf::text("f")),
                            ("value", h(fib)),
                        ])]),
                    ),
                    ("body", h(run)),
                ]),
            ),
        );
    };
    program("app/cx9/e", 15);
    program("app/cx9/e20", 20);

    let result = p.eval("app/cx9/e").await;
    assert_eq!(
        value_of(&result),
        Some(entity_ecf::integer(610)),
        "{result:?} ({:?})",
        code_of(&result)
    );
    let guide = p.eval_with_budget("app/cx9/e20", Some(5_000_000)).await;
    assert_eq!(
        (guide.entity_type.as_str(), code_of(&guide).as_deref()),
        (TYPE_ERROR, Some("budget_exhausted")),
        "n = 20 needs more than the default, and an entry's 5,000,000 reads as it: {guide:?}"
    );
}

// ---------------------------------------------------------------------------
// C1 / C2 — the content-store allowance is `true`, and install admits it
// ---------------------------------------------------------------------------

/// `if(lookup/tree(D), lookup/hash(H), literal(0))` at `root`, `H` a held
/// non-compute entity bound nowhere, with no path hint; returns `H`.
fn hint_less_hash_lookup(p: &Peer, root: &str) -> Hash {
    let doc = Entity::new(
        "app/doc",
        entity_ecf::to_ecf(&canonical(vec![("title", entity_ecf::text("held"))])),
    )
    .unwrap();
    let doc_h = p.cs.put(doc).unwrap();
    p.bind(&format!("{root}/d"), Peer::lit(Value::Bool(true)));
    let cond = p.node(
        TYPE_LOOKUP_TREE,
        canonical(vec![("path", entity_ecf::text(format!("{root}/d")))]),
    );
    let by_hash = p.node(TYPE_LOOKUP_HASH, canonical(vec![("hash", h(doc_h))]));
    let zero = p.literal(entity_ecf::integer(0));
    p.bind(
        root,
        Peer::expr(
            TYPE_IF,
            canonical(vec![
                ("condition", h(cond)),
                ("else", h(zero)),
                ("then", h(by_hash)),
            ]),
        ),
    );
    doc_h
}

fn refusal(r: &HandlerResult) -> (u32, Option<String>) {
    (
        r.status,
        entity_handler::decode_error_entity(&r.result).and_then(|(c, _)| c),
    )
}

/// `content_store_access: true`, as `install` or `eval` names it.
fn asking_the_content_store() -> Vec<(&'static str, Value)> {
    vec![("content_store_access", Value::Bool(true))]
}

/// **CR-4.** *Re-taken 2026-12-14 for companion DRAFT 3 §2: install now NAMES
/// the content-store tier, and the term refuses.* A token whose FIRST entry
/// authorizes `system/compute` `install` with no allowance and whose SECOND,
/// for `system/query`, carries `content_store_access: true`; the installed
/// expression resolves a non-compute hash with no path hint, and install names
/// `content_store_access: true`: `403 capability_denied` — the second entry
/// never passed install's check, so its allowance carries nothing. Control:
/// the allowance on the first entry → install admits, and on a dependency
/// change the entity resolves (Tier 0, read from the same entry, re-derived
/// from the recorded ask).
#[tokio::test(flavor = "multi_thread")]
async fn cr_4_the_allowance_is_the_authorizing_entrys() {
    let p = Peer::new();
    let root = "app/cr4/r";
    let doc_h = hint_less_hash_lookup(&p, root);

    let mut grants = Peer::installer_grants(root);
    grants.push(allowing(
        entry(&["system/query"], &["find"], &["/*/*"]),
        Value::Bool(true),
    ));
    let r = p
        .install_asking(root, grants, asking_the_content_store())
        .await;
    assert_eq!(
        refusal(&r),
        (403, Some("capability_denied".to_string())),
        "an allowance on an entry that did not authorize install carried it"
    );

    let mut grants = Peer::installer_grants(root);
    grants[0] = allowing(grants[0].clone(), Value::Bool(true));
    let r = p
        .install_asking(root, grants, asking_the_content_store())
        .await;
    assert_eq!(
        r.status, 200,
        "control: the authorizing entry's allowance: {:?}",
        r.result
    );
    p.write(&format!("{root}/d"), Peer::lit(Value::Bool(true)))
        .await;
    assert_eq!(
        p.li.get(&p.q(&format!("{root}/result"))),
        Some(doc_h),
        "control: the hash resolves at Tier 0 on the re-evaluation: {:?}",
        p.at(&format!("{root}/result")).await
    );
}

/// **CR-5 the value.** *Re-taken 2026-12-14 (companion DRAFT 3 §2).* As CR-4's
/// control, install naming `content_store_access: true`, with the allowance's
/// value `1`, then `"yes"`, then `false`: each `403 capability_denied` — no
/// entry carries what install asked. Control: the value `true` is admitted.
#[tokio::test(flavor = "multi_thread")]
async fn cr_5_only_true_carries_the_allowance() {
    let p = Peer::new();
    let root = "app/cr5/r";
    hint_less_hash_lookup(&p, root);
    for value in [
        entity_ecf::integer(1),
        entity_ecf::text("yes"),
        Value::Bool(false),
    ] {
        let mut grants = Peer::installer_grants(root);
        grants[0] = allowing(grants[0].clone(), value.clone());
        let r = p
            .install_asking(root, grants, asking_the_content_store())
            .await;
        assert_eq!(
            refusal(&r),
            (403, Some("capability_denied".to_string())),
            "content_store_access: {value:?} carried the allowance"
        );
    }
    let mut grants = Peer::installer_grants(root);
    grants[0] = allowing(grants[0].clone(), Value::Bool(true));
    let r = p
        .install_asking(root, grants, asking_the_content_store())
        .await;
    assert_eq!(r.status, 200, "control: `true` carries it: {:?}", r.result);
}

// ---------------------------------------------------------------------------
// COMPUTE 3.41 §4.2 — in a frame without authority, `created_by_evaluation`
// holds only for what a frame without authority put (CX-10), and capturing a
// closure authorizes nothing (§4.8 rule 3, CX-12)
// ---------------------------------------------------------------------------

/// The `compute/scope` a lambda captures over the one binding `x = 7` (§2.3
/// N1: a primitive binding is `{kind: "value", value}`), computed here from
/// the guess `x = 7` — which is the attack: code without authority that can
/// compute the hash of what a frame with authority captured tests a guess.
fn scope_over_x_7() -> Entity {
    let binding = canonical(vec![
        ("kind", entity_ecf::text("value")),
        ("value", entity_ecf::integer(7)),
    ]);
    Peer::expr(
        TYPE_SCOPE,
        canonical(vec![(
            "bindings",
            Value::Map(vec![(entity_ecf::text("x"), binding)]),
        )]),
    )
}

fn let_binding(name: &str, value: Hash) -> Value {
    canonical(vec![("name", entity_ecf::text(name)), ("value", h(value))])
}

/// `let <name> = <value> in <body>`.
fn let_in(name: &str, value: Hash, body: Hash) -> Entity {
    Peer::expr(
        TYPE_LET,
        canonical(vec![
            ("bindings", Value::Array(vec![let_binding(name, value)])),
            ("body", h(body)),
        ]),
    )
}

/// `let x = literal(7) in let f = lambda() x in <body>` (go's CX-10 shape):
/// the lambda captures `{x: 7}` in a frame with authority.
fn let_x_then_f(p: &Peer, body: Hash) -> Entity {
    let seven = p.literal(entity_ecf::integer(7));
    let x = p.node(
        TYPE_LOOKUP_SCOPE,
        canonical(vec![("name", entity_ecf::text("x"))]),
    );
    let f = p.node(TYPE_LAMBDA, decode_data(&Peer::lambda(&[], x)).unwrap());
    let inner = let_in("f", f, body);
    let inner = p.node(TYPE_LET, decode_data(&inner).unwrap());
    let_in("x", seven, inner)
}

fn by_hash(target: Hash) -> Entity {
    Peer::expr(TYPE_LOOKUP_HASH, canonical(vec![("hash", h(target))]))
}

fn read_at(p: &Peer, path: &str) -> Hash {
    p.node(
        TYPE_LOOKUP_TREE,
        canonical(vec![("path", entity_ecf::text(path))]),
    )
}

/// **CX-10 at the shape every kernel reaches** (go
/// `compute.cx10_code_without_authority_does_not_resolve_a_scope_authority_captured`;
/// G-09e-2). The caller evaluates `let x = literal(7) in let f = lambda() x
/// in lookup/tree(P)`; `P` holds `lookup/hash(H)`, `H` the scope `f`
/// captured: `compute/error{not_found}`. It answered the `compute/scope`:
/// one created-set for the whole evaluation. Control: the same `let` with
/// `lookup/hash(H)` in the frame with authority resolves `H` — so `H` is the
/// hash this peer captured, and the row is driven.
#[tokio::test(flavor = "multi_thread")]
async fn cx_10_code_without_authority_does_not_resolve_a_scope_authority_captured() {
    let p = Peer::new();
    let scope_h = scope_over_x_7().content_hash;

    let lookup = p.node(TYPE_LOOKUP_HASH, decode_data(&by_hash(scope_h)).unwrap());
    p.bind("app/cx10/control", let_x_then_f(&p, lookup));
    let result = p.eval("app/cx10/control").await;
    assert_eq!(
        (result.entity_type.as_str(), result.content_hash),
        (TYPE_SCOPE, scope_h),
        "control: the frame with authority resolves the scope it captured: {result:?}"
    );

    p.bind("app/cx10/p", by_hash(scope_h));
    let read = read_at(&p, "app/cx10/p");
    p.bind("app/cx10/e", let_x_then_f(&p, read));
    let result = p.eval("app/cx10/e").await;
    assert_ne!(
        result.content_hash, scope_h,
        "code read through lookup/tree resolved, by hash, the scope a frame with authority captured"
    );
    assert_eq!(
        (result.entity_type.as_str(), code_of(&result).as_deref()),
        (TYPE_ERROR, Some("not_found")),
        "{result:?}"
    );
}

/// **CX-10 as arch wrote it, at a construct** (arch `-09-d` §2). The caller
/// evaluates `let k = construct(compute/literal, {value: add(3, 4)}) in
/// lookup/tree(P)`; `P` holds `lookup/hash(H)`, `H` the hash of `k`'s entity
/// (`compute/literal{value: 7}`, bound nowhere): `not_found`. This peer puts
/// a construct when it materializes it, so the leak is reachable here (it
/// answered `7`). Control: `lookup/hash(H)` in the frame with authority
/// resolves it, to `7`.
#[tokio::test(flavor = "multi_thread")]
async fn cx_10_code_without_authority_does_not_resolve_a_construct_authority_materialized() {
    let p = Peer::new();
    let three = p.literal(entity_ecf::integer(3));
    let four = p.literal(entity_ecf::integer(4));
    let add = p.node(
        TYPE_ARITHMETIC,
        canonical(vec![
            ("left", h(three)),
            ("op", entity_ecf::text("add")),
            ("right", h(four)),
        ]),
    );
    let construct = p.node(
        TYPE_CONSTRUCT,
        canonical(vec![
            ("entity_type", entity_ecf::text(TYPE_LITERAL)),
            (
                "fields",
                Value::Map(vec![(entity_ecf::text("value"), h(add))]),
            ),
        ]),
    );
    let k = Peer::lit(entity_ecf::integer(7)).content_hash;
    assert!(
        p.cs.load(&k).await.unwrap().is_none(),
        "fixture: k's entity is held only once the evaluation materializes it"
    );

    let lookup = p.node(TYPE_LOOKUP_HASH, decode_data(&by_hash(k)).unwrap());
    p.bind("app/cx10c/control", let_in("k", construct, lookup));
    let result = p.eval("app/cx10c/control").await;
    assert_eq!(
        value_of(&result),
        Some(entity_ecf::integer(7)),
        "control: the frame with authority resolves the construct it materialized: {result:?}"
    );

    p.bind("app/cx10c/p", by_hash(k));
    let read = read_at(&p, "app/cx10c/p");
    p.bind("app/cx10c/e", let_in("k", construct, read));
    let result = p.eval("app/cx10c/e").await;
    assert_eq!(
        (result.entity_type.as_str(), code_of(&result).as_deref()),
        (TYPE_ERROR, Some("not_found")),
        "code read through lookup/tree resolved a construct the frame with authority materialized: {result:?}"
    );
}

/// **CX-10 at a closure's environment.** The caller evaluates `let x =
/// literal(7) in let f = lambda() x in apply(fn: lookup/tree(P), args: {})`;
/// `P` holds a `compute/closure` whose `env` is `H`, the scope `f` captured.
/// The closure came by no road with authority, so its environment loads in a
/// frame without authority, which admits `H` only if such a frame captured
/// it: `compute/error{scope_unreachable}` (§4.8, §2.3 N8). It loaded `H` —
/// N4 held for every scope this evaluation captured, whichever frame
/// captured it — and failed later, at the body, with `not_found`: a
/// different answer for a right guess. Control: the same closure reached by
/// hash from the frame with authority runs, to `7`.
#[tokio::test(flavor = "multi_thread")]
async fn cx_10_a_tree_read_closure_does_not_load_an_environment_authority_captured() {
    let p = Peer::new();
    let scope_h = scope_over_x_7().content_hash;
    // `x + 0`, not `x`: a closure whose body is `x` over `H` IS `f` — under
    // 3.41's authorized set, keyed by hash, it ran with authority. That
    // shape is CX-13's, below (R1).
    let x = p.node(
        TYPE_LOOKUP_SCOPE,
        canonical(vec![("name", entity_ecf::text("x"))]),
    );
    let zero = p.literal(entity_ecf::integer(0));
    let body = p.node(
        TYPE_ARITHMETIC,
        canonical(vec![
            ("left", h(x)),
            ("op", entity_ecf::text("add")),
            ("right", h(zero)),
        ]),
    );
    let closure = ClosureValue::new(vec![], body, Some(scope_h)).to_entity();

    let closure_node = p.node(TYPE_CLOSURE, decode_data(&closure).unwrap());
    let apply = p.node(
        TYPE_APPLY,
        decode_data(&Peer::apply_closure(closure_node, vec![])).unwrap(),
    );
    p.bind("app/cx10e/control", let_x_then_f(&p, apply));
    let result = p.eval("app/cx10e/control").await;
    assert_eq!(
        value_of(&result),
        Some(entity_ecf::integer(7)),
        "control: the closure reached by hash loads H: {result:?}"
    );

    p.bind("app/cx10e/p", closure);
    let read = read_at(&p, "app/cx10e/p");
    let apply = p.node(
        TYPE_APPLY,
        decode_data(&Peer::apply_closure(read, vec![])).unwrap(),
    );
    p.bind("app/cx10e/e", let_x_then_f(&p, apply));
    let result = p.eval("app/cx10e/e").await;
    assert_eq!(
        (result.entity_type.as_str(), code_of(&result).as_deref()),
        (TYPE_ERROR, Some("scope_unreachable")),
        "a closure read from the tree loaded, by hash, an environment a frame with authority captured: {result:?}"
    );
}

/// **CX-10 on the reactive road.** Install `R = let x = literal(7) in let f
/// = lambda() x in lookup/tree(P)`; `P` holds `literal(5)` (control: the
/// result is `5`), then `lookup/hash(H)`: the result path holds
/// `compute/error{not_found}`, never the scope.
#[tokio::test(flavor = "multi_thread")]
async fn cx_10_on_a_re_evaluation_code_without_authority_does_not_resolve_a_captured_scope() {
    let p = Peer::new();
    let scope_h = scope_over_x_7().content_hash;
    p.bind("app/cx10r/p", Peer::lit(entity_ecf::integer(5)));
    let read = read_at(&p, "app/cx10r/p");
    p.bind("app/cx10r/r", let_x_then_f(&p, read));
    p.install("app/cx10r/r").await;

    p.fire("app/cx10r/p").await;
    let result = p.at("app/cx10r/r/result").await.expect("control: a result");
    assert_eq!(
        value_of(&result),
        Some(entity_ecf::integer(5)),
        "control: {result:?}"
    );

    p.write("app/cx10r/p", by_hash(scope_h)).await;
    let result = p.at("app/cx10r/r/result").await.expect("a result");
    assert_ne!(result.content_hash, scope_h, "the re-evaluation leaked H");
    assert_eq!(
        (result.entity_type.as_str(), code_of(&result).as_deref()),
        (TYPE_ERROR, Some("not_found")),
        "{result:?}"
    );
}

/// The scope `f` captures on entity-native dispatch: the four request
/// bindings the dispatch puts in scope (core `-J`, E1) and `x = 7`, in ECF
/// key order (§2.3 N1). `ctx` carries no caller capability.
fn native_scope_over_x_7(ctx: &HandlerContext) -> Entity {
    let value = |v: Value| canonical(vec![("kind", entity_ecf::text("value")), ("value", v)]);
    let entity = |hash: Hash| {
        canonical(vec![
            ("kind", entity_ecf::text("entity")),
            ("entity_hash", h(hash)),
        ])
    };
    let rt = ctx.resource_target.as_ref().expect("a resource");
    let resource = Peer::expr(
        "system/protocol/resource-target",
        canonical(vec![
            (
                "exclude",
                Value::Array(rt.exclude.iter().map(entity_ecf::text).collect()),
            ),
            (
                "targets",
                Value::Array(rt.targets.iter().map(entity_ecf::text).collect()),
            ),
        ]),
    );
    let bindings = canonical(vec![
        ("x", value(entity_ecf::integer(7))),
        ("params", entity(ctx.params.content_hash)),
        ("resource", entity(resource.content_hash)),
        ("operation", value(entity_ecf::text(&ctx.operation))),
        ("caller_capability", value(Value::Null)),
    ]);
    Peer::expr(TYPE_SCOPE, canonical(vec![("bindings", bindings)]))
}

/// **CX-10 on entity-native dispatch.** A handler whose recorded expression
/// is `let x = literal(7) in let f = lambda() x in lookup/tree(P)`, `P`
/// holding `lookup/hash(H)`, run under its handler grant: `200` and
/// `compute/error{not_found}`. Controls: the handler's own `lookup/hash(H)`
/// in place of the tree read resolves `H` (so `H` is the scope this road
/// captures, request bindings and all); `P` holding `literal(5)` answers `5`.
#[tokio::test(flavor = "multi_thread")]
async fn cx_10_on_entity_native_dispatch_code_without_authority_does_not_resolve_a_captured_scope()
{
    let p = Peer::new();
    let ctx = p.ctx("run", "app/cx10n/expr");
    let grant = ctx.handler_grant.clone().expect("a handler grant");
    let scope_h = native_scope_over_x_7(&ctx).content_hash;
    let dispatch = |expression: Hash| {
        entity_compute::dispatch_entity_native_async(
            "app/cx10n/expr",
            Some(expression),
            &grant,
            p.cs.clone(),
            entity_store::Unhooked::over(p.li.clone()),
            &p.pid,
            &ctx,
            None,
        )
    };

    let lookup = p.node(TYPE_LOOKUP_HASH, decode_data(&by_hash(scope_h)).unwrap());
    let own = p.bind("app/cx10n/expr", let_x_then_f(&p, lookup));
    let r = dispatch(own).await.expect("dispatch answers");
    assert_eq!(
        (
            r.status,
            r.result.entity_type.as_str(),
            r.result.content_hash
        ),
        (200, TYPE_SCOPE, scope_h),
        "control: the handler's frame resolves the scope it captured: {:?}",
        r.result
    );

    let read = read_at(&p, "app/cx10n/p");
    let expression = p.bind("app/cx10n/expr", let_x_then_f(&p, read));
    let dispatch = || dispatch(expression);

    p.bind("app/cx10n/p", Peer::lit(entity_ecf::integer(5)));
    let r = dispatch().await.expect("dispatch answers");
    assert_eq!(
        (r.status, decode_data(&r.result)),
        (200, Some(entity_ecf::integer(5))),
        "control: {:?}",
        r.result
    );

    p.bind("app/cx10n/p", by_hash(scope_h));
    let r = dispatch().await.expect("dispatch answers");
    assert_ne!(r.result.content_hash, scope_h, "the dispatch leaked H");
    assert_eq!(
        (
            r.status,
            r.result.entity_type.as_str(),
            code_of(&r.result).as_deref()
        ),
        (200, TYPE_ERROR, Some("not_found")),
        "{:?}",
        r.result
    );
}

/// **CX-12: capturing a closure authorizes nothing** (§4.8 rule 3; go
/// `compute.cx12_capturing_a_closure_authorizes_nothing`). The caller
/// evaluates `let c = lookup/tree(P) in let h = lambda() apply(fn: c, args:
/// {}) in apply(fn: h, args: {})`; `P` holds a lambda whose body reads `S`
/// (CX-8's lambda): `compute/error{not_found}`, `S`'s value nowhere.
/// Control: the same lambda applied by hash reads `S`.
#[tokio::test(flavor = "multi_thread")]
async fn cx_12_capturing_a_closure_authorizes_nothing() {
    let p = Peer::new();
    p.bind("app/cx12/s", Peer::lit(entity_ecf::integer(4242)));
    let read_s = read_at(&p, "app/cx12/s");
    let lambda = Peer::lambda(&[], read_s);
    let lambda_node = p.node(TYPE_LAMBDA, decode_data(&lambda).unwrap());
    p.bind("app/cx12/p", lambda);

    p.bind("app/cx12/control", Peer::apply_closure(lambda_node, vec![]));
    let result = p.eval("app/cx12/control").await;
    assert_eq!(
        value_of(&result),
        Some(entity_ecf::integer(4242)),
        "control: the lambda applied by hash reads S: {result:?}"
    );

    let scope = |name: &str| {
        p.node(
            TYPE_LOOKUP_SCOPE,
            canonical(vec![("name", entity_ecf::text(name))]),
        )
    };
    let apply_c = p.node(
        TYPE_APPLY,
        decode_data(&Peer::apply_closure(scope("c"), vec![])).unwrap(),
    );
    let lambda_h = p.node(
        TYPE_LAMBDA,
        decode_data(&Peer::lambda(&[], apply_c)).unwrap(),
    );
    let apply_h = p.node(
        TYPE_APPLY,
        decode_data(&Peer::apply_closure(scope("h"), vec![])).unwrap(),
    );
    let inner = p.node(
        TYPE_LET,
        decode_data(&let_in("h", lambda_h, apply_h)).unwrap(),
    );
    p.bind("app/cx12/e", let_in("c", read_at(&p, "app/cx12/p"), inner));
    let result = p.eval("app/cx12/e").await;
    assert_ne!(
        value_of(&result),
        Some(entity_ecf::integer(4242)),
        "a tree-read closure captured in h's scope read S under the caller's capability"
    );
    assert_eq!(
        (result.entity_type.as_str(), code_of(&result).as_deref()),
        (TYPE_ERROR, Some("not_found")),
        "{result:?}"
    );
}

// ---------------------------------------------------------------------------
// R1 — a closure's authority follows the road it came by, never its bytes;
// R2 — a memo never crosses an authority (COMPUTE road-and-memo DRAFT 1 §6:
// CX-11 corrected, CX-13…CX-16; CX-10 restated is
// `cx_10_code_without_authority_does_not_resolve_a_scope_authority_captured`)
// ---------------------------------------------------------------------------

fn message_of(e: &Entity) -> Option<String> {
    decode_data(e).and_then(|d| data_str(&d, "message"))
}

/// `lookup/scope(name)`, as a program node.
fn scope_ref(p: &Peer, name: &str) -> Hash {
    p.node(
        TYPE_LOOKUP_SCOPE,
        canonical(vec![("name", entity_ecf::text(name))]),
    )
}

/// `apply(fn: <f>, args)`, as a program node.
fn apply_node(p: &Peer, f: Hash, args: Vec<(&str, Value)>) -> Hash {
    p.node(
        TYPE_APPLY,
        decode_data(&Peer::apply_closure(f, args)).unwrap(),
    )
}

/// `let <name> = <value> in <body>`, as a program node.
fn let_node(p: &Peer, name: &str, value: Hash, body: Hash) -> Hash {
    p.node(TYPE_LET, decode_data(&let_in(name, value, body)).unwrap())
}

/// The `compute/scope {x: v}` a lambda captures in the caller's frame.
fn scope_over_x(v: i64) -> Entity {
    let binding = canonical(vec![
        ("kind", entity_ecf::text("value")),
        ("value", entity_ecf::integer(v)),
    ]);
    Peer::expr(
        TYPE_SCOPE,
        canonical(vec![(
            "bindings",
            Value::Map(vec![(entity_ecf::text("x"), binding)]),
        )]),
    )
}

/// A `compute/closure` with `f`'s params and body (`lambda() x`) over `{x:
/// v}`: at `v = 7`, byte-identical to the `f` [`let_x_then_f`] builds.
fn guessed_f(p: &Peer, v: i64) -> Entity {
    ClosureValue::new(
        vec![],
        scope_ref(p, "x"),
        Some(scope_over_x(v).content_hash),
    )
    .to_entity()
}

/// What a caller is answered, with `env` (a hash the caller wrote) masked:
/// the type, the code and the diagnostic. Two arms that differ only in the
/// guess must answer this identically.
fn answer_masking(e: &Entity, env: Hash) -> (String, Option<String>, Option<String>) {
    (
        e.entity_type.clone(),
        code_of(e),
        message_of(e).map(|m| m.replace(&env.to_string(), "<env>")),
    )
}

/// The two arms of CX-13 / CX-14: `body_at(P)` is evaluated under
/// [`let_x_then_f`], with `P` holding [`guessed_f`] at the right guess
/// (arm A) and the wrong one (arm B). Both answer `scope_unreachable`, alike
/// in type, code and diagnostic, and neither `7`.
async fn right_and_wrong_guess(p: &Peer, row: &str, body_at: impl Fn(&str) -> Hash) {
    // Live: arm A IS f here — the caller's `lookup/scope("f")` answers the
    // very closure arm A binds, so the row is driven.
    let f_ref = scope_ref(p, "f");
    p.bind(&format!("app/{row}/live"), let_x_then_f(p, f_ref));
    let f = p.eval(&format!("app/{row}/live")).await;
    assert_eq!(
        (f.entity_type.as_str(), f.content_hash),
        (TYPE_CLOSURE, guessed_f(p, 7).content_hash),
        "control: arm A's closure is byte-identical to the caller's f: {f:?}"
    );

    let mut answers = Vec::new();
    for (arm, v) in [("a", 7), ("b", 8)] {
        let at = format!("app/{row}/p-{arm}");
        p.bind(&at, guessed_f(p, v));
        let e = format!("app/{row}/e-{arm}");
        p.bind(&e, let_x_then_f(p, body_at(&at)));
        let result = p.eval(&e).await;
        assert_ne!(
            value_of(&result),
            Some(entity_ecf::integer(7)),
            "arm {arm}: a closure read from the tree ran with the caller's authority"
        );
        answers.push(answer_masking(&result, scope_over_x(v).content_hash));
    }
    assert_eq!(
        answers[0], answers[1],
        "the right guess and the wrong one answer differently: the answer confirms the guess"
    );
    assert_eq!(
        (answers[0].0.as_str(), answers[0].1.as_deref()),
        (TYPE_ERROR, Some("scope_unreachable")),
        "{:?}",
        answers[0]
    );
}

/// **CX-13: a tree-read closure that reproduces one the caller built runs with
/// no authority** (§4.8 rule 3 as R1 restates it; go
/// `compute.cx13_a_tree_read_closure_that_reproduces_the_callers_runs_with_no_authority`).
/// The caller evaluates `let x = literal(7) in let f = lambda() x in apply(fn:
/// lookup/tree(P), args: {})`; arm A's `P` is byte-identical to `f`, arm B's
/// closes over `{x: 8}`: both `scope_unreachable`, alike. Arm A answered `7`
/// — its hash was in the authorized set. Control: with arm A's closure read
/// first, the caller's own `f` still answers `7` (a taint keyed by hash fails
/// this).
#[tokio::test(flavor = "multi_thread")]
async fn cx_13_a_tree_read_closure_that_reproduces_the_callers_runs_with_no_authority() {
    let p = Peer::new();
    right_and_wrong_guess(&p, "cx13", |at| apply_node(&p, read_at(&p, at), vec![])).await;

    let apply_f = apply_node(&p, scope_ref(&p, "f"), vec![]);
    let body = let_node(&p, "c", read_at(&p, "app/cx13/p-a"), apply_f);
    p.bind("app/cx13/control", let_x_then_f(&p, body));
    let result = p.eval("app/cx13/control").await;
    assert_eq!(
        value_of(&result),
        Some(entity_ecf::integer(7)),
        "control: after a byte-identical closure arrived, the caller's own f keeps its road: {result:?}"
    );
}

/// **CX-14: the same through a captured scope** (R1 *the road is kept*; go
/// `compute.cx14_a_tree_read_closure_captured_in_a_scope_keeps_its_road`).
/// `… let c = lookup/tree(P) in let h = lambda() apply(fn: c, args: {}) in
/// apply(fn: h, args: {})`, arms as CX-13: both `scope_unreachable`, alike.
/// It answered `7` in arm A: `h`'s environment was decoded again from the
/// stored scope, and `c` came back a closure whose hash was in the set.
/// Control: `h = lambda() apply(fn: f)`, arm A's `P` → `7`.
#[tokio::test(flavor = "multi_thread")]
async fn cx_14_a_tree_read_closure_captured_in_a_scope_keeps_its_road() {
    let p = Peer::new();
    let via_h = |at: &str, applied: &str| {
        let apply_in = apply_node(&p, scope_ref(&p, applied), vec![]);
        let lam_h = p.node(
            TYPE_LAMBDA,
            decode_data(&Peer::lambda(&[], apply_in)).unwrap(),
        );
        let apply_h = apply_node(&p, scope_ref(&p, "h"), vec![]);
        let let_h = let_node(&p, "h", lam_h, apply_h);
        let_node(&p, "c", read_at(&p, at), let_h)
    };
    right_and_wrong_guess(&p, "cx14", |at| via_h(at, "c")).await;

    p.bind(
        "app/cx14/control",
        let_x_then_f(&p, via_h("app/cx14/p-a", "f")),
    );
    let result = p.eval("app/cx14/control").await;
    assert_eq!(
        value_of(&result),
        Some(entity_ecf::integer(7)),
        "control: h over f, captured and reloaded, keeps f's road: {result:?}"
    );
}

/// **CX-11 (corrected): a closure handed to tree-read code is never applied**
/// (R3; go `compute.cx11_tree_read_code_applies_no_closure_handed_to_it_ps_body_refused`).
/// The caller evaluates `let s = literal(42) in let f = lambda() s in apply(fn:
/// lookup/tree(P), args: {g: f})`; `P` holds `lambda(g) apply(fn: g, args:
/// {})`: `not_found`, and the refused hash is `P`'s lambda's body.
/// Discriminator: `g = literal(42)` is still `not_found`, never
/// `type_mismatch` — nothing reaches `apply(fn: g)`. Control: `P`'s lambda
/// applied by hash from the caller's frame → `42`.
#[tokio::test(flavor = "multi_thread")]
async fn cx_11_tree_read_code_applies_no_closure_handed_to_it() {
    let p = Peer::new();
    let p_body = apply_node(&p, scope_ref(&p, "g"), vec![]);
    let p_lambda = Peer::lambda(&["g"], p_body);
    let p_node = p.node(TYPE_LAMBDA, decode_data(&p_lambda).unwrap());
    p.bind("app/cx11/p", p_lambda);
    let forty_two = p.literal(entity_ecf::integer(42));
    let f = p.node(
        TYPE_LAMBDA,
        decode_data(&Peer::lambda(&[], scope_ref(&p, "s"))).unwrap(),
    );
    let run = |row: &str, fn_: Hash, g: Hash| {
        let apply = apply_node(&p, fn_, vec![("g", h(g))]);
        let inner = let_node(&p, "f", f, apply);
        p.bind(&format!("app/cx11/{row}"), let_in("s", forty_two, inner));
        format!("app/cx11/{row}")
    };

    let result = p.eval(&run("control", p_node, scope_ref(&p, "f"))).await;
    assert_eq!(
        value_of(&result),
        Some(entity_ecf::integer(42)),
        "control: P's lambda applied by hash applies g = f: {result:?}"
    );

    let read = read_at(&p, "app/cx11/p");
    for (row, g) in [("main", scope_ref(&p, "f")), ("which", forty_two)] {
        let result = p.eval(&run(row, read, g)).await;
        assert_eq!(
            (result.entity_type.as_str(), code_of(&result).as_deref()),
            (TYPE_ERROR, Some("not_found")),
            "{row}: tree-read code reached apply(fn: g): {result:?}"
        );
        let message = message_of(&result).unwrap_or_default();
        assert!(
            message.contains(&p_body.to_string()),
            "{row}: the refused hash is P's lambda's body ({p_body}), got {message:?}"
        );
    }
}

/// `H`: an `app/secret` entity the store holds and binds nowhere — what Tier 0
/// (`content_store_access`) resolves and nothing else does.
fn held_secret(p: &Peer, tag: &str) -> Hash {
    let secret = Entity::new(
        "app/secret",
        entity_ecf::to_ecf(&canonical(vec![("tag", entity_ecf::text(tag))])),
    )
    .unwrap();
    p.cs.put(secret).unwrap()
}

/// The entry dispatch matched for `eval`, carrying the content-store
/// allowance when `tier_0`.
fn eval_entry(tier_0: bool) -> GrantEntry {
    let e = entry(&["system/compute"], &["eval"], &["/*/*"]);
    if tier_0 {
        allowing(e, Value::Bool(true))
    } else {
        e
    }
}

fn whole_tree() -> GrantEntry {
    entry(&["system/tree"], &["get", "put"], &["/*/*"])
}

/// **CX-15: a memo entry is not served to a frame of another kind** (R2 §4.6;
/// go `compute.cx15_a_memo_entry_is_not_served_to_a_frame_of_another_kind`).
/// The caller, with `content_store_access`, evaluates `let a = lookup/hash(H)
/// in lookup/tree(P)` — `lookup/hash(H)` evaluated in an empty scope, then
/// `P`'s byte-identical `lookup/hash(H)` in tree-read code's empty scope, in
/// tail position: `not_found`. Controls: the caller's own `lookup/hash(H)`
/// resolves `H`; `P` holding `literal(1)` → `1`.
#[tokio::test(flavor = "multi_thread")]
async fn cx_15_a_memo_entry_is_not_served_to_a_frame_of_another_kind() {
    let p = Peer::new();
    let secret = held_secret(&p, "cx15");
    let a = p.node(TYPE_LOOKUP_HASH, decode_data(&by_hash(secret)).unwrap());
    let caller = p.installer.content_hash;
    let eval =
        |path: &'static str| p.eval_under(path, caller, eval_entry(true), whole_tree(), None);

    p.bind("app/cx15/own", let_in("a", a, scope_ref(&p, "a")));
    let result = eval("app/cx15/own").await;
    assert_eq!(
        result.content_hash, secret,
        "control: the caller's own lookup/hash(H) resolves H under Tier 0: {result:?}"
    );

    p.bind("app/cx15/p-one", Peer::lit(entity_ecf::integer(1)));
    p.bind(
        "app/cx15/one",
        let_in("a", a, read_at(&p, "app/cx15/p-one")),
    );
    let result = eval("app/cx15/one").await;
    assert_eq!(
        value_of(&result),
        Some(entity_ecf::integer(1)),
        "control: {result:?}"
    );

    p.bind("app/cx15/p", by_hash(secret));
    p.bind("app/cx15/e", let_in("a", a, read_at(&p, "app/cx15/p")));
    let result = eval("app/cx15/e").await;
    assert_ne!(
        result.content_hash, secret,
        "tree-read code was served H, which the caller's frame resolved"
    );
    assert_eq!(
        (result.entity_type.as_str(), code_of(&result).as_deref()),
        (TYPE_ERROR, Some("not_found")),
        "{result:?}"
    );
}

/// **CX-16: a memo entry is not served to another evaluation** (R2 §4.6; go
/// `compute.cx16_a_memo_entry_is_not_served_to_another_evaluation`).
/// Principal A, whose `eval` entry carries `content_store_access`, evaluates
/// `lookup/hash(H)`; then principal B, whose entry carries none, evaluates the
/// same expression on the same handler: `not_found`. Control: B with the
/// allowance resolves `H`. And at Tier 1 (go's wire shape): `H` a literal
/// bound at a path A may `get` and B's grant excludes → B `not_found`.
#[tokio::test(flavor = "multi_thread")]
async fn cx_16_a_memo_entry_is_not_served_to_another_evaluation() {
    let p = Peer::new();
    let a = p.installer.content_hash;
    let b = entity_crypto::Keypair::from_seed([0x16; 32])
        .peer_entity()
        .unwrap()
        .content_hash;

    let secret = held_secret(&p, "cx16");
    p.bind("app/cx16/x", by_hash(secret));
    let x = "app/cx16/x";
    let result = p
        .eval_under(x, a, eval_entry(true), whole_tree(), None)
        .await;
    assert_eq!(
        result.content_hash, secret,
        "A (Tier 0) resolves H: {result:?}"
    );
    let result = p
        .eval_under(x, b, eval_entry(false), whole_tree(), None)
        .await;
    assert_eq!(
        (result.entity_type.as_str(), code_of(&result).as_deref()),
        (TYPE_ERROR, Some("not_found")),
        "B, with no allowance, was served the H A resolved: {result:?}"
    );
    let result = p
        .eval_under(x, b, eval_entry(true), whole_tree(), None)
        .await;
    assert_eq!(
        result.content_hash, secret,
        "control: B with the allowance resolves H: {result:?}"
    );

    // Tier 1: H is a literal bound where A may `get` and B may not.
    let literal = Peer::lit(entity_ecf::integer(3_141_592_653));
    let held = p.bind("app/cx16/secret/h", literal);
    p.bind("app/cx16/x1", by_hash(held));
    let x1 = "app/cx16/x1";
    let result = p
        .eval_under(x1, a, eval_entry(false), whole_tree(), None)
        .await;
    assert_eq!(
        value_of(&result),
        Some(entity_ecf::integer(3_141_592_653)),
        "A, whose capability reads H's path, resolves H: {result:?}"
    );
    let excluding = GrantEntry {
        resources: entity_capability::PathScope::with_exclude(
            vec!["/*/*".into()],
            vec![p.q("app/cx16/secret/*")],
        ),
        ..whole_tree()
    };
    let result = p
        .eval_under(x1, b, eval_entry(false), excluding, None)
        .await;
    assert_eq!(
        (result.entity_type.as_str(), code_of(&result).as_deref()),
        (TYPE_ERROR, Some("not_found")),
        "B, whose capability excludes H's path, was served H: {result:?}"
    );
    let result = p
        .eval_under(x1, b, eval_entry(false), whole_tree(), None)
        .await;
    assert_eq!(
        value_of(&result),
        Some(entity_ecf::integer(3_141_592_653)),
        "control: B reading H's path resolves H: {result:?}"
    );
}

/// **R1's own road: a closure reached by hash keeps its road through a `let`**
/// (§2.3 SA-1, §4.8 rule 3). `let c = <a compute/closure reached by hash> in
/// apply(fn: c, args: {})`, the closure's body reading `S`: `S`'s value — the
/// road is the value's, so it survives the binding the authorized set used to
/// carry by hash. Counterpart: the same closure read from the tree and bound
/// the same way is data, `not_found`.
#[tokio::test(flavor = "multi_thread")]
async fn a_closure_reached_by_hash_keeps_its_road_through_a_let() {
    let p = Peer::new();
    p.bind("app/sa1/s", Peer::lit(entity_ecf::integer(4343)));
    let closure = ClosureValue::new(vec![], read_at(&p, "app/sa1/s"), None).to_entity();
    let by_hash_node = p.node(TYPE_CLOSURE, decode_data(&closure).unwrap());
    p.bind("app/sa1/p", closure);
    let apply_c = apply_node(&p, scope_ref(&p, "c"), vec![]);

    p.bind("app/sa1/e", let_in("c", by_hash_node, apply_c));
    let result = p.eval("app/sa1/e").await;
    assert_eq!(
        value_of(&result),
        Some(entity_ecf::integer(4343)),
        "a closure reached by hash and bound by let lost its road: {result:?}"
    );

    p.bind("app/sa1/t", let_in("c", read_at(&p, "app/sa1/p"), apply_c));
    let result = p.eval("app/sa1/t").await;
    assert_eq!(
        (result.entity_type.as_str(), code_of(&result).as_deref()),
        (TYPE_ERROR, Some("not_found")),
        "the same closure read from the tree ran with authority: {result:?}"
    );
}

// ---------------------------------------------------------------------------
// Amendment 1 §9.1 — the road belongs to the value in flight, wherever the
// evaluation places it (rows CX-17, CX-17b; go
// `compute.cx17_a_closure_put_into_a_record_and_taken_out_keeps_its_road`,
// `…cx17b_a_closure_in_a_record_keeps_its_road_through_a_captured_scope`),
// and **the road is kept, never recomputed from a hash `[MUST]`**: a record
// that arrived as data yields values that came as data, whatever its bytes.
// ---------------------------------------------------------------------------

/// The record type CX-17 constructs (one field, `g`).
const HOLDER: &str = "app/validate-cx17-holder";

/// `construct(HOLDER, {g: <g>})`, as a program node.
fn construct_g(p: &Peer, g: Hash) -> Hash {
    p.node(
        TYPE_CONSTRUCT,
        canonical(vec![
            ("entity_type", entity_ecf::text(HOLDER)),
            ("fields", Value::Map(vec![(entity_ecf::text("g"), h(g))])),
        ]),
    )
}

/// `field(<target>, <name>)`, as a program node.
fn field_node(p: &Peer, target: Hash, name: &str) -> Hash {
    p.node(
        TYPE_FIELD,
        canonical(vec![
            ("entity", h(target)),
            ("name", entity_ecf::text(name)),
        ]),
    )
}

/// The record `construct(HOLDER, {g: f})` materializes when `f` closes over
/// `{x: v}`: at `v = 7`, byte-identical to the caller's in-flight `r`.
fn guessed_record(p: &Peer, v: i64) -> Entity {
    Peer::expr(
        HOLDER,
        canonical(vec![("g", h(guessed_f(p, v).content_hash))]),
    )
}

/// `let x = 7 in let f = lambda() x in let r = construct(HOLDER, {g: f}) in
/// <body>`.
fn with_r(p: &Peer, body: Hash) -> Entity {
    let_x_then_f(p, let_node(p, "r", construct_g(p, scope_ref(p, "f")), body))
}

/// **CX-17: a closure put into a record and taken out keeps its road** (Am. 1
/// §9.1, §9.4). `… let r = construct(T, {g: f}) in apply(fn: field(r, "g"),
/// args: {})` → `7`. Control: `apply(fn: f)` beside the record → `7`.
#[tokio::test(flavor = "multi_thread")]
async fn cx17_a_closure_put_into_a_record_and_taken_out_keeps_its_road() {
    let p = Peer::new();
    p.bind(
        "app/cx17/control",
        with_r(&p, apply_node(&p, scope_ref(&p, "f"), vec![])),
    );
    let result = p.eval("app/cx17/control").await;
    assert_eq!(
        value_of(&result),
        Some(entity_ecf::integer(7)),
        "control: apply(fn: f) beside the record: {result:?}"
    );

    let g = field_node(&p, scope_ref(&p, "r"), "g");
    p.bind("app/cx17/e", with_r(&p, apply_node(&p, g, vec![])));
    let result = p.eval("app/cx17/e").await;
    assert_eq!(
        value_of(&result),
        Some(entity_ecf::integer(7)),
        "apply(fn: field(r, \"g\")): the closure lost its road in the record: {result:?}"
    );
}

/// **CX-17b: … and through a captured scope** (go's arm, proposed for §9.4;
/// R-C2 *every binding is restored as bound*). `… let r = construct(T, {g:
/// f}) in let h = lambda() apply(fn: field(r, "g"), args: {}) in apply(fn: h,
/// args: {})` → `7`: `r` comes back from `h`'s environment as it was bound, its
/// member with its road. Control: `h = lambda() apply(fn: f)` → `7`.
#[tokio::test(flavor = "multi_thread")]
async fn cx17b_a_closure_in_a_record_keeps_its_road_through_a_captured_scope() {
    let p = Peer::new();
    let via_h = |applied: Hash| {
        let lam_h = p.node(
            TYPE_LAMBDA,
            decode_data(&Peer::lambda(&[], apply_node(&p, applied, vec![]))).unwrap(),
        );
        let_node(&p, "h", lam_h, apply_node(&p, scope_ref(&p, "h"), vec![]))
    };
    p.bind("app/cx17b/control", with_r(&p, via_h(scope_ref(&p, "f"))));
    let result = p.eval("app/cx17b/control").await;
    assert_eq!(
        value_of(&result),
        Some(entity_ecf::integer(7)),
        "control: h over f: {result:?}"
    );

    let g = field_node(&p, scope_ref(&p, "r"), "g");
    p.bind("app/cx17b/e", with_r(&p, via_h(g)));
    let result = p.eval("app/cx17b/e").await;
    assert_eq!(
        value_of(&result),
        Some(entity_ecf::integer(7)),
        "h = lambda() apply(fn: field(r, \"g\")): r was not restored as bound from h's \
         environment: {result:?}"
    );
}

/// Arms A (`P` holds `guess(7)`, byte-identical to what the caller holds in
/// flight) and B (`guess(8)`) of a row whose `body_at(P)` runs under
/// [`with_r`]: the two answer alike, as data — `type_mismatch`, a system/hash
/// is not a closure — and neither runs the caller's `f` (`7`).
async fn a_record_from_the_tree_is_data(
    p: &Peer,
    row: &str,
    guess: impl Fn(i64) -> Entity,
    body_at: impl Fn(&str) -> Hash,
) {
    let mut answers = Vec::new();
    for (arm, v) in [("a", 7), ("b", 8)] {
        let at = format!("app/{row}/p-{arm}");
        p.bind(&at, guess(v));
        let e = format!("app/{row}/e-{arm}");
        p.bind(&e, with_r(p, body_at(&at)));
        let result = p.eval(&e).await;
        assert_ne!(
            value_of(&result),
            Some(entity_ecf::integer(7)),
            "arm {arm}: a record read from the tree gave back the road of the caller's \
             in-flight record, recomputed from its hash"
        );
        answers.push(answer_masking(&result, scope_over_x(v).content_hash));
    }
    assert_eq!(
        answers[0], answers[1],
        "the right guess and the wrong one answer differently: the answer confirms the guess"
    );
    assert_eq!(
        (answers[0].0.as_str(), answers[0].1.as_deref()),
        (TYPE_ERROR, Some("type_mismatch")),
        "{:?}",
        answers[0]
    );
}

/// ⛔ **The road is kept, never recomputed from a hash `[MUST]`** (Am. 1 §9.1,
/// *"A record that arrived as data yields values that came as data"*). The
/// caller holds `r = construct(T, {g: f})` in flight and evaluates `apply(fn:
/// field(lookup/tree(P), "g"), args: {})`; arm A's `P` is byte-identical to
/// `r`. Both arms are data: `g` is a bare `system/hash` (N3), `type_mismatch`.
/// **Arm A answered `7`**: `field` found the record's typed members in a table
/// keyed by its CONTENT hash, so the tree's copy took `f`'s road and its
/// environment. Control: CX-17 (`field(r, "g")` → `7`).
#[tokio::test(flavor = "multi_thread")]
async fn a_record_read_from_the_tree_never_takes_the_road_of_an_identical_one_in_flight() {
    let p = Peer::new();
    a_record_from_the_tree_is_data(
        &p,
        "road-rec",
        |v| guessed_record(&p, v),
        |at| apply_node(&p, field_node(&p, read_at(&p, at), "g"), vec![]),
    )
    .await;
}

/// ⛔ **… nor through its bytes.** `P` holds `D = T2{r: <hash of guess(v)>}`,
/// data; the caller evaluates `apply(fn: field(field(lookup/tree(P), "r"),
/// "g"), args: {})`. `field(D, "r")` is a bare hash (N3), and a hash is no
/// record: `type_mismatch` in both arms. **Arm A answered `7`**: a bare hash
/// equal to an in-flight record's was looked up in the same table, which is
/// the N3-forbidden auto-resolve with the road thrown in.
#[tokio::test(flavor = "multi_thread")]
async fn a_hash_equal_to_an_in_flight_record_is_not_that_record() {
    let p = Peer::new();
    a_record_from_the_tree_is_data(
        &p,
        "road-bytes",
        |v| {
            Peer::expr(
                "app/validate-holder-of-holder",
                canonical(vec![("r", h(guessed_record(&p, v).content_hash))]),
            )
        },
        |at| {
            let r = field_node(&p, read_at(&p, at), "r");
            apply_node(&p, field_node(&p, r, "g"), vec![])
        },
    )
    .await;
}

/// **A data position of §3.5 keeps the road too** (Am. 1 §9.1: *"a data
/// position of §3.5 … taking it out again (`compute/field`, `compute/index`,
/// …) gives back exactly the road it had"*). `… let xs = map([0], lambda(i)
/// f) in apply(fn: index(xs, 0), args: {})` → `7`. It answered
/// `type_mismatch`: `map` placed `f` as its bare hash and `index` handed back
/// the hash. Control: `length(xs)` → `1`, so the array is live.
#[tokio::test(flavor = "multi_thread")]
async fn a_closure_placed_in_an_array_by_map_and_taken_out_keeps_its_road() {
    let p = Peer::new();
    let zero = p.literal(entity_ecf::integer(0));
    let one_elem = p.literal(Value::Array(vec![entity_ecf::integer(0)]));
    let lam_i = p.node(
        TYPE_LAMBDA,
        decode_data(&Peer::lambda(&["i"], scope_ref(&p, "f"))).unwrap(),
    );
    let map = p.node(
        TYPE_APPLY,
        canonical(vec![
            (
                "args",
                canonical(vec![("collection", h(one_elem)), ("fn", h(lam_i))]),
            ),
            ("operation", entity_ecf::text("eval")),
            (
                "path",
                entity_ecf::text(entity_compute::builtins::BUILTIN_MAP),
            ),
        ]),
    );
    let with_xs = |body: Hash| let_x_then_f(&p, let_node(&p, "xs", map, body));

    let length = p.node(
        TYPE_LENGTH,
        canonical(vec![("array", h(scope_ref(&p, "xs")))]),
    );
    p.bind("app/road-arr/control", with_xs(length));
    let result = p.eval("app/road-arr/control").await;
    assert_eq!(
        value_of(&result),
        Some(entity_ecf::integer(1)),
        "control: length(xs): {result:?}"
    );

    let index = p.node(
        TYPE_INDEX,
        canonical(vec![("array", h(scope_ref(&p, "xs"))), ("index", h(zero))]),
    );
    p.bind("app/road-arr/e", with_xs(apply_node(&p, index, vec![])));
    let result = p.eval("app/road-arr/e").await;
    assert_eq!(
        value_of(&result),
        Some(entity_ecf::integer(7)),
        "apply(fn: index(map([0], lambda(i) f), 0)): the closure lost its road in the \
         array: {result:?}"
    );
}

/// `apply(path: <builtin>, args)`, as a program node.
fn builtin_node(p: &Peer, builtin: &str, args: Vec<(&str, Value)>) -> Hash {
    p.node(
        TYPE_APPLY,
        canonical(vec![
            ("args", canonical(args)),
            ("operation", entity_ecf::text("eval")),
            ("path", entity_ecf::text(builtin)),
        ]),
    )
}

/// **Every data position of §3.5 keeps the road, and settles as it always
/// did** (Am. 1 §9.1). Under `let x = 7 in let f = lambda() x in let xs =
/// map([0], lambda(i) f) in …`, each of these takes `f` out again and applies
/// it, `7`: `assoc`'s `value`, `concat`'s elements (an array of arrays two
/// `map`s placed), and `group-by`'s `members` (through the group record). Each
/// answered `type_mismatch` — a bare hash — before. Control: `xs` itself, the
/// evaluation's result, is exactly the bare array it was: `[<f's hash>]`.
#[tokio::test(flavor = "multi_thread")]
async fn every_data_position_keeps_the_road_and_settles_as_before() {
    use entity_compute::builtins::{BUILTIN_ASSOC, BUILTIN_CONCAT, BUILTIN_GROUP_BY, BUILTIN_MAP};
    let p = Peer::new();
    let zero = p.literal(entity_ecf::integer(0));
    let one_elem = p.literal(Value::Array(vec![entity_ecf::integer(0)]));
    let lam = |param: &str, body: Hash| {
        p.node(
            TYPE_LAMBDA,
            decode_data(&Peer::lambda(&[param], body)).unwrap(),
        )
    };
    let map_over = |body: Hash| {
        builtin_node(
            &p,
            BUILTIN_MAP,
            vec![("collection", h(one_elem)), ("fn", h(lam("i", body)))],
        )
    };
    let xs = map_over(scope_ref(&p, "f"));
    let with_xs = |body: Hash| let_x_then_f(&p, let_node(&p, "xs", xs, body));
    let index0 = |array: Hash| {
        p.node(
            TYPE_INDEX,
            canonical(vec![("array", h(array)), ("index", h(zero))]),
        )
    };

    p.bind("app/road-pos/control", with_xs(scope_ref(&p, "xs")));
    let result = p.eval("app/road-pos/control").await;
    assert_eq!(
        (result.entity_type.as_str(), value_of(&result)),
        (
            TYPE_RESULT,
            Some(Value::Array(vec![h(guessed_f(&p, 7).content_hash)]))
        ),
        "control: the array map placed f in settles to the bare array it always was"
    );

    let assoc = builtin_node(
        &p,
        BUILTIN_ASSOC,
        vec![
            ("collection", h(one_elem)),
            ("index", h(zero)),
            ("value", h(scope_ref(&p, "f"))),
        ],
    );
    let nested = map_over(map_over(scope_ref(&p, "f")));
    let concat = builtin_node(&p, BUILTIN_CONCAT, vec![("collections", h(nested))]);
    let groups = builtin_node(
        &p,
        BUILTIN_GROUP_BY,
        vec![
            ("collection", h(scope_ref(&p, "xs"))),
            ("fn", h(lam("e", zero))),
        ],
    );
    let members = field_node(&p, index0(groups), "members");
    for (position, array) in [("assoc", assoc), ("concat", concat), ("group-by", members)] {
        let at = format!("app/road-pos/{position}");
        p.bind(&at, with_xs(apply_node(&p, index0(array), vec![])));
        let result = p.eval(&at).await;
        assert_eq!(
            value_of(&result),
            Some(entity_ecf::integer(7)),
            "{position}: the closure lost its road in a data position: {result:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// COMPUTE-PLANT-1 — only a subgraph record `install` wrote re-evaluates
// (binding-admission draft §20.1, §22.2, §22.3; G-10g-3)
// ---------------------------------------------------------------------------

impl Peer {
    /// The subgraph path `install` binds for `root`.
    fn subgraph_of(root: &str) -> String {
        format!(
            "system/compute/processes/{}",
            entity_compute::walker::deterministic_id(root)
        )
    }

    /// `record` with `key` set to `value`: what a `put`-holder binds.
    fn with_field(record: &Entity, key: &str, value: Value) -> Entity {
        let mut data = decode_data(record).unwrap();
        entity_ecf::map_insert(&mut data, key, value);
        Entity::new(TYPE_SUBGRAPH, entity_ecf::to_ecf(&data)).unwrap()
    }

    async fn uninstall(&self, root: &str) {
        let ctx = self.ctx("uninstall", &self.q(&Self::subgraph_of(root)));
        let r = self.handler.handle(&ctx).await.expect("uninstall answers");
        assert_eq!(r.status, 200, "control: uninstall: {:?}", r.result);
    }
}

/// **COMPUTE-PLANT-1** (§22.3). A subgraph record bound by tree `put` over an
/// installed one, naming the installation grant this peer keeps for that
/// installer and a `result_path` of the writer's choosing; then a trigger:
/// nothing is written at the chosen path. Control: the record `install`
/// wrote re-evaluates on the same trigger and writes its own result path.
#[tokio::test(flavor = "multi_thread")]
async fn compute_plant_1_a_planted_subgraph_record_writes_nothing() {
    let p = Peer::new();
    p.bind("app/cp1/d", Peer::lit(entity_ecf::integer(1)));
    p.bind("app/cp1/r", Peer::tree("app/cp1/d"));
    p.install("app/cp1/r").await;

    // Control: install's record re-evaluates.
    p.write("app/cp1/d", Peer::lit(entity_ecf::integer(2)))
        .await;
    let result = p.at("app/cp1/r/result").await.expect("control: a result");
    assert_eq!(value_of(&result), Some(entity_ecf::integer(2)), "control");

    // The plant: install's own record, `result_path` of the writer's choosing.
    let sg = Peer::subgraph_of("app/cp1/r");
    let installed = p.at(&sg).await.expect("the subgraph is bound");
    let planted = Peer::with_field(
        &installed,
        "result_path",
        entity_ecf::text("app/cp1/chosen"),
    );
    p.bind(&sg, planted);
    p.write("app/cp1/d", Peer::lit(entity_ecf::integer(3)))
        .await;
    assert!(
        p.at("app/cp1/chosen").await.is_none(),
        "a planted subgraph record wrote at the result path its writer chose"
    );
    let result = p
        .at("app/cp1/r/result")
        .await
        .expect("the old result stays");
    assert_eq!(
        value_of(&result),
        Some(entity_ecf::integer(2)),
        "a planted record re-evaluated: {result:?}"
    );
}

/// **The armed binding defeats replay at boot** (§20.1). Install, uninstall,
/// then bind the same record's bytes again by `put`: the rebuild registers
/// nothing. Control: an installed record registers.
#[tokio::test(flavor = "multi_thread")]
async fn an_uninstalled_record_bound_again_registers_nothing_at_boot() {
    let p = Peer::new();
    p.bind("app/cp2/d", Peer::lit(entity_ecf::integer(1)));
    p.bind("app/cp2/r", Peer::tree("app/cp2/d"));
    p.install("app/cp2/r").await;
    let sg = Peer::subgraph_of("app/cp2/r");
    let installed = p.at(&sg).await.expect("the subgraph is bound");
    assert_eq!(
        p.engine.rebuild_index_async().await.unwrap(),
        1,
        "control: install's record registers at boot"
    );

    p.uninstall("app/cp2/r").await;
    p.bind(&sg, installed);
    assert_eq!(
        p.engine.rebuild_index_async().await.unwrap(),
        0,
        "an uninstalled record, bound again by `put`, re-armed at boot"
    );
}

/// **A freeze disarms what it rewrites** (§20.1's replay). CX-1's freeze,
/// then the root bound back to what install audited and the ACTIVE record's
/// bytes bound again by `put`: a trigger writes nothing. Without the disarm
/// it re-evaluates and writes the result.
#[tokio::test(flavor = "multi_thread")]
async fn a_frozen_records_active_bytes_bound_again_run_nothing() {
    let p = Peer::new();
    p.bind("app/cp3/d", Peer::lit(entity_ecf::integer(1)));
    let audited = Peer::tree("app/cp3/d");
    p.bind("app/cp3/r", audited.clone());
    p.install("app/cp3/r").await;
    let sg = Peer::subgraph_of("app/cp3/r");
    let active = p.at(&sg).await.expect("the subgraph is bound");

    p.write("app/cp3/r", Peer::lit(entity_ecf::integer(7)))
        .await;
    assert_eq!(p.status_of("app/cp3/r").await, "frozen", "control: frozen");

    p.bind("app/cp3/r", audited);
    p.bind(&sg, active);
    p.write("app/cp3/d", Peer::lit(entity_ecf::integer(5)))
        .await;
    let result = p
        .at("app/cp3/r/result")
        .await
        .expect("the frozen error stays");
    assert_eq!(
        code_of(&result).as_deref(),
        Some("root_expression_changed"),
        "a frozen record's active bytes, bound again, re-evaluated: {result:?}"
    );
}

// ---------------------------------------------------------------------------
// ARM-REPLAY-1 — the proof ends with the record (binding-admission §24.1)
// ---------------------------------------------------------------------------

impl Peer {
    /// A tree write at `path` reaching the reactive engine at cascade depth
    /// `depth`, as the pipeline delivers one deep in a cascade.
    async fn fire_at_depth(&self, path: &str, depth: u32) {
        let q = self.q(path);
        let hash = self.li.get(&q).expect("fire: bound");
        let event = TreeChangeEvent {
            path: q,
            hash,
            previous_hash: None,
            new_hash: Some(hash),
            change_type: ChangeType::Modified,
            context: None,
        };
        let mut ctx = ExecutionContext {
            cascade_depth: depth,
            ..Default::default()
        };
        self.engine
            .on_tree_change_async(&event, &mut ctx)
            .await
            .expect("the cascade completes");
    }

    /// A restart: a FRESH engine over this peer's stores, with this peer's
    /// signer, after its boot rebuild. Returns it and what the rebuild
    /// registered.
    async fn restart(&self) -> (ComputeEngine, usize) {
        let signer = Arc::new(
            entity_handler::ArmSigner::new(entity_crypto::IdentityKeypair::Ed25519(
                entity_crypto::Keypair::from_seed([0x11; 32]),
            ))
            .unwrap(),
        );
        let engine = ComputeEngine::new(
            self.cs.clone(),
            entity_store::Unhooked::over(self.li.clone()),
            self.pid.clone(),
            self.identity.content_hash,
        )
        .with_arm_signer(signer);
        let registered = engine
            .rebuild_index_async()
            .await
            .expect("the boot rebuild");
        (engine, registered)
    }

    /// Rebind `path` to `entity` and fire the change at `engine`.
    async fn write_on(&self, engine: &ComputeEngine, path: &str, entity: Entity) {
        let hash = self.bind(path, entity);
        let event = TreeChangeEvent {
            path: self.q(path),
            hash,
            previous_hash: None,
            new_hash: Some(hash),
            change_type: ChangeType::Modified,
            context: None,
        };
        engine
            .on_tree_change_async(&event, &mut ExecutionContext::default())
            .await
            .expect("the cascade completes");
    }
}

/// ⛔ **ARM-REPLAY-1, a freeze** (binding-admission §24.1: *"the proof ends
/// with the record. An operation that consumes, replaces or removes the record
/// withdraws its proof, so the same bytes bound again arm nothing"*). A change
/// reaching the reaction at cascade depth 16 freezes the installation
/// `cascade_limit` (§7.3): the reaction REPLACES the active record with a
/// frozen one. The ACTIVE record's bytes then bound again by a raw `put` at the
/// same path: a dependency change writes nothing at the result path, which
/// keeps the frozen error. Control: the same installation, never frozen,
/// evaluates on a dependency change and writes its result.
///
/// The freeze is go's case (a frozen installation re-evaluated and wrote its
/// result path when the active bytes were put back);
/// `a_frozen_records_active_bytes_bound_again_run_nothing` is the
/// rebound-root freeze through the same `freeze_subgraph_async`.
///
/// Mutation (executed 2026-12-12): `freeze_subgraph_async`'s
/// `self.disarm(&qualified_subgraph, &sg_hash)` deleted → RED (the put-back
/// active record re-evaluated and wrote `4` over the frozen error).
#[tokio::test(flavor = "multi_thread")]
async fn arm_replay_1_a_cascade_freeze_replaces_the_record_and_its_active_bytes_evaluate_nothing() {
    let p = Peer::new();
    p.bind("app/ar1/d", Peer::lit(entity_ecf::integer(1)));
    p.bind("app/ar1/r", Peer::tree("app/ar1/d"));
    p.install("app/ar1/r").await;
    let sg = Peer::subgraph_of("app/ar1/r");
    let active = p.at(&sg).await.expect("the subgraph is bound");

    // Control: never frozen, it evaluates.
    p.write("app/ar1/d", Peer::lit(entity_ecf::integer(2)))
        .await;
    let result = p.at("app/ar1/r/result").await.expect("control: a result");
    assert_eq!(value_of(&result), Some(entity_ecf::integer(2)), "control");

    // The validating road replaces the record: a cascade-depth freeze.
    p.bind("app/ar1/d", Peer::lit(entity_ecf::integer(3)));
    p.fire_at_depth("app/ar1/d", CASCADE_DEPTH_COMPUTE_FREEZE)
        .await;
    assert_eq!(p.status_of("app/ar1/r").await, "frozen", "control: frozen");
    let result = p.at("app/ar1/r/result").await.expect("the frozen error");
    assert_eq!(
        code_of(&result).as_deref(),
        Some("cascade_limit"),
        "control: {result:?}"
    );

    // The replay: the ACTIVE record's bytes, bound again by a raw put.
    p.bind(&sg, active);
    assert_eq!(p.status_of("app/ar1/r").await, "active", "the put-back");
    p.write("app/ar1/d", Peer::lit(entity_ecf::integer(4)))
        .await;
    let result = p
        .at("app/ar1/r/result")
        .await
        .expect("the frozen error stays");
    assert_eq!(
        code_of(&result).as_deref(),
        Some("cascade_limit"),
        "⛔ ARM-REPLAY-1: a frozen installation's active bytes, bound again, re-evaluated \
         and wrote its result path: {result:?}"
    );
}

/// ⛔ **ARM-REPLAY-1, a re-install** (binding-admission §24.1). `install` of
/// the same root under a second installation grant REPLACES the subgraph
/// record (the record names the grant). The FIRST record's bytes bound again
/// by a raw `put`: a dependency change writes nothing at the result path.
/// Control: the record that replaced it evaluates on a dependency change.
///
/// Mutation (executed 2026-12-12): `handle_install`'s
/// `self.disarm(&qualified_subgraph, &old)` (what it replaced) deleted → RED
/// (the first record evaluated and wrote `3`).
#[tokio::test(flavor = "multi_thread")]
async fn arm_replay_1_a_reinstall_replaces_the_record_and_its_old_bytes_evaluate_nothing() {
    let p = Peer::new();
    let root = "app/ar2/r";
    p.bind("app/ar2/d", Peer::lit(entity_ecf::integer(1)));
    p.bind(root, Peer::tree("app/ar2/d"));
    p.install(root).await;
    let sg = Peer::subgraph_of(root);
    let first = p.at(&sg).await.expect("the subgraph is bound");

    // The validating operation replaces the record: install again, under a
    // second grant.
    let mut second = Peer::installer_grants(root);
    second.push(entry(&["system/tree"], &["get"], &["/*/*"]));
    let r = p.install_under(root, second).await;
    assert_eq!(r.status, 200, "control: the re-install: {:?}", r.result);
    let replaced = p.at(&sg).await.expect("the subgraph is bound");
    assert_ne!(
        replaced.content_hash, first.content_hash,
        "control: the re-install replaced the record"
    );

    // Control: the record that replaced it evaluates.
    p.write("app/ar2/d", Peer::lit(entity_ecf::integer(2)))
        .await;
    let result = p.at("app/ar2/r/result").await.expect("control: a result");
    assert_eq!(value_of(&result), Some(entity_ecf::integer(2)), "control");

    // The replay: the first record's bytes, bound again by a raw put.
    p.bind(&sg, first);
    let before = p.li.get(&p.q("app/ar2/r/result"));
    p.write("app/ar2/d", Peer::lit(entity_ecf::integer(3)))
        .await;
    assert_eq!(
        p.li.get(&p.q("app/ar2/r/result")),
        before,
        "⛔ ARM-REPLAY-1: a replaced installation record, bound again, re-evaluated: {:?}",
        p.at("app/ar2/r/result").await
    );
}

/// ⛔ **ARM-REPLAY-1, `uninstall`, across a restart** (binding-admission
/// §24.1). `uninstall` removes the subgraph record. Its bytes bound again by a
/// raw `put`, then a restart (a fresh engine's boot rebuild) and a dependency
/// change: the rebuild registers nothing, and nothing is written at the result
/// path. Control: before the uninstall, a restart registers the installed
/// record and the same change evaluates and writes its result.
///
/// Mutation (executed 2026-12-12): `handle_uninstall`'s
/// `self.disarm(&qualified, &subgraph.content_hash)` deleted → RED (the
/// rebuild registered 1, and the change wrote `3`).
#[tokio::test(flavor = "multi_thread")]
async fn arm_replay_1_uninstall_removes_the_record_and_its_bytes_evaluate_nothing_after_a_restart()
{
    let p = Peer::new();
    let root = "app/ar3/r";
    p.bind("app/ar3/d", Peer::lit(entity_ecf::integer(1)));
    p.bind(root, Peer::tree("app/ar3/d"));
    p.install(root).await;
    let sg = Peer::subgraph_of(root);
    let installed = p.at(&sg).await.expect("the subgraph is bound");

    // Control: the installed record survives a restart and evaluates.
    let (engine, registered) = p.restart().await;
    assert_eq!(registered, 1, "control: install's record registers at boot");
    p.write_on(&engine, "app/ar3/d", Peer::lit(entity_ecf::integer(2)))
        .await;
    let result = p.at("app/ar3/r/result").await.expect("control: a result");
    assert_eq!(value_of(&result), Some(entity_ecf::integer(2)), "control");

    // The validating operation removes the record; the replay binds its bytes
    // again by a raw put; then a restart.
    p.uninstall(root).await;
    assert!(p.at(&sg).await.is_none(), "control: unbound");
    p.bind(&sg, installed);
    let (engine, registered) = p.restart().await;
    let before = p.li.get(&p.q("app/ar3/r/result"));
    p.write_on(&engine, "app/ar3/d", Peer::lit(entity_ecf::integer(3)))
        .await;
    assert_eq!(
        (registered, p.li.get(&p.q("app/ar3/r/result"))),
        (0, before),
        "⛔ ARM-REPLAY-1: an uninstalled record, bound again, re-armed at the restart and \
         evaluated: {:?}",
        p.at("app/ar3/r/result").await
    );
}

// ---------------------------------------------------------------------------
// Core `-P` DRAFT 4 §5.2 / companion DRAFT 3 §2 (`-P` step c): an evaluation is
// authorized by the first passing entry that admits what it ASKS — its
// operations, its depth, and the content-store tier only when it names
// `content_store_access: true` — and is bounded at the ask
// ---------------------------------------------------------------------------

/// An `eval` entry carrying `constraints["system/compute"]` `limits`.
fn eval_limited(limits: Vec<(&str, i64)>) -> GrantEntry {
    let mut e = eval_entry(false);
    let limits = canonical(
        limits
            .into_iter()
            .map(|(k, n)| (k, entity_ecf::integer(n)))
            .collect(),
    );
    e.constraints = Some(BTreeMap::from([("system/compute".to_string(), limits)]));
    e
}

fn error_code(r: &HandlerResult) -> (u32, &str, Option<String>) {
    (r.status, r.result.entity_type.as_str(), code_of(&r.result))
}

/// `range(n)` bound at `at`: `n` operations.
fn range_of(p: &Peer, at: &str, n: i64) {
    let n = p.literal(entity_ecf::integer(n));
    p.bind(
        at,
        Peer::expr(
            TYPE_APPLY,
            canonical(vec![
                ("args", canonical(vec![("n", h(n))])),
                ("operation", entity_ecf::text("eval")),
                (
                    "path",
                    entity_ecf::text(entity_compute::builtins::BUILTIN_RANGE),
                ),
            ]),
        ),
    );
}

/// `1 + (1 + (… + 0))`, `k` additions nested in their right operand, bound at
/// `at`: an evaluation that is `k + 1` frames deep, and answers `k`.
fn nested(p: &Peer, at: &str, k: i64) {
    let one = p.literal(entity_ecf::integer(1));
    let mut inner = p.literal(entity_ecf::integer(0));
    for _ in 1..k {
        inner = p.node(
            TYPE_ARITHMETIC,
            canonical(vec![
                ("left", h(one)),
                ("op", entity_ecf::text("add")),
                ("right", h(inner)),
            ]),
        );
    }
    p.bind(
        at,
        Peer::expr(
            TYPE_ARITHMETIC,
            canonical(vec![
                ("left", h(one)),
                ("op", entity_ecf::text("add")),
                ("right", h(inner)),
            ]),
        ),
    );
}

fn max_depth(n: i64) -> Vec<(&'static str, Value)> {
    vec![("max_depth", entity_ecf::integer(n))]
}

/// **C-P-1** `[{eval, max_compute_operations: 10}, {eval}]`, an evaluation
/// needing 1,000 steps: completes — the second entry admits the default the
/// evaluation asks, so the first's 10 hides nothing. Control: the second entry
/// removed → stopped at 10 (`budget_exhausted`).
#[tokio::test(flavor = "multi_thread")]
async fn c_p_1_a_smaller_budget_first_does_not_hide_the_entry_that_admits_the_ask() {
    let p = Peer::new();
    range_of(&p, "app/cp1/e", 1_000);
    let caller = p.installer.content_hash;
    let ten = || eval_limited(vec![("max_compute_operations", 10)]);

    let r = p
        .eval_passing(
            "app/cp1/e",
            caller,
            vec![ten(), eval_entry(false)],
            whole_tree(),
            vec![],
            None,
        )
        .await;
    assert_eq!(r.status, 200, "{:?}", r.result);
    assert_ne!(
        r.result.entity_type,
        TYPE_ERROR,
        "the first entry's 10 hid the second's default: {:?}",
        code_of(&r.result)
    );

    let r = p
        .eval_passing("app/cp1/e", caller, vec![ten()], whole_tree(), vec![], None)
        .await;
    assert_eq!(
        error_code(&r),
        (200, TYPE_ERROR, Some("budget_exhausted".into())),
        "control: under the 10-step entry alone the evaluation stops"
    );
}

/// **C-P-2** `[{eval}, {eval, content_store_access: true}]`, an `eval` naming
/// `content_store_access: true` whose pathless lookup sits in a helper reached
/// by hash: resolves, in either order. The same `eval` not naming it:
/// `not_found` for the lookup, in either order — whatever the entry carries.
/// Control: the second entry removed, naming it → `403 capability_denied`.
#[tokio::test(flavor = "multi_thread")]
async fn c_p_2_the_content_store_tier_is_what_the_eval_names_in_either_order() {
    let p = Peer::new();
    let secret = held_secret(&p, "cp2");
    let lookup = p.node(TYPE_LOOKUP_HASH, decode_data(&by_hash(secret)).unwrap());
    let helper = p.node(
        TYPE_LAMBDA,
        decode_data(&Peer::lambda(&[], lookup)).unwrap(),
    );
    p.bind("app/cp2/e", Peer::apply_closure(helper, vec![]));
    let caller = p.installer.content_hash;
    let eval = |passing: Vec<GrantEntry>, params: Vec<(&'static str, Value)>| {
        p.eval_passing("app/cp2/e", caller, passing, whole_tree(), params, None)
    };

    for passing in [
        vec![eval_entry(false), eval_entry(true)],
        vec![eval_entry(true), eval_entry(false)],
    ] {
        let r = eval(passing.clone(), asking_the_content_store()).await;
        assert_eq!(
            (r.status, r.result.content_hash),
            (200, secret),
            "named, under {passing:?}: {:?}",
            code_of(&r.result)
        );
        let r = eval(passing.clone(), vec![]).await;
        assert_eq!(
            error_code(&r),
            (200, TYPE_ERROR, Some("not_found".into())),
            "not named, under {passing:?}: the entry's allowance opened the tier"
        );
    }

    let r = eval(vec![eval_entry(false)], asking_the_content_store()).await;
    assert_eq!(
        refusal(&r),
        (403, Some("capability_denied".into())),
        "control: no passing entry carries what the eval named"
    );
}

/// **C-P-3** `[{eval, max_compute_depth: 100}, {eval}]`, an `eval` naming
/// `max_depth: 500` that recurses ~450 deep: completes, either order.
/// Control: the second entry removed → `depth_exceeded`. **Core P-7**: bounded
/// at the ASK, not at the entry's larger value — the same `eval` recursing
/// ~550 deep → `depth_exceeded`, though the second entry allows the default
/// 1,024; premise: not naming `max_depth`, it completes.
#[tokio::test(flavor = "multi_thread")]
async fn c_p_3_a_depth_asked_is_granted_by_the_entry_that_admits_it_and_bounded_at_the_ask() {
    let p = Peer::new();
    nested(&p, "app/cp3/450", 450);
    nested(&p, "app/cp3/550", 550);
    let caller = p.installer.content_hash;
    let hundred = || eval_limited(vec![("max_compute_depth", 100)]);
    let eval = |at: &'static str, passing: Vec<GrantEntry>, params| {
        p.eval_passing(at, caller, passing, whole_tree(), params, None)
    };

    for passing in [
        vec![hundred(), eval_entry(false)],
        vec![eval_entry(false), hundred()],
    ] {
        let r = eval("app/cp3/450", passing.clone(), max_depth(500)).await;
        assert_eq!(
            (r.status, value_of(&r.result)),
            (200, Some(entity_ecf::integer(450))),
            "under {passing:?}: {:?}",
            code_of(&r.result)
        );
    }
    let r = eval("app/cp3/450", vec![hundred()], max_depth(500)).await;
    assert_eq!(
        error_code(&r),
        (200, TYPE_ERROR, Some("depth_exceeded".into())),
        "control: under the 100-deep entry alone"
    );

    let both = vec![hundred(), eval_entry(false)];
    let r = eval("app/cp3/550", both.clone(), vec![]).await;
    assert_eq!(
        (r.status, value_of(&r.result)),
        (200, Some(entity_ecf::integer(550))),
        "P-7 premise: asking the default, 550 deep completes: {:?}",
        code_of(&r.result)
    );
    let r = eval("app/cp3/550", both, max_depth(500)).await;
    assert_eq!(
        error_code(&r),
        (200, TYPE_ERROR, Some("depth_exceeded".into())),
        "P-7: the evaluation asked 500 and got the entry's 1,024"
    );
}

/// ⛔ **`C-P-6`**, `A-P-1` (our reading, built at go `-14-f`; ruled, companion DRAFT 3 Am. 2): an ask above the peer's default is read at the
/// default, so the entry granting the default admits it in either order. Operations:
/// `[{eval, max_compute_operations: 10}, {eval}]`, `budget: 500000`, `range(1000)` completes;
/// (in `params.budget` and `bounds.budget`; `bounds` absent already reads as the default);
/// depth: `[{eval, max_compute_depth: 100}, {eval}]`, `max_depth: 4096`, 450 deep completes.
/// Uncapped, no entry admitted either ask and the first, narrowest, answered. Controls: the small
/// entry alone stops each.
///
/// Mutation: `EvaluationAsk::of_eval`'s `.min(PEER_DEFAULT_MAX_OPS)` removed → RED (small first:
/// `budget_exhausted`); its `.min(PEER_DEFAULT_MAX_DEPTH)` removed → RED (`depth_exceeded`).
#[tokio::test(flavor = "multi_thread")]
async fn a_p_1_an_ask_above_the_default_reaches_the_entry_that_grants_the_default() {
    let p = Peer::new();
    range_of(&p, "app/ap1/ops", 1_000);
    nested(&p, "app/ap1/depth", 450);
    let caller = p.installer.content_hash;
    let ten = || eval_limited(vec![("max_compute_operations", 10)]);
    let hundred = || eval_limited(vec![("max_compute_depth", 100)]);
    let budget = || vec![("budget", entity_ecf::integer(500_000))];
    let eval = |at: &'static str, passing: Vec<GrantEntry>, params, bounds| {
        p.eval_passing(at, caller, passing, whole_tree(), params, bounds)
    };

    for passing in [
        vec![ten(), eval_entry(false)],
        vec![eval_entry(false), ten()],
    ] {
        let r = eval("app/ap1/ops", passing.clone(), budget(), Some(500_000)).await;
        assert_eq!(r.status, 200);
        assert_ne!(
            r.result.entity_type,
            TYPE_ERROR,
            "ops under {passing:?}: {:?}",
            code_of(&r.result)
        );
    }
    let r = eval("app/ap1/ops", vec![ten()], budget(), Some(500_000)).await;
    assert_eq!(
        error_code(&r),
        (200, TYPE_ERROR, Some("budget_exhausted".into())),
        "control: the 10-step entry alone"
    );

    for passing in [
        vec![hundred(), eval_entry(false)],
        vec![eval_entry(false), hundred()],
    ] {
        let r = eval("app/ap1/depth", passing.clone(), max_depth(4096), None).await;
        assert_eq!(
            (r.status, value_of(&r.result)),
            (200, Some(entity_ecf::integer(450))),
            "depth under {passing:?}: {:?}",
            code_of(&r.result)
        );
    }
    let r = eval("app/ap1/depth", vec![hundred()], max_depth(4096), None).await;
    assert_eq!(
        error_code(&r),
        (200, TYPE_ERROR, Some("depth_exceeded".into())),
        "control: the 100-deep entry alone"
    );
}

/// **C-P-4, the depth arm** (core P-10; the operations arm is
/// `c_p_4_an_entry_limit_above_the_default_reads_as_the_default`):
/// `[{eval, max_compute_depth: 4096}]` and `max_depth: 2000`, recursing
/// ~1,500 deep: `depth_exceeded` at the default 1,024. Premise: ~900 deep
/// completes under the same entry and ask.
#[tokio::test(flavor = "multi_thread")]
async fn c_p_4_a_depth_limit_above_the_default_reads_as_the_default() {
    let p = Peer::new();
    nested(&p, "app/cp4/900", 900);
    nested(&p, "app/cp4/1500", 1_500);
    let caller = p.installer.content_hash;
    let deep = || vec![eval_limited(vec![("max_compute_depth", 4_096)])];

    let r = p
        .eval_passing(
            "app/cp4/900",
            caller,
            deep(),
            whole_tree(),
            max_depth(2_000),
            None,
        )
        .await;
    assert_eq!(
        (r.status, value_of(&r.result)),
        (200, Some(entity_ecf::integer(900))),
        "PREMISE: {:?}",
        code_of(&r.result)
    );
    let r = p
        .eval_passing(
            "app/cp4/1500",
            caller,
            deep(),
            whole_tree(),
            max_depth(2_000),
            None,
        )
        .await;
    assert_eq!(
        error_code(&r),
        (200, TYPE_ERROR, Some("depth_exceeded".into())),
        "an entry's 4,096 reads as the default 1,024"
    );
}

/// **C-P-5** (companion Amendment 1) an `install` naming
/// `content_store_access: true` under `[{install}, {install,
/// content_store_access: true}]` whose expression holds a pathless lookup: the
/// subgraph record carries `content_store_access: true`, and a re-evaluation
/// after a dependency changes resolves the lookup — install's entry, the
/// SECOND, re-derived from the recorded ask. The same install not naming it:
/// `400 no_authorization_path` (Phase 2b refuses a pathless lookup it audits,
/// whatever the entry carries; go R-9). And an install that names nothing
/// records no key: absent, never `false`.
#[tokio::test(flavor = "multi_thread")]
async fn c_p_5_install_records_its_ask_and_the_re_evaluation_re_derives_from_it() {
    let p = Peer::new();
    let root = "app/cp5/r";
    let doc_h = hint_less_hash_lookup(&p, root);
    let grants = || {
        let mut g = Peer::installer_grants(root);
        let allowed = allowing(g[0].clone(), Value::Bool(true));
        g.insert(1, allowed);
        g
    };

    let r = p.install_asking(root, grants(), vec![]).await;
    assert_eq!(
        refusal(&r),
        (400, Some("no_authorization_path".into())),
        "an install that did not name the tier was admitted on its entry's allowance"
    );

    let r = p
        .install_asking(root, grants(), asking_the_content_store())
        .await;
    assert_eq!(r.status, 200, "{:?}", r.result);
    let sg = subgraph_record(&p, root).await;
    assert_eq!(
        sg.get("content_store_access"),
        Some(&Value::Bool(true)),
        "the record carries install's ask"
    );
    p.write(&format!("{root}/d"), Peer::lit(Value::Bool(true)))
        .await;
    assert_eq!(
        p.li.get(&p.q(&format!("{root}/result"))),
        Some(doc_h),
        "the re-evaluation did not re-derive install's entry from its ask: {:?}",
        p.at(&format!("{root}/result")).await
    );

    // An install naming nothing records nothing.
    let plain = "app/cp5/plain";
    p.bind(plain, Peer::lit(entity_ecf::integer(1)));
    let r = p
        .install_asking(plain, Peer::installer_grants(plain), vec![])
        .await;
    assert_eq!(r.status, 200, "{:?}", r.result);
    assert_eq!(
        subgraph_record(&p, plain).await.get("content_store_access"),
        None,
        "an install that asked nothing wrote the key"
    );
}

/// The decoded subgraph record install bound for `root`.
async fn subgraph_record(p: &Peer, root: &str) -> Value {
    let path = format!(
        "system/compute/processes/{}",
        entity_compute::walker::deterministic_id(root)
    );
    decode_data(&p.at(&path).await.expect("the subgraph is bound")).unwrap()
}

/// **Only `true` asks** (companion DRAFT 3 §2, as only `true` carries the
/// allowance, C1): an install naming `content_store_access` `1`, `"yes"` or
/// `false` under an entry carrying the allowance asks nothing, so its pathless
/// lookup is `400 no_authorization_path`. Control: `true` is admitted.
#[tokio::test(flavor = "multi_thread")]
async fn only_the_value_true_asks_for_the_content_store() {
    let p = Peer::new();
    let root = "app/cpt/r";
    hint_less_hash_lookup(&p, root);
    let grants = || {
        let mut g = Peer::installer_grants(root);
        g[0] = allowing(g[0].clone(), Value::Bool(true));
        g
    };
    for value in [
        entity_ecf::integer(1),
        entity_ecf::text("yes"),
        Value::Bool(false),
    ] {
        let r = p
            .install_asking(
                root,
                grants(),
                vec![("content_store_access", value.clone())],
            )
            .await;
        assert_eq!(
            refusal(&r),
            (400, Some("no_authorization_path".into())),
            "content_store_access: {value:?} asked for the tier"
        );
    }
    let r = p
        .install_asking(root, grants(), asking_the_content_store())
        .await;
    assert_eq!(r.status, 200, "control: {:?}", r.result);
}
