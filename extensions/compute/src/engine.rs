use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};

use entity_ecf::ValueExt;
use entity_entity::Entity;
use entity_hash::Hash;
use entity_store::{
    CascadeHalt, ContentStore, ExecutionContext, PipelineFuture, SyncTreeHook, TreeChangeEvent,
};

use crate::eval::{self, qualify_path, EvalContext};
use crate::types::*;
use crate::walker;

// ---------------------------------------------------------------------------
// DependencyIndex
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct DependencyEntry {
    pub expression_uri: String,
    pub subgraph_path: String,
}

#[derive(Default)]
pub struct DependencyIndex {
    entries: RwLock<HashMap<String, Vec<DependencyEntry>>>,
}

impl DependencyIndex {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&self, path: &str, entry: DependencyEntry) {
        let mut map = self.entries.write().unwrap();
        map.entry(path.to_string()).or_default().push(entry);
    }

    pub fn lookup(&self, path: &str) -> Vec<DependencyEntry> {
        let map = self.entries.read().unwrap();
        map.get(path).cloned().unwrap_or_default()
    }

    pub fn remove_subgraph(&self, subgraph_path: &str) {
        let mut map = self.entries.write().unwrap();
        for entries in map.values_mut() {
            entries.retain(|e| e.subgraph_path != subgraph_path);
        }
        map.retain(|_, v| !v.is_empty());
    }

    pub fn clear(&self) {
        let mut map = self.entries.write().unwrap();
        map.clear();
    }

    pub fn len(&self) -> usize {
        let map = self.entries.read().unwrap();
        map.values().map(|v| v.len()).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

// ---------------------------------------------------------------------------
// ComputeEngine
// ---------------------------------------------------------------------------

pub struct ComputeEngine {
    content_store: Arc<dyn ContentStore>,
    location_index: Arc<dyn entity_store::WritePipeline>,
    local_peer_id: String,
    /// This peer's identity, the frame its stored installation grants verify
    /// in (`re_evaluate_async`).
    identity_hash: Hash,
    compute_path_prefix: String,
    pub dependency_index: Arc<DependencyIndex>,
    /// Set by [`Self::with_arm_signer`]; `None` arms nothing, so no stored
    /// subgraph re-evaluates (binding-admission §20.1).
    arm_signer: Option<Arc<entity_handler::ArmSigner>>,
}

impl ComputeEngine {
    pub fn new(
        content_store: Arc<dyn ContentStore>,
        location_index: Arc<dyn entity_store::WritePipeline>,
        local_peer_id: String,
        identity_hash: Hash,
    ) -> Self {
        let compute_path_prefix = format!("/{}/system/compute/", local_peer_id);
        Self {
            content_store,
            location_index,
            local_peer_id,
            identity_hash,
            compute_path_prefix,
            dependency_index: Arc::new(DependencyIndex::new()),
            arm_signer: None,
        }
    }

    /// This peer's signing identity: a subgraph record re-evaluates only
    /// while this peer signed it at its path and holds it armed (G-10g-3).
    pub fn with_arm_signer(mut self, signer: Arc<entity_handler::ArmSigner>) -> Self {
        self.arm_signer = Some(signer);
        self
    }

    /// The tree paths `expression` looks up (§7.1), read through `load`:
    /// ⛔ `Err` when a sub-expression could not be read, never a dependency
    /// set missing the paths beneath it (a subgraph that then never
    /// re-evaluates when they change).
    pub async fn dependency_paths(
        &self,
        root_path: &str,
        expression: &Entity,
    ) -> Result<Vec<String>, entity_store::StoreError> {
        entity_store::load_for_sync_walk(self.content_store.as_ref(), &HashMap::new(), |resolve| {
            walker::walk_tree_lookups_with(expression, resolve, Some(root_path))
        })
        .await
    }

    /// Register `dep_paths` (from [`Self::dependency_paths`]) for a subgraph,
    /// and ⛔ **the root path itself (K1, §7.1)**: a rebinding of the root is
    /// a trigger, so the freeze (`root_expression_changed`) follows the
    /// rebinding rather than waiting for some other dependency to change.
    /// Both roads register through here (install and the rebuild).
    pub fn register_dependency_paths(
        &self,
        subgraph_path: &str,
        root_path: &str,
        dep_paths: Vec<String>,
    ) {
        for path in std::iter::once(root_path.to_string()).chain(dep_paths) {
            let qualified = qualify_path(&path, &self.local_peer_id);
            self.dependency_index.add(
                &qualified,
                DependencyEntry {
                    expression_uri: root_path.to_string(),
                    subgraph_path: subgraph_path.to_string(),
                },
            );
        }
    }

    /// Rebuild the dependency index by scanning installed subgraphs (§7.1).
    ///
    /// Through the reads that wait and fail, and how
    /// many subgraphs it registered.
    ///
    /// ⛔ **A subgraph, expression or sub-expression this peer could not READ
    /// refuses the rebuild (`Err`) and leaves the index as it was** — never a
    /// subgraph skipped, which then never re-evaluates while every other one
    /// does. Every read is taken before the index is touched. The caller
    /// refuses the boot.
    pub async fn rebuild_index_async(&self) -> Result<usize, entity_store::StoreError> {
        let prefix = self.processes_prefix();
        let mut found = Vec::new();
        for entry in entity_store::scan_all(self.location_index.as_ref(), &prefix).await? {
            // ⛔ §22.2: only a subgraph record `install` wrote registers.
            if !self.armed(&entry.path, &entry.hash).await? {
                continue;
            }
            let Some(subgraph_entity) = self.content_store.load(&entry.hash).await? else {
                continue;
            };
            let Some((root_path, root_expression)) = active_root(&subgraph_entity) else {
                continue;
            };
            // ⛔ K1 (§7.1): the installation's expression is the one install
            // audited, `root_expression`, never the current binding at the
            // root path — whose dependencies would be a rebinder's choice.
            let Some(expression) = self.content_store.load(&root_expression).await? else {
                continue;
            };
            if !is_compute_expression(&expression) {
                continue;
            }
            let dep_paths = self.dependency_paths(&root_path, &expression).await?;
            found.push((self.bare(&entry.path), root_path, dep_paths));
        }
        self.dependency_index.clear();
        let registered = found.len();
        for (bare_subgraph, root_path, dep_paths) in found {
            self.register_dependency_paths(&bare_subgraph, &root_path, dep_paths);
        }
        Ok(registered)
    }

    fn processes_prefix(&self) -> String {
        format!("/{}/system/compute/processes/", self.local_peer_id)
    }

    fn bare(&self, path: &str) -> String {
        path.strip_prefix(&format!("/{}/", self.local_peer_id))
            .unwrap_or(path)
            .to_string()
    }

    /// The pipeline the engine writes through — the peer's own.
    pub(crate) fn pipeline(&self) -> &Arc<dyn entity_store::WritePipeline> {
        &self.location_index
    }

    /// Through the reads and the writes that wait.
    ///
    /// ⛔ **A subgraph, grant, expression or result this peer could not READ
    /// halts the cascade `500 storage_error`** — never a FROZEN subgraph (an
    /// unreadable grant read as missing froze it `installation_grant_invalid`,
    /// permanently), never a result skipped or rewritten. A write that could
    /// not be kept halts too. The binding that fired it stays.
    ///
    /// ⚠ **The evaluator itself is synchronous** (a trampoline under
    /// `stacker`): it runs under [`entity_store::read_ahead`], so every body
    /// it reads is loaded first and ⛔ **one it could not read halts too**,
    /// never an absent one evaluated as `not_found` and written at the result
    /// path. The evaluation is re-run until it asks for nothing new; a
    /// reactive evaluation dispatches nothing (no `dispatch_execute`), and a
    /// pass that has missed a body makes no `store` bind
    /// (`EvalContext::may_effect`). The tree reads are the index's.
    ///
    /// `subgraph` is the record the reaction read and found armed: the
    /// evaluation runs that record, never one re-read after the check.
    async fn re_evaluate_async(
        &self,
        entry: &DependencyEntry,
        subgraph: &Entity,
        ctx: &mut ExecutionContext,
    ) -> Result<(), CascadeHalt> {
        let Some(installed) = Installed::of(subgraph) else {
            return Ok(());
        };
        let grant = match installed.grant_hash {
            Some(h) => self.read_body(&h).await?,
            None => None,
        };
        let (Some(grant_entity), Some(grant_token)) =
            (grant.as_ref(), installed.grant_verdict(grant.as_ref()))
        else {
            return self
                .freeze_subgraph_async(
                    &entry.subgraph_path,
                    &installed.result_path,
                    "installation_grant_invalid",
                    ctx,
                )
                .await;
        };
        // ⛔ **The installation token is stored authority, and this is its
        // later use: it verifies BEFORE the evaluation runs `[MUST]`** (compute
        // proposal *a reactive re-evaluation verifies the authority it runs
        // under*, §3; rows CR-1, CR-2). Nothing on the reactive road reaches
        // `verify_request`: `lookup/tree` is a coverage check, the result write
        // is a tree write, and nothing is dispatched. So a token revoked at any
        // link, outside its interval, no longer held, or whose root's issuance
        // record was dropped ran here forever, while `grant_verdict` read its
        // expiry alone. The check is the one statement for stored authority
        // (`stored_authority_verifies`: chain, signatures through the §3.5
        // pointer `keep` wrote at install, every link's validity and marker,
        // then the -K record), over what install persisted. A read that could
        // not be done halts, never freezes.
        match entity_protocol::stored_authority_verifies(
            &self.local_peer_id,
            self.identity_hash,
            self.content_store.as_ref(),
            self.location_index.as_ref(),
            grant_entity,
        )
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(_)) => {
                return self
                    .freeze_subgraph_async(
                        &entry.subgraph_path,
                        &installed.result_path,
                        "installation_grant_invalid",
                        ctx,
                    )
                    .await
            }
            Err(e) => {
                return Err(storage_halt(
                    &e,
                    "the installation grant's chain could not be read",
                ))
            }
        }
        // ⛔ **K1 (§7.2, compute proposal *an installation runs the expression
        // it audited*): the installation runs `root_expression`, never what
        // the root path holds now.** This loaded the root BY PATH, so whoever
        // could write the root path had their code run under the installation
        // grant on the next trigger, an expression install never audited. A
        // binding with another hash freezes `root_expression_changed`, after
        // the token's verification (so a token that fails is
        // `installation_grant_invalid` first); re-installation audits it. An
        // unbound root drops the registrations and runs nothing, as before.
        let qualified_root = qualify_path(&installed.root_path, &self.local_peer_id);
        let Some(bound) = self.read_index(&qualified_root).await? else {
            self.dependency_index.remove_subgraph(&entry.subgraph_path);
            return Ok(());
        };
        if installed.root_expression != Some(bound) {
            return self
                .freeze_subgraph_async(
                    &entry.subgraph_path,
                    &installed.result_path,
                    ROOT_EXPRESSION_CHANGED,
                    ctx,
                )
                .await;
        }
        // ⛔ -G Am. 1 G4, as core `-P` DRAFT 4 §5.2 restates it: the entry
        // whose terms bound this evaluation is install's authorizing entry,
        // re-derived from install's recorded ask among the entries that pass
        // install's check — never chosen by matching grant fields.
        let ask = crate::EvaluationAsk::of_installation(installed.content_store_access);
        let granter = match grant_token.granter.as_single() {
            Some(h) => self.read_body(h).await?,
            None => None,
        };
        let budget_entry = entity_capability::resolve_granter_peer_id(
            &grant_token.granter,
            &self.local_peer_id,
            |_| granter.as_ref(),
        )
        .and_then(|granter_peer_id| {
            installation_entry(
                &grant_token,
                &installed.root_path,
                &self.local_peer_id,
                &granter_peer_id,
                &ask,
            )
        });
        // The audited expression, `root_expression` (equal to the binding).
        let Some(expression) = self.read_body(&bound).await? else {
            return Ok(());
        };
        let qualified_result = qualify_path(&installed.result_path, &self.local_peer_id);
        // ⛔ Every tree read and `store` bind is made once across the passes,
        // the bind through the pipeline in this cascade's context (§7.2: a
        // store in a re-evaluation is a write of the cascade, at its depth).
        let tree = crate::tree_effects::TreeEffects::new(self.location_index.as_ref(), ctx.clone());
        let evaluated = loop {
            // The index is read ahead for A-67 §15.4's listing only.
            let pass = entity_store::read_ahead(
                self.content_store.as_ref(),
                self.location_index.as_ref(),
                &HashMap::new(),
                |ra| {
                    let bodies = ra.resolver();
                    let incomplete = || ra.incomplete();
                    let listing = |prefix: &str| ra.list(prefix);
                    let tree = tree.pass();
                    self.evaluate_with(
                        &expression,
                        &installed,
                        Some(&grant_token),
                        (&ask, budget_entry.as_ref()),
                        (&bodies, &incomplete, &tree, &listing),
                    )
                },
            )
            .await;
            let again = tree.settle().await;
            if pass.is_err() || !again {
                break pass;
            }
        }
        .map_err(|e| storage_halt(&e, "a body the expression reads could not be read"))?;
        let to_write = match evaluated {
            Evaluated::Error(error_entity) => error_entity,
            Evaluated::Result(result_entity) => {
                if self.read_index(&qualified_result).await? == Some(result_entity.content_hash) {
                    return Ok(());
                }
                result_entity
            }
        };
        self.write_async(&qualified_result, to_write, ctx).await
    }

    /// ⛔ **ONE evaluation, both roads**: the entity a re-evaluation writes
    /// at the result path — an evaluation error as-is (`budget_exhausted` is
    /// transient, §7.3: written, never frozen), else the result, which is
    /// written only if it differs from what is bound (the convergence check).
    ///
    /// Under a read-ahead pass: every body through its
    /// resolver, no effect in a pass it reports incomplete (the evaluator
    /// stays synchronous, a trampoline under `stacker`; the awaited road loads
    /// what it reads with `read_ahead`).
    fn evaluate_with(
        &self,
        expression: &Entity,
        installed: &Installed,
        grant_token: Option<&entity_capability::CapabilityToken>,
        (ask, budget_entry): (
            &crate::EvaluationAsk,
            Option<&entity_capability::GrantEntry>,
        ),
        read_ahead: (
            eval::BodyResolver<'_>,
            &dyn Fn() -> bool,
            &dyn eval::TreeAccess,
            eval::ListingResolver<'_>,
        ),
    ) -> Evaluated {
        // §7.4: Reactive budget bounded by installation grant constraints
        let mut budget = ask.budget_under(budget_entry);

        // v3.7 D5: Load authorized data hashes from subgraph metadata
        let authorized_hashes = load_authorized_hashes(&installed.data);

        let included = HashMap::new();
        let mut eval_ctx = EvalContext::new(
            self.content_store.as_ref(),
            self.location_index.as_ref(),
            &included,
            &self.local_peer_id,
        )
        .with_capability(grant_token)
        // §4.2 Tier 0 / §7.2: install asked for it (the record) and install's
        // authorizing entry, the one the budget is, carries it (C1: `true`
        // only; companion Amendment 1).
        .with_content_store_access(ask.content_store_tier(budget_entry))
        .with_authorized_hashes(authorized_hashes)
        .with_subgraph_root(Some(installed.root_path.clone()))
        .with_bodies(Some(read_ahead.0))
        .with_incomplete(Some(read_ahead.1))
        .with_tree(Some(read_ahead.2))
        // ⛔ A-67 §15.4: a re-evaluation's held program node resolves only
        // when the installation grant may `get` a path binding it (or it is
        // in the sealed set). Installing admits no node by holding it.
        .with_listing(Some(read_ahead.3));

        let scope = crate::types::Scope::new();
        let result = eval::evaluate(expression, &scope, &mut budget, &mut eval_ctx);

        // Handle evaluation errors — write to result_path but do NOT freeze
        // (budget_exhausted is transient, §7.3)
        if let ComputeValue::Error(ref err) = result {
            return Evaluated::Error(err.to_entity());
        }

        // §2.4: the result_path write is a materialization site, named in the
        // same sentence as the SA-9 `store` crossing — so the **SA-1 value
        // form** of a `compute/error` (an error entity that evaluated
        // successfully, e.g. a lookup onto a stored error) materializes
        // code-only here too, exactly as the minted form does above. Without
        // this it would pass through `to_result_entity` carrying whatever
        // `message`/`at` its author wrote, and two peers writing the same error
        // to the same path would diverge on hash — defeating the convergence
        // check, and every reactive consumer keyed on it. (`to_result_entity`
        // itself must NOT strip: it also serves the F10 dispatch-boundary form
        // in `lib.rs`, where `message` is permitted.)
        Evaluated::Result(match &result {
            ComputeValue::Entity(e) if e.entity_type == TYPE_ERROR => materialize_error_value(e),
            _ => result.to_result_entity(&expression.content_hash),
        })
    }

    /// Through the reads and the writes that wait.
    /// A failed read or a write not kept halts; the status write is the
    /// metadata the read found, frozen.
    async fn freeze_subgraph_async(
        &self,
        subgraph_path: &str,
        result_path: &str,
        error_code: &str,
        ctx: &mut ExecutionContext,
    ) -> Result<(), CascadeHalt> {
        let qualified_result = qualify_path(result_path, &self.local_peer_id);
        self.write_async(&qualified_result, frozen_error(error_code), ctx)
            .await?;
        let qualified_subgraph = qualify_path(subgraph_path, &self.local_peer_id);
        let Some(sg_hash) = self.read_index(&qualified_subgraph).await? else {
            return Ok(());
        };
        let Some(sg_entity) = self.read_body(&sg_hash).await? else {
            return Ok(());
        };
        let Some(updated) = frozen_metadata(&sg_entity) else {
            return Ok(());
        };
        self.write_async(
            &qualified_subgraph,
            updated,
            &mut ExecutionContext::default(),
        )
        .await?;
        // ⛔ The frozen record is not armed: it runs nothing, and what it
        // replaced is disarmed, so the active bytes bound again by a `put`
        // do not re-arm (§20.1's replay).
        self.disarm(&qualified_subgraph, &sg_hash).await;
        Ok(())
    }

    /// Disarm the subgraph record `record` at `path` (absolute), where it is
    /// replaced or removed. One that fails stays armed (it re-arms only if
    /// the same bytes are bound at the same path): logged.
    async fn disarm(&self, path: &str, record: &Hash) {
        if let Err(e) = entity_handler::disarm_record_async(
            &self.local_peer_id,
            path,
            record,
            self.location_index.as_ref(),
        )
        .await
        {
            tracing::warn!(path, error = %e, "compute: a replaced subgraph record stays armed");
        }
    }

    /// ⛔ **Does the subgraph record bound at `path` (hash `bound`) arm?**
    /// §22.2: only one `install` wrote. A read that fails is `Err` (K-41).
    async fn armed(&self, path: &str, bound: &Hash) -> Result<bool, entity_store::StoreError> {
        let Some(signer) = self.arm_signer.as_deref() else {
            return Ok(false);
        };
        entity_handler::is_armed_async(
            &self.local_peer_id,
            signer.identity(),
            path,
            bound,
            self.content_store.as_ref(),
            self.location_index.as_ref(),
        )
        .await
    }

    async fn read_index(&self, path: &str) -> Result<Option<Hash>, CascadeHalt> {
        self.location_index
            .lookup(path)
            .await
            .map_err(|e| storage_halt(&e, &format!("{path} could not be read")))
    }

    async fn read_body(&self, hash: &Hash) -> Result<Option<Entity>, CascadeHalt> {
        self.content_store
            .load(hash)
            .await
            .map_err(|e| storage_halt(&e, &format!("{hash} could not be read")))
    }

    /// Keep `entity` and bind it at `path` through the awaited write: a body
    /// not kept, or a bind refused before it bound, halts.
    async fn write_async(
        &self,
        path: &str,
        entity: Entity,
        ctx: &mut ExecutionContext,
    ) -> Result<(), CascadeHalt> {
        let hash = self
            .content_store
            .put(entity)
            .map_err(|e| storage_halt(&e, &format!("{path} could not be stored")))?;
        let cascade = self.location_index.set_async(path, hash, ctx.clone()).await;
        entity_handler::refused_as_store_error(&cascade, path)
            .map_err(|e| storage_halt(&e, "a compute write did not bind"))
    }
}

/// The reactive consumer's name (§4.4), on every halt it reports.
const REACTIVE: &str = "compute/reactive";

/// §9.1 (compute proposal K1): an installed subgraph's root path holds an
/// expression whose hash is not `root_expression`; the subgraph freezes.
pub(crate) const ROOT_EXPRESSION_CHANGED: &str = "root_expression_changed";

/// A store failure inside re-evaluation: an ERRORED halt, so the write that
/// fired it answers `207` naming this consumer, never `Ok`.
fn storage_halt(e: &entity_store::StoreError, what: &str) -> CascadeHalt {
    let (status, code) = entity_handler::store_refusal(e);
    CascadeHalt {
        consumer_name: REACTIVE.to_string(),
        error_code: status,
        wire_code: code.to_string(),
        error_message: format!("{what}: {e}"),
        is_error: true,
    }
}

/// What a re-evaluation writes at the result path.
enum Evaluated {
    /// An evaluation error: written unconditionally.
    Error(Entity),
    /// A result: written unless it is what is bound.
    Result(Entity),
}

/// An installed subgraph's metadata, as re-evaluation reads it.
struct Installed {
    data: ciborium::Value,
    root_path: String,
    /// The expression install audited (§2.5), the one every re-evaluation
    /// runs (K1). `None` when the metadata records none: no binding then
    /// matches, and the subgraph freezes rather than run an unaudited root.
    root_expression: Option<Hash>,
    result_path: String,
    grant_hash: Option<Hash>,
    /// What install asked of the content store (companion Amendment 1): the
    /// ask every re-evaluation re-derives install's entry from. `true` only
    /// for the value `true`; absent reads `false`.
    content_store_access: bool,
}

impl Installed {
    fn of(subgraph: &Entity) -> Option<Self> {
        if subgraph.entity_type != TYPE_SUBGRAPH {
            return None;
        }
        let data = decode_data(subgraph)?;
        let root_path = data_str(&data, "root_expression_path")?;
        let root_expression = data_hash(&data, "root_expression");
        let result_path = data_str(&data, "result_path")?;
        let grant_hash = data_hash(&data, "installation_grant");
        let content_store_access = crate::asks_content_store(Some(&data));
        Some(Self {
            data,
            root_path,
            root_expression,
            result_path,
            grant_hash,
            content_store_access,
        })
    }

    /// §7.2: the installation grant is still available and not expired.
    /// `Some(token)` to evaluate under, or `None` to freeze
    /// `installation_grant_invalid`. `grant` is the body the recorded hash
    /// resolved to, `None` when none is recorded or it is not held.
    fn grant_verdict(&self, grant: Option<&Entity>) -> Option<entity_capability::CapabilityToken> {
        let token = grant.and_then(|e| entity_capability::CapabilityToken::from_entity(e).ok());
        match token {
            Some(token) => {
                // §5.5's one validity predicate, on the ms clock it is stated
                // in. ⛔ This compared `expires_at` (ms) with the clock in
                // SECONDS, so an expired grant never froze its subgraph.
                if entity_capability::capability_validity(
                    token.created_at,
                    token.not_before,
                    token.expires_at,
                    &entity_capability::Clocks::now(),
                ) == entity_capability::Validity::Expired
                {
                    return None;
                }
                Some(token)
            }
            // ⛔ A grant recorded but not held or not decodable, or none
            // recorded at all: no field's absence arms anything (§20.1). This
            // read a record naming no grant as *made locally* and evaluated
            // it with no capability; `install` always records one.
            None => None,
        }
    }
}

/// §2.4 (amended — Q1): the frozen error written to result_path is a
/// materialized/stored `compute/error`, so its canonical content is `code`
/// **alone** — no `message` in the content hash (diagnostic-only fields would
/// diverge the hash cross-impl).
fn frozen_error(error_code: &str) -> Entity {
    let error_data = entity_ecf::cbor_map! {
        "code" => entity_ecf::text(error_code)
    };
    Entity::new(TYPE_ERROR, entity_ecf::to_ecf(&error_data)).expect("error entity")
}

/// The subgraph metadata with its status set to `frozen`.
fn frozen_metadata(sg_entity: &Entity) -> Option<Entity> {
    let mut sg_data = decode_data(sg_entity)?;
    entity_ecf::map_insert(&mut sg_data, "status", entity_ecf::text("frozen"));
    Entity::new(TYPE_SUBGRAPH, entity_ecf::to_ecf(&sg_data)).ok()
}

/// ⛔ **ONE rebuild rule, both roads**: the root expression path of an
/// ACTIVE installed subgraph and the expression install audited there
/// (`root_expression`, K1), or `None` for anything else.
fn active_root(subgraph: &Entity) -> Option<(String, Hash)> {
    if subgraph.entity_type != TYPE_SUBGRAPH {
        return None;
    }
    let data = decode_data(subgraph)?;
    if data_str(&data, "status").unwrap_or_default() != "active" {
        return None;
    }
    Some((
        data_str(&data, "root_expression_path")?,
        data_hash(&data, "root_expression")?,
    ))
}

/// Load authorized_data_hashes from subgraph metadata (v3.7 D5).
fn load_authorized_hashes(subgraph_data: &ciborium::Value) -> HashSet<Hash> {
    let mut set = HashSet::new();
    if let Some(arr) = subgraph_data
        .get("authorized_data_hashes")
        .and_then(|v| v.as_array())
    {
        for item in arr {
            if let Some(bytes) = item.as_bytes() {
                if let Ok(hash) = Hash::from_bytes(bytes) {
                    set.insert(hash);
                }
            }
        }
    }
    set
}

/// ⛔ **-G Am. 1 G4: install's authorizing entry, re-derived** (core `-P`
/// DRAFT 4 §5.2; companion DRAFT 3 §2 and Amendment 1): among the entries of
/// `grants` that pass `check_permission_passing` for what the install request
/// was — handler `system/compute`, operation `install`, this peer, the
/// qualified root expression path as its resource, under this handler's own
/// constraint declaration — the first that admits `ask`, install's recorded
/// ask, as [`crate::authorizing_compute_entry`] selects it at install.
/// `grants` is signed and every input is fixed by the subgraph, so it is the
/// entry install selected.
///
/// A reactive re-evaluation has no dispatch of its own. Its terms are the
/// authority install recorded. This replaced a walk that took the FIRST entry
/// carrying `system/compute` constraints, whatever its `handlers`,
/// `operations`, `peers` or `resources` (the escalation §7.4 names), and then
/// dispatch's FIRST passing entry, which hid a later entry that admits the ask
/// (`-P`).
///
/// `None` when no entry passes, or the granter's frame does not resolve: the
/// budget then falls back to the peer defaults, as `init_budget` does with no
/// entry on the explicit road (§5.2, §9.3), and no Tier 0. That is never wider
/// than what an explicit evaluation under this peer's defaults may spend.
/// ⚠ A record asking a content-store tier no passing entry carries is not one
/// install wrote (install refuses that ask): it is answered as the ask without
/// the tier, so the tier stays shut.
fn installation_entry(
    token: &entity_capability::CapabilityToken,
    root_path: &str,
    local_peer_id: &str,
    granter_peer_id: &str,
    ask: &crate::EvaluationAsk,
) -> Option<entity_capability::GrantEntry> {
    let resource = entity_capability::ResourceTarget {
        targets: vec![qualify_path(root_path, local_peer_id)],
        exclude: vec![],
    };
    let keys: Vec<String> = crate::COMPUTE_CONSTRAINT_KEYS
        .iter()
        .map(|k| (*k).to_string())
        .collect();
    let understood = |key: &str, value: &ciborium::Value| -> bool {
        crate::compute_constraint_understood(key, value)
    };
    let passing = entity_capability::check_permission_passing(
        "install",
        &format!("/{local_peer_id}/system/compute"),
        local_peer_id,
        Some(&resource),
        token,
        local_peer_id,
        granter_peer_id,
        entity_capability::ConstraintDeclaration::new(&keys, &understood),
    );
    let without_tier = crate::EvaluationAsk {
        content_store: false,
        ..*ask
    };
    crate::authorizing_compute_entry(&passing, ask)
        .or_else(|()| crate::authorizing_compute_entry(&passing, &without_tier))
        .ok()
        .flatten()
        .cloned()
}

// ---------------------------------------------------------------------------
// SyncTreeHook — position 5 (SYSTEM-COMPOSITION §2.2)
// ---------------------------------------------------------------------------

impl SyncTreeHook for ComputeEngine {
    /// ⛔ **A subgraph this peer could not READ halts the cascade `500
    /// storage_error`**, never one skipped (its result left stale) or one
    /// re-evaluated on a guess. See [`ComputeEngine::re_evaluate_async`].
    fn on_tree_change_async<'a>(
        &'a self,
        event: &'a TreeChangeEvent,
        ctx: &'a mut ExecutionContext,
    ) -> PipelineFuture<'a, Result<(), CascadeHalt>> {
        Box::pin(async move {
            for entry in self.dependents(event) {
                let qualified_subgraph = qualify_path(&entry.subgraph_path, &self.local_peer_id);
                let Some(sg_hash) = self.read_index(&qualified_subgraph).await? else {
                    continue;
                };
                // ⛔ §22.2 (COMPUTE-PLANT-1): only a subgraph record
                // `install` wrote reacts, before anything is frozen or
                // written at the result path it names.
                let armed = self.armed(&qualified_subgraph, &sg_hash).await;
                if !armed.map_err(|e| storage_halt(&e, "the subgraph's proof could not be read"))? {
                    self.dependency_index.remove_subgraph(&entry.subgraph_path);
                    continue;
                }
                let Some(sg_entity) = self.read_body(&sg_hash).await? else {
                    continue;
                };
                match Reaction::of(&sg_entity, ctx) {
                    Reaction::Skip => {}
                    Reaction::Freeze(result_path) => {
                        self.freeze_subgraph_async(
                            &entry.subgraph_path,
                            &result_path,
                            "cascade_limit",
                            ctx,
                        )
                        .await?
                    }
                    Reaction::Evaluate => self.re_evaluate_async(&entry, &sg_entity, ctx).await?,
                }
            }
            Ok(())
        })
    }

    fn name(&self) -> &str {
        REACTIVE
    }

    fn handler_pattern(&self) -> &str {
        "system/compute"
    }
}

impl ComputeEngine {
    /// The subgraphs `event` re-evaluates. Self-guard: none for a write
    /// under `system/compute/`.
    fn dependents(&self, event: &TreeChangeEvent) -> Vec<DependencyEntry> {
        if event.path.starts_with(&self.compute_path_prefix) {
            return Vec::new();
        }
        self.dependency_index.lookup(&event.path)
    }
}

/// ⛔ **ONE reaction, both roads**: what a dependency change does to a
/// subgraph, from its metadata.
enum Reaction {
    Skip,
    /// Cascade depth ≥ 16 → freeze (§7.3), at this result path.
    Freeze(String),
    Evaluate,
}

impl Reaction {
    fn of(sg_entity: &Entity, ctx: &ExecutionContext) -> Self {
        let Some(sg_data) = decode_data(sg_entity) else {
            return Self::Skip;
        };
        if data_str(&sg_data, "status").unwrap_or_default() == "frozen" {
            return Self::Skip;
        }
        let Some(result_path) = data_str(&sg_data, "result_path") else {
            return Self::Skip;
        };
        if ctx.cascade_depth >= CASCADE_DEPTH_COMPUTE_FREEZE {
            return Self::Freeze(result_path);
        }
        Self::Evaluate
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    // Rows build fixtures with the index's synchronous reads and writes
    // (storage primitives the lock names; they stay).
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use ciborium::Value;
    use entity_store::{ContentStore, LocationIndex, MemoryContentStore, MemoryLocationIndex};

    // ⚠ **MUST decode as a peer-id, not merely look Base58** — 0.8.2.29 /
    // 0.8.3.20 canonicalize both operands of the `peers` match (§3.6 rule 4), and
    // a value that does not decode is unresolvable, which DENIES. The previous
    // literal here was readable and decoded to nothing; it reddened 13 rows for a
    // reason none of them was about. This is
    // `Keypair::from_seed([0x11; 32]).peer_id()` ([`local_kp`]) — re-derive,
    // never hand-edit. It is a keypair's, not a bare public key's, because an
    // installation grant must verify here (CR-1): this peer signs it.
    const TEST_PID: &str = "2KHoAk7A5JmhygZJAdBua8iRD1CnBoJRfUBHgZeXNRTeFg";

    /// This peer's keypair: [`TEST_PID`] is its peer id.
    fn local_kp() -> entity_crypto::Keypair {
        entity_crypto::Keypair::from_seed([0x11; 32])
    }

    /// This peer's identity entity, the engine's frame.
    fn local_identity() -> Entity {
        local_kp().peer_entity().expect("peer entity")
    }

    /// ⛔ **An installation grant that VERIFIES here** (compute proposal §3,
    /// CR-1): `token` with this peer as its granter, signed, its signature at
    /// the §3.5 pointer and its -K issuance record bound, as install leaves
    /// one (`keep`, then the record its root's mint wrote). A re-evaluation
    /// verifies before it runs, so a fixture granted by an identity nobody
    /// holds freezes `installation_grant_invalid` — live is not valid.
    fn hold_local_grant(
        cs: &Arc<dyn ContentStore>,
        li: &dyn LocationIndex,
        mut token: entity_capability::CapabilityToken,
    ) -> Hash {
        let kp = local_kp();
        let identity = local_identity();
        cs.put(identity.clone()).unwrap();
        token.granter = entity_capability::Granter::Single(identity.content_hash);
        // The installer, held as install keeps a grantee's `system/peer`.
        let installer = entity_crypto::Keypair::from_seed([0x12; 32])
            .peer_entity()
            .unwrap();
        token.grantee = cs.put(installer).unwrap();
        let grant = cs.put(token.to_entity().unwrap()).unwrap();
        let sig = entity_types::SignatureData {
            target: grant,
            signer: identity.content_hash,
            signature: kp.sign(&grant.to_bytes()).to_vec(),
        }
        .to_entity()
        .unwrap();
        let sig_h = cs.put(sig).unwrap();
        li.set(
            &entity_hash::invariant_signature_path(TEST_PID, &grant),
            sig_h,
        );
        li.set(&entity_hash::issuance_record_path(TEST_PID, &grant), grant);
        grant
    }

    /// This peer's signer ([`local_kp`]): what the peer wires, so a subgraph
    /// record `install` writes arms (binding-admission §20.1).
    fn test_signer() -> Arc<entity_handler::ArmSigner> {
        Arc::new(
            entity_handler::ArmSigner::new(entity_crypto::IdentityKeypair::Ed25519(local_kp()))
                .unwrap(),
        )
    }

    /// The engine as the peer builds it: with this peer's signer.
    fn armed_engine(
        cs: Arc<dyn ContentStore>,
        li: Arc<dyn entity_store::WritePipeline>,
        local_peer_id: String,
        identity_hash: Hash,
    ) -> ComputeEngine {
        ComputeEngine::new(cs, li, local_peer_id, identity_hash).with_arm_signer(test_signer())
    }

    /// Arm a subgraph record a row bound directly, as `install` would have:
    /// for rows about what happens AFTER a record arms.
    async fn arm_as_installed(
        cs: &Arc<dyn ContentStore>,
        li: &Arc<dyn entity_store::WritePipeline>,
        path: &str,
        record: Hash,
    ) {
        let record = cs
            .load(&record)
            .await
            .unwrap()
            .expect("the planted record is held");
        entity_handler::arm_record_async(
            &test_signer(),
            TEST_PID,
            path,
            &record,
            cs.as_ref(),
            li.as_ref(),
        )
        .await
        .expect("arm the planted record");
    }

    fn make_literal_int(n: i64) -> Entity {
        let data = entity_ecf::cbor_map! {
            "value" => entity_ecf::integer(n)
        };
        Entity::new(TYPE_LITERAL, entity_ecf::to_ecf(&data)).unwrap()
    }

    fn make_tree_lookup(path: &str) -> Entity {
        let data = entity_ecf::cbor_map! {
            "path" => entity_ecf::text(path)
        };
        Entity::new(TYPE_LOOKUP_TREE, entity_ecf::to_ecf(&data)).unwrap()
    }

    /// ⛔ `root_hash` is the expression bound at `root_path`, as install
    /// records it (K1): the re-evaluation runs it and the rebuild walks it, so
    /// a made-up hash here measures a subgraph whose root never resolves.
    fn make_subgraph_metadata(root_path: &str, root_hash: Hash, result_path: &str) -> Entity {
        let author = Hash::compute("test", b"author");
        let grant = Hash::compute("test", b"grant");
        let data = entity_ecf::cbor_map! {
            "installation_grant" => Value::Bytes(grant.to_bytes().to_vec()),
            "installed_by" => Value::Bytes(author.to_bytes().to_vec()),
            "result_path" => entity_ecf::text(result_path),
            "root_expression" => Value::Bytes(root_hash.to_bytes().to_vec()),
            "root_expression_path" => entity_ecf::text(root_path),
            "status" => entity_ecf::text("active")
        };
        Entity::new(TYPE_SUBGRAPH, entity_ecf::to_ecf(&data)).unwrap()
    }

    #[test]
    fn test_dependency_index_add_lookup() {
        let index = DependencyIndex::new();
        index.add(
            "app/data/x",
            DependencyEntry {
                expression_uri: "app/expr/1".into(),
                subgraph_path: "system/compute/processes/abc".into(),
            },
        );

        let entries = index.lookup("app/data/x");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].expression_uri, "app/expr/1");
    }

    #[test]
    fn test_dependency_index_remove_subgraph() {
        let index = DependencyIndex::new();
        index.add(
            "app/data/x",
            DependencyEntry {
                expression_uri: "app/expr/1".into(),
                subgraph_path: "system/compute/processes/abc".into(),
            },
        );
        index.add(
            "app/data/x",
            DependencyEntry {
                expression_uri: "app/expr/2".into(),
                subgraph_path: "system/compute/processes/def".into(),
            },
        );

        index.remove_subgraph("system/compute/processes/abc");

        let entries = index.lookup("app/data/x");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].subgraph_path, "system/compute/processes/def");
    }

    #[tokio::test]
    async fn test_register_subgraph_dependencies() {
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn entity_store::WritePipeline> = Arc::new(entity_store::Unhooked::new(
            Arc::new(MemoryLocationIndex::new()),
        ));
        let identity_hash = local_identity().content_hash;

        let engine = armed_engine(cs.clone(), li.clone(), TEST_PID.to_string(), identity_hash);

        let lookup = make_tree_lookup("app/data/x");
        cs.put(lookup.clone()).unwrap();

        let dep_paths = engine
            .dependency_paths("app/expr/1", &lookup)
            .await
            .unwrap();
        engine.register_dependency_paths("system/compute/processes/test1", "app/expr/1", dep_paths);

        // Index stores qualified paths — matching event.path format
        let qualified = format!("/{}/app/data/x", TEST_PID);
        let entries = engine.dependency_index.lookup(&qualified);
        assert_eq!(entries.len(), 1);
    }

    #[tokio::test]
    async fn test_self_guard() {
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn entity_store::WritePipeline> = Arc::new(entity_store::Unhooked::new(
            Arc::new(MemoryLocationIndex::new()),
        ));
        let identity_hash = local_identity().content_hash;

        let engine = armed_engine(cs.clone(), li.clone(), TEST_PID.to_string(), identity_hash);

        let event = TreeChangeEvent {
            path: format!("/{}/system/compute/processes/abc", TEST_PID),
            hash: Hash::compute("test", b"x"),
            previous_hash: None,
            new_hash: Some(Hash::compute("test", b"x")),
            change_type: entity_store::ChangeType::Created,
            context: None,
        };

        let mut ctx = ExecutionContext::default();
        let result = engine.on_tree_change_async(&event, &mut ctx).await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_reactive_re_evaluation() {
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn entity_store::WritePipeline> = Arc::new(entity_store::Unhooked::new(
            Arc::new(MemoryLocationIndex::new()),
        ));
        let identity_hash = local_identity().content_hash;

        // Store a literal at app/data/x
        let lit = make_literal_int(42);
        let lit_h = cs.put(lit).unwrap();
        li.set(&format!("/{}/app/data/x", TEST_PID), lit_h);

        // Create a tree lookup expression for app/data/x
        let lookup = make_tree_lookup("app/data/x");
        let lookup_h = cs.put(lookup.clone()).unwrap();
        li.set(&format!("/{}/app/expr/1", TEST_PID), lookup_h);

        // Create subgraph metadata
        let metadata = make_subgraph_metadata("app/expr/1", lookup_h, "app/results/1");
        let meta_h = cs.put(metadata).unwrap();
        li.set(
            &format!("/{}/system/compute/processes/test1", TEST_PID),
            meta_h,
        );
        arm_as_installed(
            &cs,
            &li,
            &format!("/{}/system/compute/processes/test1", TEST_PID),
            meta_h,
        )
        .await;

        let engine = armed_engine(cs.clone(), li.clone(), TEST_PID.to_string(), identity_hash);

        // Register dependency with qualified path (matching event.path format)
        engine.dependency_index.add(
            &format!("/{}/app/data/x", TEST_PID),
            DependencyEntry {
                expression_uri: "app/expr/1".into(),
                subgraph_path: "system/compute/processes/test1".into(),
            },
        );

        // Trigger re-evaluation
        let event = TreeChangeEvent {
            path: format!("/{}/app/data/x", TEST_PID),
            hash: lit_h,
            previous_hash: None,
            new_hash: Some(lit_h),
            change_type: entity_store::ChangeType::Modified,
            context: None,
        };

        let mut ctx = ExecutionContext::default();
        engine.on_tree_change_async(&event, &mut ctx).await.unwrap();

        // Check that result was written
        let result_path = format!("/{}/app/results/1", TEST_PID);
        assert!(li.get(&result_path).is_some());
    }

    /// ⛔ **No field's absence arms anything** (binding-admission §20.1, last
    /// bullet): a subgraph record naming no `installation_grant` is never read
    /// as *made locally*. Even armed, it freezes `installation_grant_invalid`
    /// and evaluates nothing. This evaluated it with no capability.
    #[tokio::test]
    async fn a_record_naming_no_installation_grant_freezes_and_evaluates_nothing() {
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn entity_store::WritePipeline> = Arc::new(entity_store::Unhooked::new(
            Arc::new(MemoryLocationIndex::new()),
        ));
        let lit_h = cs.put(make_literal_int(42)).unwrap();
        li.set(&format!("/{}/app/data/x", TEST_PID), lit_h);
        let lookup_h = cs.put(make_tree_lookup("app/data/x")).unwrap();
        li.set(&format!("/{}/app/expr/1", TEST_PID), lookup_h);
        let data = entity_ecf::cbor_map! {
            "result_path" => entity_ecf::text("app/results/1"),
            "root_expression" => Value::Bytes(lookup_h.to_bytes().to_vec()),
            "root_expression_path" => entity_ecf::text("app/expr/1"),
            "status" => entity_ecf::text("active")
        };
        let meta_h = cs
            .put(Entity::new(TYPE_SUBGRAPH, entity_ecf::to_ecf(&data)).unwrap())
            .unwrap();
        let sg = format!("/{}/system/compute/processes/test1", TEST_PID);
        li.set(&sg, meta_h);
        arm_as_installed(&cs, &li, &sg, meta_h).await;
        let engine = armed_engine(
            cs.clone(),
            li.clone(),
            TEST_PID.to_string(),
            local_identity().content_hash,
        );
        engine.dependency_index.add(
            &format!("/{}/app/data/x", TEST_PID),
            DependencyEntry {
                expression_uri: "app/expr/1".into(),
                subgraph_path: "system/compute/processes/test1".into(),
            },
        );
        let event = TreeChangeEvent {
            path: format!("/{}/app/data/x", TEST_PID),
            hash: lit_h,
            previous_hash: None,
            new_hash: Some(lit_h),
            change_type: entity_store::ChangeType::Modified,
            context: None,
        };
        engine
            .on_tree_change_async(&event, &mut ExecutionContext::default())
            .await
            .unwrap();
        let result = li.get(&format!("/{}/app/results/1", TEST_PID)).unwrap();
        let result = cs.load(&result).await.unwrap().unwrap();
        assert_eq!(
            data_str(&decode_data(&result).unwrap(), "code").as_deref(),
            Some("installation_grant_invalid"),
            "a record naming no grant evaluated: {result:?}"
        );
    }

    /// §2.4 — the **SA-1 value form** of a `compute/error` reaching the §7.2
    /// `result_path` materializes **code-only**, exactly as the minted form
    /// does. §2.4 names `result_path` and the SA-9 `store` crossing in the same
    /// sentence, so the boundary ruled for `store` (ROUTING-2026-08-16-f §1)
    /// governs here too.
    ///
    /// Without this, an error entity authored with `message`/`at` flows through
    /// `to_result_entity` unchanged and is written verbatim — so two conformant
    /// peers writing the *same* error to the *same* path produce different
    /// hashes, breaking the convergence check right below the write site and
    /// every reactive consumer keyed on the result hash. `entity-core-go`
    /// routes both forms through `ToMaterializedEntity` at this site
    /// (`reEvaluate`, `ext/compute/engine.go` @ `5190a75`); this test pins the
    /// same behaviour here.
    #[tokio::test]
    async fn test_value_form_error_at_result_path_materializes_code_only() {
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn entity_store::WritePipeline> = Arc::new(entity_store::Unhooked::new(
            Arc::new(MemoryLocationIndex::new()),
        ));
        let identity_hash = local_identity().content_hash;

        // An authored compute/error carrying in-flight diagnostics, sitting in
        // the tree as ordinary data.
        let authored_data = entity_ecf::cbor_map! {
            "at" => entity_ecf::text("impl/attribution/point"),
            "code" => entity_ecf::text("not_found"),
            "message" => entity_ecf::text("unpinned impl prose")
        };
        let authored = Entity::new(TYPE_ERROR, entity_ecf::to_ecf(&authored_data)).unwrap();
        let authored_h = cs.put(authored).unwrap();
        li.set(&format!("/{}/app/data/x", TEST_PID), authored_h);

        // The subgraph root reads that path — SA-1 returns the error as a
        // *value* (compute/error is not a compute expression), so the engine's
        // minted-error arm never fires and the write goes down the result path.
        let lookup_h = cs.put(make_tree_lookup("app/data/x")).unwrap();
        li.set(&format!("/{}/app/expr/1", TEST_PID), lookup_h);

        // A *resolvable* installation grant: an unresolvable hash freezes the
        // subgraph with `installation_grant_invalid`, and no grant at all means
        // no capability, so the §7.2 tree read mints `permission_denied` — both
        // would exercise the minted arm instead of the value-form one.
        let grant = entity_capability::CapabilityToken {
            minted_under: None,
            grants: entity_capability::wildcard_handler_grant(),
            granter: entity_capability::Granter::Single(Hash::compute("test", b"granter")),
            grantee: Hash::compute("test", b"grantee"),
            parent: None,
            created_at: 0,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        };
        let grant_h = hold_local_grant(&cs, li.as_ref(), grant);

        let meta_data = entity_ecf::cbor_map! {
            "installation_grant" => Value::Bytes(grant_h.to_bytes().to_vec()),
            "installed_by" => Value::Bytes(Hash::compute("test", b"author").to_bytes().to_vec()),
            "result_path" => entity_ecf::text("app/results/1"),
            "root_expression" => Value::Bytes(lookup_h.to_bytes().to_vec()),
            "root_expression_path" => entity_ecf::text("app/expr/1"),
            "status" => entity_ecf::text("active")
        };
        let meta_h = cs
            .put(Entity::new(TYPE_SUBGRAPH, entity_ecf::to_ecf(&meta_data)).unwrap())
            .unwrap();
        li.set(
            &format!("/{}/system/compute/processes/test1", TEST_PID),
            meta_h,
        );
        arm_as_installed(
            &cs,
            &li,
            &format!("/{}/system/compute/processes/test1", TEST_PID),
            meta_h,
        )
        .await;

        let engine = armed_engine(cs.clone(), li.clone(), TEST_PID.to_string(), identity_hash);
        engine.dependency_index.add(
            &format!("/{}/app/data/x", TEST_PID),
            DependencyEntry {
                expression_uri: "app/expr/1".into(),
                subgraph_path: "system/compute/processes/test1".into(),
            },
        );

        let event = TreeChangeEvent {
            path: format!("/{}/app/data/x", TEST_PID),
            hash: authored_h,
            previous_hash: None,
            new_hash: Some(authored_h),
            change_type: entity_store::ChangeType::Modified,
            context: None,
        };
        let mut ctx = ExecutionContext::default();
        engine.on_tree_change_async(&event, &mut ctx).await.unwrap();

        let result_path = format!("/{}/app/results/1", TEST_PID);
        let written_h = li.get(&result_path).expect("result written");
        let written = cs
            .load(&written_h)
            .await
            .unwrap()
            .expect("result entity present");

        assert_eq!(written.entity_type, TYPE_ERROR);
        let data = decode_data(&written).expect("decodable");
        match &data {
            Value::Map(fields) => assert_eq!(
                fields.len(),
                1,
                "§2.4: materialized compute/error is code-only, got {fields:?}"
            ),
            other => panic!("error data must be a map, got {other:?}"),
        }
        assert_eq!(data_str(&data, "code").as_deref(), Some("not_found"));
        assert_eq!(
            written.content_hash,
            ComputeError::NotFound(String::new())
                .to_entity()
                .content_hash,
            "must converge with the minted code-only form for the same code"
        );
        assert_ne!(
            written_h, authored_h,
            "the diagnostic-carrying value must not be written verbatim"
        );
    }

    /// PROPOSAL-CROSS-IMPL-STANDARDIZATION-CATCHUP §1 regression — end-to-end
    /// bare-path → recompute. Locks in the invariant that
    /// `register_subgraph_dependencies` canonicalizes a bare lookup path
    /// (`app/data/x`) into the qualified form (`/peer/app/data/x`) at the
    /// dep-index entry, so a subsequent write at the canonical tree-write
    /// path matches and triggers recompute. Go found the verbatim-no-track
    /// shape pre-fix; this test prevents Rust from drifting back into it.
    #[tokio::test]
    async fn test_bare_path_lookup_canonicalized_at_registration_fires_recompute() {
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn entity_store::WritePipeline> = Arc::new(entity_store::Unhooked::new(
            Arc::new(MemoryLocationIndex::new()),
        ));
        let identity_hash = local_identity().content_hash;

        // Seed the dependency-target binding at the QUALIFIED path (where
        // tree-writes actually land per V7 §5.4).
        let lit = make_literal_int(42);
        let lit_h = cs.put(lit).unwrap();
        li.set(&format!("/{}/app/data/x", TEST_PID), lit_h);

        // Lookup expression carries a BARE path (`app/data/x`, relative
        // false/absent) — the case the proposal calls out.
        let lookup = make_tree_lookup("app/data/x");
        let lookup_h = cs.put(lookup.clone()).unwrap();
        li.set(&format!("/{}/app/expr/1", TEST_PID), lookup_h);

        let metadata = make_subgraph_metadata("app/expr/1", lookup_h, "app/results/1");
        let meta_h = cs.put(metadata).unwrap();
        li.set(
            &format!("/{}/system/compute/processes/test1", TEST_PID),
            meta_h,
        );
        arm_as_installed(
            &cs,
            &li,
            &format!("/{}/system/compute/processes/test1", TEST_PID),
            meta_h,
        )
        .await;

        let engine = armed_engine(cs.clone(), li.clone(), TEST_PID.to_string(), identity_hash);

        // Register through the real path — walker emits the bare path,
        // engine.register_dependency_paths canonicalizes at the index
        // entry. No manual `dependency_index.add` (which would mask the bug).
        let dep_paths = engine
            .dependency_paths("app/expr/1", &lookup)
            .await
            .unwrap();
        engine.register_dependency_paths("system/compute/processes/test1", "app/expr/1", dep_paths);

        // The dep-index entry MUST be keyed by the qualified path —
        // otherwise the change event below would not match.
        let qualified = format!("/{}/app/data/x", TEST_PID);
        let entries = engine.dependency_index.lookup(&qualified);
        assert_eq!(
            entries.len(),
            1,
            "bare-path dep MUST canonicalize to qualified form at registration"
        );

        // Fire a write at the canonical path; recompute must run.
        let event = TreeChangeEvent {
            path: qualified.clone(),
            hash: lit_h,
            previous_hash: None,
            new_hash: Some(lit_h),
            change_type: entity_store::ChangeType::Modified,
            context: None,
        };
        let mut ctx = ExecutionContext::default();
        engine.on_tree_change_async(&event, &mut ctx).await.unwrap();

        let result_path = format!("/{}/app/results/1", TEST_PID);
        assert!(
            li.get(&result_path).is_some(),
            "recompute MUST fire when a bare-path dep matches a write at its canonical form"
        );
    }

    #[tokio::test]
    async fn test_convergence_check() {
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn entity_store::WritePipeline> = Arc::new(entity_store::Unhooked::new(
            Arc::new(MemoryLocationIndex::new()),
        ));
        let identity_hash = local_identity().content_hash;

        // Store literal
        let lit = make_literal_int(42);
        let lit_h = cs.put(lit).unwrap();
        li.set(&format!("/{}/app/data/x", TEST_PID), lit_h);

        // Expression
        let lookup = make_tree_lookup("app/data/x");
        let lookup_h = cs.put(lookup.clone()).unwrap();
        li.set(&format!("/{}/app/expr/1", TEST_PID), lookup_h);

        // Subgraph
        let metadata = make_subgraph_metadata("app/expr/1", lookup_h, "app/results/1");
        let meta_h = cs.put(metadata).unwrap();
        li.set(
            &format!("/{}/system/compute/processes/test1", TEST_PID),
            meta_h,
        );
        arm_as_installed(
            &cs,
            &li,
            &format!("/{}/system/compute/processes/test1", TEST_PID),
            meta_h,
        )
        .await;

        let engine = armed_engine(cs.clone(), li.clone(), TEST_PID.to_string(), identity_hash);
        engine.dependency_index.add(
            &format!("/{}/app/data/x", TEST_PID),
            DependencyEntry {
                expression_uri: "app/expr/1".into(),
                subgraph_path: "system/compute/processes/test1".into(),
            },
        );

        let event = TreeChangeEvent {
            path: format!("/{}/app/data/x", TEST_PID),
            hash: lit_h,
            previous_hash: None,
            new_hash: Some(lit_h),
            change_type: entity_store::ChangeType::Modified,
            context: None,
        };

        // First evaluation — writes result
        let mut ctx = ExecutionContext::default();
        engine.on_tree_change_async(&event, &mut ctx).await.unwrap();
        let result_hash_1 = li.get(&format!("/{}/app/results/1", TEST_PID));
        assert!(result_hash_1.is_some());

        // Second evaluation with same data — convergence check should prevent new write
        // (The hash should be the same)
        let mut ctx2 = ExecutionContext::default();
        engine
            .on_tree_change_async(&event, &mut ctx2)
            .await
            .unwrap();
        let result_hash_2 = li.get(&format!("/{}/app/results/1", TEST_PID));
        assert_eq!(result_hash_1, result_hash_2);
    }

    #[tokio::test]
    async fn test_rebuild_index() {
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn entity_store::WritePipeline> = Arc::new(entity_store::Unhooked::new(
            Arc::new(MemoryLocationIndex::new()),
        ));
        let identity_hash = local_identity().content_hash;

        // Store a tree lookup expression
        let lookup = make_tree_lookup("app/data/x");
        let lookup_h = cs.put(lookup).unwrap();
        li.set(&format!("/{}/app/expr/1", TEST_PID), lookup_h);

        // Store subgraph metadata
        let metadata = make_subgraph_metadata("app/expr/1", lookup_h, "app/results/1");
        let meta_h = cs.put(metadata).unwrap();
        li.set(
            &format!("/{}/system/compute/processes/test1", TEST_PID),
            meta_h,
        );
        arm_as_installed(
            &cs,
            &li,
            &format!("/{}/system/compute/processes/test1", TEST_PID),
            meta_h,
        )
        .await;

        let engine = armed_engine(cs.clone(), li.clone(), TEST_PID.to_string(), identity_hash);

        // Rebuild should find the subgraph and register its dependency
        engine.rebuild_index_async().await.unwrap();

        let qualified = format!("/{}/app/data/x", TEST_PID);
        let entries = engine.dependency_index.lookup(&qualified);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].expression_uri, "app/expr/1");
    }

    /// A subgraph over `app/data/x` whose installation grant is `grant`,
    /// bound with its expression in `li`; returns the subgraph path.
    async fn install_over(
        cs: &Arc<dyn ContentStore>,
        li: Arc<dyn entity_store::WritePipeline>,
        grant: Hash,
    ) -> String {
        let lookup_h = cs.put(make_tree_lookup("app/data/x")).unwrap();
        li.set(&format!("/{}/app/expr/1", TEST_PID), lookup_h);
        let meta_data = entity_ecf::cbor_map! {
            "installation_grant" => Value::Bytes(grant.to_bytes().to_vec()),
            "installed_by" => Value::Bytes(Hash::compute("test", b"author").to_bytes().to_vec()),
            "result_path" => entity_ecf::text("app/results/1"),
            "root_expression" => Value::Bytes(lookup_h.to_bytes().to_vec()),
            "root_expression_path" => entity_ecf::text("app/expr/1"),
            "status" => entity_ecf::text("active")
        };
        let meta_h = cs
            .put(Entity::new(TYPE_SUBGRAPH, entity_ecf::to_ecf(&meta_data)).unwrap())
            .unwrap();
        let path = format!("/{}/system/compute/processes/test1", TEST_PID);
        li.set(&path, meta_h);
        arm_as_installed(cs, &li, &path, meta_h).await;
        path
    }

    async fn status_of(cs: &Arc<dyn ContentStore>, li: &dyn LocationIndex, path: &str) -> String {
        let e = cs.load(&li.get(path).unwrap()).await.unwrap().unwrap();
        data_str(&decode_data(&e).unwrap(), "status").unwrap()
    }

    /// ⛔ **An installation grant that has EXPIRED freezes the subgraph** (§7.2)
    /// — judged by §5.5's validity predicate on the millisecond clock. The
    /// check compared `expires_at` (ms) with the clock in SECONDS, so a grant
    /// that expired an hour ago read as live for another five decades and
    /// kept the subgraph evaluating. Control: a grant with no `expires_at`
    /// stays active. Driven through a real `NotifyingLocationIndex` write.
    #[tokio::test]
    async fn an_expired_installation_grant_freezes_the_subgraph() {
        use entity_store::WritePipeline;
        for expired in [false, true] {
            let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
            let index = Arc::new(entity_store::NotifyingLocationIndex::new(
                Arc::new(MemoryLocationIndex::new()),
                Arc::new(|_| {}),
            ));
            let now = entity_capability::wall_clock_ms();
            let token = entity_capability::CapabilityToken {
                minted_under: None,
                grants: entity_capability::wildcard_handler_grant(),
                granter: entity_capability::Granter::Single(Hash::compute("t", b"granter")),
                grantee: Hash::compute("t", b"grantee"),
                parent: None,
                created_at: now - 7_200_000,
                // An hour ago, in ms: past every skew allowance.
                expires_at: expired.then_some(now - 3_600_000),
                not_before: None,
                delegation_caveats: None,
                nonce: None,
            };
            let grant = hold_local_grant(&cs, index.as_ref(), token);
            let sg = install_over(&cs, index.clone(), grant).await;
            let engine = Arc::new(armed_engine(
                cs.clone(),
                index.clone(),
                TEST_PID.to_string(),
                local_identity().content_hash,
            ));
            engine.dependency_index.add(
                &format!("/{}/app/data/x", TEST_PID),
                DependencyEntry {
                    expression_uri: "app/expr/1".into(),
                    subgraph_path: "system/compute/processes/test1".into(),
                },
            );
            index.register_hook(engine.clone());
            let lit_h = cs.put(make_literal_int(42)).unwrap();
            let cascade = index
                .set_async(
                    &format!("/{}/app/data/x", TEST_PID),
                    lit_h,
                    ExecutionContext::default(),
                )
                .await;
            assert!(cascade.binding_committed);
            assert_eq!(
                status_of(&cs, index.as_ref(), &sg).await,
                if expired { "frozen" } else { "active" },
                "expired = {expired}: an expired installation grant evaluates nothing"
            );
        }
    }

    /// A two-link installation chain as install leaves one: root R, which
    /// THIS peer signed and recorded (-K), granting the installer; and T, the
    /// installer's delegation to the grantee, presented at install. Every
    /// link signed, its signature at the §3.5 pointer, every identity held.
    /// Returns `(R, T)`; T is the installation grant.
    fn hold_local_chain(cs: &Arc<dyn ContentStore>, li: &dyn LocationIndex) -> (Hash, Hash) {
        // `/*/*`, not `*`: a bare `*` canonicalizes in each link's own granter
        // frame (§5.5a), and the delegation would not attenuate.
        let mut grants = entity_capability::wildcard_handler_grant();
        grants[0].resources = entity_capability::PathScope::new(vec!["/*/*".into()]);
        let token = |grantee: Hash, parent: Option<Hash>| entity_capability::CapabilityToken {
            minted_under: None,
            grants: grants.clone(),
            granter: entity_capability::Granter::Single(Hash::compute("t", b"set below")),
            grantee,
            parent,
            created_at: 0,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        };
        let installer_kp = entity_crypto::Keypair::from_seed([0x12; 32]);
        let installer = installer_kp.peer_entity().unwrap();
        let root = hold_local_grant(cs, li, token(installer.content_hash, None));
        let grantee = cs
            .put(
                entity_crypto::Keypair::from_seed([0x13; 32])
                    .peer_entity()
                    .unwrap(),
            )
            .unwrap();
        let mut leaf = token(grantee, Some(root));
        leaf.granter = entity_capability::Granter::Single(installer.content_hash);
        let leaf = cs.put(leaf.to_entity().unwrap()).unwrap();
        let sig = entity_types::SignatureData {
            target: leaf,
            signer: installer.content_hash,
            signature: installer_kp.sign(&leaf.to_bytes()).to_vec(),
        }
        .to_entity()
        .unwrap();
        li.set(
            &entity_hash::invariant_signature_path(installer_kp.peer_id().as_str(), &leaf),
            cs.put(sig).unwrap(),
        );
        (root, leaf)
    }

    /// ⛔ **Compute proposal rows CR-1 and CR-2: a re-evaluation verifies its
    /// installation token before it runs, so a revoked installation STOPS.**
    /// A two-link chain ([`hold_local_chain`]), the subgraph evaluated once;
    /// then each of: the installation token T revoked, its root R revoked
    /// (*"or any link of its chain"*), R's issuance record dropped (CR-2). A
    /// dependency changes: the result path holds `installation_grant_invalid`
    /// and the subgraph is `frozen`; a further change writes nothing. Before:
    /// `grant_verdict` read expiry alone, and the subgraph re-evaluated under
    /// a revoked token forever. **CONTROL:** nothing ended → the re-evaluated
    /// result. **Mutation, measured:** the verification removed → every
    /// ended case re-evaluates (a result, `active`).
    #[tokio::test]
    async fn cr1_cr2_a_revoked_installation_stops() {
        #[derive(Debug, Clone, Copy)]
        enum End {
            Nothing,
            LeafRevoked,
            RootRevoked,
            RootRecordDropped,
        }
        for end in [
            End::Nothing,
            End::LeafRevoked,
            End::RootRevoked,
            End::RootRecordDropped,
        ] {
            let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
            let li: Arc<dyn entity_store::WritePipeline> = Arc::new(entity_store::Unhooked::new(
                Arc::new(MemoryLocationIndex::new()),
            ));
            let (root, leaf) = hold_local_chain(&cs, li.as_ref());
            let sg = install_over(&cs, li.clone(), leaf).await;
            let engine = armed_engine(
                cs.clone(),
                li.clone(),
                TEST_PID.to_string(),
                local_identity().content_hash,
            );
            let data_path = format!("/{}/app/data/x", TEST_PID);
            let result_path = format!("/{}/app/results/1", TEST_PID);
            engine.dependency_index.add(
                &data_path,
                DependencyEntry {
                    expression_uri: "app/expr/1".into(),
                    subgraph_path: "system/compute/processes/test1".into(),
                },
            );
            let change = |n: i64| {
                let h = cs.put(make_literal_int(n)).unwrap();
                li.set(&data_path, h);
                TreeChangeEvent {
                    path: data_path.clone(),
                    hash: h,
                    previous_hash: None,
                    new_hash: Some(h),
                    change_type: entity_store::ChangeType::Modified,
                    context: None,
                }
            };
            engine
                .on_tree_change_async(&change(1), &mut ExecutionContext::default())
                .await
                .expect("the first evaluation");
            let first = li
                .get(&result_path)
                .expect("PREMISE: a result before the end");
            let premise = cs.load(&first).await.unwrap().unwrap();
            assert_ne!(
                premise.entity_type, TYPE_ERROR,
                "{end:?}: PREMISE: the installation verifies before it is ended"
            );

            let marker = |h: &Hash| entity_hash::revocation_marker_path(TEST_PID, h);
            match end {
                End::Nothing => {}
                End::LeafRevoked => li.set(&marker(&leaf), leaf),
                End::RootRevoked => li.set(&marker(&root), root),
                End::RootRecordDropped => {
                    li.remove(&entity_hash::issuance_record_path(TEST_PID, &root));
                }
            }
            engine
                .on_tree_change_async(&change(2), &mut ExecutionContext::default())
                .await
                .expect("re-evaluates or freezes");
            let written = cs
                .load(&li.get(&result_path).unwrap())
                .await
                .unwrap()
                .unwrap();
            let code = decode_data(&written).and_then(|d| data_str(&d, "code"));
            if let End::Nothing = end {
                assert_eq!(
                    (
                        written.entity_type.as_str(),
                        status_of(&cs, li.as_ref(), &sg).await
                    ),
                    (TYPE_RESULT, "active".to_string()),
                    "CONTROL: nothing ended → the re-evaluated result"
                );
                continue;
            }
            assert_eq!(
                (code.as_deref(), status_of(&cs, li.as_ref(), &sg).await),
                (Some("installation_grant_invalid"), "frozen".to_string()),
                "{end:?}: an ended installation evaluates nothing more"
            );
            let frozen_at = li.get(&result_path);
            engine
                .on_tree_change_async(&change(3), &mut ExecutionContext::default())
                .await
                .expect("a frozen subgraph is passed over");
            assert_eq!(
                li.get(&result_path),
                frozen_at,
                "{end:?}: a frozen subgraph writes nothing on a further change"
            );
        }
    }

    /// ⛔ **An awaited write whose subgraph's installation grant is held and
    /// cannot be READ halts the cascade `(500, storage_error)` and does NOT
    /// freeze the subgraph** (step 4). Before: the failed read was *grant not
    /// found*, which froze it `installation_grant_invalid` — permanently, over
    /// a grant that is held. Control: a grant NOT held does freeze, as §7.2
    /// says. Driven through a real `NotifyingLocationIndex` write.
    #[tokio::test]
    async fn an_unreadable_installation_grant_halts_and_does_not_freeze() {
        use entity_store::WritePipeline;
        for held in [false, true] {
            let cold = Arc::new(entity_store::testing::ColdBodiesStore::new());
            let cs: Arc<dyn ContentStore> = cold.clone();
            let index = Arc::new(entity_store::NotifyingLocationIndex::new(
                Arc::new(MemoryLocationIndex::new()),
                Arc::new(|_| {}),
            ));
            let grant = if held {
                let token = entity_capability::CapabilityToken {
                    minted_under: None,
                    grants: entity_capability::wildcard_handler_grant(),
                    granter: entity_capability::Granter::Single(Hash::compute("t", b"granter")),
                    grantee: Hash::compute("t", b"grantee"),
                    parent: None,
                    created_at: 0,
                    expires_at: None,
                    not_before: None,
                    delegation_caveats: None,
                    nonce: None,
                };
                let h = cs.put(token.to_entity().unwrap()).unwrap();
                cold.make_unreadable(h);
                h
            } else {
                Hash::compute("t", b"a grant never stored")
            };
            let sg = install_over(&cs, index.clone(), grant).await;
            let engine = Arc::new(armed_engine(
                cs.clone(),
                index.clone(),
                TEST_PID.to_string(),
                local_identity().content_hash,
            ));
            engine.dependency_index.add(
                &format!("/{}/app/data/x", TEST_PID),
                DependencyEntry {
                    expression_uri: "app/expr/1".into(),
                    subgraph_path: "system/compute/processes/test1".into(),
                },
            );
            index.register_hook(engine.clone());
            let lit_h = cs.put(make_literal_int(42)).unwrap();
            let cascade = index
                .set_async(
                    &format!("/{}/app/data/x", TEST_PID),
                    lit_h,
                    ExecutionContext::default(),
                )
                .await;
            assert!(cascade.binding_committed);
            let errored: Vec<_> = cascade
                .consumers_errored
                .iter()
                .map(|h| (h.consumer_name.as_str(), h.error_code, h.wire_code.as_str()))
                .collect();
            if held {
                assert_eq!(
                    errored,
                    vec![(REACTIVE, 500, "storage_error")],
                    "an unreadable grant must halt"
                );
                assert_eq!(
                    status_of(&cs, index.as_ref(), &sg).await,
                    "active",
                    "a held grant that could not be read froze the subgraph"
                );
            } else {
                assert!(cascade.is_complete(), "control: {cascade:?}");
                assert_eq!(
                    status_of(&cs, index.as_ref(), &sg).await,
                    "frozen",
                    "control"
                );
            }
        }
    }

    /// ⛔ **A body the expression reads while it re-evaluates, held and not
    /// READABLE, halts the cascade `(500, storage_error)` and the result is
    /// left as it was** (step 5 (c): the evaluator runs under
    /// `load_for_sync_walk`). Before: the synchronous evaluator read it as
    /// absent, evaluated the lookup `not_found` and WROTE that error over the
    /// result. Control: a readable body re-evaluates.
    #[tokio::test]
    async fn an_unreadable_body_the_expression_reads_halts_and_keeps_the_result() {
        let cold = Arc::new(entity_store::testing::ColdBodiesStore::new());
        let cs: Arc<dyn ContentStore> = cold.clone();
        let li: Arc<dyn entity_store::WritePipeline> = Arc::new(entity_store::Unhooked::new(
            Arc::new(MemoryLocationIndex::new()),
        ));
        let token = entity_capability::CapabilityToken {
            minted_under: None,
            grants: entity_capability::wildcard_handler_grant(),
            granter: entity_capability::Granter::Single(Hash::compute("t", b"granter")),
            grantee: Hash::compute("t", b"grantee"),
            parent: None,
            created_at: 0,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        };
        let grant = hold_local_grant(&cs, li.as_ref(), token);
        install_over(&cs, li.clone(), grant).await;
        let engine = armed_engine(
            cs.clone(),
            li.clone(),
            TEST_PID.to_string(),
            local_identity().content_hash,
        );
        let data_path = format!("/{}/app/data/x", TEST_PID);
        engine.dependency_index.add(
            &data_path,
            DependencyEntry {
                expression_uri: "app/expr/1".into(),
                subgraph_path: "system/compute/processes/test1".into(),
            },
        );
        let result_path = format!("/{}/app/results/1", TEST_PID);
        let changed = |h: Hash| TreeChangeEvent {
            path: data_path.clone(),
            hash: h,
            previous_hash: None,
            new_hash: Some(h),
            change_type: entity_store::ChangeType::Modified,
            context: None,
        };

        // Control: a readable body re-evaluates to its value.
        let forty_two = cs.put(make_literal_int(42)).unwrap();
        li.set(&data_path, forty_two);
        engine
            .on_tree_change_async(&changed(forty_two), &mut ExecutionContext::default())
            .await
            .expect("control: a readable body re-evaluates");
        let first = li.get(&result_path).expect("control: a result was written");
        let written = cs.load(&first).await.unwrap().unwrap();
        assert_ne!(written.entity_type, TYPE_ERROR, "control: {written:?}");

        let forty_three = cs.put(make_literal_int(43)).unwrap();
        li.set(&data_path, forty_three);
        cold.make_unreadable(forty_three);
        let halted = engine
            .on_tree_change_async(&changed(forty_three), &mut ExecutionContext::default())
            .await
            .expect_err("an unreadable body was evaluated as absent");
        assert_eq!(
            (halted.error_code, halted.wire_code.as_str()),
            (500, "storage_error")
        );
        assert_eq!(
            li.get(&result_path),
            Some(first),
            "an unreadable body was read as absent and its `not_found` written over the result"
        );
    }

    /// ⛔ **CR-3 (compute Am. 1 §9.1, `EXTENSION-COMPUTE` 3.40 §7.2): a read the
    /// store did not complete DURING the installation token's verification
    /// freezes nothing and writes nothing** — the re-evaluation halts `(500,
    /// storage_error)`, the subgraph stays `active` and the result path keeps
    /// what it held, so the next trigger verifies again. A refusal is the
    /// store's answer and freezes; a failed read is no answer. Driven with a
    /// token that verifies here (signed, its signature at the §3.5 pointer, its
    /// -K record bound) whose SIGNATURE body is held and cannot be read: the
    /// verification itself, not the grant read before it
    /// (`an_unreadable_installation_grant_halts_and_does_not_freeze`), meets
    /// the failure. **Control:** the same store, readable, re-evaluates and
    /// writes the result.
    #[tokio::test]
    async fn cr3_a_failed_read_in_the_verification_freezes_nothing_and_writes_nothing() {
        let cold = Arc::new(entity_store::testing::ColdBodiesStore::new());
        let cs: Arc<dyn ContentStore> = cold.clone();
        let li: Arc<dyn entity_store::WritePipeline> = Arc::new(entity_store::Unhooked::new(
            Arc::new(MemoryLocationIndex::new()),
        ));
        let token = entity_capability::CapabilityToken {
            minted_under: None,
            grants: entity_capability::wildcard_handler_grant(),
            granter: entity_capability::Granter::Single(Hash::compute("t", b"granter")),
            grantee: Hash::compute("t", b"grantee"),
            parent: None,
            created_at: 0,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        };
        let grant = hold_local_grant(&cs, li.as_ref(), token);
        let subgraph = install_over(&cs, li.clone(), grant).await;
        let engine = armed_engine(
            cs.clone(),
            li.clone(),
            TEST_PID.to_string(),
            local_identity().content_hash,
        );
        let data_path = format!("/{}/app/data/x", TEST_PID);
        engine.dependency_index.add(
            &data_path,
            DependencyEntry {
                expression_uri: "app/expr/1".into(),
                subgraph_path: "system/compute/processes/test1".into(),
            },
        );
        let result_path = format!("/{}/app/results/1", TEST_PID);
        let changed = |h: Hash| TreeChangeEvent {
            path: data_path.clone(),
            hash: h,
            previous_hash: None,
            new_hash: Some(h),
            change_type: entity_store::ChangeType::Modified,
            context: None,
        };

        // Control: the token verifies, so the re-evaluation runs and writes.
        let forty_two = cs.put(make_literal_int(42)).unwrap();
        li.set(&data_path, forty_two);
        engine
            .on_tree_change_async(&changed(forty_two), &mut ExecutionContext::default())
            .await
            .expect("control: a verifying token re-evaluates");
        let first = li.get(&result_path).expect("control: a result was written");

        // The signature the verification reads is held and cannot be read.
        let sig = li
            .get(&entity_hash::invariant_signature_path(TEST_PID, &grant))
            .expect("the fixture bound the signature pointer");
        cold.make_unreadable(sig);
        let forty_three = cs.put(make_literal_int(43)).unwrap();
        li.set(&data_path, forty_three);
        let halted = engine
            .on_tree_change_async(&changed(forty_three), &mut ExecutionContext::default())
            .await
            .expect_err("⛔ a read the verification could not complete was judged");
        assert_eq!(
            (halted.error_code, halted.wire_code.as_str()),
            (500, "storage_error"),
            "assert the PAIR: a failed read halts, never a refusal"
        );
        assert_eq!(
            status_of(&cs, li.as_ref(), &subgraph).await,
            "active",
            "⛔ CR-3: a failed read is no answer and freezes nothing"
        );
        assert_eq!(
            li.get(&result_path),
            Some(first),
            "⛔ CR-3: the halted re-evaluation wrote to the result path"
        );
    }

    /// ⛔ Step 5 (d1): **a reactive `store` binds once, the value the whole
    /// evaluation computes.** The evaluator runs under `read_ahead`; a pass
    /// that has missed a body evaluated `store`'s value as an error (written
    /// code-only, §3.5 SA-9) and bound it before the next pass bound the real
    /// one.
    #[tokio::test]
    async fn a_reactive_store_binds_once_across_the_read_ahead() {
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let probe = Arc::new(entity_store::testing::ScopeProbe::new());
        let li: Arc<dyn entity_store::WritePipeline> =
            Arc::new(entity_store::Unhooked::new(probe.clone()));
        let put = |ty: &str, data: Value| {
            cs.put(Entity::new(ty, entity_ecf::to_ecf(&data)).unwrap())
                .unwrap()
        };
        let one = put(
            TYPE_LITERAL,
            entity_ecf::cbor_map! { "value" => entity_ecf::integer(1) },
        );
        let two = put(
            TYPE_LITERAL,
            entity_ecf::cbor_map! { "value" => entity_ecf::integer(2) },
        );
        let sum = put(
            TYPE_ARITHMETIC,
            entity_ecf::cbor_map! {
                "left" => Value::Bytes(one.to_bytes().to_vec()),
                "op" => entity_ecf::text("add"),
                "right" => Value::Bytes(two.to_bytes().to_vec())
            },
        );
        let out = put(
            TYPE_LITERAL,
            entity_ecf::cbor_map! { "value" => entity_ecf::text("app/out") },
        );
        let store = put(
            TYPE_APPLY,
            entity_ecf::cbor_map! {
                "args" => Value::Map(vec![
                    (Value::Text("path".into()), Value::Bytes(out.to_bytes().to_vec())),
                    (Value::Text("value".into()), Value::Bytes(sum.to_bytes().to_vec())),
                ]),
                "operation" => entity_ecf::text("eval"),
                "path" => entity_ecf::text(crate::builtins::BUILTIN_STORE)
            },
        );
        li.set(&format!("/{}/app/expr/1", TEST_PID), store);
        // ⛔ A-67 §15.4: a re-evaluation reads a held program node only where
        // the installation grant may `get` it.
        for (i, h) in [one, two, sum, out].into_iter().enumerate() {
            li.set(&format!("/{}/app/program/{i}", TEST_PID), h);
        }
        let token = entity_capability::CapabilityToken {
            minted_under: None,
            grants: entity_capability::wildcard_handler_grant(),
            granter: entity_capability::Granter::Single(Hash::compute("t", b"granter")),
            grantee: Hash::compute("t", b"grantee"),
            parent: None,
            created_at: 0,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        };
        let grant = hold_local_grant(&cs, li.as_ref(), token);
        let meta = put(
            TYPE_SUBGRAPH,
            entity_ecf::cbor_map! {
                "installation_grant" => Value::Bytes(grant.to_bytes().to_vec()),
                "installed_by" => Value::Bytes(Hash::compute("test", b"author").to_bytes().to_vec()),
                "result_path" => entity_ecf::text("app/results/1"),
                "root_expression" => Value::Bytes(store.to_bytes().to_vec()),
                "root_expression_path" => entity_ecf::text("app/expr/1"),
                "status" => entity_ecf::text("active")
            },
        );
        li.set(
            &format!("/{}/system/compute/processes/test1", TEST_PID),
            meta,
        );
        arm_as_installed(
            &cs,
            &li,
            &format!("/{}/system/compute/processes/test1", TEST_PID),
            meta,
        )
        .await;
        let engine = armed_engine(
            cs.clone(),
            li.clone(),
            TEST_PID.to_string(),
            local_identity().content_hash,
        );
        let data_path = format!("/{}/app/data/x", TEST_PID);
        engine.dependency_index.add(
            &data_path,
            DependencyEntry {
                expression_uri: "app/expr/1".into(),
                subgraph_path: "system/compute/processes/test1".into(),
            },
        );
        let h = cs.put(make_literal_int(5)).unwrap();
        let event = TreeChangeEvent {
            path: data_path,
            hash: h,
            previous_hash: None,
            new_hash: Some(h),
            change_type: entity_store::ChangeType::Modified,
            context: None,
        };
        engine
            .on_tree_change_async(&event, &mut ExecutionContext::default())
            .await
            .expect("re-evaluates");
        let out_path = format!("/{}/app/out", TEST_PID);
        let writes: Vec<_> = probe
            .writes()
            .into_iter()
            .filter(|(p, _)| *p == out_path)
            .collect();
        assert_eq!(writes.len(), 1, "store bound more than once: {writes:?}");
        let bound = li.get(&out_path).expect("bound");
        let entity = cs.load(&bound).await.unwrap().expect("held");
        assert_eq!(entity.entity_type, "primitive/any", "{entity:?}");
    }

    /// `add(1, 2)` installed at `app/expr/1`, its operands bound at
    /// `app/program/{1,2}`, re-evaluated under an installation grant reading
    /// `resources`; the entity written at the result path.
    async fn reevaluate_add_under(resources: entity_capability::PathScope) -> Entity {
        let mut grants = entity_capability::wildcard_handler_grant();
        grants[0].resources = resources;
        reevaluate_add(grants).await
    }

    /// [`reevaluate_add_under`]'s fixture under an installation grant of
    /// `grants` this peer signed and recorded ([`hold_local_grant`]), so it
    /// verifies and its frame resolves to this peer.
    async fn reevaluate_add(grants: Vec<entity_capability::GrantEntry>) -> Entity {
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn entity_store::WritePipeline> = Arc::new(entity_store::Unhooked::new(
            Arc::new(MemoryLocationIndex::new()),
        ));
        let one = cs.put(make_literal_int(1)).unwrap();
        let two = cs.put(make_literal_int(2)).unwrap();
        li.set(&format!("/{}/app/program/1", TEST_PID), one);
        li.set(&format!("/{}/app/program/2", TEST_PID), two);
        let add = cs
            .put(
                Entity::new(
                    TYPE_ARITHMETIC,
                    entity_ecf::to_ecf(&entity_ecf::cbor_map! {
                        "left" => Value::Bytes(one.to_bytes().to_vec()),
                        "op" => entity_ecf::text("add"),
                        "right" => Value::Bytes(two.to_bytes().to_vec())
                    }),
                )
                .unwrap(),
            )
            .unwrap();
        li.set(&format!("/{}/app/expr/1", TEST_PID), add);
        let token = entity_capability::CapabilityToken {
            minted_under: None,
            grants,
            // Set to this peer by `hold_local_grant`.
            granter: entity_capability::Granter::Single(Hash::compute("t", b"granter")),
            grantee: Hash::compute("t", b"grantee"),
            parent: None,
            created_at: 0,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        };
        let grant = hold_local_grant(&cs, li.as_ref(), token);
        let meta = cs
            .put(
                Entity::new(
                    TYPE_SUBGRAPH,
                    entity_ecf::to_ecf(&entity_ecf::cbor_map! {
                        "installation_grant" => Value::Bytes(grant.to_bytes().to_vec()),
                        "installed_by" => Value::Bytes(Hash::compute("test", b"author").to_bytes().to_vec()),
                        "result_path" => entity_ecf::text("app/results/1"),
                        "root_expression" => Value::Bytes(add.to_bytes().to_vec()),
                        "root_expression_path" => entity_ecf::text("app/expr/1"),
                        "status" => entity_ecf::text("active")
                    }),
                )
                .unwrap(),
            )
            .unwrap();
        li.set(
            &format!("/{}/system/compute/processes/test1", TEST_PID),
            meta,
        );
        arm_as_installed(
            &cs,
            &li,
            &format!("/{}/system/compute/processes/test1", TEST_PID),
            meta,
        )
        .await;
        let engine = armed_engine(
            cs.clone(),
            li.clone(),
            TEST_PID.to_string(),
            local_identity().content_hash,
        );
        let data_path = format!("/{}/app/data/x", TEST_PID);
        engine.dependency_index.add(
            &data_path,
            DependencyEntry {
                expression_uri: "app/expr/1".into(),
                subgraph_path: "system/compute/processes/test1".into(),
            },
        );
        let h = cs.put(make_literal_int(5)).unwrap();
        let event = TreeChangeEvent {
            path: data_path,
            hash: h,
            previous_hash: None,
            new_hash: Some(h),
            change_type: entity_store::ChangeType::Modified,
            context: None,
        };
        engine
            .on_tree_change_async(&event, &mut ExecutionContext::default())
            .await
            .expect("re-evaluates");
        let written = li
            .get(&format!("/{}/app/results/1", TEST_PID))
            .expect("a result was written");
        cs.load(&written).await.unwrap().expect("held")
    }

    /// ⛔ **-G Am. 1 G4 on the reactive road: the budget is the constraint of
    /// the entry install matched, never the first entry that carries one.**
    /// -G §1's split, on `system/compute`: B first in `grants`, scoped to
    /// another peer, carries a loose `max_compute_operations`; A covers this
    /// peer and carries `1`. Dispatch matched A at install, so the
    /// re-evaluation of `add(1, 2)` exhausts its budget. The old walk took B's
    /// budget, the first `system/compute` constraint in `grants`, and
    /// evaluated: an installer's narrow budget bypassed reactively, §7.4's
    /// *constraint escalation*.
    ///
    /// **Premise:** A alone exhausts. **Control:** B's `peers` absent (this
    /// peer) and B first: B is the entry install matched, and its budget
    /// evaluates. **Mutation, measured:** restore the first-constraint walk;
    /// the split goes red (a `compute/result`).
    /// ⛔ **core `-G` Amendment 3 row G-7: a reactive re-evaluation applies the
    /// terms of the entry its installation matched** — split by RESOURCE, as
    /// the row states it. Entry A authorizes `system/compute` `install` at the
    /// root path with a loose `max_compute_operations`; entry B, for another
    /// resource (`app/other/*`), carries `1`. A dependency changes: the
    /// re-evaluation **completes** under A's budget. The kernels that took the
    /// tightest limit across every entry applied B's, which authorized nothing
    /// this installation does. **Control:** the two limits exchanged (A `1`,
    /// B loose) → `budget_exhausted`.
    #[tokio::test]
    async fn g7_a_reactive_budget_is_the_authorizing_entrys_not_the_tightest() {
        let budget = |ops: u64| {
            Some(std::collections::BTreeMap::from([(
                "system/compute".to_string(),
                Value::Map(vec![(
                    entity_ecf::text("max_compute_operations"),
                    Value::Integer(ops.into()),
                )]),
            )]))
        };
        let wide = entity_capability::wildcard_handler_grant().remove(0);
        let entry = |ops: u64, resources: &str| entity_capability::GrantEntry {
            resources: entity_capability::PathScope::new(vec![resources.into()]),
            constraints: budget(ops),
            ..wide.clone()
        };
        let reads = entity_capability::GrantEntry {
            handlers: entity_capability::PathScope::new(vec!["system/tree".into()]),
            ..wide.clone()
        };
        let row = reevaluate_add(vec![
            entry(1_000, "/*/*"),
            entry(1, "app/other/*"),
            reads.clone(),
        ])
        .await;
        assert_eq!(
            row.entity_type, TYPE_RESULT,
            "G-7: the authorizing entry's budget, never the tightest across entries: {row:?}"
        );
        let control =
            reevaluate_add(vec![entry(1, "/*/*"), entry(1_000, "app/other/*"), reads]).await;
        assert_eq!(
            (
                control.entity_type.clone(),
                decode_data(&control).and_then(|d| data_str(&d, "code"))
            ),
            (TYPE_ERROR.to_string(), Some("budget_exhausted".to_string())),
            "CONTROL: the authorizing entry's 1 exhausts"
        );
    }

    #[tokio::test]
    async fn a_reactive_budget_is_the_entry_install_matched_not_the_first_compute_constraint() {
        let budget = |ops: u64| {
            Some(std::collections::BTreeMap::from([(
                "system/compute".to_string(),
                Value::Map(vec![(
                    entity_ecf::text("max_compute_operations"),
                    Value::Integer(ops.into()),
                )]),
            )]))
        };
        let wide = entity_capability::wildcard_handler_grant().remove(0);
        let other_peer = entity_crypto::Keypair::from_seed([0x22; 32])
            .peer_id()
            .to_string();
        let a = entity_capability::GrantEntry {
            constraints: budget(1),
            ..wide.clone()
        };
        let b_away = entity_capability::GrantEntry {
            peers: Some(entity_capability::IdScope::new(vec![other_peer])),
            constraints: budget(1_000_000),
            ..wide.clone()
        };
        let b_here = entity_capability::GrantEntry {
            peers: None,
            ..b_away.clone()
        };
        // The operand reads: an entry carrying `system/compute` is unreadable
        // to `system/tree` (S-13), so the reads need one of their own. Scoped
        // to `system/tree`, so install can match none of it.
        let reads = entity_capability::GrantEntry {
            handlers: entity_capability::PathScope::new(vec!["system/tree".into()]),
            ..wide.clone()
        };
        let code_of = |e: &Entity| {
            (
                e.entity_type.clone(),
                decode_data(e).and_then(|d| data_str(&d, "code")),
            )
        };
        let exhausted = (TYPE_ERROR.to_string(), Some("budget_exhausted".to_string()));

        let premise = reevaluate_add(vec![a.clone(), reads.clone()]).await;
        assert_eq!(
            code_of(&premise),
            exhausted,
            "PREMISE: A's budget of 1 exhausts"
        );

        let split = reevaluate_add(vec![b_away, a.clone(), reads.clone()]).await;
        assert_eq!(
            code_of(&split),
            exhausted,
            "G4: dispatch matched A at install, so A's budget binds, not B's"
        );

        let control = reevaluate_add(vec![b_here, a, reads]).await;
        assert_eq!(
            control.entity_type, TYPE_RESULT,
            "CONTROL: B matches this peer and is first, so its budget binds: {control:?}"
        );
    }

    /// ⛔ **A-67 §15.4 on the reactive road: a re-evaluation reads a held
    /// program node only where the installation grant may `get` it.** Install
    /// admits nothing by holding. Control: the grant reading the operands
    /// evaluates.
    #[tokio::test]
    async fn a_reevaluation_reads_its_program_only_where_the_installation_grant_may() {
        let full = reevaluate_add_under(entity_capability::PathScope::all()).await;
        assert_eq!(full.entity_type, TYPE_RESULT, "control: {full:?}");
        let excluded = reevaluate_add_under(entity_capability::PathScope::with_exclude(
            vec!["*".into()],
            vec!["app/program/*".into()],
        ))
        .await;
        let code = decode_data(&excluded).and_then(|d| data_str(&d, "code"));
        assert_eq!(
            (excluded.entity_type.as_str(), code.as_deref()),
            (TYPE_ERROR, Some("not_found")),
            "{excluded:?}"
        );
    }

    /// ⛔ **The boot rebuild refuses over a subgraph it could not READ, and
    /// leaves the index as it was** (step 4): the synchronous rebuild skips
    /// it, so it never re-evaluates. Control: readable, it registers one.
    #[tokio::test]
    async fn the_awaited_rebuild_refuses_over_an_unreadable_subgraph() {
        let cold = Arc::new(entity_store::testing::ColdBodiesStore::new());
        let cs: Arc<dyn ContentStore> = cold.clone();
        let li: Arc<dyn entity_store::WritePipeline> = Arc::new(entity_store::Unhooked::new(
            Arc::new(MemoryLocationIndex::new()),
        ));
        let sg = install_over(&cs, li.clone(), Hash::compute("t", b"grant")).await;
        let engine = armed_engine(
            cs.clone(),
            li.clone(),
            TEST_PID.to_string(),
            local_identity().content_hash,
        );
        assert_eq!(engine.rebuild_index_async().await.unwrap(), 1, "control");
        // Two entries for the one subgraph: `app/data/x`, and the root path
        // itself (K1).
        assert_eq!(engine.dependency_index.len(), 2, "control");

        cold.make_unreadable(li.get(&sg).unwrap());
        let rebuilt = engine.rebuild_index_async().await;
        assert!(
            rebuilt.is_err(),
            "an unreadable subgraph was skipped: {rebuilt:?}"
        );
        assert_eq!(
            engine.dependency_index.len(),
            2,
            "a refused rebuild touched the index"
        );
    }
}
