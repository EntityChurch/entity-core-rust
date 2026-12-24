//! Compute expression evaluator (§4.1).
//!
//! Decomposed into category submodules:
//!
//!   * [`lookup`]     — `compute/literal`, `compute/lookup/{scope,tree,hash}`
//!   * [`apply`]      — `compute/apply` closure + handler dispatch
//!   * [`control`]    — `compute/{if,let,lambda}`
//!   * [`ops`]        — `compute/{arithmetic,compare,logic}` + pure math
//!   * [`construct`]  — `compute/{field,construct}`
//!   * [`scope`]      — closure scope serialize / load / parse
//!
//! This module owns the entry point ([`evaluate`]), the trampoline that
//! flattens tail calls to O(1) depth, the [`EvalContext`] threaded through
//! every evaluator, and a handful of cross-cutting helpers
//! ([`eval_hash_ref`], [`compute_value_to_cbor`], [`canonical_sorted_pairs`],
//! [`qualify_path`], [`resolve_relative_path`]).

use std::collections::{HashMap, HashSet};

use ciborium::Value;
use entity_entity::Entity;
use entity_hash::Hash;
use entity_store::{ContentStore, LocationEntry, LocationIndex};

use crate::resolve::resolve;
use crate::types::*;

mod apply;
mod construct;
mod control;
mod lookup;
mod ops;
mod scope;

// Bring submodule expression evaluators into local scope so `evaluate_inner`
// dispatches without per-call qualification, and so the test module under
// `mod tests` reaches them via `use super::*`.
use apply::eval_apply;
use construct::{eval_construct, eval_field, eval_index, eval_length};
use control::{eval_if, eval_lambda, eval_let};
use lookup::{eval_literal, eval_lookup_hash, eval_lookup_scope, eval_lookup_tree};
use ops::{eval_arithmetic, eval_compare, eval_logic};

// External crates depend on these by name as `crate::eval::*` — re-export.
pub use ops::{apply_arithmetic, apply_compare};
// v3.19b: scope load is shared by builtins (filter/map/fold closures).
pub(crate) use scope::load_scope as load_scope_kind_tagged;
pub(crate) use scope::parse_closure_entity;
// v3.19c α: the kind-tagged construct encoder is gone — construct
// produces bare V7 §1.4 form directly (`encode_construct_field_bare` in
// `eval/construct.rs`); the prior `load_scope_kind_tagged_encode` re-export is
// withdrawn.

// ---------------------------------------------------------------------------
// EvalContext — evaluation context threaded through calls
// ---------------------------------------------------------------------------

/// Handler dispatch callback type for compute/apply handler mode.
///
/// Arguments: `(handler_path, operation, resource, params, capability_override)`.
///
/// `resource` is the resolved value of `compute/apply.resource` (F1, v3.10) —
/// passed to the constructed EXECUTE so the dispatch chain runs full-resolution
/// scope checks. `None` means no resource field on the EXECUTE (handler+operation
/// coverage only; same as omitting `resource` from `compute/apply`).
///
/// `capability_override` is `None` to use `ctx.capability`, or `Some(entity)`
/// to use the resolved value of `compute/apply.capability` (§3.2 voluntary
/// restriction). Dual-check enforcement against `ctx.capability` AT FULL
/// RESOLUTION happens at the call site before invoking this — see F2.
pub type DispatchExecuteFn<'a> = Box<
    dyn Fn(
            &str,
            &str,
            Option<entity_capability::ResourceTarget>,
            Entity,
            Option<Entity>,
        ) -> ComputeValue
        + 'a,
>;

/// ⛔ **The evaluator's tree: every index read and every `store` bind, in
/// program order.** An awaited caller runs the synchronous evaluator once per
/// read-ahead pass, so a tree read must answer every pass what it answered
/// the first, and a bind is made once — or a read ahead of a `store` sees the
/// store's own write in the next pass, and the store then writes again with a
/// different value. The roads that evaluate supply [`crate::tree_effects`]'s.
pub trait TreeAccess {
    /// The hash bound at `path` (qualified). `recordable` is whether the pass
    /// has read everything it asked for so far, so the answer is the last
    /// pass's (`EvalContext::may_effect`).
    fn get(&self, path: &str, recordable: bool) -> Option<Hash>;

    /// Bind `path → hash` through the write pipeline (SA-10): `true` once
    /// the binding has committed, else the refusal as a `compute/error`
    /// value. Called only when the pass may make an effect.
    fn bind(&self, path: &str, hash: Hash) -> ComputeValue;

    /// Whether a bind this pass made is still waiting: the pass makes no
    /// further effect, and runs again once it lands.
    fn waiting(&self) -> bool;
}

/// A synchronous read of a body by hash: `None` when it is not there (or, under
/// `entity_store::load_for_sync_walk`, not loaded yet).
pub type BodyResolver<'a> = &'a dyn Fn(&Hash) -> Option<Entity>;

/// A synchronous listing of the index under a prefix (qualified), in path
/// order: under a read-ahead, `entity_store::ReadAhead::list`, so a listing
/// that would wait marks the pass incomplete and one that fails refuses the
/// evaluation (`500`), never an empty one read as *bound nowhere*.
pub type ListingResolver<'a> = &'a dyn Fn(&str) -> Vec<LocationEntry>;

pub struct EvalContext<'a> {
    pub content_store: &'a dyn ContentStore,
    pub location_index: &'a dyn LocationIndex,
    pub included: &'a HashMap<Hash, Entity>,
    pub local_peer_id: &'a str,
    /// The eval authority — authorizes every impure operation in the expression.
    /// Sources per §6.1 of PROPOSAL-ENTITY-NATIVE-HANDLER-DISPATCH:
    ///   - Explicit eval: caller's capability
    ///   - Reactive re-eval: installation grant
    ///   - Entity-native dispatch: handler grant
    pub capability: Option<&'a entity_capability::CapabilityToken>,
    /// The external caller's capability — separate from `capability` for entity-native
    /// dispatch where `capability` is the handler grant. Used for voluntary restriction
    /// (compute/apply `capability` field) and history attribution (emit pathway).
    /// Absent for explicit eval (caller cap == ctx.capability) and reactive (autonomous).
    pub caller_capability: Option<&'a entity_capability::CapabilityToken>,
    /// ⛔ **The ceiling on an act on the caller's behalf — on the ENTITY-NATIVE
    /// road, the handler's serve bound** (core 0.8.4.20 §6.1; `-C` Am. 10 row
    /// 70): its `max_scope` when declared, its grant when not. A `compute/apply`
    /// that supplies a capability is that act, and this bounds it; `capability`,
    /// the handler grant, bounds what the handler does for itself. `None` off
    /// that road, where the ceiling stays the evaluation's capability.
    pub(crate) caller_behalf_ceiling: Option<&'a entity_capability::ServeBound>,
    pub encountered: HashMap<Hash, Entity>,
    // ⛔ `constructed_in_flight` (a construct's typed fields keyed by the
    // record's CONTENT hash) is withdrawn: a byte-identical record read from
    // the tree, or a bare hash equal to one, took the in-flight record's
    // members — its closures' roads with them (COMPUTE road draft Am. 1 §9.1,
    // *the road is kept, never recomputed from a hash*). A placed value
    // carries its members itself ([`PlacedValue`]).
    pub dependency_paths: Option<Vec<String>>,
    /// Sealed set of authorized non-compute data hashes (D5, v3.7).
    /// Populated from subgraph metadata during reactive re-evaluation.
    pub authorized_data_hashes: HashSet<Hash>,
    /// Subgraph root path for resolving relative paths (R1-R2, v3.8).
    pub subgraph_root: Option<String>,
    /// Handler dispatch callback for compute/apply handler mode.
    /// Called with (handler_path, operation, params_entity, dispatch_capability) -> ComputeValue.
    /// dispatch_capability is None to use ctx.capability, or Some(entity) to override
    /// (used by §3.2 voluntary restriction via the `capability` field).
    pub dispatch_execute: Option<DispatchExecuteFn<'a>>,
    /// Where the evaluator reads a body by hash, when the caller supplies it:
    /// a resolver over what an awaited caller loaded
    /// (`entity_store::load_for_sync_walk`), so a body this peer could not
    /// read refuses the evaluation there rather than reading as absent here.
    /// `None` reads no stored body ([`Self::read_body`]).
    pub bodies: Option<BodyResolver<'a>>,
    /// Whether this evaluation is a read-ahead pass that has already asked for
    /// a body it does not have (`entity_store::ReadAhead::incomplete`): it
    /// will run again, so it makes no effect ([`Self::may_effect`]). `None`
    /// for an evaluation that runs once.
    pub incomplete: Option<&'a (dyn Fn() -> bool + 'a)>,
    /// The tree the evaluation reads and `store` writes ([`TreeAccess`]).
    /// `None` reads the index directly and refuses every `store`: there is
    /// no write pipeline to bind through.
    pub tree: Option<&'a dyn TreeAccess>,
    /// ⛔ **Every `compute/scope` THIS evaluation captured** (`capture_scope`).
    /// N4 — a binding resolves straight from the store — holds for these
    /// only: such a closure is an entity the peer computed from values this
    /// evaluation admitted. Any other environment was reached by a hash the
    /// request names, and each of its bindings is admitted by *supplied* or
    /// *readable* (core `-L`; A-67 DRAFT 3 §12.3, Amendment 2 §14.1: *N4
    /// holds within one evaluation only*). Private so that nothing outside
    /// the evaluator can declare a scope its own.
    ///
    /// ⛔ **Each entry keeps the KIND of frame that captured it** (COMPUTE
    /// 3.41 §4.2, [`CreatedBy`]): in a frame without authority N4 holds only
    /// for a scope such a frame captured. A closure this evaluation built
    /// never comes here: its environment rides it in flight (§4.8, R1).
    pub(crate) created_scopes: HashMap<Hash, CreatedBy>,
    /// ⛔ **The rest of §4.2's `created_by_evaluation`**: every construct this
    /// evaluation materialized, closure it built, and value a `store` it ran
    /// wrote, each with the kind of frame that put it ([`CreatedBy`]). Never
    /// a write by a handler it dispatched: that write is the handler's.
    created: HashMap<Hash, CreatedBy>,
    /// Where the evaluation lists the index to learn which paths bind a hash
    /// (A-67 §15.4's *bound at a path the principal may `get`*). `None`
    /// admits nothing by a binding: the lookup fails closed.
    pub listing: Option<ListingResolver<'a>>,
    /// ⛔ **This evaluation is the peer's own act** (§6.8 row 3: the owner's
    /// peer-root dispatch of `eval`), the one evaluation core `-L` does not
    /// judge: a held compute-typed entity resolves for it as before. Private
    /// to the crate, so nothing outside the evaluator can declare an
    /// evaluation unscoped; never set for an entity-native handler (its
    /// authority is its grant, G-22a-5) nor a reactive re-evaluation (the
    /// installation grant's).
    pub(crate) peer_own_act: bool,
    /// Every path binding each hash, listed once per pass through
    /// [`Self::listing`] when a held hash first needs one.
    bound_paths: std::cell::OnceCell<HashMap<Hash, Vec<String>>>,
    /// ⛔ **§4.8: whether the frame now running has the evaluation's
    /// authority** (compute proposal *code that arrives as data runs with no
    /// authority*, K2/K3). The root runs with it. An expression
    /// `compute/lookup/tree` reads, and a closure that did not come by a road
    /// with authority (§4.8 rule 3, [`ClosureValue`]), run without it: no capability, no dispatch,
    /// no allowance, no sealed set, nothing supplied, not the peer's own act,
    /// and Tier 1 admits only what this evaluation created. The trampoline
    /// sets it for a tail call that drops it and restores it on return
    /// ([`evaluate`]), so a frame without authority never regains it and
    /// never leaks the loss to the frame that called it.
    pub(crate) authority: bool,
    /// §4.2 Tier 0: the evaluation named `content_store_access: true` and the
    /// grant entry that authorized it carries `allowances.content_store_access:
    /// true` ([`carries_content_store_access`]; companion DRAFT 3 §2). Read
    /// only in a frame with authority.
    pub(crate) content_store_access: bool,
}

/// ⛔ **Which kinds of frame put an entity this evaluation created** (COMPUTE
/// 3.41 §4.2): `created_by_evaluation` holds in a frame with authority for a
/// put by either kind, and in a frame without authority **only for a put by a
/// frame without authority**. Code read from the tree knows no hash it did not
/// compute, and a hash a frame with authority produced is computable from a
/// guess at its content (arch `-09-d` §2; row CX-10).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct CreatedBy(u8);

impl CreatedBy {
    const WITH_AUTHORITY: u8 = 1;
    const WITHOUT_AUTHORITY: u8 = 2;

    /// Whether a frame whose authority is `authority` may count this entry.
    fn holds_in(self, authority: bool) -> bool {
        if authority {
            self.0 != 0
        } else {
            self.0 & Self::WITHOUT_AUTHORITY != 0
        }
    }
}

/// ⛔ **§4.2 Tier 0's allowance, C1: carried only by the value `true`** (compute
/// proposal *the content-store allowance is `true`*). Any other value, an
/// absent key, absent `allowances` or no entry carries nothing: an allowance
/// expands access, so what is not plainly it grants none. One statement of
/// the rule, read by `install`'s Phase 2b (C2) and by every road that
/// evaluates.
pub(crate) fn carries_content_store_access(entry: Option<&entity_capability::GrantEntry>) -> bool {
    entry
        .and_then(|e| e.allowances.as_ref())
        .and_then(|a| a.get("content_store_access"))
        .is_some_and(|v| matches!(v, Value::Bool(true)))
}

impl<'a> EvalContext<'a> {
    pub fn new(
        content_store: &'a dyn ContentStore,
        location_index: &'a dyn LocationIndex,
        included: &'a HashMap<Hash, Entity>,
        local_peer_id: &'a str,
    ) -> Self {
        Self {
            content_store,
            location_index,
            included,
            local_peer_id,
            capability: None,
            caller_capability: None,
            caller_behalf_ceiling: None,
            encountered: HashMap::new(),
            dependency_paths: None,
            authorized_data_hashes: HashSet::new(),
            subgraph_root: None,
            dispatch_execute: None,
            bodies: None,
            incomplete: None,
            tree: None,
            created_scopes: HashMap::new(),
            created: HashMap::new(),
            listing: None,
            peer_own_act: false,
            bound_paths: std::cell::OnceCell::new(),
            authority: true,
            content_store_access: false,
        }
    }

    pub fn with_capability(mut self, cap: Option<&'a entity_capability::CapabilityToken>) -> Self {
        self.capability = cap;
        self
    }

    pub fn with_caller_capability(
        mut self,
        cap: Option<&'a entity_capability::CapabilityToken>,
    ) -> Self {
        self.caller_capability = cap;
        self
    }

    /// The entity-native road's caller-behalf ceiling ([`Self::caller_behalf_ceiling`]).
    pub(crate) fn with_caller_behalf_ceiling(
        mut self,
        bound: Option<&'a entity_capability::ServeBound>,
    ) -> Self {
        self.caller_behalf_ceiling = bound;
        self
    }

    pub fn with_authorized_hashes(mut self, hashes: HashSet<Hash>) -> Self {
        self.authorized_data_hashes = hashes;
        self
    }

    pub fn with_subgraph_root(mut self, root: Option<String>) -> Self {
        self.subgraph_root = root;
        self
    }

    pub fn with_dispatch_execute(mut self, f: Option<DispatchExecuteFn<'a>>) -> Self {
        self.dispatch_execute = f;
        self
    }

    /// Read every body through `bodies` (see [`Self::bodies`]).
    pub fn with_bodies(mut self, bodies: Option<BodyResolver<'a>>) -> Self {
        self.bodies = bodies;
        self
    }

    /// Mark this evaluation as a read-ahead pass (see [`Self::incomplete`]).
    pub fn with_incomplete(mut self, incomplete: Option<&'a (dyn Fn() -> bool + 'a)>) -> Self {
        self.incomplete = incomplete;
        self
    }

    /// List the index through `listing` (see [`Self::listing`]).
    pub fn with_listing(mut self, listing: Option<ListingResolver<'a>>) -> Self {
        self.listing = listing;
        self
    }

    /// Mark this evaluation the peer's own act (see [`Self::peer_own_act`]).
    pub(crate) fn with_peer_own_act(mut self, own: bool) -> Self {
        self.peer_own_act = own;
        self
    }

    /// Read and write the tree through `tree` (see [`Self::tree`]).
    pub fn with_tree(mut self, tree: Option<&'a dyn TreeAccess>) -> Self {
        self.tree = tree;
        self
    }

    /// §4.2 Tier 0, as the evaluation's ask and its authorizing entry decide
    /// it (`EvaluationAsk::content_store_tier`; see
    /// [`Self::content_store_access`]).
    pub(crate) fn with_content_store_access(mut self, granted: bool) -> Self {
        self.content_store_access = granted;
        self
    }

    /// ⛔ **The frame's capability (§4.8)**: the evaluation's in a frame with
    /// authority, none in a frame without — so every impure operation there
    /// is `permission_denied`. Every capability check in the evaluator reads
    /// this, never [`Self::capability`] directly.
    pub(crate) fn frame_capability(&self) -> Option<&'a entity_capability::CapabilityToken> {
        if self.authority {
            self.capability
        } else {
            None
        }
    }

    /// Run `f` in a frame whose authority is `authority` — never wider than
    /// the current frame's (a frame without authority confers none, §4.8
    /// rule 4) — and restore the current frame's after.
    pub(crate) fn in_frame<R>(&mut self, authority: bool, f: impl FnOnce(&mut Self) -> R) -> R {
        let saved = self.authority;
        self.authority = saved && authority;
        let out = f(self);
        self.authority = saved;
        out
    }

    /// ⛔ **§4.8 rule 3 at an application (COMPUTE road-and-memo DRAFT 1
    /// R1)**: a closure's body runs with authority only when the applying
    /// frame has it AND the closure came by a road with authority. **Its
    /// content hash decides nothing**: a closure read from the tree that is
    /// byte-identical to one this evaluation built is still data (row CX-13),
    /// and the one this evaluation built keeps its road (CX-13's control).
    pub(crate) fn closure_runs_with_authority(&self, closure: &ClosureValue) -> bool {
        self.authority && closure.has_road()
    }

    /// ⛔ **The value of an entity reached by a hash reference in the supplied
    /// graph** (§2.3 SA-1): itself — and a `compute/closure` reached so from a
    /// frame with authority comes by a road with authority (§4.8 rule 3). One
    /// reached from a frame without authority (an expression
    /// `compute/lookup/tree` read, tail-called with its authority dropped)
    /// stays data.
    pub(crate) fn reached_by_hash(&self, entity: Entity) -> ComputeValue {
        if self.authority && entity.entity_type == TYPE_CLOSURE {
            if let Some(mut closure) = parse_closure_entity(&entity) {
                closure.flight.road = true;
                return ComputeValue::Closure(closure);
            }
        }
        ComputeValue::Entity(entity)
    }

    /// The kind of the frame now running, as an entry records it.
    fn frame_kind(&self) -> CreatedBy {
        CreatedBy(if self.authority {
            CreatedBy::WITH_AUTHORITY
        } else {
            CreatedBy::WITHOUT_AUTHORITY
        })
    }

    /// Record that this frame put `hash`: a construct it materialized, a
    /// closure it built, a value a `store` it ran wrote (§4.2).
    pub(crate) fn record_created(&mut self, hash: Hash) {
        let kind = self.frame_kind();
        self.created.entry(hash).or_default().0 |= kind.0;
    }

    /// Record that this frame captured the scope `hash` (§4.2, §4.4).
    pub(crate) fn record_created_scope(&mut self, hash: Hash) {
        let kind = self.frame_kind();
        self.created_scopes.entry(hash).or_default().0 |= kind.0;
    }

    /// ⛔ **§4.2's `created_by_evaluation(hash, ctx)`**: this evaluation's own
    /// steps put `hash` — a scope it captured, a construct it materialized, a
    /// closure it built, a value a `store` it ran wrote — and, in a frame
    /// without authority, **a frame without authority put it**. The one
    /// statement of the predicate: Tier 1 at both frames
    /// ([`Self::held_admitted`], [`Self::resolve`]) reads it.
    fn created_by_evaluation(&self, hash: &Hash) -> bool {
        let by = CreatedBy(
            self.created.get(hash).map_or(0, |c| c.0)
                | self.created_scopes.get(hash).map_or(0, |c| c.0),
        );
        by.holds_in(self.authority)
    }

    /// ⛔ **Whether N4 holds for `env`, a stored environment, in this frame**
    /// (`load_scope`): a scope this evaluation captured, counted as
    /// [`Self::created_by_evaluation`] counts it. Any other environment is
    /// admitted, or not, as a hash is. **A closure's hash plays no part** (R1):
    /// the environment of a closure this evaluation built rides it in flight
    /// and never comes here.
    pub(crate) fn scope_created(&self, env: &Hash) -> bool {
        self.created_scopes
            .get(env)
            .is_some_and(|by| by.holds_in(self.authority))
    }

    /// ⛔ **Whether the evaluation may make an effect now** (a dispatch, a
    /// `store` bind). Under a read-ahead a pass that has missed a body runs
    /// again, and what it computed past the miss — a dispatch's params, a
    /// value to bind — is not what the last pass computes: such a pass makes
    /// no effect, and its answer is discarded with it.
    pub fn may_effect(&self) -> bool {
        !self.incomplete.is_some_and(|incomplete| incomplete())
            && !self.tree.is_some_and(|tree| tree.waiting())
    }

    /// ⛔ **The evaluator's one read of the index**: through [`Self::tree`],
    /// so a pass answers what the first pass answered.
    // The evaluator stays synchronous (a trampoline under `stacker`): without
    // a tree the read is the index's synchronous `get`.
    #[allow(clippy::disallowed_methods)]
    pub fn tree_get(&self, qualified: &str) -> Option<Hash> {
        match self.tree {
            Some(tree) => tree.get(qualified, self.may_effect()),
            None => self.location_index.get(qualified),
        }
    }

    /// ⛔ **The evaluator's one read of a body by hash**: through
    /// [`Self::bodies`]. An evaluation entered without a resolver reads no
    /// stored body (step 5 (d2) deleted the synchronous store read it fell
    /// back to, which read an unreadable body as absent): every road that
    /// evaluates supplies one, over what it read ahead.
    pub fn read_body(&self, hash: &Hash) -> Option<Entity> {
        self.bodies.and_then(|bodies| bodies(hash))
    }

    /// ⛔ **Whether the evaluation's authority may `get` `path` in the tree**
    /// — the one statement of the rule, read by `compute/lookup/tree` and by
    /// Tier 1's *bound at a path the principal may `get`* (A-67 §15.4). No
    /// capability may get nothing.
    pub fn may_get(&self, path: &str) -> bool {
        let Some(cap) = self.frame_capability() else {
            return false;
        };
        let resource = entity_capability::ResourceTarget {
            targets: vec![path.to_string()],
            exclude: vec![],
        };
        let tree_pattern = format!("/{}/system/tree", self.local_peer_id);
        entity_capability::check_permission(
            "get",
            &tree_pattern,
            self.local_peer_id,
            Some(&resource),
            cap,
            self.local_peer_id,
        )
    }

    /// ⛔ **A-67 Amendment 3 §15.4: whether a HELD hash is admitted** — the
    /// store's holding it admits it for no one. It is when this evaluation is
    /// the peer's own act, when this evaluation created it (§4.2), or when it is
    /// bound at a path the evaluation's authority may `get` ([`Self::may_get`];
    /// the caller's capability on `eval`, the handler's grant on entity-native
    /// dispatch, the installation grant on a reactive re-evaluation). What the
    /// request supplied and what this evaluation created or read are admitted
    /// before the store is reached ([`crate::resolve::resolve`]).
    pub(crate) fn held_admitted(&self, hash: &Hash) -> bool {
        if !self.authority {
            // §4.8: a frame without authority is not the peer's own act and
            // reads nothing; it admits what this evaluation created.
            return self.created_by_evaluation(hash);
        }
        self.peer_own_act || self.created_by_evaluation(hash) || self.bound_readable(hash)
    }

    fn bound_readable(&self, hash: &Hash) -> bool {
        if self.frame_capability().is_none() {
            return false;
        }
        let Some(listing) = self.listing else {
            return false;
        };
        let bound = self.bound_paths.get_or_init(|| {
            let mut by_hash: HashMap<Hash, Vec<String>> = HashMap::new();
            for entry in listing("/") {
                by_hash.entry(entry.hash).or_default().push(entry.path);
            }
            by_hash
        });
        bound
            .get(hash)
            .is_some_and(|paths| paths.iter().any(|p| self.may_get(p)))
    }

    /// §4.2's resolution, by the frame (§4.8):
    ///
    /// - **without authority**: Tier 1 admits only a compute-typed entity
    ///   this evaluation created — nothing supplied, nothing readable, no
    ///   sealed set, no allowance;
    /// - **with authority, under Tier 0** (`content_store_access`): the
    ///   request's `included`, then what this evaluation holds, then the
    ///   content store, with no type check;
    /// - **with authority otherwise**: [`crate::resolve::resolve`].
    ///
    /// A `compute/closure` resolved here takes its road where it is
    /// evaluated ([`Self::reached_by_hash`]), never by its hash.
    pub fn resolve(&self, hash: &Hash) -> Option<Entity> {
        if !self.authority {
            if self.created_by_evaluation(hash) {
                self.encountered
                    .get(hash)
                    .cloned()
                    .or_else(|| self.read_body(hash))
                    .filter(is_compute_type)
            } else {
                None
            }
        } else if self.content_store_access {
            self.included
                .get(hash)
                .filter(|e| e.content_hash == *hash && e.validate().is_ok())
                .cloned()
                .or_else(|| self.encountered.get(hash).cloned())
                .or_else(|| self.read_body(hash))
        } else {
            resolve(
                hash,
                self.included,
                &self.encountered,
                &|h| self.read_body(h),
                &self.authorized_data_hashes,
                &|h| self.held_admitted(h),
            )
        }
    }

    pub fn resolve_or_error(&self, hash: &Hash, label: &str) -> Result<Entity, ComputeValue> {
        self.resolve(hash).ok_or_else(|| {
            ComputeError::NotFound(format!("Cannot resolve hash for {}: {}", label, hash))
                .to_value()
        })
    }
}

// ---------------------------------------------------------------------------
// Evaluate (§4.1) — trampoline for tail call optimization (T1–T3, v3.8)
// ---------------------------------------------------------------------------

/// Internal result type: either a final value or a tail-call continuation.
///
/// Visible to submodules (they construct it from their own evaluators) but
/// not exported — external crates only see the final `ComputeValue`.
///
/// `strip_result` (v3.17 SA-AMD3-1 / rule 11): when an evaluator hands the
/// trampoline a `TailCall` whose surrounding form is a strip point for cast
/// intent — currently only `compute/if` branches — it sets `strip_result =
/// true`. The trampoline OR-accumulates these across the iteration chain and
/// calls `strip_cast_tag` on the eventual `Value`. This preserves TCO for
/// recursive function chains (we never call `evaluate()` recursively) while
/// honoring the spec's "indirection drops the unsigned intent" rule.
pub(crate) enum EvalResult {
    Value(ComputeValue),
    TailCall {
        entity: Entity,
        scope: Scope,
        strip_result: bool,
        /// ⛔ §4.8: the continuation runs in a frame WITHOUT authority — an
        /// expression `compute/lookup/tree` read, or the body of a closure
        /// that did not come by a road with authority. It only ever drops authority: nothing
        /// in a frame regains it.
        drop_authority: bool,
    },
}

/// Main evaluation entry point. Trampoline loop handles tail calls in O(1) depth.
///
/// Non-compute entities are returned as-is (ComputeValue::Entity).
/// Compute expressions are evaluated per §4.1.
/// Depth is checked and decremented once on entry; tail calls reuse the slot.
/// Budget is decremented every iteration (tail or not).
///
/// On native targets, `stacker::maybe_grow` ensures non-tail recursion doesn't
/// overflow the thread stack — each recursive `evaluate()` call from sub-expression
/// evaluation (arithmetic operands, apply args, condition checks) checks remaining
/// stack and grows if needed.
///
/// ⛔ **Answers the materialized form** ([`ComputeValue::settle`]): a value
/// the evaluation placed leaves without its members. The few steps that take a
/// member out again, or bind a value as it is, read [`evaluate_placed`].
pub fn evaluate(
    entity: &Entity,
    scope: &Scope,
    budget: &mut Budget,
    ctx: &mut EvalContext<'_>,
) -> ComputeValue {
    evaluate_placed(entity, scope, budget, ctx).settle()
}

/// ⛔ **[`evaluate`], answering a placed value AS PLACED** (COMPUTE road
/// draft Am. 1 §9.1: *the road belongs to the value in flight, wherever the
/// evaluation places it*). For a step that binds a value (`let`, an `apply`
/// argument, a `construct` field, a closure's parameter), takes a member out
/// (`field`, `index`, the collection primitives' iteration), or passes its
/// operand's value on as its own (a builtin alias, a closure body under
/// `map`/`fold`). Every other step reads the materialized form.
pub(crate) fn evaluate_placed(
    entity: &Entity,
    scope: &Scope,
    budget: &mut Budget,
    ctx: &mut EvalContext<'_>,
) -> ComputeValue {
    #[cfg(not(target_arch = "wasm32"))]
    {
        stacker::maybe_grow(64 * 1024, 2 * 1024 * 1024, || {
            evaluate_trampoline(entity, scope, budget, ctx)
        })
    }
    #[cfg(target_arch = "wasm32")]
    {
        evaluate_trampoline(entity, scope, budget, ctx)
    }
}

/// ⛔ **One entry, one frame's authority (§4.8)**: a tail call that drops
/// authority drops it for the rest of this entry's chain, and the authority
/// the entry began with is restored on every return — so a frame without
/// authority reached as an operand of an authorized frame (a nested
/// `evaluate`) never takes the authorized frame's authority with it.
fn evaluate_trampoline(
    entity: &Entity,
    scope: &Scope,
    budget: &mut Budget,
    ctx: &mut EvalContext<'_>,
) -> ComputeValue {
    let entry_authority = ctx.authority;
    let value = evaluate_frames(entity, scope, budget, ctx);
    ctx.authority = entry_authority;
    value
}

fn evaluate_frames(
    entity: &Entity,
    scope: &Scope,
    budget: &mut Budget,
    ctx: &mut EvalContext<'_>,
) -> ComputeValue {
    if !is_compute_expression(entity) {
        // §2.3 SA-1: a value reached by hash is returned as itself.
        return ctx.reached_by_hash(entity.clone());
    }

    if budget.depth == 0 {
        return ComputeError::DepthExceeded.to_value();
    }
    budget.depth -= 1;

    let mut current_entity = entity.clone();
    let mut current_scope = scope.clone();
    // v3.17 rule 11: monotonically OR-accumulated. Any `compute/if` branch
    // (or future strip-point form) along the tail-call chain sets it; the
    // final Value is stripped of its cast tag before returning. Idempotent
    // for non-Uint values, so over-stripping is harmless.
    let mut strip_pending = false;

    loop {
        budget.operations = budget.operations.saturating_sub(1);
        if budget.operations == 0 {
            budget.depth += 1;
            return ComputeError::BudgetExhausted.to_value();
        }

        match evaluate_inner(&current_entity, &current_scope, budget, ctx) {
            EvalResult::TailCall {
                entity: next,
                scope: next_scope,
                strip_result,
                drop_authority,
            } => {
                if strip_result {
                    strip_pending = true;
                }
                if drop_authority {
                    ctx.authority = false;
                }
                if !is_compute_expression(&next) {
                    budget.depth += 1;
                    // SA-1, in the frame that reached it: after a
                    // `lookup/tree` that frame has no authority, so a closure
                    // read from the tree stays data (§4.8 rule 3).
                    let result = ctx.reached_by_hash(next);
                    return if strip_pending {
                        strip_cast_tag(result)
                    } else {
                        result
                    };
                }
                current_entity = next;
                current_scope = next_scope;
            }
            EvalResult::Value(value) => {
                budget.depth += 1;
                return if strip_pending {
                    strip_cast_tag(value)
                } else {
                    value
                };
            }
        }
    }
}

fn evaluate_inner(
    entity: &Entity,
    scope: &Scope,
    budget: &mut Budget,
    ctx: &mut EvalContext<'_>,
) -> EvalResult {
    let data = match decode_data(entity) {
        Some(d) => d,
        None => {
            return EvalResult::Value(
                ComputeError::InvalidExpression("cannot decode entity data".into()).to_value(),
            )
        }
    };

    match entity.entity_type.as_str() {
        TYPE_LITERAL => EvalResult::Value(eval_literal(&data)),
        TYPE_LOOKUP_SCOPE => EvalResult::Value(eval_lookup_scope(&data, scope)),
        TYPE_LOOKUP_TREE => eval_lookup_tree(&data, scope, budget, ctx),
        TYPE_LOOKUP_HASH => eval_lookup_hash(&data, scope, budget, ctx),
        TYPE_APPLY => eval_apply(&data, scope, budget, ctx),
        TYPE_IF => eval_if(&data, scope, budget, ctx),
        TYPE_LET => eval_let(&data, scope, budget, ctx),
        TYPE_LAMBDA => EvalResult::Value(eval_lambda(&data, scope, budget, ctx)),
        TYPE_ARITHMETIC => EvalResult::Value(eval_arithmetic(&data, scope, budget, ctx)),
        TYPE_COMPARE => EvalResult::Value(eval_compare(&data, scope, budget, ctx)),
        TYPE_LOGIC => EvalResult::Value(eval_logic(&data, scope, budget, ctx)),
        TYPE_FIELD => EvalResult::Value(eval_field(&data, scope, budget, ctx)),
        TYPE_CONSTRUCT => EvalResult::Value(eval_construct(&data, scope, budget, ctx)),
        TYPE_INDEX => EvalResult::Value(eval_index(&data, scope, budget, ctx)),
        TYPE_LENGTH => EvalResult::Value(eval_length(&data, scope, budget, ctx)),
        TYPE_NUMERIC_CAST => EvalResult::Value(ops::eval_numeric_cast(&data, scope, budget, ctx)),
        other => EvalResult::Value(
            ComputeError::UnknownType(format!("Unknown compute type: {}", other)).to_value(),
        ),
    }
}

// ---------------------------------------------------------------------------
// Cross-cutting helpers (consumed by multiple submodules)
// ---------------------------------------------------------------------------

/// Evaluate a hash-referenced sub-expression from a data field.
///
/// Used by `ops` (arithmetic/compare/logic operands) and `construct` (field
/// targets) to resolve a `system/hash` field into a value before applying
/// the surrounding operator.
pub(crate) fn eval_hash_ref(
    data: &Value,
    key: &str,
    label: &str,
    scope: &Scope,
    budget: &mut Budget,
    ctx: &mut EvalContext<'_>,
) -> ComputeValue {
    let hash = match data_hash(data, key) {
        Some(h) => h,
        None => {
            return ComputeError::InvalidExpression(format!(
                "Missing or invalid hash field '{}'",
                key
            ))
            .to_value()
        }
    };

    let target = match ctx.resolve_or_error(&hash, label) {
        Ok(e) => e,
        Err(err) => return err,
    };

    evaluate(&target, scope, budget, ctx)
}

/// [`eval_hash_ref`], answering a placed value as placed
/// ([`evaluate_placed`]): for the operand a member is taken out of.
pub(crate) fn eval_hash_ref_placed(
    data: &Value,
    key: &str,
    label: &str,
    scope: &Scope,
    budget: &mut Budget,
    ctx: &mut EvalContext<'_>,
) -> ComputeValue {
    let hash = match data_hash(data, key) {
        Some(h) => h,
        None => {
            return ComputeError::InvalidExpression(format!(
                "Missing or invalid hash field '{}'",
                key
            ))
            .to_value()
        }
    };

    let target = match ctx.resolve_or_error(&hash, label) {
        Ok(e) => e,
        Err(err) => return err,
    };

    evaluate_placed(&target, scope, budget, ctx)
}

/// Convert a ComputeValue to a CBOR value for embedding in entity data.
pub(crate) fn compute_value_to_cbor(value: &ComputeValue) -> Value {
    match value {
        ComputeValue::Placed(p) => compute_value_to_cbor(p.settled()),
        ComputeValue::Primitive(v) => v.clone(),
        ComputeValue::Entity(e) => Value::Bytes(e.content_hash.to_bytes().to_vec()),
        ComputeValue::Closure(c) => Value::Bytes(c.to_entity().content_hash.to_bytes().to_vec()),
        ComputeValue::Error(err) => Value::Bytes(err.to_entity().content_hash.to_bytes().to_vec()),
        ComputeValue::Uint(u) => Value::Integer(ciborium::value::Integer::from(*u)),
    }
}

/// Sort (name, hash) pairs in ECF canonical map key order (§8.2).
///
/// ECF canonical: sort by encoded byte length of key, then lexicographically.
/// For string keys this is: shorter strings first, then alphabetical within same length.
pub(crate) fn canonical_sorted_pairs(pairs: &[(String, Hash)]) -> Vec<(String, Hash)> {
    let mut sorted = pairs.to_vec();
    sorted.sort_by(|(a, _), (b, _)| {
        let a_len = ecf_key_encoded_len(a);
        let b_len = ecf_key_encoded_len(b);
        a_len
            .cmp(&b_len)
            .then_with(|| a.as_bytes().cmp(b.as_bytes()))
    });
    sorted
}

/// Byte length of a CBOR text string encoding for sorting purposes.
fn ecf_key_encoded_len(s: &str) -> usize {
    let text_bytes = entity_ecf::to_ecf(&Value::Text(s.to_string()));
    text_bytes.len()
}

/// Resolve a relative path against a subgraph root (R1-R2, v3.8).
/// If no root is set, returns the path unchanged.
pub fn resolve_relative_path(root: Option<&str>, path: &str) -> String {
    match root {
        Some(r) => format!(
            "{}/{}",
            r.trim_end_matches('/'),
            path.trim_start_matches('/')
        ),
        None => path.to_string(),
    }
}

/// Qualify a bare path with the local peer ID if not already qualified.
pub fn qualify_path(path: &str, local_peer_id: &str) -> String {
    if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{}/{}", local_peer_id, path)
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// Row-only constructors, at the file's end so a source scan's production part
/// (everything above the first `#[cfg(test)]`) is the whole of production.
#[cfg(test)]
impl<'a> EvalContext<'a> {
    /// [`Self::new`] for a row: bodies read from `content_store` through
    /// `load`, polled once — a fixture store answers at once, and a read
    /// that would wait or fails is a fixture error. Rows only: a road that
    /// evaluates supplies its read-ahead resolver ([`Self::with_bodies`]).
    pub(crate) fn for_rows(
        content_store: &'a dyn ContentStore,
        location_index: &'a dyn LocationIndex,
        included: &'a HashMap<Hash, Entity>,
        local_peer_id: &'a str,
    ) -> Self {
        let read = move |h: &Hash| {
            let mut f = content_store.load(h);
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            match f.as_mut().poll(&mut cx) {
                std::task::Poll::Ready(r) => r.expect("a fixture store's read failed"),
                std::task::Poll::Pending => panic!("a fixture store would wait"),
            }
        };
        let bodies: BodyResolver<'a> = Box::leak(Box::new(read));
        let tree: &'a dyn TreeAccess = Box::leak(Box::new(RowTree(location_index)));
        let list = move |prefix: &str| {
            let mut f = Box::pin(entity_store::scan_all(location_index, prefix));
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            match std::future::Future::poll(f.as_mut(), &mut cx) {
                std::task::Poll::Ready(r) => r.expect("a fixture index's listing failed"),
                std::task::Poll::Pending => panic!("a fixture index would wait"),
            }
        };
        let listing: ListingResolver<'a> = Box::leak(Box::new(list));
        // A row is the peer's own act — the meaning every row was written
        // under. A row about A-67 §15.4 says otherwise
        // ([`Self::with_peer_own_act`]).
        Self::new(content_store, location_index, included, local_peer_id)
            .with_bodies(Some(bodies))
            .with_tree(Some(tree))
            .with_listing(Some(listing))
            .with_peer_own_act(true)
    }
}

/// A row's tree: the index read and bound directly — a fixture index never
/// waits, and a row runs once.
#[cfg(test)]
struct RowTree<'a>(&'a dyn LocationIndex);

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
impl TreeAccess for RowTree<'_> {
    fn get(&self, path: &str, _recordable: bool) -> Option<Hash> {
        self.0.get(path)
    }

    fn bind(&self, path: &str, hash: Hash) -> ComputeValue {
        self.0.set(path, hash);
        ComputeValue::Primitive(Value::Bool(true))
    }

    fn waiting(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests;
