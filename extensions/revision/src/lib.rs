//! system/revision handler — versioning, merge, and sync operations.
//!
//! Provides 15 operations per EXTENSION-REVISION v2.1 for version DAG management,
//! branch/tag control, three-way merge with configurable strategies, and peer sync.

mod admit;
mod applying;
mod base;
pub mod dag;
pub mod engine;
pub mod merge;
/// Per-file DRAFT 7, built as the second kernel behind `perfile`; not the
/// merge any default build runs, and not surface until the proposal folds.
#[cfg(feature = "perfile")]
#[doc(hidden)]
pub mod perfile;
pub mod transcribe;
mod transfer;

pub use applying::OwnAuthority;
pub use transcribe::Transcribing;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use entity_entity::Entity;
use entity_handler::{
    ExecuteOptions, Handler, HandlerContext, HandlerError, HandlerResult, STATUS_BAD_GATEWAY,
    STATUS_BAD_REQUEST, STATUS_CONFLICT, STATUS_FORBIDDEN, STATUS_INTERNAL_ERROR, STATUS_NOT_FOUND,
    STATUS_NOT_SUPPORTED, STATUS_OK,
};
use entity_hash::Hash;
use entity_store::{CascadeResult, ContentStore, ExecutionContext, LocationIndex};
use entity_tree::trie;

use admit::{refuse_no_principal, version_not_found, Supplied};
use dag::{
    build_revision_entry, check_relationship, decode_revision_entry, same_root_target,
    walk_history, Relationship, RelationshipAnswer, RevisionEntryData, SameRootTarget,
};
use merge::{merge_snapshots, store_conflict_async};

/// What an operation's body fails with: a handler error, or ⛔ **a read of
/// something this peer holds that failed** (PLAN-2026-11-18-a step 3, K-41),
/// which `handle` answers `500 storage_error` (or `507`) — never the answer
/// its absence would have given (a shorter log, another merge base, a
/// fast-forward that is not one).
enum RevError {
    Handler(HandlerError),
    Store(entity_store::StoreError),
    /// ⛔ A pipeline write that did not commit, answered with the refusal's
    /// own pair (`write_refusal_result`) — never a success (step 4).
    Refused(Box<HandlerResult>),
}

/// `Err(RevError::Refused)` when `cascade` did not commit.
fn committed(cascade: &CascadeResult, what: &str) -> Result<(), RevError> {
    match entity_handler::write_refusal_result(cascade, what) {
        Some(refused) => Err(RevError::Refused(Box::new(refused))),
        None => Ok(()),
    }
}

impl From<HandlerError> for RevError {
    fn from(e: HandlerError) -> Self {
        RevError::Handler(e)
    }
}

impl From<entity_store::StoreError> for RevError {
    fn from(e: entity_store::StoreError) -> Self {
        RevError::Store(e)
    }
}

impl std::fmt::Debug for RevError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RevError::Handler(e) => f.debug_tuple("Handler").field(e).finish(),
            RevError::Store(e) => f.debug_tuple("Store").field(e).finish(),
            RevError::Refused(r) => f.debug_tuple("Refused").field(&r.status).finish(),
        }
    }
}

impl std::fmt::Display for RevError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RevError::Handler(e) => e.fmt(f),
            RevError::Store(e) => e.fmt(f),
            RevError::Refused(r) => write!(f, "refused ({})", r.status),
        }
    }
}

// ---------------------------------------------------------------------------
// Prefix hashing and path utilities (EXTENSION-REVISION v3.0 §3.1)
// ---------------------------------------------------------------------------

/// Resolve a bare prefix to absolute form (R2).
/// `project/` → `/{local_peer_id}/project/`; already-absolute paths pass through.
pub fn resolve_prefix(prefix: &str, local_peer_id: &str) -> String {
    if prefix.starts_with('/') {
        prefix.to_string()
    } else {
        format!("/{}/{}", local_peer_id, prefix)
    }
}

/// Compute the hex prefix-hash for a prefix subtree (R1).
/// Input MUST be an absolute prefix (call `resolve_prefix` first).
/// Hash = hex(content_hash(type="system/tree/path", data=ecf_encode(prefix))).
///
/// **This is the width that is legitimately pinned, and it is not an
/// exception to SPECIFICATION-FORMAT §8.4.5.** §8.4.6 rules REVISION
/// §3.1's `prefix_hash` **derive-to-meet**: two peers must independently
/// compute the same path segment from the same prefix, so it is pinned to
/// the ECFv1-SHA-256 floor (`0x00`) and MUST NOT follow the deriving
/// peer's home format. `Hash::compute` is the floor-format constructor
/// (`compute_format` is the home-format one), so the 66 characters follow
/// from the pinned *format* — exactly as the rule requires — rather than
/// being assumed. Do not "fix" the fixed-66 parse in
/// `engine::is_prefix_config_path`; it is reading a floor-pinned segment.
pub fn prefix_hash(absolute_prefix: &str) -> String {
    let ecf_data = entity_ecf::to_ecf(&entity_ecf::text(absolute_prefix));
    let hash = Hash::compute("system/tree/path", &ecf_data);
    hash.to_bytes()
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect()
}

pub(crate) fn rev_head_path(pid: &str, ph: &str) -> String {
    format!("/{}/system/revision/{}/head", pid, ph)
}
pub(crate) fn rev_active_branch_path(pid: &str, ph: &str) -> String {
    format!("/{}/system/revision/{}/active-branch", pid, ph)
}
pub(crate) fn rev_branch_path(pid: &str, ph: &str, name: &str) -> String {
    format!("/{}/system/revision/{}/branches/{}", pid, ph, name)
}
fn rev_branches_prefix(pid: &str, ph: &str) -> String {
    format!("/{}/system/revision/{}/branches/", pid, ph)
}
fn rev_tag_path(pid: &str, ph: &str, name: &str) -> String {
    format!("/{}/system/revision/{}/tags/{}", pid, ph, name)
}
fn rev_tags_prefix(pid: &str, ph: &str) -> String {
    format!("/{}/system/revision/{}/tags/", pid, ph)
}
fn rev_conflict_path(pid: &str, ph: &str, path: &str) -> String {
    format!("/{}/system/revision/{}/conflicts/{}", pid, ph, path)
}
fn rev_conflicts_prefix(pid: &str, ph: &str) -> String {
    format!("/{}/system/revision/{}/conflicts/", pid, ph)
}
/// ⛔ **The remote pointer** `/{pid}/system/revision/{ph}/remotes/{peer_id}` (REVISION DRAFT 2
/// Am. 1 §11.3): **the responder's peer id, verbatim, as it appears as a namespace root** — the
/// identity the connection authenticated, checked canonical before the dial
/// ([`valid_remote`]). No other encoding: it was the lowercase hex of the peer's identity hash
/// (v7.64), written by a `push` that sent nothing, and one row reads one path at every kernel.
pub(crate) fn rev_remote_path(pid: &str, ph: &str, peer_id: &str) -> String {
    format!("/{}/system/revision/{}/remotes/{}", pid, ph, peer_id)
}
pub(crate) fn rev_remotes_prefix(pid: &str, ph: &str) -> String {
    format!("/{}/system/revision/{}/remotes/", pid, ph)
}
pub(crate) fn rev_config_path(pid: &str, ph: &str) -> String {
    format!("/{}/system/revision/{}/config", pid, ph)
}

// ---------------------------------------------------------------------------
// Cascade warning collection (PROPOSAL R5/R6)
// ---------------------------------------------------------------------------

/// A cascade warning collected during a bulk tree operation (merge, checkout,
/// cherry-pick, revert).  207 Multi-Status writes (binding committed but a
/// cascade consumer halted) are collected as warnings rather than aborting.
#[derive(Debug, Clone)]
struct CascadeWarning {
    path: String,
    consumer_halted: String,
    error_code: u32,
}

#[derive(Debug)]
/// What a transcription's apply came to ([`RevisionHandler::transcribe`]).
enum Transcribed {
    /// Every binding it could make, head at the version: the cascade warnings.
    Applied(Vec<CascadeWarning>),
    /// Head was not `from`: answered `200 stale_local_head_retry` (§3f.3).
    Stale,
}

/// §4.4.4 invariant (2)'s retry status, pinned by KEPT §3f.3.
const STALE_LOCAL_HEAD_RETRY: &str = "stale_local_head_retry";

/// Why an apply (a transcription's, `checkout`'s) wrote nothing more.
enum ApplyRefusal {
    /// §9.5: the caller may not `put` this path. Checked before any write,
    /// so nothing was written: `403 capability_denied`.
    Denied(String),
    /// A binding the pipeline rejected (not committed), at this path.
    Rejected(String),
}

impl From<String> for ApplyRefusal {
    fn from(path: String) -> Self {
        ApplyRefusal::Rejected(path)
    }
}

impl ApplyRefusal {
    /// The operation's answer: `403 capability_denied` for a denial, an
    /// internal error naming the operation for a rejected binding.
    fn into_answer(self, op: &str) -> Result<HandlerResult, RevError> {
        match self {
            ApplyRefusal::Denied(path) => Ok(error_result(
                403,
                "capability_denied",
                &format!("{op}: the caller's capability does not cover put at {path}"),
            )),
            ApplyRefusal::Rejected(path) => {
                Err(HandlerError::Internal(format!("{op} binding rejected at {path}")).into())
            }
        }
    }
}

/// Collect cascade warnings from a `CascadeResult`.
/// If `binding_committed` is false, returns `Err(path)` — the caller should
/// stop and report a partial result.  Otherwise appends warnings for any
/// halted consumers and returns `Ok(())`.
fn collect_cascade_warnings(
    cascade: &CascadeResult,
    path: &str,
    warnings: &mut Vec<CascadeWarning>,
) -> Result<(), String> {
    if !cascade.binding_committed {
        return Err(path.to_string());
    }
    for halt in &cascade.consumers_halted {
        warnings.push(CascadeWarning {
            path: path.to_string(),
            consumer_halted: halt.consumer_name.clone(),
            error_code: halt.error_code,
        });
    }
    Ok(())
}

/// Encode collected cascade warnings into an ECF array value suitable for
/// inclusion in a result entity.  Returns `None` when `warnings` is empty.
fn encode_cascade_warnings(warnings: &[CascadeWarning]) -> Option<entity_ecf::Value> {
    if warnings.is_empty() {
        return None;
    }
    let values: Vec<entity_ecf::Value> = warnings
        .iter()
        .map(|w| {
            entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("consumer_halted"),
                    entity_ecf::text(&w.consumer_halted),
                ),
                (
                    entity_ecf::text("error_code"),
                    entity_ecf::text(w.error_code.to_string()),
                ),
                (entity_ecf::text("path"), entity_ecf::text(&w.path)),
            ])
        })
        .collect();
    Some(entity_ecf::Value::Array(values))
}

/// The revision handler: system/revision with 16 operations.
pub struct RevisionHandler {
    content_store: Arc<dyn ContentStore>,
    location_index: Arc<dyn entity_store::WritePipeline>,
    /// Per-prefix mutex for serializing commits, keyed by the ABSOLUTE prefix.
    prefix_locks: Mutex<std::collections::HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// H-11 item 1: the prefixes a transcription is applying, shared with the
    /// auto-version engine ([`Self::with_transcribing`]).
    transcribing: Transcribing,
    /// H-11 item 3: this peer's key, to sign the `applying` record and the
    /// root a peer-root apply arms (§3l, §3n.1). `None`: no record is written.
    signer: Option<applying::Signer>,
    /// The peer's declared retentions: an apply's capability chain is held
    /// while its record is bound (§3j.2).
    retentions: Arc<entity_store::Retentions>,
    local_peer_id: String,
    qualified_pattern: String,
    /// The frame budget a `fetch-entities` response is built under (the
    /// `deferred` proposal DRAFT 2, D-1).
    fetch_frame_budget: u64,
    /// A5: each version's generation in `content_store`, kept from a complete read, which
    /// `fetch` places a version against `since` by ([`dag::fetch_walk_with`]).
    generations: dag::Generations,
    /// Per-file §12.1: write sets, base roots and checked versions, kept by
    /// hash only from a complete read (§13.1).
    #[cfg(feature = "perfile")]
    pf_kept: perfile::PfKept,
}

impl RevisionHandler {
    pub fn new(
        content_store: Arc<dyn ContentStore>,
        location_index: Arc<dyn entity_store::WritePipeline>,
        local_peer_id: String,
    ) -> Self {
        let qualified_pattern = format!("/{}/system/revision", local_peer_id);
        Self {
            content_store,
            location_index,
            prefix_locks: Mutex::new(std::collections::HashMap::new()),
            transcribing: Transcribing::default(),
            signer: None,
            retentions: Arc::new(entity_store::Retentions::new()),
            local_peer_id,
            qualified_pattern,
            fetch_frame_budget: entity_handler::DEFAULT_RESPONSE_FRAME_BUDGET,
            generations: dag::Generations::default(),
            #[cfg(feature = "perfile")]
            pf_kept: perfile::PfKept::default(),
        }
    }

    /// ⛔ **The set the auto-version engine reads** (H-11 item 1): the peer
    /// hands the SAME value to [`engine::RevisionEngine::with_transcribing`],
    /// or a transcription's own writes each mint a version.
    pub fn with_transcribing(mut self, transcribing: Transcribing) -> Self {
        self.transcribing = transcribing;
        self
    }

    /// ⛔ **This peer's key** (H-11 item 3): without it no apply is recorded,
    /// and a crash partway leaves what landed for the next auto-version.
    pub fn with_signer(mut self, keypair: entity_crypto::IdentityKeypair) -> Self {
        if let (Ok(identity), Some(arm)) = (
            keypair.peer_entity(),
            entity_handler::ArmSigner::new(keypair.clone_identity()),
        ) {
            self.signer = Some(applying::Signer {
                keypair,
                identity,
                arm,
            });
        }
        self
    }

    /// ⛔ **The peer's ONE retention set** (`PeerShared::retentions`), with
    /// the applying record's authority reader registered on it.
    pub fn with_retentions(mut self, retentions: Arc<entity_store::Retentions>) -> Self {
        retentions.register_authority(
            applying::TYPE_APPLYING,
            Arc::new(applying::applying_authority),
        );
        self.retentions = retentions;
        self
    }

    /// Override the frame budget `fetch-entities` responses are built under,
    /// when the transport's configured budget differs from the default.
    pub fn with_frame_budget(mut self, budget: u64) -> Self {
        self.fetch_frame_budget = budget;
        self
    }

    /// Bind `path → hash` through the awaited write (step 4). ⛔ A bind the
    /// pipeline refused before it bound is `RevError::Refused` with that
    /// refusal's pair — never an operation answered as done.
    async fn bind(&self, path: &str, hash: Hash) -> Result<(), RevError> {
        self.bind_as(path, hash, ExecutionContext::default()).await
    }

    /// [`Self::bind`] under `ctx` — a working-tree write names its writer.
    async fn bind_as(&self, path: &str, hash: Hash, ctx: ExecutionContext) -> Result<(), RevError> {
        let cascade = self.location_index.set_async(path, hash, ctx).await;
        committed(&cascade, &format!("system/revision: {path}"))
    }

    /// Unbind `path` through the awaited write; [`Self::bind`]'s rule.
    async fn unbind(&self, path: &str) -> Result<Option<Hash>, RevError> {
        self.unbind_as(path, ExecutionContext::default()).await
    }

    /// [`Self::unbind`] under `ctx`.
    async fn unbind_as(&self, path: &str, ctx: ExecutionContext) -> Result<Option<Hash>, RevError> {
        let (removed, cascade) = self.location_index.remove_async(path, ctx).await;
        committed(&cascade, &format!("system/revision: {path}"))?;
        Ok(removed)
    }

    /// ⛔ **Keyed by the ABSOLUTE prefix**: `pull` names `data/` and the merge
    /// it wraps `/{pid}/data/`, and two keys for one prefix serialized nothing.
    fn get_prefix_lock(&self, prefix: &str) -> Arc<tokio::sync::Mutex<()>> {
        let key = self.qualify_tree_prefix(prefix);
        let mut locks = self.prefix_locks.lock().unwrap();
        locks
            .entry(key)
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    /// Qualify a bare prefix for tree data operations. Idempotent.
    fn qualify_tree_prefix(&self, prefix: &str) -> String {
        qualify_tree_prefix(prefix, &self.local_peer_id)
    }

    /// ⛔ **Every path under `prefix` with an open conflict**, relative to it:
    /// the peer-local store `store_conflict_async` writes, or, **under
    /// per-file, the records the live tree carries** at `.conflicts/` (§6.1
    /// retires the store, §11.2). The one statement of where a conflict is,
    /// for `status` and per-file `resolve`.
    async fn open_conflicts(&self, prefix: &str) -> Result<Vec<String>, RevError> {
        #[cfg(feature = "perfile")]
        let dir = format!(
            "{}{}",
            self.qualify_tree_prefix(prefix),
            perfile::CONFLICTS_DIR
        );
        #[cfg(not(feature = "perfile"))]
        let dir = rev_conflicts_prefix(
            &self.local_peer_id,
            &prefix_hash(&resolve_prefix(prefix, &self.local_peer_id)),
        );
        Ok(entity_store::scan_all(self.location_index.as_ref(), &dir)
            .await?
            .into_iter()
            .filter_map(|e| e.path.strip_prefix(&dir).map(str::to_string))
            .collect())
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
impl Handler for RevisionHandler {
    async fn handle(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        tracing::debug!(
            request_id = %ctx.request_id,
            operation = %ctx.operation,
            "revision: dispatching"
        );
        // ⛔ H-11 item 3: an apply left unfinished at this operation's prefix
        // is completed (or withdrawn) before the operation serves it.
        let settled = match applying::param_prefix(&ctx.params) {
            Some(prefix) => self.settle_prefix(ctx, &prefix).await,
            None => Ok(()),
        };
        let result = match settled {
            Err(e) => Err(e),
            Ok(()) => match ctx.operation.as_str() {
                "commit" => self.handle_commit(ctx).await,
                "config" => self.handle_config(ctx).await,
                "merge-config" => self.handle_merge_config(ctx).await,
                "log" => self.handle_log(ctx).await,
                "status" => self.handle_status(ctx).await,
                "merge" => self.handle_merge(ctx).await,
                "resolve" => self.handle_resolve(ctx).await,
                "fetch" => self.handle_fetch(ctx).await,
                "pull" => self.handle_pull(ctx).await,
                "push" => self.handle_push(ctx).await,
                "find-ancestor" => self.handle_find_ancestor(ctx).await,
                "branch" => self.handle_branch(ctx).await,
                "checkout" => self.handle_checkout(ctx).await,
                "tag" => self.handle_tag(ctx).await,
                "diff" => self.handle_diff(ctx).await,
                "cherry-pick" => self.handle_cherry_pick(ctx).await,
                "revert" => self.handle_revert(ctx).await,
                "fetch-entities" => self.handle_fetch_entities(ctx).await,
                "fetch-diff" => self.handle_fetch_diff(ctx).await,
                _ => Ok(error_result(
                    STATUS_NOT_SUPPORTED,
                    "unsupported_operation",
                    &format!("unknown: {}", ctx.operation),
                )),
            },
        };
        let result = match result {
            Ok(r) => Ok(r),
            Err(RevError::Store(e)) => Ok(entity_handler::store_refusal_result(
                &e,
                &format!("system/revision:{}", ctx.operation),
            )),
            Err(RevError::Handler(e)) => Err(e),
            Err(RevError::Refused(r)) => Ok(*r),
        };
        match &result {
            Ok(r) => tracing::debug!(
                request_id = %ctx.request_id,
                operation = %ctx.operation,
                status = r.status,
                "revision: completed"
            ),
            Err(e) => tracing::warn!(
                request_id = %ctx.request_id,
                operation = %ctx.operation,
                error = %e,
                "revision: error"
            ),
        }
        result
    }

    fn pattern(&self) -> &str {
        &self.qualified_pattern
    }

    /// §9.5 *Serve bound*: caller-authorized binding reads and writes reach
    /// wherever the caller directs, so REVISION MUST declare `max_scope` — tree
    /// `get`/`put` on `/*/*`. It only narrows: the caller's capability must
    /// also cover each path (`authorize_snapshot_diff`). A compiled built-in
    /// has no stored manifest, so this is where it is declared.
    fn max_scope(&self) -> Option<Vec<entity_capability::GrantEntry>> {
        Some(entity_capability::serve_bound_scope(
            &["system/tree"],
            &["get", "put"],
        ))
    }

    fn name(&self) -> &str {
        "revision"
    }

    fn operations(&self) -> &[&str] {
        &[
            "branch",
            "checkout",
            "cherry-pick",
            "commit",
            "config",
            "diff",
            "fetch",
            "fetch-diff",
            "fetch-entities",
            "find-ancestor",
            "log",
            "merge",
            "merge-config",
            "pull",
            "push",
            "resolve",
            "revert",
            "status",
            "tag",
        ]
    }

    /// ⛔ **`pull` DISPATCHES OUTBOUND, so this handler declares a scope**
    /// (§6.8, revision 14; `K-27`, found by `entity-browser-rust`).
    ///
    /// `handle_pull` (§4.4.8) reaches the remote through `ctx.execute_fn` —
    /// `fetch` once, then `fetch-entities` in rounds while each one makes progress.
    /// Revision 14 gives a handler that declares no scope an EMPTY grant, so
    /// without this the child ceiling was `DispatchCeiling::Handler(None)` and
    /// PD-2 refused every cross-peer `pull` at the PULLING peer, before the
    /// dial, reported to the caller as a `502` (then `remote_fetch_failed`).
    ///
    /// - **`operations` is exactly the two this handler sends** — `grep
    ///   'execute_fn('` in this file: `fetch` and `fetch-entities`. Not `pull`
    ///   (local) and not `merge`.
    /// - ⛔ **`peers` is `*` on this entry** (2026-12-12; go declares the same).
    ///   A `pull`'s remote is the caller's argument (§4.4.8), unknowable at
    ///   manifest time, so §1.4's peers axis cannot be named here. Absent, it
    ///   was relaxed only by a credential the target minted for us at a
    ///   handshake, so a remote serving its history to anyone could not be
    ///   pulled from: our own gate refused it (`502 remote_refused` wrapping
    ///   `403`), and twelve of go's REVISION wire rows were NOT MEASURED at our
    ///   peer (A/B at `e95e3bb2`: 122 P · 12 W · 1 F → 135 P). The other axes
    ///   stay narrow (this handler, `fetch`/`fetch-entities`), the remote judges
    ///   the fetch against its own grants, and what lands is admitted under the
    ///   caller's capability (§9.5). An operator who narrows the stored grant
    ///   gets KEPT §3p.2's own-gate refusal (`REV-PULL-OWN-GATE`). ⚠ The old
    ///   reason for absent was diagnostic, not a bound: a wildcard would have
    ///   hidden K-27's lost credential chain, fixed and rowed at
    ///   `remote::keep_the_held_connection_grant`.
    /// - **`resources` is `/*/*`:** a person may pull any prefix, so it cannot
    ///   be named at bootstrap; the remote bounds what it serves against its
    ///   own grant.
    ///
    /// ⛔ **And the tree writes REVISION's own code makes** (core `-C`
    /// Amendment 8 §14): auto-version and the config coordination hook run
    /// with no caller, so their writes are *Autonomous writes* under this
    /// grant. §9.5: *"The handler's own grant covers its managed namespace …
    /// issued at registration with scope covering `system/revision/*`"* — head,
    /// branches. §6.1 makes the tracking config REVISION's to keep (*"MUST
    /// ensure a tracking config exists whenever auto-version is enabled …
    /// MUST remove or disable"* it), so `system/tree/tracking-config/*` is
    /// here too, though §9.5's table does not list it (a grant finding,
    /// routed). `put` only, in the tree's frame. Before this the grant held
    /// neither and both hooks bypassed it.
    fn internal_scope(&self) -> Option<Vec<entity_capability::GrantEntry>> {
        Some(vec![
            entity_capability::GrantEntry {
                readable: true,
                handlers: entity_capability::PathScope::new(vec!["system/revision".into()]),
                operations: entity_capability::IdScope::new(vec![
                    "fetch".into(),
                    "fetch-entities".into(),
                ]),
                resources: entity_capability::PathScope::new(vec!["/*/*".into()]),
                peers: Some(entity_capability::IdScope::all()),
                constraints: None,
                allowances: None,
            },
            entity_capability::GrantEntry {
                readable: true,
                handlers: entity_capability::PathScope::new(vec!["system/tree".into()]),
                operations: entity_capability::IdScope::new(vec!["put".into()]),
                resources: entity_capability::PathScope::new(vec![
                    "system/revision/*".into(),
                    "system/tree/tracking-config/*".into(),
                ]),
                peers: None,
                constraints: None,
                allowances: None,
            },
        ])
    }
}

// ---------------------------------------------------------------------------
// Commit (§4.3.1)
// ---------------------------------------------------------------------------

impl RevisionHandler {
    async fn handle_commit(&self, ctx: &HandlerContext) -> Result<HandlerResult, RevError> {
        let prefix = decode_commit_params(&ctx.params.data)?;
        if let Some(refused) = refuse_no_principal(ctx, "commit") {
            return Ok(refused);
        }

        let lock = self.get_prefix_lock(&prefix);
        let _guard = lock.lock().await;

        // ⛔ A head writer (invariant (2)): its read of head and its head bind
        // run in the peer's head section (R18-2). The bind is a plain `set`,
        // so outside it an emit's version landed between the two was orphaned.
        let may_put = |full_path: &str| {
            ctx.peer_root
                || ctx
                    .check_caller_path("put", full_path, "system/tree", &self.local_peer_id)
                    .is_ok()
        };
        let committed = self
            .transcribing
            .head_section(async {
                #[allow(unused_mut)]
                let mut committed = match commit_logic::perform_commit(
                    self.content_store.as_ref(),
                    self.location_index.as_ref(),
                    &prefix,
                    &self.local_peer_id,
                    &may_put,
                )
                .await?
                {
                    Ok(c) => c,
                    Err(refused) => return Ok(Err(refused)),
                };
                // ⛔ Per-file §11.2: the head moved, so the live tree's records
                // follow it, as the caller's writes (checked above). Held, so
                // these writes mint no version for the prefix. The version
                // stands whatever this binds: a record left behind is no write
                // (§11.2's first bullet), and the next head move transcribes it.
                #[cfg(feature = "perfile")]
                {
                    let tree_prefix = self.qualify_tree_prefix(&prefix);
                    let _held = self.transcribing.hold(&tree_prefix);
                    let steps = std::mem::take(&mut committed.records);
                    let _ = self.bind_steps(ctx, &tree_prefix, steps, false).await?;
                }
                Ok::<_, RevError>(Ok(committed))
            })
            .await?;
        let (version_hash, root_hash) = match committed {
            Ok(c) => (c.version, c.root),
            Err(refused) => return refused.into_answer("commit"),
        };

        // EXTENSION-REVISION §4.3.1 commit-result (authoritative handler wire
        // spec, line 699):
        //   {type: "system/revision/commit-result",
        //    data: {version: version_hash, root: trie_root_hash}}
        // Field NAMES are `version` and `root` (the VALUES are the version and
        // trie-root hashes). ECF length-then-lex key order: root (4) before
        // version (7). Go + the conformance oracle decode these names. The
        // prior G5 shape ({version_hash, trie_root, parent}) followed the
        // SDK-domain SDK-EXTENSION-OPERATIONS §4 descriptive naming, which
        // contradicts this protocol-domain spec — see docs/SPEC-AMBIGUITIES.md.
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("root"),
                entity_ecf::Value::Bytes(root_hash.to_bytes().to_vec()),
            ),
            (
                entity_ecf::text("version"),
                entity_ecf::Value::Bytes(version_hash.to_bytes().to_vec()),
            ),
        ]));
        let result = Entity::new("system/revision/commit-result", data)
            .map_err(|e| HandlerError::Internal(e.to_string()))?;
        Ok(HandlerResult {
            status: STATUS_OK,
            result,
            included: std::collections::HashMap::new(),
        })
    }
}

// ---------------------------------------------------------------------------
// Config (PROPOSAL-REVISION-CONFIG-OPERATION §3.1, EXTENSION-REVISION §4.4.17)
// ---------------------------------------------------------------------------

impl RevisionHandler {
    async fn handle_config(&self, ctx: &HandlerContext) -> Result<HandlerResult, RevError> {
        let params = decode_config_params(&ctx.params.data)?;
        // ⛔ H-13 (go `-21-b` §1.3 item 8): `config` has no caller-path check
        // of its own, so with no principal it answered 200 and wrote.
        if let Some(refused) = refuse_no_principal(ctx, "config") {
            return Ok(refused);
        }

        match params.action.as_str() {
            "set" => self.handle_config_set(ctx, &params).await,
            "delete" => self.handle_config_delete(ctx, &params).await,
            _ => Ok(error_result(
                STATUS_BAD_REQUEST,
                "config/invalid-action",
                &format!(
                    "action must be \"set\" or \"delete\", got {:?}",
                    params.action
                ),
            )),
        }
    }

    async fn handle_config_set(
        &self,
        ctx: &HandlerContext,
        params: &ConfigParams,
    ) -> Result<HandlerResult, RevError> {
        let config_data = params.config_data.as_ref().ok_or_else(|| {
            HandlerError::InvalidParams("config field required for action \"set\"".into())
        })?;

        let config = engine::decode_revision_config(config_data).ok_or_else(|| {
            HandlerError::InvalidParams("invalid revision config entity data".into())
        })?;

        if let Err(e) = engine::validate_revision_config_for(&config, &self.local_peer_id) {
            return Ok(error_result(e.status, &e.code, &e.message));
        }

        let abs_prefix = resolve_prefix(&config.prefix, &self.local_peer_id);
        // V7 (H-2): one request, one address — a params `prefix` resolves to the
        // same absolute path as `config.data.prefix`, else two peers could key
        // one request on two configs.
        if let Some(p) = params.prefix.as_deref() {
            if !valid_config_prefix(p) || resolve_prefix(p, &self.local_peer_id) != abs_prefix {
                return Ok(error_result(
                    STATUS_BAD_REQUEST,
                    "config/invalid-prefix",
                    &format!(
                        "params prefix {:?} does not resolve to config.data.prefix {:?} \
                         (§4.4.17 V7)",
                        p, config.prefix
                    ),
                ));
            }
        }
        let ph = prefix_hash(&abs_prefix);
        // ⛔ REVISION §1: *"stored and hashed prefixes are always absolute."*
        // A relative prefix is resolved here, at write, so the stored entity
        // never carries one; the bytes are rewritten only when they must be.
        let config_data = if config.prefix == abs_prefix {
            config_data.clone()
        } else {
            engine::with_prefix(config_data, &abs_prefix).ok_or_else(|| {
                HandlerError::InvalidParams("invalid revision config entity data".into())
            })?
        };
        let config_path = rev_config_path(&self.local_peer_id, &ph);

        // CAS guard
        if let Some(ref expected) = params.expected_hash {
            let current = self.location_index.lookup(&config_path).await?;
            if current.as_ref() != Some(expected) {
                return Ok(error_result(
                    STATUS_CONFLICT,
                    "config/concurrent-modification",
                    CAS_CONFLICT_MESSAGE,
                ));
            }
        }

        let previous_hash = self.location_index.lookup(&config_path).await?;
        let was_auto_version = match previous_hash {
            Some(h) => self.content_store.load(&h).await?,
            None => None,
        }
        .and_then(|e| engine::decode_revision_config(&e.data))
        .map(|c| c.auto_version)
        .unwrap_or(false);

        let config_entity = Entity::new("system/revision/config", config_data)
            .map_err(|e| HandlerError::Internal(e.to_string()))?;
        let config_hash = self
            .content_store
            .put(config_entity)
            .map_err(|e| HandlerError::Internal(e.to_string()))?;

        let emit_ctx = build_handler_emit_ctx(ctx, &self.local_peer_id);
        // H-5 rule 1: a foreign prefix is tracked and versioned where it points,
        // so every config has a tracking-config, keyed by its absolute prefix.
        let tracking_path = Some(engine::tracking_config_path_for(
            &self.local_peer_id,
            &config.prefix,
        ));
        let mut tracking_action: Option<String> = None;

        // §6.1 ordering: enable tracking-config FIRST when enabling auto-version
        let enabling = config.auto_version && !was_auto_version;
        if let (true, Some(tracking_path)) = (enabling, tracking_path.as_deref()) {
            let tc = engine::tracking_config_entity_for(&config.prefix, &self.local_peer_id, true)
                .ok_or_else(|| HandlerError::Internal("failed to build tracking-config".into()))?;
            let tc_hash = self
                .content_store
                .put(tc)
                .map_err(|e| HandlerError::Internal(e.to_string()))?;
            let tc_cascade = self
                .location_index
                .set_async(tracking_path, tc_hash, emit_ctx.clone())
                .await;
            if !tc_cascade.binding_committed {
                return Ok(error_result(
                    STATUS_INTERNAL_ERROR,
                    "config/tracking-config-write-failed",
                    "tracking-config binding rejected",
                ));
            }
            tracking_action = Some(
                if previous_hash.is_some() {
                    "updated"
                } else {
                    "created"
                }
                .into(),
            );
        }

        // Write the config
        let cfg_cascade = self
            .location_index
            .set_async(&config_path, config_hash, emit_ctx.clone())
            .await;
        if !cfg_cascade.binding_committed {
            return Ok(error_result(
                STATUS_INTERNAL_ERROR,
                "config/config-write-failed",
                "config binding rejected",
            ));
        }

        // §6.1 ordering: disable tracking-config AFTER config write
        if let (false, true, Some(tracking_path)) = (
            config.auto_version,
            was_auto_version,
            tracking_path.as_deref(),
        ) {
            let (_, cascade) = self
                .location_index
                .remove_async(tracking_path, emit_ctx.clone())
                .await;
            committed(&cascade, "system/revision:config: the tracking-config")?;
            engine::remove_legacy_tracking_config_async(
                self.location_index.as_ref(),
                &self.local_peer_id,
                &config.prefix,
                &emit_ctx,
            )
            .await?;
            tracking_action = Some("deleted".into());
        }

        Ok(HandlerResult::ok(build_config_result(
            &config_path,
            Some(config_hash),
            previous_hash,
            tracking_path
                .as_deref()
                .filter(|_| tracking_action.is_some()),
            tracking_action.as_deref(),
        )?))
    }

    async fn handle_config_delete(
        &self,
        ctx: &HandlerContext,
        params: &ConfigParams,
    ) -> Result<HandlerResult, RevError> {
        // ⛔ H-2: the address is the request's `prefix`, never `name` (a label).
        // D1, then D2 on the prefix resolved to absolute (§3.1 `prefix_hash`).
        let prefix = match params.prefix.as_deref() {
            Some(p) if valid_config_prefix(p) => p,
            Some(p) => {
                return Ok(error_result(
                    STATUS_BAD_REQUEST,
                    "config/invalid-prefix",
                    &format!("prefix {:?} is not a valid path (§4.4.17 D1)", p),
                ))
            }
            None => {
                return Ok(error_result(
                    STATUS_BAD_REQUEST,
                    "config/invalid-prefix",
                    "delete requires `prefix`: the address is the prefix, `name` is a label \
                     (§4.4.17 D1)",
                ))
            }
        };
        let abs_prefix = resolve_prefix(prefix, &self.local_peer_id);
        let ph = prefix_hash(&abs_prefix);
        let config_path = rev_config_path(&self.local_peer_id, &ph);

        let previous_hash = self.location_index.lookup(&config_path).await?;
        let previous_hash = match previous_hash {
            Some(h) => h,
            None => {
                return Ok(error_result(
                    STATUS_NOT_FOUND,
                    "config/not-found",
                    &format!(
                        "no config at prefix {:?} (label {:?}; §4.4.17 D2)",
                        prefix, params.name
                    ),
                ))
            }
        };

        if let Some(ref expected) = params.expected_hash {
            if *expected != previous_hash {
                return Ok(error_result(
                    STATUS_CONFLICT,
                    "config/concurrent-modification",
                    CAS_CONFLICT_MESSAGE,
                ));
            }
        }

        let prev_config = self
            .content_store
            .load(&previous_hash)
            .await?
            .and_then(|e| engine::decode_revision_config(&e.data));
        let was_auto_version = prev_config
            .as_ref()
            .map(|c| c.auto_version)
            .unwrap_or(false);

        let emit_ctx = build_handler_emit_ctx(ctx, &self.local_peer_id);
        let mut tracking_action: Option<String> = None;
        let mut tracking_path_out: Option<String> = None;

        // Delete config binding
        let (_, cascade) = self
            .location_index
            .remove_async(&config_path, emit_ctx.clone())
            .await;
        committed(&cascade, "system/revision:config: the config")?;

        // Delete tracking-config if was auto-versioned
        if was_auto_version {
            if let Some(prev) = prev_config.as_ref() {
                let tp = engine::tracking_config_path_for(&self.local_peer_id, &prev.prefix);
                let (_, cascade) = self
                    .location_index
                    .remove_async(&tp, emit_ctx.clone())
                    .await;
                committed(&cascade, "system/revision:config: the tracking-config")?;
                engine::remove_legacy_tracking_config_async(
                    self.location_index.as_ref(),
                    &self.local_peer_id,
                    &prev.prefix,
                    &emit_ctx,
                )
                .await?;
                tracking_path_out = Some(tp);
                tracking_action = Some("deleted".into());
            }
        }

        Ok(HandlerResult::ok(build_config_result(
            &config_path,
            None,
            Some(previous_hash),
            tracking_path_out.as_deref(),
            tracking_action.as_deref(),
        )?))
    }
}

// ---------------------------------------------------------------------------
// Merge-config (EXTENSION-REVISION §2.3 / §5.1)
// ---------------------------------------------------------------------------
//
// Merge-config entities are stored at `system/revision/config/merge/path/{name}`
// (per-path) or `system/revision/config/merge/type/{type_name}` (per-type).
// Spec §2.3: writes MUST reject `deletion_resolution: lww` and
// `deletion_resolution: keep-both` with `invalid_strategy` at config-write
// time. The validation cannot happen on read (the spec explicitly demands
// rejection at write); direct tree.put bypasses validation. This operation
// is the rejection point.

impl RevisionHandler {
    async fn handle_merge_config(&self, ctx: &HandlerContext) -> Result<HandlerResult, RevError> {
        let params = decode_merge_config_params(&ctx.params.data)?;
        // ⛔ H-13 (go `-21-b` §1.3 item 8), as `config`.
        if let Some(refused) = refuse_no_principal(ctx, "merge-config") {
            return Ok(refused);
        }

        // Validate scope.
        let scope_segment = match params.scope.as_str() {
            "path" => "path",
            "type" => "type",
            other => {
                return Ok(error_result(
                    STATUS_BAD_REQUEST,
                    "invalid_scope",
                    &format!("scope must be \"path\" or \"type\", got {:?}", other),
                ));
            }
        };

        let target_path = format!(
            "/{}/system/revision/config/merge/{}/{}",
            self.local_peer_id, scope_segment, params.name
        );

        // CAS guard runs for both set and delete — §4.4.18 algorithm.
        if let Some(ref expected) = params.expected_hash {
            let current = self.location_index.lookup(&target_path).await?;
            if current.as_ref() != Some(expected) {
                return Ok(error_result(
                    STATUS_CONFLICT,
                    "stale_expected_hash",
                    CAS_CONFLICT_MESSAGE,
                ));
            }
        }

        match params.action.as_str() {
            "set" => {
                let config_data = params
                    .config_data
                    .as_ref()
                    .ok_or_else(|| HandlerError::InvalidParams("missing_config".into()))?;

                // EXTENSION-REVISION §2.3 strategy-rejection contract:
                // `deletion_resolution: lww` / `keep-both`, and the `handler`
                // sentinel without its companion path, MUST be rejected with
                // 400 `invalid_strategy` at config-write time.
                if let Some(reason) = validate_merge_config_for_write(config_data) {
                    return Ok(error_result(
                        STATUS_BAD_REQUEST,
                        "invalid_strategy",
                        &reason,
                    ));
                }

                // §4.4.18 V7 — the pattern grammar, path scope only. A
                // distinct code from `invalid_strategy` because §4.4.18 pins
                // one: `config/invalid-merge-pattern`.
                if scope_segment == "path" {
                    if let Some(reason) = validate_merge_pattern_for_write(config_data) {
                        return Ok(error_result(
                            STATUS_BAD_REQUEST,
                            "config/invalid-merge-pattern",
                            &reason,
                        ));
                    }
                }

                let config_entity =
                    Entity::new("system/revision/merge-config", config_data.clone())
                        .map_err(|e| HandlerError::Internal(e.to_string()))?;
                let config_hash = config_entity.content_hash;

                // §4.4.18 idempotency: re-issuing identical content
                // returns status "no_change"; no tree write, no new
                // content-store entry.
                let current_hash = self.location_index.lookup(&target_path).await?;
                if current_hash == Some(config_hash) {
                    return Ok(HandlerResult::ok(build_merge_config_result(
                        &target_path,
                        Some(config_hash),
                        "no_change",
                    )?));
                }

                self.content_store
                    .put(config_entity)
                    .map_err(|e| HandlerError::Internal(e.to_string()))?;
                self.bind(&target_path, config_hash).await?;
                Ok(HandlerResult::ok(build_merge_config_result(
                    &target_path,
                    Some(config_hash),
                    "set",
                )?))
            }
            "delete" => {
                let previous_hash = match self.location_index.lookup(&target_path).await? {
                    Some(h) => h,
                    None => {
                        return Ok(error_result(
                            STATUS_NOT_FOUND,
                            "config/not-found",
                            &format!("no merge-config at {}", target_path),
                        ));
                    }
                };
                let _ = previous_hash;
                self.unbind(&target_path).await?;
                Ok(HandlerResult::ok(build_merge_config_result(
                    &target_path,
                    None,
                    "deleted",
                )?))
            }
            other => Ok(error_result(
                STATUS_BAD_REQUEST,
                "invalid_action",
                &format!("action must be \"set\" or \"delete\", got {:?}", other),
            )),
        }
    }
}

/// Build a `system/revision/merge-config-result` entity per §4.4.18:
/// fields `path`, `hash` (optional, absent on delete), `status`
/// ("set" | "deleted" | "no_change").
fn build_merge_config_result(
    path: &str,
    hash: Option<Hash>,
    status: &str,
) -> Result<Entity, HandlerError> {
    let mut fields: Vec<(entity_ecf::Value, entity_ecf::Value)> = vec![
        (entity_ecf::text("path"), entity_ecf::text(path)),
        (entity_ecf::text("status"), entity_ecf::text(status)),
    ];
    if let Some(h) = hash {
        fields.push((
            entity_ecf::text("hash"),
            entity_ecf::Value::Bytes(h.to_bytes().to_vec()),
        ));
    }
    // ECF deterministic key ordering.
    fields.sort_by(|(a, _), (b, _)| ecf_key_cmp(a, b));
    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
    Entity::new("system/revision/merge-config-result", data)
        .map_err(|e| HandlerError::Internal(e.to_string()))
}

struct MergeConfigParams {
    scope: String,
    name: String,
    action: String,
    config_data: Option<Vec<u8>>,
    expected_hash: Option<Hash>,
}

fn decode_merge_config_params(data: &[u8]) -> Result<MergeConfigParams, HandlerError> {
    let val: ciborium::Value = ciborium::from_reader(data)
        .map_err(|e| HandlerError::InvalidParams(format!("merge-config/invalid-params: {}", e)))?;
    let map = val.as_map().ok_or_else(|| {
        HandlerError::InvalidParams("merge-config/invalid-params: expected map".into())
    })?;

    let mut scope = None;
    let mut name = None;
    let mut action = None;
    let mut config_data = None;
    let mut expected_hash = None;

    for (k, v) in map {
        match k.as_text() {
            Some("scope") => scope = v.as_text().map(|s| s.to_string()),
            Some("name") => name = v.as_text().map(|s| s.to_string()),
            Some("action") => action = v.as_text().map(|s| s.to_string()),
            Some("config") => {
                if !v.is_null() {
                    let mut buf = Vec::new();
                    ciborium::into_writer(v, &mut buf).map_err(|e| {
                        HandlerError::InvalidParams(format!("config encode: {}", e))
                    })?;
                    config_data = Some(buf);
                }
            }
            Some("expected_hash") => {
                if let Some(b) = v.as_bytes() {
                    expected_hash = Hash::from_bytes(b).ok();
                }
            }
            _ => {}
        }
    }
    Ok(MergeConfigParams {
        scope: scope
            .ok_or_else(|| HandlerError::InvalidParams("merge-config/missing-scope".into()))?,
        name: name
            .ok_or_else(|| HandlerError::InvalidParams("merge-config/missing-name".into()))?,
        action: action
            .ok_or_else(|| HandlerError::InvalidParams("merge-config/missing-action".into()))?,
        config_data,
        expected_hash,
    })
}

/// Validate a `system/revision/merge-config` entity's `data` for write.
/// Returns `Some(reason)` when the config MUST be rejected `400
/// invalid_strategy` at config-write time; `None` otherwise. Two rules,
/// both EXTENSION-REVISION §2.3:
///
/// 1. `deletion_resolution: lww` / `keep-both` — explicitly invalid values
///    (v3.1 Amendment 4).
/// 2. `strategy: "handler"` with no companion `handler` path (v3.9's
///    correction: the sentinel names the dispatch, the `handler` field
///    carries the target). Such a config can never dispatch, so accepting
///    it defers the misconfiguration to some later merge on an unrelated
///    path instead of reporting it at the write that caused it.
///
/// Non-sentinel `strategy` values are NOT rejected here: v3.10 rules `lww`
/// accepted-but-unresolvable (it MUST degrade to a conflict entity, §5.1),
/// and the write-time rejection contract is pinned to the two cases above.
fn validate_merge_config_for_write(data: &[u8]) -> Option<String> {
    let val: ciborium::Value = ciborium::from_reader(data).ok()?;
    let map = val.as_map()?;

    let mut strategy = None;
    let mut handler = None;
    for (k, v) in map {
        match k.as_text() {
            Some("deletion_resolution") => {
                if let Some(s) = v.as_text() {
                    if merge::DeletionResolution::is_rejected_at_config_write(s) {
                        return Some(format!(
                            "deletion_resolution: {:?} is not a valid value (see EXTENSION-REVISION \
                             §2.3); use one of preserve-on-conflict | deletion-wins | \
                             three-way-fallthrough | deterministic | <handler-path>",
                            s
                        ));
                    }
                }
            }
            Some("strategy") => strategy = v.as_text(),
            Some("handler") => handler = v.as_text(),
            _ => {}
        }
    }

    if strategy == Some(merge::STRATEGY_HANDLER_SENTINEL)
        && handler.is_none_or(|h| h.trim().is_empty())
    {
        return Some(
            "strategy: \"handler\" is the custom-dispatch sentinel and requires the companion \
             `handler` path (EXTENSION-REVISION §2.3, corrected v3.9); without it the config can \
             never dispatch"
                .to_string(),
        );
    }

    None
}

/// EXTENSION-REVISION §4.4.18 **V7** `[MUST, v3.12]` — a path-scoped
/// merge-config's `pattern` MUST be one of §2.4's four forms.
///
/// Returns the rejection reason, or `None` when the pattern is acceptable.
/// The caller answers `400 config/invalid-merge-pattern` and lands no
/// binding.
///
/// **Same grammar, same reason, and the same write-time site as §4.4.17 V6.**
/// `pattern` selects the merge strategy, the strategy decides the merged
/// bytes, and the merged bytes are the version `root` — so a pattern the peer
/// cannot evaluate under the four rules must not reach the tree. A matcher
/// that merely *omits* `**` and one that *rejects* it are indistinguishable
/// until a config carries one, and then the two peers disagree about which
/// strategy applies. Read-time handling can only collapse the stored value
/// silently.
///
/// **`scope: "type"` is exempt because it carries no `pattern` at all** — a
/// type-scoped config is keyed by the type name in its tree path. Validating
/// it here is what would break the canonical shape, which is the mistake
/// `find_merge_strategy` already made once in the other direction (requiring
/// `pattern` on the type-scoped read path, which skipped Step 1 entirely).
///
/// An **absent** `pattern` under `scope: "path"` is refused by the same
/// clause: §4.4.18's condition is *"is not one of §2.4's four forms"*, and a
/// path-scoped config with no pattern cannot match any path, so it is the
/// sentinel-without-its-companion-field shape one bullet up.
fn validate_merge_pattern_for_write(data: &[u8]) -> Option<String> {
    let pattern = ciborium::from_reader::<ciborium::Value, _>(data)
        .ok()
        .and_then(|v| {
            v.as_map().and_then(|m| {
                m.iter()
                    .find(|(k, _)| k.as_text() == Some("pattern"))
                    .and_then(|(_, v)| v.as_text().map(|s| s.to_string()))
            })
        });

    match pattern {
        None => Some(
            "pattern: a path-scoped merge-config MUST carry a `pattern` — without one it \
             matches no path and can never select a strategy (EXTENSION-REVISION §4.4.18 V7)"
                .to_string(),
        ),
        Some(p) if !engine::valid_exclude_pattern(&p) => Some(format!(
            "pattern: {:?} carries more than one `*`, or a `*` that is neither the whole \
             pattern, the final character after `/`, nor the first character — the closed \
             four-form grammar (EXTENSION-REVISION §2.4, enforced at §4.4.18 V7)",
            p
        )),
        Some(_) => None,
    }
}

struct ConfigParams {
    /// A label (§4.4.17 H-2): it addresses nothing.
    name: String,
    action: String,
    /// The address (H-2): `system/tree/path`, required on `delete` (D1), and on
    /// `set`, if present, the same absolute path as `config.data.prefix` (V7).
    /// A present value of the wrong CBOR type is carried as `Some("")`, which
    /// D1 and V7 both refuse — never read as absent.
    prefix: Option<String>,
    config_data: Option<Vec<u8>>,
    expected_hash: Option<Hash>,
}

/// §4.4.17 D1 (and V1 as amended): a config prefix is a valid path — non-empty,
/// no `./`/`../`, no empty segment, no control character (§1.4). It is resolved
/// to absolute only after this holds. `"/"` is valid: it is the universal prefix.
fn valid_config_prefix(prefix: &str) -> bool {
    !prefix.is_empty()
        && entity_entity::EntityUri::validate_path_input(prefix).is_ok()
        && entity_entity::path_rules_hold(prefix)
}

fn decode_config_params(data: &[u8]) -> Result<ConfigParams, HandlerError> {
    let val: ciborium::Value = ciborium::from_reader(data)
        .map_err(|e| HandlerError::InvalidParams(format!("config/invalid-params: {}", e)))?;
    let map = val
        .as_map()
        .ok_or_else(|| HandlerError::InvalidParams("config/invalid-params: expected map".into()))?;

    let mut name = None;
    let mut action = None;
    let mut prefix = None;
    let mut config_data = None;
    let mut expected_hash = None;

    for (k, v) in map {
        match k.as_text() {
            Some("name") => name = v.as_text().map(|s| s.to_string()),
            Some("action") => action = v.as_text().map(|s| s.to_string()),
            Some("prefix") => prefix = Some(v.as_text().unwrap_or("").to_string()),
            Some("config") => {
                if !v.is_null() {
                    let mut buf = Vec::new();
                    ciborium::into_writer(v, &mut buf).map_err(|e| {
                        HandlerError::InvalidParams(format!("config encode: {}", e))
                    })?;
                    config_data = Some(buf);
                }
            }
            Some("expected_hash") => {
                if !v.is_null() {
                    if let Some(bytes) = v.as_bytes() {
                        expected_hash = Some(Hash::from_bytes(bytes).map_err(|e| {
                            HandlerError::InvalidParams(format!("expected_hash: {}", e))
                        })?);
                    }
                }
            }
            _ => {}
        }
    }

    let name = name.ok_or_else(|| HandlerError::InvalidParams("config/missing-name".into()))?;
    if name.is_empty() {
        return Err(HandlerError::InvalidParams(
            "config/missing-name: name must not be empty".into(),
        ));
    }
    let action = action
        .ok_or_else(|| HandlerError::InvalidParams("config/invalid-action: missing".into()))?;

    Ok(ConfigParams {
        name,
        action,
        prefix,
        config_data,
        expected_hash,
    })
}

fn build_handler_emit_ctx(ctx: &HandlerContext, local_peer_id: &str) -> ExecutionContext {
    let bare_pattern = entity_entity::EntityUri::strip_peer_prefix(&ctx.pattern);
    ExecutionContext {
        chain_id: ctx.bounds.as_ref().and_then(|b| b.chain_id.clone()),
        parent_chain_id: ctx.bounds.as_ref().and_then(|b| b.parent_chain_id.clone()),
        author: ctx.author,
        caller_capability: ctx.capability_hash,
        request_id: Some(ctx.request_id.clone()),
        capability: ctx.capability_hash,
        handler_grant: ctx.handler_grant_hash,
        handler_pattern: Some(bare_pattern.to_string()),
        operation: Some(ctx.operation.clone()),
        cascade_depth: 0,
        clock: None,
        writer: Some(writer_of(ctx, local_peer_id)),
    }
}

/// ⛔ **A revision write is the CALLER's write** (REVISION §9.5 checks a
/// merge, a checkout, a revert as the caller's own `put`), so it names the
/// caller as its writer — the principal a LOCAL-FILES reverse write admits
/// the bytes for (binding-admission Amendment 4 §16.1). These wrote with
/// `writer: None`, and a pulled file record never reached a mounted disk
/// (arch `-28-a` A-28a-5).
fn writer_of(ctx: &HandlerContext, local_peer_id: &str) -> entity_store::WriterAuthority {
    entity_store::WriterAuthority::new(entity_handler::WriterSnapshot::of(ctx, local_peer_id))
}

/// The context of a working-tree write a revision operation makes for its
/// caller: unattributed as before, but naming the caller as the writer.
fn working_tree_ctx(ctx: &HandlerContext, local_peer_id: &str) -> ExecutionContext {
    ExecutionContext {
        writer: Some(writer_of(ctx, local_peer_id)),
        ..ExecutionContext::default()
    }
}

fn build_config_result(
    config_path: &str,
    config_hash: Option<Hash>,
    previous_hash: Option<Hash>,
    tracking_path: Option<&str>,
    tracking_action: Option<&str>,
) -> Result<Entity, HandlerError> {
    use entity_ecf::{text, Value};
    let mut fields = vec![(text("config_path"), text(config_path))];
    if let Some(h) = config_hash {
        fields.push((text("config_hash"), Value::Bytes(h.to_bytes().to_vec())));
    }
    if let Some(h) = previous_hash {
        fields.push((text("previous_hash"), Value::Bytes(h.to_bytes().to_vec())));
    }
    if let Some(tp) = tracking_path {
        fields.push((text("tracking_config_path"), text(tp)));
    }
    if let Some(ta) = tracking_action {
        fields.push((text("tracking_config_action"), text(ta)));
    }
    let data = entity_ecf::to_ecf(&Value::Map(fields));
    Entity::new("system/revision/config-result", data)
        .map_err(|e| HandlerError::Internal(e.to_string()))
}

// ---------------------------------------------------------------------------
// Log (§4.3.2)
// ---------------------------------------------------------------------------

impl RevisionHandler {
    async fn handle_log(&self, ctx: &HandlerContext) -> Result<HandlerResult, RevError> {
        let (prefix, limit, start_at) = decode_log_params(&ctx.params.data)?;
        let start_at = start_at.filter(|h| !h.is_zero());
        let effective_limit = limit.unwrap_or(50);
        // ⛔ -L Amendment 5 item 2: `log` reads the history from its head.
        if let Some(refused) = self.history_refusal(ctx, &prefix, "log") {
            return Ok(refused);
        }
        // A-67 §3/§14.1: a `start_at` not admitted — not in this prefix's
        // history, or not held — is `404 version_not_found`, one answer for
        // both (it was `200` with no versions).
        if let Some(v) = start_at {
            if self.admit_version(ctx, &prefix, v, None).await?.is_none() {
                return Ok(version_not_found("start_at version"));
            }
        }

        let abs_prefix = resolve_prefix(&prefix, &self.local_peer_id);
        let ph = prefix_hash(&abs_prefix);
        let head_path = rev_head_path(&self.local_peer_id, &ph);
        let head_hash = match self.location_index.lookup(&head_path).await? {
            Some(h) => h,
            None => {
                // No versions yet
                let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                    (entity_ecf::text("has_more"), entity_ecf::bool_val(false)),
                    (entity_ecf::text("prefix"), entity_ecf::text(&prefix)),
                    (
                        entity_ecf::text("versions"),
                        entity_ecf::Value::Array(vec![]),
                    ),
                ]));
                let result = Entity::new("system/revision/log-result", data)
                    .map_err(|e| HandlerError::Internal(e.to_string()))?;
                let envelope = build_envelope_result(result, std::collections::HashMap::new());
                return Ok(HandlerResult::ok(envelope));
            }
        };

        // §4.4.2: `start_at` is an INCLUSIVE anchor — the walk begins AT it and
        // proceeds toward older ancestors, so over v1→v2→v3 a log anchored at
        // v2 returns [v2, v1]. Absent ⇒ begin at HEAD. It is the walk ROOT, not
        // a stop point: passing it as `stop_at` (what the old `since` did) is
        // the exclusive-watermark reading that belongs to `fetch`.
        let walk_root = start_at.unwrap_or(head_hash);
        let history = walk_history(
            self.content_store.as_ref(),
            walk_root,
            effective_limit + 1,
            None,
        )
        .await?;

        let has_more = history.len() > effective_limit;

        // Collect version hashes and include version entities in response
        let mut included = std::collections::HashMap::new();
        let mut version_hash_values = Vec::new();
        for h in history.iter().take(effective_limit) {
            version_hash_values.push(entity_ecf::Value::Bytes(h.to_bytes().to_vec()));
            if let Some(entity) = self.content_store.load(h).await? {
                included.insert(*h, entity);
            }
        }

        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("has_more"), entity_ecf::bool_val(has_more)),
            (entity_ecf::text("prefix"), entity_ecf::text(&prefix)),
            (
                entity_ecf::text("versions"),
                entity_ecf::Value::Array(version_hash_values),
            ),
        ]));
        let result = Entity::new("system/revision/log-result", data)
            .map_err(|e| HandlerError::Internal(e.to_string()))?;
        let envelope = build_envelope_result(result, included);
        Ok(HandlerResult::ok(envelope))
    }
}

// ---------------------------------------------------------------------------
// Status (§4.3.3)
// ---------------------------------------------------------------------------

impl RevisionHandler {
    async fn handle_status(&self, ctx: &HandlerContext) -> Result<HandlerResult, RevError> {
        let prefix = decode_prefix_only(&ctx.params.data)?;
        // ⛔ A-67 §15.3: `status` discloses the history's references (`head`,
        // `remotes`), so it takes the history gate, before anything is read.
        if let Some(refused) = self.history_refusal(ctx, &prefix, "status") {
            return Ok(refused);
        }
        // ⛔ A-67 §15.3 (-L Amendment 3 item 6): and it answers per path. A
        // path the principal may not `get` is counted neither as a conflict
        // nor as pending.
        let paths = self.path_reader(ctx, &prefix);
        let readable = |b: BTreeMap<String, Hash>| -> BTreeMap<String, Hash> {
            b.into_iter().filter(|(k, _)| paths.may_read(k)).collect()
        };

        let abs_prefix = resolve_prefix(&prefix, &self.local_peer_id);
        let ph = prefix_hash(&abs_prefix);
        let head_path = rev_head_path(&self.local_peer_id, &ph);
        let head_hash = self.location_index.lookup(&head_path).await?;

        // Count conflicts at readable paths ([`Self::open_conflicts`]).
        let conflict_count = self
            .open_conflicts(&prefix)
            .await?
            .iter()
            .filter(|p| paths.may_read(p))
            .count();

        // Read remote heads
        let remotes_prefix = rev_remotes_prefix(&self.local_peer_id, &ph);
        let remote_entries =
            entity_store::scan_all(self.location_index.as_ref(), &remotes_prefix).await?;

        // ⛔ FOLLOWING Am. 6 §16.1: `status` returns no relationship, so it
        // walks nothing and never answers `409 shallow_history` (§14.1 no
        // longer names it). The relationship is observable where something
        // acts on it: `merge` (REV-SHALLOW-RELATION-1/-2).
        let mut remote_pairs = Vec::new();
        for entry in &remote_entries {
            // Path format: /{pid}/system/revision/{ph}/remotes/{peer_id}
            let rest = entry.path.strip_prefix(&remotes_prefix).unwrap_or("");
            if !rest.is_empty() {
                remote_pairs.push((
                    entity_ecf::text(rest),
                    entity_ecf::Value::Bytes(entry.hash.to_bytes().to_vec()),
                ));
            }
        }

        let mut fields = vec![(
            entity_ecf::text("conflicts"),
            entity_ecf::integer(conflict_count as i64),
        )];

        if let Some(h) = head_hash {
            fields.push((
                entity_ecf::text("head"),
                entity_ecf::Value::Bytes(h.to_bytes().to_vec()),
            ));
        }

        // W1: pending = number of path changes since last version
        let pending_count = match head_hash {
            Some(h) => {
                let current = readable(self.compute_snapshot_bindings(&prefix).await?);
                match self.get_version_bindings(h).await.map(readable) {
                    Ok(head_bindings) => {
                        let mut diff = 0usize;
                        for (p, hash) in &current {
                            if head_bindings.get(p) != Some(hash) {
                                diff += 1;
                            }
                        }
                        for p in head_bindings.keys() {
                            if !current.contains_key(p) {
                                diff += 1;
                            }
                        }
                        diff
                    }
                    // ⛔ A head this peer cannot READ is not an absent one (K-41).
                    Err(RevError::Store(e)) => return Err(e.into()),
                    Err(e @ RevError::Refused(_)) => return Err(e),
                    Err(RevError::Handler(_)) => 0,
                }
            }
            None => readable(self.compute_snapshot_bindings(&prefix).await?).len(),
        };
        fields.push((
            entity_ecf::text("pending"),
            entity_ecf::integer(pending_count as i64),
        ));

        fields.push((entity_ecf::text("prefix"), entity_ecf::text(&prefix)));

        if !remote_pairs.is_empty() {
            fields.push((
                entity_ecf::text("remotes"),
                entity_ecf::Value::Map(remote_pairs),
            ));
        }

        // Sort by key for ECF
        fields.sort_by(|(a, _), (b, _)| ecf_key_cmp(a, b));

        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
        let result = Entity::new("system/revision/status", data)
            .map_err(|e| HandlerError::Internal(e.to_string()))?;
        Ok(HandlerResult {
            status: STATUS_OK,
            result,
            included: std::collections::HashMap::new(),
        })
    }
}

// ---------------------------------------------------------------------------
// Find ancestor (§4.3.9)
// ---------------------------------------------------------------------------

impl RevisionHandler {
    async fn handle_find_ancestor(&self, ctx: &HandlerContext) -> Result<HandlerResult, RevError> {
        let (prefix, version_a, version_b) = decode_ancestor_params(&ctx.params.data)?;
        // ⛔ A-67 §15.3: `find-ancestor` walks from the history's references,
        // so it takes the history gate on the capability alone, before either
        // version is admitted (it answered admission's `404`).
        if let Some(refused) = self.history_refusal(ctx, &prefix, "find-ancestor") {
            return Ok(refused);
        }
        // A-67 §3 (G-20a-3, kept by §13.1): `prefix` names the anchor and is
        // required. Each version is admitted in that prefix's history, or the
        // answer is `404 version_not_found` — never *no ancestor* (§14.1:
        // `null` is for two ADMITTED versions only; it was `200` null).
        for v in [version_a, version_b] {
            if self.admit_version(ctx, &prefix, v, None).await?.is_none() {
                return Ok(version_not_found("version"));
            }
        }

        // R-3 (Am. 1 §11.3): the merge base, and at a shallow boundary the same
        // `409` a merge answers. ⛔ FOLLOWING Am. 11 §22.4: a criss-cross answers
        // the virtual base's name, `{root, parents: sorted(M)}`, which a merge of
        // the two runs against; the fold stores nothing here.
        let unkept = Unkept::new(self.content_store.as_ref());
        let ancestor = match self
            .resolve_merge_base((version_a, version_b), &unkept)
            .await?
        {
            Ok(base) => base.name,
            Err(v) => return Ok(shallow_history_result(v)?),
        };

        let mut fields = Vec::new();
        if let Some(a) = ancestor {
            fields.push((
                entity_ecf::text("ancestor"),
                entity_ecf::Value::Bytes(a.to_bytes().to_vec()),
            ));
        }

        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
        let result = Entity::new("system/revision/ancestor-result", data)
            .map_err(|e| HandlerError::Internal(e.to_string()))?;
        Ok(HandlerResult {
            status: STATUS_OK,
            result,
            included: std::collections::HashMap::new(),
        })
    }
}

// ---------------------------------------------------------------------------
// Branch (§4.3.10)
// ---------------------------------------------------------------------------

impl RevisionHandler {
    async fn handle_branch(&self, ctx: &HandlerContext) -> Result<HandlerResult, RevError> {
        let (prefix, action, name, from) = decode_branch_params(&ctx.params.data)?;

        let abs_prefix = resolve_prefix(&prefix, &self.local_peer_id);
        let ph = prefix_hash(&abs_prefix);
        if matches!(action.as_str(), "create" | "delete") {
            if let Some(refused) = refuse_no_principal(ctx, "branch") {
                return Ok(refused);
            }
        }

        match action.as_str() {
            "create" => {
                let branch_name = name.ok_or_else(|| {
                    HandlerError::InvalidParams("name required for create".into())
                })?;

                // Default to current head
                let version_hash = if let Some(from_hash) = from {
                    // ⛔ A-67 §2 (branch create, `from`): the pointer write is
                    // the handler's, the hash it writes is the CALLER'S and is
                    // judged as the caller's (-L: *"a hash a principal placed
                    // is never made the peer's own act"*). Not admitted — not
                    // in this history, or not held — is `404
                    // version_not_found`, and no pointer is written. It was
                    // bound unchecked, held or not.
                    if self
                        .admit_version(ctx, &prefix, from_hash, None)
                        .await?
                        .is_none()
                    {
                        return Ok(version_not_found("source version"));
                    }
                    from_hash
                } else {
                    let head_path = rev_head_path(&self.local_peer_id, &ph);
                    self.location_index
                        .lookup(&head_path)
                        .await?
                        .ok_or_else(|| {
                            HandlerError::InvalidParams("no head: cannot create branch".into())
                        })?
                };

                let branch_path = rev_branch_path(&self.local_peer_id, &ph, &branch_name);

                // Reject duplicate branch names
                if self.location_index.lookup(&branch_path).await?.is_some() {
                    return Ok(error_result(
                        STATUS_CONFLICT,
                        // **`branch_exists` — allocated, and this is where it
                        // lands** (V-1, arch's
                        // `PROPOSAL-A-STALE-SIGNED-STATEMENT-FAILS-AUTHENTICATION-AND-A-CREATE-NEVER-DESTROYS`
                        // §V-1, `EXTENSION-REVISION` §11.2). The open item this
                        // comment used to record is closed: we emitted the
                        // `409` default because no spec allocated a branch code
                        // and `tag_exists` is the sibling; arch allocated one,
                        // so the *defined more-specific* code now exists and
                        // §3.3 prefers it over the default.
                        "branch_exists",
                        &format!("branch '{}' already exists", branch_name),
                    ));
                }

                self.bind(&branch_path, version_hash).await?;

                // G-22a-2: `create` is not read-gated — and so it discloses no
                // version hash to a caller the history gate would refuse
                // (A-67 §15.3). With no `from` the pointer is the HEAD, which
                // such a caller could not otherwise learn; `version` is
                // optional in `branch-result` and is omitted for it.
                let mut fields = vec![
                    (entity_ecf::text("branch"), entity_ecf::text(&branch_name)),
                    (entity_ecf::text("status"), entity_ecf::text("created")),
                ];
                if self.history_readable(ctx, &prefix) {
                    fields.push((
                        entity_ecf::text("version"),
                        entity_ecf::Value::Bytes(version_hash.to_bytes().to_vec()),
                    ));
                }
                let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
                let result = Entity::new("system/revision/branch-result", data)
                    .map_err(|e| HandlerError::Internal(e.to_string()))?;
                Ok(HandlerResult {
                    status: STATUS_OK,
                    result,
                    included: std::collections::HashMap::new(),
                })
            }
            "list" => {
                // ⛔ A-67 §15.3 (go G-22a-2): `list` discloses the history's
                // version hashes, so it takes the history gate.
                if let Some(refused) = self.history_refusal(ctx, &prefix, "branch list") {
                    return Ok(refused);
                }
                let branch_pfx = rev_branches_prefix(&self.local_peer_id, &ph);
                let entries =
                    entity_store::scan_all(self.location_index.as_ref(), &branch_pfx).await?;

                let branches: Vec<_> = entries
                    .iter()
                    .map(|e| {
                        let name = e.path.strip_prefix(&branch_pfx).unwrap_or(&e.path);
                        (
                            entity_ecf::text(name),
                            entity_ecf::Value::Bytes(e.hash.to_bytes().to_vec()),
                        )
                    })
                    .collect();

                let active_name = self.read_active_branch(&ph).await?;

                let mut fields = vec![];
                if let Some(ref name) = active_name {
                    fields.push((entity_ecf::text("active"), entity_ecf::text(name)));
                }
                fields.push((
                    entity_ecf::text("branches"),
                    entity_ecf::Value::Map(branches),
                ));

                fields.sort_by(|(a, _), (b, _)| ecf_key_cmp(a, b));

                let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
                let result = Entity::new("system/revision/branch-result", data)
                    .map_err(|e| HandlerError::Internal(e.to_string()))?;
                Ok(HandlerResult {
                    status: STATUS_OK,
                    result,
                    included: std::collections::HashMap::new(),
                })
            }
            "delete" => {
                let branch_name = name.ok_or_else(|| {
                    HandlerError::InvalidParams("name required for delete".into())
                })?;

                // Cannot delete active branch
                let active = self.read_active_branch(&ph).await?;
                if active.as_deref() == Some(branch_name.as_str()) {
                    return Ok(error_result(
                        STATUS_BAD_REQUEST,
                        "active_branch",
                        "cannot delete the active branch",
                    ));
                }

                let branch_path = rev_branch_path(&self.local_peer_id, &ph, &branch_name);
                if self.location_index.lookup(&branch_path).await?.is_none() {
                    return Ok(error_result(
                        STATUS_NOT_FOUND,
                        "branch_not_found",
                        &format!("branch '{}' not found", branch_name),
                    ));
                }

                self.unbind(&branch_path).await?;

                let data = entity_ecf::to_ecf(&entity_ecf::cbor_map! {
                    "branch" => entity_ecf::text(&branch_name),
                    "status" => entity_ecf::text("deleted")
                });
                let result = Entity::new("system/revision/branch-result", data)
                    .map_err(|e| HandlerError::Internal(e.to_string()))?;
                Ok(HandlerResult {
                    status: STATUS_OK,
                    result,
                    included: std::collections::HashMap::new(),
                })
            }
            _ => Ok(error_result(
                STATUS_BAD_REQUEST,
                "invalid_action",
                &format!("unknown branch action: {}", action),
            )),
        }
    }
}

// ---------------------------------------------------------------------------
// Tag (§4.3.12)
// ---------------------------------------------------------------------------

impl RevisionHandler {
    async fn handle_tag(&self, ctx: &HandlerContext) -> Result<HandlerResult, RevError> {
        let (prefix, action, name, version) = decode_tag_params(&ctx.params.data)?;

        let abs_prefix = resolve_prefix(&prefix, &self.local_peer_id);
        let ph = prefix_hash(&abs_prefix);
        if matches!(action.as_str(), "create" | "delete") {
            if let Some(refused) = refuse_no_principal(ctx, "tag") {
                return Ok(refused);
            }
        }

        match action.as_str() {
            "create" => {
                let tag_name = name.ok_or_else(|| {
                    HandlerError::InvalidParams("name required for create".into())
                })?;

                let version_hash = if let Some(vh) = version {
                    // ⛔ A-67 §2 (tag create, `version`): as branch's `from`.
                    if self.admit_version(ctx, &prefix, vh, None).await?.is_none() {
                        return Ok(version_not_found("version"));
                    }
                    vh
                } else {
                    let head_path = rev_head_path(&self.local_peer_id, &ph);
                    self.location_index
                        .lookup(&head_path)
                        .await?
                        .ok_or_else(|| {
                            HandlerError::InvalidParams("no head: nothing to tag".into())
                        })?
                };

                let tag_path = rev_tag_path(&self.local_peer_id, &ph, &tag_name);
                if self.location_index.lookup(&tag_path).await?.is_some() {
                    return Ok(error_result(
                        STATUS_CONFLICT,
                        "tag_exists",
                        &format!("tag '{}' already exists (tags are immutable)", tag_name),
                    ));
                }

                self.bind(&tag_path, version_hash).await?;

                // G-22a-2, as `branch create`: no version hash for a caller the
                // history gate would refuse.
                let mut fields = vec![
                    (entity_ecf::text("status"), entity_ecf::text("created")),
                    (entity_ecf::text("tag"), entity_ecf::text(&tag_name)),
                ];
                if self.history_readable(ctx, &prefix) {
                    fields.push((
                        entity_ecf::text("version"),
                        entity_ecf::Value::Bytes(version_hash.to_bytes().to_vec()),
                    ));
                }
                let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
                let result = Entity::new("system/revision/tag-result", data)
                    .map_err(|e| HandlerError::Internal(e.to_string()))?;
                Ok(HandlerResult {
                    status: STATUS_OK,
                    result,
                    included: std::collections::HashMap::new(),
                })
            }
            "list" => {
                // ⛔ A-67 §15.3 (go G-22a-2): as `branch list`.
                if let Some(refused) = self.history_refusal(ctx, &prefix, "tag list") {
                    return Ok(refused);
                }
                let tag_pfx = rev_tags_prefix(&self.local_peer_id, &ph);
                let entries =
                    entity_store::scan_all(self.location_index.as_ref(), &tag_pfx).await?;

                let tags: Vec<_> = entries
                    .iter()
                    .map(|e| {
                        let name = e.path.strip_prefix(&tag_pfx).unwrap_or(&e.path);
                        (
                            entity_ecf::text(name),
                            entity_ecf::Value::Bytes(e.hash.to_bytes().to_vec()),
                        )
                    })
                    .collect();

                let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
                    entity_ecf::text("tags"),
                    entity_ecf::Value::Map(tags),
                )]));
                let result = Entity::new("system/revision/tag-result", data)
                    .map_err(|e| HandlerError::Internal(e.to_string()))?;
                Ok(HandlerResult {
                    status: STATUS_OK,
                    result,
                    included: std::collections::HashMap::new(),
                })
            }
            "delete" => {
                let tag_name = name.ok_or_else(|| {
                    HandlerError::InvalidParams("name required for delete".into())
                })?;

                let tag_path = rev_tag_path(&self.local_peer_id, &ph, &tag_name);
                if self.location_index.lookup(&tag_path).await?.is_none() {
                    return Ok(error_result(
                        STATUS_NOT_FOUND,
                        "tag_not_found",
                        &format!("tag '{}' not found", tag_name),
                    ));
                }

                self.unbind(&tag_path).await?;

                let data = entity_ecf::to_ecf(&entity_ecf::cbor_map! {
                    "status" => entity_ecf::text("deleted"),
                    "tag" => entity_ecf::text(&tag_name)
                });
                let result = Entity::new("system/revision/tag-result", data)
                    .map_err(|e| HandlerError::Internal(e.to_string()))?;
                Ok(HandlerResult {
                    status: STATUS_OK,
                    result,
                    included: std::collections::HashMap::new(),
                })
            }
            _ => Ok(error_result(
                STATUS_BAD_REQUEST,
                "invalid_action",
                &format!("unknown tag action: {}", action),
            )),
        }
    }
}

// ---------------------------------------------------------------------------
// Checkout (§4.3.11)
// ---------------------------------------------------------------------------

impl RevisionHandler {
    async fn handle_checkout(&self, ctx: &HandlerContext) -> Result<HandlerResult, RevError> {
        let (prefix, branch, version_hash) = decode_checkout_params(&ctx.params.data)?;
        if let Some(refused) = refuse_no_principal(ctx, "checkout") {
            return Ok(refused);
        }

        let abs_prefix = resolve_prefix(&prefix, &self.local_peer_id);
        let ph = prefix_hash(&abs_prefix);

        let lock = self.get_prefix_lock(&prefix);
        let _guard = lock.lock().await;

        // Resolve target version
        let (target_version, target_branch) = if let Some(ref branch_name) = branch {
            let branch_path = rev_branch_path(&self.local_peer_id, &ph, branch_name);
            // A name keeps its own not-held code (A-67 §14.1: *"names keep
            // `branch_not_found`"*); it was `400 invalid_params`.
            let Some(vh) = self.location_index.lookup(&branch_path).await? else {
                return Ok(error_result(
                    STATUS_NOT_FOUND,
                    "branch_not_found",
                    &format!("branch '{}' not found", branch_name),
                ));
            };
            (vh, Some(branch_name.clone()))
        } else if let Some(vh) = version_hash {
            // ⛔ A-67 §1 (checkout by version): admitted in this prefix's
            // history, which the caller may read, or answered as a version
            // not held — `404 version_not_found`, before anything is read or
            // written (it was the version's trie, bound by `put` checks alone).
            if self.admit_version(ctx, &prefix, vh, None).await?.is_none() {
                return Ok(version_not_found("version"));
            }
            (vh, None) // detached HEAD
        } else {
            return Err(
                HandlerError::InvalidParams("must specify branch or version".into()).into(),
            );
        };

        // checkout_under_auto_version policy (PROPOSAL-REVISION-AUTO-VERSION-FIX
        // §6A.4). If auto-version is ON for this prefix, checkout is a state-
        // restoration operation that generates intermediate versions. The policy
        // field lets operators choose allow/warn/deny.
        let (auto_version_on, policy) = self.auto_version_policy_for(&prefix).await?;
        if auto_version_on && policy == "deny" {
            return Ok(error_result(
                STATUS_BAD_REQUEST,
                "checkout_denied_under_auto_version",
                "checkout is denied while auto_version is enabled for this prefix \
                 (checkout_under_auto_version=\"deny\"); use revision/diff, \
                 revision/log, or revision/fetch for read-only inspection",
            ));
        }

        // Get target bindings via trie
        let target_snap_bindings = self.get_version_bindings(target_version).await?;

        // ⛔ A head writer (invariant (2)): from its read of the committed head
        // to its head bind and the snapshot it applies, in the peer's head
        // section (R18-2). Its own writes' emits (§6A's intermediates) run on
        // this task and re-enter the section.
        self.transcribing
            .head_section(async {
            // S1: check for uncommitted changes (advisory warning per §4.4.12)
            let head_path = rev_head_path(&self.local_peer_id, &ph);
            let live_tree_bindings = self.compute_snapshot_bindings(&prefix).await?;
            // EXTENSION-REVISION v3.2 §4.4.12 (A.3) version-transcription
            // invariant: checkout's diff baseline MUST be the committed local
            // head trie, NOT the live tree. Live-tree paths not in either
            // version (in-flight writes pending AV capture, untracked paths,
            // prior app state) MUST be preserved. Empty-trie fallback when
            // there is no committed head yet (first-ever sync).
            //
            // ⛔ A head this peer cannot READ is `Err`, never the empty trie: read
            // as empty, every live path counted as uncommitted (K-41).
            let committed_head_bindings = match self.location_index.lookup(&head_path).await? {
                Some(h) => match self.get_version_bindings(h).await {
                    Ok(b) => b,
                    Err(RevError::Store(e)) => return Err(e.into()),
                    Err(e @ RevError::Refused(_)) => return Err(e),
                    Err(RevError::Handler(_)) => BTreeMap::new(),
                },
                None => BTreeMap::new(),
            };
            let has_uncommitted = committed_head_bindings != live_tree_bindings;

            // ⛔ §9.5 *"no partial writes"* and H-13 *"refuses … before its first
            // write"*: every path is checked BEFORE the head moves. The check
            // inside `apply_snapshot_diff` ran after the head write below, so a
            // denied checkout answered `403` with the head already at the target.
            if let Err(refusal) = self
                .authorize_snapshot_diff(
                    ctx,
                    &prefix,
                    &committed_head_bindings,
                    &target_snap_bindings,
                )
                .await
            {
                return refusal.into_answer("checkout");
            }

            // Advance head and active-branch BEFORE applying bindings (§6A rule).
            // Under auto-version ON, intermediate writes created while applying
            // the target snapshot descend from target_version rather than orphaning.
            self.bind(&head_path, target_version).await?;
            if let Some(ref name) = target_branch {
                self.set_active_branch(&ph, name).await?;
            } else {
                // Detached HEAD — clear active branch.
                let ab_path = rev_active_branch_path(&self.local_peer_id, &ph);
                self.unbind(&ab_path).await?;
            }

            // Apply target snapshot to tree using committed-head trie as
            // baseline (§4.4.12 v3.2). Removable set is exactly paths in
            // committed-head-trie ∧ absent-from-target — live-tree-only
            // paths are preserved.
            //
            // ⛔ Each binding CONDITIONAL on the committed head's value, the
            // check and the bind one step (FOLLOWING §25.2; arch `-16-j`
            // A-16j-2): `checkout` is in invariant (2)'s list of writers, so a
            // put landing during it stands and the next auto-version holds it.
            // It wrote unconditionally (`apply_snapshot_diff`).
            let tree_prefix = self.qualify_tree_prefix(&prefix);
            let steps =
                transcribe::checkout_steps(&committed_head_bindings, &target_snap_bindings);
            let cascade_warnings = match self.bind_steps(ctx, &tree_prefix, steps, false).await? {
                Ok(w) => w,
                Err(applying::StepStop::Rejected(at)) => {
                    return ApplyRefusal::Rejected(at).into_answer("checkout")
                }
                Err(applying::StepStop::Withdrawn) => {
                    unreachable!("an unchecked bind withdraws nothing")
                }
            };

            // Post-op head. Under auto-version OFF it equals target_version; under
            // auto-version ON it is the final intermediate V_N whose root matches
            // target_version.root (§6A.4 "Result structure").
            let final_head = self
                .location_index
                .lookup(&head_path)
                .await?
                .unwrap_or(target_version);

            let mut fields = vec![
                (
                    entity_ecf::text("head"),
                    entity_ecf::Value::Bytes(final_head.to_bytes().to_vec()),
                ),
                (entity_ecf::text("status"), entity_ecf::text("checked_out")),
                (
                    entity_ecf::text("target_version"),
                    entity_ecf::Value::Bytes(target_version.to_bytes().to_vec()),
                ),
                // Kept for backward compatibility with callers that look at `version`.
                (
                    entity_ecf::text("version"),
                    entity_ecf::Value::Bytes(target_version.to_bytes().to_vec()),
                ),
            ];
            if auto_version_on && policy == "warn" && final_head != target_version {
                fields.push((
                    entity_ecf::text("note"),
                    entity_ecf::text(
                        "auto_version produced intermediate versions; head differs from target_version",
                    ),
                ));
            }
            if let Some(ref name) = target_branch {
                fields.push((entity_ecf::text("branch"), entity_ecf::text(name)));
            }
            if let Some(warnings_val) = encode_cascade_warnings(&cascade_warnings) {
                fields.push((entity_ecf::text("cascade_warnings"), warnings_val));
            }
            if has_uncommitted {
                fields.push((
                    entity_ecf::text("uncommitted_changes"),
                    entity_ecf::bool_val(true),
                ));
                fields.push((
                    entity_ecf::text("warning"),
                    entity_ecf::text(
                        "tree has uncommitted changes that will be overwritten by checkout",
                    ),
                ));
            }
            fields.sort_by(|(a, _), (b, _)| ecf_key_cmp(a, b));

            let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
            let result = Entity::new("system/revision/checkout-result", data)
                .map_err(|e| HandlerError::Internal(e.to_string()))?;
            Ok(HandlerResult {
                status: STATUS_OK,
                result,
                included: std::collections::HashMap::new(),
            })
            })
            .await
    }
}

// ---------------------------------------------------------------------------
// Merge (§4.3.4)
// ---------------------------------------------------------------------------

impl RevisionHandler {
    /// The wire's `merge`: it supplies nothing (A-67 §14.1 — REVISION `merge`
    /// declares no `source_envelope`, and the request's `included` is not a
    /// source), so its version is admitted from the history alone.
    async fn handle_merge(&self, ctx: &HandlerContext) -> Result<HandlerResult, RevError> {
        self.merge_supplied(ctx, None).await
    }

    /// `merge` with what this operation SUPPLIED (A-67 §1: *"or it was supplied
    /// in this operation (received by `pull` / `push`)"*): `pull` passes what it
    /// received from the remote, so the version it just fetched is admitted.
    // Under `perfile` every going-in returns from per-file's own road (§3, §5)
    // before 3.21's merge, which is then unreachable by design.
    #[cfg_attr(feature = "perfile", allow(unreachable_code))]
    async fn merge_supplied(
        &self,
        ctx: &HandlerContext,
        supplied: Option<&Supplied>,
    ) -> Result<HandlerResult, RevError> {
        let mp = decode_merge_params(&ctx.params.data)?;
        // H-7 (§3c.3 item 4): the per-call rule is validated when it is
        // written, which is now — before the head is read or anything merged.
        let rule = match per_call_rule_or_refusal(&mp.per_call) {
            Ok(rule) => rule,
            Err(refusal) => return Ok(*refusal),
        };
        let prefix = mp.prefix;
        let remote_version = mp.remote_version;
        let dry_run = mp.dry_run;
        if let Some(refused) = refuse_no_principal(ctx, "merge") {
            return Ok(refused);
        }

        let abs_prefix = resolve_prefix(&prefix, &self.local_peer_id);
        let ph = prefix_hash(&abs_prefix);

        let lock = self.get_prefix_lock(&prefix);
        let _guard = lock.lock().await;

        // The local head, or none: a prefix with no head is §4.4.4's
        // *"first-ever sync"*, a fast-forward from the empty trie (B-530).
        // `no_head` is cherry-pick's and revert's (§4.4.15, §4.4.16), never
        // merge's; a bare merge with nothing supplied is refused below by
        // admission, as any version outside the history is.
        let head_path = rev_head_path(&self.local_peer_id, &ph);
        let local_head = self.location_index.lookup(&head_path).await?;

        // ⛔ A-67 §1 (merge, `remote_version`): supplied in this operation, or
        // in this prefix's history, which the caller may read. Otherwise `404
        // version_not_found`, exactly as a version not held — a fast-forward
        // is a merge and is admitted the same way. It was fetched by hash and
        // its trie bound, checked only by `put` on the paths.
        let Some(remote_entry) = self
            .admit_version(ctx, &prefix, remote_version, supplied)
            .await?
        else {
            return Ok(version_not_found("remote version"));
        };
        // ⛔ A version admitted only because it was SUPPLIED admits no trie by
        // itself (-L Amendment 3 items 2 and 5): every node and leaf of its
        // trie was supplied too, or is readable here. One held here for
        // someone else and not supplied answers as a version not held.
        if let Some(sup) = supplied {
            let readable_here = self.history_readable(ctx, &prefix)
                && self.in_history(&prefix, remote_version).await?;
            if sup.contains_key(&remote_version) && !readable_here {
                let local = self.locally_readable(ctx, &prefix).await?;
                if !self.trie_admitted(remote_entry.root, sup, &local).await? {
                    return Ok(version_not_found("remote version"));
                }
            }
        }

        // ⛔ Per-file §3: going in with no per-call value is the sync merge;
        // with one (§5), the sync merge and then the caller's decisions. 3.21's
        // merge below runs only in a build without `perfile`.
        #[cfg(feature = "perfile")]
        if rule == merge::PerCallRule::default() {
            return self
                .perfile_merge(
                    ctx,
                    &prefix,
                    &ph,
                    local_head,
                    remote_version,
                    supplied,
                    dry_run,
                )
                .await;
        } else {
            return self
                .perfile_asked_merge(
                    ctx,
                    &prefix,
                    &ph,
                    local_head,
                    remote_version,
                    supplied,
                    dry_run,
                    &rule,
                )
                .await;
        }

        // W7: load config for the merge_order fallback
        let prefix_config = self.load_prefix_config(&ph).await?;
        let merge_order = mp
            .merge_order
            .as_deref()
            .or_else(|| prefix_config.as_ref().map(|c| c.merge_order.as_str()))
            .unwrap_or(engine::DEFAULT_MERGE_ORDER);

        // Check relationship. §3.4: a null head is `behind`. ⛔ FOLLOWING Am. 4
        // §14.1: a walk that stopped at a shallow boundary has no answer, and
        // `merge` (and the `pull` that wraps it, which deepens) answers `409
        // shallow_history` rather than three-way merging on a `diverged` it
        // never established.
        let rel = match local_head {
            None => Relationship::Behind,
            Some(head) => {
                match check_relationship(self.content_store.as_ref(), head, remote_version).await? {
                    RelationshipAnswer::Found(rel) => rel,
                    RelationshipAnswer::Shallow(v) => return Ok(shallow_history_result(v)?),
                }
            }
        };

        match rel {
            Relationship::InSync => {
                return Ok(merge_status_result("already_in_sync", None, &[], 0, 0, &[]));
            }
            Relationship::Ahead => {
                return Ok(merge_status_result("already_ahead", None, &[], 0, 0, &[]));
            }
            Relationship::Behind => {
                // §4.4.4: a fast-forward answers `fast_forward` whether or
                // not it is a dry run; only the apply is skipped.
                if dry_run {
                    return Ok(merge_status_result(
                        "fast_forward",
                        Some(remote_version),
                        &[],
                        0,
                        0,
                        &[],
                    ));
                }
                // EXTENSION-REVISION v3.2 §4.4.4 (A.3) version-transcription
                // invariant: fast-forward MUST NOT diff against the live
                // tree. The baseline is the committed local-head trie, so
                // live-tree paths not in either version (in-flight writes
                // pending AV capture, untracked paths, prior app state) are
                // preserved. Captured BEFORE the head advance below. With no
                // head the baseline is the empty trie: only sets apply.
                let local_head_bindings = match local_head {
                    Some(head) => self.get_version_bindings(head).await?,
                    None => BTreeMap::new(),
                };
                let remote_bindings = self.get_version_bindings(remote_version).await?;
                // §9.5 before the head moves: a denial below the head write
                // would leave head at a version whose bindings never landed.
                if let Err(refusal) = self
                    .authorize_snapshot_diff(ctx, &prefix, &local_head_bindings, &remote_bindings)
                    .await
                {
                    return refusal.into_answer("fast-forward");
                }
                // KEPT §3f.2: what the fast-forward records and settles,
                // planned before anything moves and written once it applied.
                let ff_conflicts = self
                    .plan_fast_forward_conflicts(
                        &prefix,
                        &ph,
                        local_head,
                        &local_head_bindings,
                        remote_version,
                        &remote_bindings,
                        merge_order,
                        &rule,
                    )
                    .await?;
                // H-11: the bindings, conditional on the local head's, then
                // head (and the branch) once, onto the remote version.
                let ff_warnings = match self
                    .transcribe(
                        ctx,
                        &prefix,
                        &ph,
                        local_head,
                        &local_head_bindings,
                        &remote_bindings,
                        remote_version,
                    )
                    .await?
                {
                    Ok(Transcribed::Applied(w)) => w,
                    Ok(Transcribed::Stale) => {
                        return Ok(merge_status_result(
                            STALE_LOCAL_HEAD_RETRY,
                            None,
                            &[],
                            0,
                            0,
                            &[],
                        ))
                    }
                    Err(refusal) => return refusal.into_answer("fast-forward"),
                };
                self.apply_fast_forward_conflicts(&ph, ff_conflicts).await?;

                return Ok(merge_status_result(
                    "fast_forward",
                    Some(remote_version),
                    &[],
                    0,
                    0,
                    &ff_warnings,
                ));
            }
            Relationship::Diverged => {
                // Full three-way merge below
            }
        }
        // Only `Behind` is reached with no head (§3.4), and it returned.
        let Some(local_head) = local_head else {
            return Err(HandlerError::Internal(
                "a merge with no head was not a fast-forward".into(),
            )
            .into());
        };

        // Content-identity check: if local and remote have the same root trie, they're converged
        let local_entry = self
            .content_store
            .load(&local_head)
            .await?
            .and_then(|e| decode_revision_entry(&e));
        let remote_entry = self
            .content_store
            .load(&remote_version)
            .await?
            .and_then(|e| decode_revision_entry(&e));

        if let (Some(ref le), Some(ref re)) = (&local_entry, &remote_entry) {
            if le.root == re.root {
                // ⛔ **FOLLOWING Am. 10 §21.3: head moves to `X`, named by the
                // content versions under the two heads** — never `max(local,
                // remote)` (K-70's first build here, which dropped the lower
                // head's versions from head's ancestry, §21.1), never a
                // cross-link of the two heads (the storm). Answered without a
                // move, three members kept three heads for good (browser-rust
                // `-27-d`). One root means one set of bindings, so only the
                // head (and the active branch, as a fast-forward moves it) is
                // written; under `dry_run` nothing is, and the answer is the same.
                let winner = match same_root_target(
                    self.content_store.as_ref(),
                    le.root,
                    local_head,
                    remote_version,
                )
                .await?
                {
                    SameRootTarget::Held(x) => x,
                    SameRootTarget::CrossLink(x, entity) => {
                        if !dry_run && x != local_head {
                            self.content_store
                                .put(entity)
                                .map_err(|e| HandlerError::Internal(e.to_string()))?;
                        }
                        x
                    }
                    SameRootTarget::Shallow(v) => return Ok(shallow_history_result(v)?),
                };
                if !dry_run && winner != local_head {
                    // Invariant (2): every head writer CASes from the head it read.
                    match self
                        .location_index
                        .compare_and_swap_async(
                            &head_path,
                            local_head,
                            winner,
                            ExecutionContext::default(),
                        )
                        .await
                    {
                        Ok(cascade) => {
                            committed(&cascade, &format!("system/revision: {head_path}"))?
                        }
                        Err(
                            entity_store::CasError::Mismatch(_) | entity_store::CasError::NotFound,
                        ) => {
                            return Ok(merge_status_result(
                                STALE_LOCAL_HEAD_RETRY,
                                None,
                                &[],
                                0,
                                0,
                                &[],
                            ))
                        }
                        Err(entity_store::CasError::Refused(cascade)) => {
                            committed(&cascade, &format!("system/revision: {head_path}"))?
                        }
                    }
                    if let Some(branch_name) = self.read_active_branch(&ph).await? {
                        let branch_path = rev_branch_path(&self.local_peer_id, &ph, &branch_name);
                        self.bind(&branch_path, winner).await?;
                    }
                }
                // §21.6: `converged_identical` names `version`, the head after.
                return Ok(merge_status_result(
                    "converged_identical",
                    Some(winner),
                    &[],
                    0,
                    0,
                    &[],
                ));
            }
        }

        // Get bindings via trie
        let local_bindings = self.get_version_bindings(local_head).await?;
        let remote_bindings = self.get_version_bindings(remote_version).await?;

        // Perform merge — under the per-call rule (H-7), which outranks every
        // step of §5.1 for this merge and is never written. A dry run's field
        // merge names its entity and stores nothing (R-7, §11.1 item 4).
        let unkept;
        let merge_store: &dyn ContentStore = if dry_run {
            unkept = Unkept::new(self.content_store.as_ref());
            &unkept
        } else {
            self.content_store.as_ref()
        };
        let mut merge_result = match self
            .classify_merge(
                &prefix,
                (local_head, &local_bindings),
                (remote_version, &remote_bindings),
                merge_order,
                &rule,
                merge_store,
            )
            .await?
        {
            Ok(result) => result,
            Err(shallow) => return Ok(shallow_history_result(shallow)?),
        };
        // §5.3: delegate the paths whose strategy names a merge handler.
        self.delegate_to_merge_handlers(ctx, &mut merge_result)
            .await;

        // R4: fold additional_bindings (e.g. KeepBoth) into merged bindings
        for (path, hash) in merge_result.additional_bindings.drain(..) {
            merge_result.merged_bindings.insert(path, hash);
        }

        if dry_run {
            let dry_status = if merge_result.conflicts.is_empty() {
                "would_merge"
            } else {
                "would_conflict"
            };
            let conflict_paths: Vec<String> = merge_result
                .conflicts
                .iter()
                .map(|c| c.path.clone())
                .collect();
            return Ok(merge_status_result(
                dry_status,
                None,
                &conflict_paths,
                merge_result.merged_bindings.len(),
                merge_result.deletions.len(),
                &[],
            ));
        }

        // ⛔ §9.5 *"no partial writes"* / H-13 *"before its first write"*:
        // every path the apply will write is checked BEFORE the version and
        // the head land — against the LOCAL HEAD's bindings, the apply's
        // baseline (invariant (1): the live tree is never one).
        if let Err(refusal) = self
            .authorize_snapshot_diff(ctx, &prefix, &local_bindings, &merge_result.merged_bindings)
            .await
        {
            return refusal.into_answer("merge");
        }

        let merged_root =
            trie::build_trie(self.content_store.as_ref(), &merge_result.merged_bindings)
                .map_err(HandlerError::Internal)?;

        // The merge version's identity — root plus sorted parents. ⛔ A result
        // with an existing version's root and other parents is a cross-link,
        // committed (§4.4.4 invariant (3) as a merge rule). The oscillation
        // branch is retired (FOLLOWING Am. 8 R18-6): a candidate names
        // `local_head` as a parent, so no ancestor of it can share the
        // candidate's identity without a hash cycle, and it never fired.
        let mut parents = vec![local_head, remote_version];
        trie::sorted_parents(&mut parents);

        // Create merge version using RevisionEntryData
        let entry_data = RevisionEntryData {
            root: merged_root,
            parents,
        };
        let version_entity = build_revision_entry(&entry_data).map_err(HandlerError::Internal)?;
        let version_hash = self
            .content_store
            .put(version_entity)
            .map_err(|e| HandlerError::Internal(e.to_string()))?;

        // H-11: the merged bindings, conditional on the local head's — a
        // deletion is the marker the merged trie binds, so the deletion set
        // has no second write road — then head (and the branch) once.
        let cascade_warnings = match self
            .transcribe(
                ctx,
                &prefix,
                &ph,
                Some(local_head),
                &local_bindings,
                &merge_result.merged_bindings,
                version_hash,
            )
            .await?
        {
            Ok(Transcribed::Applied(w)) => w,
            Ok(Transcribed::Stale) => {
                return Ok(merge_status_result(
                    STALE_LOCAL_HEAD_RETRY,
                    None,
                    &[],
                    0,
                    0,
                    &[],
                ))
            }
            Err(refusal) => return refusal.into_answer("merge"),
        };

        // Store conflicts (excluded path — ordering irrelevant for auto-version)
        for conflict in &merge_result.conflicts {
            store_conflict_async(
                self.content_store.as_ref(),
                self.location_index.as_ref(),
                &ph,
                conflict,
                local_head,
                &self.local_peer_id,
            )
            .await?;
        }

        let conflict_paths: Vec<String> = merge_result
            .conflicts
            .iter()
            .map(|c| c.path.clone())
            .collect();
        let status = if !conflict_paths.is_empty() {
            "merged_with_conflicts"
        } else {
            "merged"
        };

        Ok(merge_status_result(
            status,
            Some(version_hash),
            &conflict_paths,
            merge_result.merged_bindings.len(),
            merge_result.deletions.len(),
            &cascade_warnings,
        ))
    }

    /// §4.4.4's three-way classification of one pair under this peer's
    /// configuration and the call's `rule` — **the one statement of it**, read
    /// by `merge` and by the fast-forward's §3f.2 step, so the follower
    /// classifies a merge exactly as it would have merged it. `Err` names the
    /// version a shallow history stopped at: there is no classification.
    #[allow(clippy::too_many_arguments)]
    async fn classify_merge(
        &self,
        prefix: &str,
        (local, local_bindings): (Hash, &BTreeMap<String, Hash>),
        (remote, remote_bindings): (Hash, &BTreeMap<String, Hash>),
        merge_order: &str,
        rule: &merge::PerCallRule,
        store: &dyn ContentStore,
    ) -> Result<Result<merge::MergeResult, Hash>, RevError> {
        // ⛔ R-3 (REVISION DRAFT 2 §3.3) as FOLLOWING Am. 11 §22.4 / Am. 12 rule it: ONE merge
        // base, the same at every peer — *M*'s one member, or the virtual base folded from all of
        // them, never the member a hash order picks; and no merge on a guess across a shallow
        // boundary — it merged on an empty base, and every path both sides held conflicted.
        let base = match self.resolve_merge_base((local, remote), store).await? {
            Ok(base) => base,
            Err(v) => return Ok(Err(v)),
        };
        // ⛔ R-4 step 0 (REVISION DRAFT 2 §4.3 item 2, Am. 1 §11.2): the rule
        // record is read from the MERGE BASE, never from either head, and only
        // here (merge, the pull that wraps it, and a fast-forward classifying
        // the merge it lands on).
        let base_rule = match self.base_rule_of(&base, store).await? {
            Ok(rule) => rule,
            Err(at) => return Ok(Err(at)),
        };

        // Order the heads (deterministic mode normalizes them by version hash). Since FOLLOWING
        // Am. 11 §22.3 that order decides nothing at a path: the merge orders each path by its
        // entities, and each conflict names its own versions.
        let (norm_local, norm_remote, norm_local_ver, norm_remote_ver) =
            merge::normalize_merge_sides(
                local_bindings,
                remote_bindings,
                local,
                remote,
                merge_order,
            );
        Ok(Ok(merge::merge_snapshots_with_rule(
            base.name.map(|_| &base.bindings),
            norm_local,
            norm_remote,
            prefix,
            rule,
            base_rule.as_ref(),
            store,
            self.location_index.as_ref(),
            norm_local_ver,
            norm_remote_ver,
            &self.local_peer_id,
            merge_order,
        )
        .await?))
    }

    /// ⛔ **KEPT §3f.2, read with §3g.3, planned at the fast-forward's TIP**
    /// (B-370). Read-only: planned before the apply, written by
    /// [`Self::apply_fast_forward_conflicts`] only once it applied.
    ///
    /// - **Record:** when the tip is a merge naming this peer's previous head
    ///   as a parent, its paths are classified three-way under this peer's own
    ///   configuration ([`Self::classify_merge`]), and each conflicted path
    ///   gets a conflict with `version_local` = that previous head — the
    ///   follower is told its edit lost. No binding changes, no version.
    /// - **Settle:** a conflict at a path the fast-forward REBINDS (the tip
    ///   binds it differently from the previous head) is removed, unless the
    ///   tip is a merge leaving that path conflicted. §3g.3: *any* conflict
    ///   there, whoever recorded it — B-370's is the peer's own merge of the
    ///   pair the other member merged too.
    ///
    /// ⚠ **A path the tip binds as the previous head did is not rebound, and
    /// its conflict stays** — the text's trigger, and the only one a version
    /// can carry (§3f.1: a version claims nothing about settledness). A
    /// settlement keeping the side the merge already bound is invisible here.
    ///
    /// Left to the builds and taken here: the trigger is the tip only (a merge
    /// deeper in the span records nothing); a tip whose classification cannot
    /// be made (a parent not held, a shallow base) records and settles nothing;
    /// a §5.3 handler path counts as conflicted only where the tip still binds
    /// the unsettled side, since the follower dispatches no handler.
    #[allow(clippy::too_many_arguments)]
    async fn plan_fast_forward_conflicts(
        &self,
        prefix: &str,
        ph: &str,
        from: Option<Hash>,
        from_bindings: &BTreeMap<String, Hash>,
        tip: Hash,
        tip_bindings: &BTreeMap<String, Hash>,
        merge_order: &str,
        rule: &merge::PerCallRule,
    ) -> Result<FastForwardConflicts, RevError> {
        let mut plan = FastForwardConflicts::default();
        let parents = self
            .content_store
            .load(&tip)
            .await?
            .and_then(|e| decode_revision_entry(&e))
            .map(|e| e.parents)
            .unwrap_or_default();
        // The tip's own classification, when it is a merge: from the
        // follower's side when it names the follower's head (§3f.2's
        // `caller_side`), else in the merge's parent order.
        let mut conflicted_at_tip = std::collections::BTreeSet::new();
        if let [a, b] = parents[..] {
            let (l, r) = if Some(b) == from { (b, a) } else { (a, b) };
            for parent in [l, r] {
                if self.content_store.load(&parent).await?.is_none() {
                    tracing::info!(%tip, %parent, "§3f.2: a merge parent is not held — no conflict recorded or settled");
                    return Ok(plan);
                }
            }
            let (lb, rb) = (
                self.get_version_bindings(l).await?,
                self.get_version_bindings(r).await?,
            );
            let unkept = Unkept::new(self.content_store.as_ref());
            let classified = match self
                .classify_merge(prefix, (l, &lb), (r, &rb), merge_order, rule, &unkept)
                .await?
            {
                Ok(result) => result,
                Err(at) => {
                    tracing::info!(%tip, %at, "§3f.2: the merge's base is beyond a shallow boundary — no conflict recorded or settled");
                    return Ok(plan);
                }
            };
            let open: Vec<merge::ConflictInfo> = classified
                .conflicts
                .into_iter()
                .filter(|c| c.handler.is_none() || tip_bindings.get(&c.path) == c.local.as_ref())
                .collect();
            conflicted_at_tip.extend(open.iter().map(|c| c.path.clone()));
            if Some(l) == from {
                plan.record = open;
                plan.own_head = Some(l);
            }
        }
        let conflicts = rev_conflicts_prefix(&self.local_peer_id, ph);
        for entry in entity_store::scan_all(self.location_index.as_ref(), &conflicts).await? {
            let Some(path) = entry.path.strip_prefix(&conflicts) else {
                continue;
            };
            if from_bindings.get(path) != tip_bindings.get(path)
                && !conflicted_at_tip.contains(path)
            {
                plan.settle.push(entry.path.clone());
            }
        }
        Ok(plan)
    }

    /// Writes a [`FastForwardConflicts`] plan, after the fast-forward applied:
    /// settles first, then records, so a path the tip leaves conflicted keeps
    /// one conflict, superseded by the follower's own.
    async fn apply_fast_forward_conflicts(
        &self,
        ph: &str,
        plan: FastForwardConflicts,
    ) -> Result<(), RevError> {
        for conflict_path in &plan.settle {
            self.unbind(conflict_path).await?;
        }
        if let Some(own_head) = plan.own_head {
            for conflict in &plan.record {
                store_conflict_async(
                    self.content_store.as_ref(),
                    self.location_index.as_ref(),
                    ph,
                    conflict,
                    own_head,
                    &self.local_peer_id,
                )
                .await?;
            }
        }
        Ok(())
    }
}

/// What a fast-forward does to the prefix's conflicts (KEPT §3f.2):
/// [`RevisionHandler::plan_fast_forward_conflicts`].
#[derive(Default)]
struct FastForwardConflicts {
    /// Conflict entries (full paths) the fast-forward settles.
    settle: Vec<String>,
    /// The follower's own conflicts, each naming its two versions as the merge classified the
    /// path.
    record: Vec<merge::ConflictInfo>,
    /// The follower's previous head: the side `caller_side` names.
    own_head: Option<Hash>,
}

// ---------------------------------------------------------------------------
// Resolve (§4.3.5)
// ---------------------------------------------------------------------------

impl RevisionHandler {
    async fn handle_resolve(&self, ctx: &HandlerContext) -> Result<HandlerResult, RevError> {
        let (prefix, path, resolved_hash) = decode_resolve_params(&ctx.params.data)?;
        if let Some(refused) = refuse_no_principal(ctx, "resolve") {
            return Ok(refused);
        }
        // ⛔ Per-file §6.1 retires the peer-local store: the conflict is the
        // record the live tree carries (`perfile::resolve`).
        #[cfg(feature = "perfile")]
        let answer = self
            .perfile_resolve(ctx, &prefix, &path, resolved_hash)
            .await;
        #[cfg(not(feature = "perfile"))]
        let answer = self.store_resolve(ctx, &prefix, &path, resolved_hash).await;
        answer
    }

    /// `resolve` over 3.21's peer-local conflict store.
    #[cfg_attr(feature = "perfile", allow(dead_code))]
    async fn store_resolve(
        &self,
        ctx: &HandlerContext,
        prefix: &str,
        path: &str,
        resolved_hash: Option<Hash>,
    ) -> Result<HandlerResult, RevError> {
        let abs_prefix = resolve_prefix(prefix, &self.local_peer_id);
        let ph = prefix_hash(&abs_prefix);

        let conflict_path = rev_conflict_path(&self.local_peer_id, &ph, path);
        if self.location_index.lookup(&conflict_path).await?.is_none() {
            return Ok(error_result(
                STATUS_NOT_FOUND,
                "no_conflict",
                &format!("no conflict at path '{}'", path),
            ));
        }

        let full_path = format!("{}{}", self.qualify_tree_prefix(prefix), path);
        if let Some(refused) = resolve_reserved_refusal(&full_path) {
            return Ok(refused);
        }

        if let Some(hash) = resolved_hash {
            // ⛔ A-67 §1 (resolve): `resolved` is admitted only if it is bound
            // at the conflict's original path or its conflict path and the
            // caller may `get` that path; held anywhere else is answered as
            // not held (`404 resolved_not_found`, one message). New content is
            // written first with `system/tree:put`, then resolved by its hash.
            // It was `has`, then bound — a hash the caller named, bound for it.
            if !self
                .admit_resolved(ctx, &[&full_path, &conflict_path], hash)
                .await?
            {
                return Ok(error_result(
                    STATUS_NOT_FOUND,
                    "resolved_not_found",
                    "resolved entity hash not found in content store",
                ));
            }
            self.bind_as(&full_path, hash, working_tree_ctx(ctx, &self.local_peer_id))
                .await?;
        } else {
            // R2: resolve-by-deletion — unbind the path
            self.unbind_as(&full_path, working_tree_ctx(ctx, &self.local_peer_id))
                .await?;
        }

        // Remove conflict entry
        self.unbind(&conflict_path).await?;

        // R5: count remaining conflicts for this prefix
        let remaining_prefix = rev_conflicts_prefix(&self.local_peer_id, &ph);
        let remaining_conflicts =
            entity_store::scan_all(self.location_index.as_ref(), &remaining_prefix)
                .await?
                .len();

        resolve_result(path, remaining_conflicts, resolved_hash)
    }
}

/// ⛔ **`resolve` is not one of the three operations rev 6 (#10) names, and it is
/// guarded anyway.** A merge that excludes a reserved subtree can still have *recorded a
/// conflict* at one, and `resolve` then binds a caller-chosen hash there — which is the
/// displacement of a verified signature slot S-10 forbids outright, arrived at by a second
/// hop. The normative sentence is S-10's *"a verified binding is never displaced"*, which
/// is total; closing only the three named operations would leave the defect in the tree and
/// the rule looking enforced. One refusal for both builds' `resolve`.
fn resolve_reserved_refusal(full_path: &str) -> Option<HandlerResult> {
    entity_hash::path_is_revision_reserved(full_path).then(|| {
        error_result(
            STATUS_FORBIDDEN,
            "permission_denied",
            "the path is in a reserved subtree — a marker, a withdrawal, a peer \
             revocation, a succession, a held group or a signature slot is a \
             statement, and no revision operation delivers one (S-7 rev 6, S-10)",
        )
    })
}

/// `system/revision/resolve-result`: `path`, `remaining_conflicts`, and
/// `resolved` when one was bound. One builder for both builds' `resolve`.
fn resolve_result(
    path: &str,
    remaining_conflicts: usize,
    resolved: Option<Hash>,
) -> Result<HandlerResult, RevError> {
    let mut fields = vec![
        (entity_ecf::text("path"), entity_ecf::text(path)),
        (
            entity_ecf::text("remaining_conflicts"),
            entity_ecf::integer(remaining_conflicts as i64),
        ),
    ];
    if let Some(hash) = resolved {
        fields.push((
            entity_ecf::text("resolved"),
            entity_ecf::Value::Bytes(hash.to_bytes().to_vec()),
        ));
    }
    fields.sort_by(|(a, _), (b, _)| ecf_key_cmp(a, b));
    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
    let result = Entity::new("system/revision/resolve-result", data)
        .map_err(|e| HandlerError::Internal(e.to_string()))?;
    Ok(HandlerResult {
        status: STATUS_OK,
        result,
        included: std::collections::HashMap::new(),
    })
}

// ---------------------------------------------------------------------------
// Diff (§4.3.13)
// ---------------------------------------------------------------------------

impl RevisionHandler {
    async fn handle_diff(&self, ctx: &HandlerContext) -> Result<HandlerResult, RevError> {
        let (prefix, base_version, target_version) = decode_diff_params(&ctx.params.data)?;
        // ⛔ A-67 §15.3: `diff` reads the history, so it takes the history
        // gate on the capability alone, before either version is admitted.
        if let Some(refused) = self.history_refusal(ctx, &prefix, "diff") {
            return Ok(refused);
        }

        // ⛔ A-67 §3 (REVISION diff): every version named is admitted — in this
        // prefix's history, which the caller may read — or the answer is the
        // one a version not held gets. `prefix` was decoded and ignored, so a
        // diff of any held pair listed another principal's bindings.
        if self
            .admit_version(ctx, &prefix, base_version, None)
            .await?
            .is_none()
        {
            return Ok(version_not_found("base version"));
        }
        if self
            .admit_version(ctx, &prefix, target_version, None)
            .await?
            .is_none()
        {
            return Ok(version_not_found("target version"));
        }

        let base_bindings = self.get_version_bindings(base_version).await?;
        let target_bindings = self.get_version_bindings(target_version).await?;

        // Compute diff using added/changed/removed maps + unchanged count
        let mut added = Vec::new();
        let mut changed = Vec::new();
        let mut removed = Vec::new();
        let mut unchanged: usize = 0;

        let mut all_paths: Vec<String> = Vec::new();
        for p in base_bindings.keys().chain(target_bindings.keys()) {
            if !all_paths.contains(p) {
                all_paths.push(p.clone());
            }
        }
        all_paths.sort();

        // ⛔ A-67 §15.3 (-L Amendment 3 item 6): within an admitted history,
        // `diff` answers per path. A path the principal may not `get` appears
        // in none of `added`, `removed`, `changed` and is not counted in
        // `unchanged`; an emptied readable set is `200` with what it may read,
        // never a withheld count (§15.8). It returned every path after the
        // prefix-level gate alone: the caller's `exclude` did nothing.
        let paths = self.path_reader(ctx, &prefix);
        all_paths.retain(|p| paths.may_read(p));

        for path in &all_paths {
            let base_hash = base_bindings.get(path);
            let target_hash = target_bindings.get(path);

            match (base_hash, target_hash) {
                (None, Some(t)) => {
                    added.push((
                        entity_ecf::text(path),
                        entity_ecf::Value::Bytes(t.to_bytes().to_vec()),
                    ));
                }
                (Some(b), None) => {
                    removed.push((
                        entity_ecf::text(path),
                        entity_ecf::Value::Bytes(b.to_bytes().to_vec()),
                    ));
                }
                (Some(b), Some(t)) if b != t => {
                    changed.push((
                        entity_ecf::text(path),
                        entity_ecf::Value::Map(vec![
                            (
                                entity_ecf::text("base"),
                                entity_ecf::Value::Bytes(b.to_bytes().to_vec()),
                            ),
                            (
                                entity_ecf::text("target"),
                                entity_ecf::Value::Bytes(t.to_bytes().to_vec()),
                            ),
                        ]),
                    ));
                }
                (Some(_), Some(_)) => {
                    unchanged += 1;
                }
                _ => {}
            }
        }

        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("added"), entity_ecf::Value::Map(added)),
            (
                entity_ecf::text("base"),
                entity_ecf::Value::Bytes(base_version.to_bytes().to_vec()),
            ),
            (entity_ecf::text("changed"), entity_ecf::Value::Map(changed)),
            (entity_ecf::text("removed"), entity_ecf::Value::Map(removed)),
            (
                entity_ecf::text("target"),
                entity_ecf::Value::Bytes(target_version.to_bytes().to_vec()),
            ),
            (
                entity_ecf::text("unchanged"),
                entity_ecf::integer(unchanged as i64),
            ),
        ]));
        let result = Entity::new("system/tree/diff", data)
            .map_err(|e| HandlerError::Internal(e.to_string()))?;
        Ok(HandlerResult {
            status: STATUS_OK,
            result,
            included: std::collections::HashMap::new(),
        })
    }
}

// ---------------------------------------------------------------------------
// Cherry-pick (§4.3.14)
// ---------------------------------------------------------------------------

/// Which pick, and what its answer names.
#[derive(Debug, Clone, Copy)]
pub(crate) enum PickOp {
    CherryPick,
    Revert,
}

impl PickOp {
    #[cfg_attr(not(feature = "perfile"), allow(dead_code))]
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::CherryPick => "cherry-pick",
            Self::Revert => "revert",
        }
    }

    /// The status of a pick that applied with nothing left over.
    #[cfg_attr(not(feature = "perfile"), allow(dead_code))]
    pub(crate) fn applied(self) -> &'static str {
        match self {
            Self::CherryPick => "cherry_picked",
            Self::Revert => "reverted",
        }
    }
}

/// ⛔ **A pick's answer, one encoding for every road** (§4.4.15, §4.4.16):
/// `cherry-pick-result` names `source`, `revert-result` `reverted`.
/// **`conflicts` is the paths** (`array_of system/tree/path`), absent when
/// there are none; it was a count, against both result types, from the first
/// release. `version` is absent where none was adopted (`stale_local_head_retry`,
/// per-file's `undecided`).
pub(crate) fn pick_result(
    op: PickOp,
    named: Hash,
    status: &str,
    version: Option<Hash>,
    cascade_warnings: &[CascadeWarning],
    conflicts: &[String],
) -> Result<HandlerResult, RevError> {
    let (ty, named_key) = match op {
        PickOp::CherryPick => ("system/revision/cherry-pick-result", "source"),
        PickOp::Revert => ("system/revision/revert-result", "reverted"),
    };
    let mut fields = vec![
        (
            entity_ecf::text(named_key),
            entity_ecf::Value::Bytes(named.to_bytes().to_vec()),
        ),
        (entity_ecf::text("status"), entity_ecf::text(status)),
    ];
    if let Some(v) = version {
        fields.push((
            entity_ecf::text("version"),
            entity_ecf::Value::Bytes(v.to_bytes().to_vec()),
        ));
    }
    if let Some(warnings_val) = encode_cascade_warnings(cascade_warnings) {
        fields.push((entity_ecf::text("cascade_warnings"), warnings_val));
    }
    if !conflicts.is_empty() {
        fields.push((
            entity_ecf::text("conflicts"),
            entity_ecf::Value::Array(conflicts.iter().map(entity_ecf::text).collect()),
        ));
    }
    fields.sort_by(|(a, _), (b, _)| ecf_key_cmp(a, b));
    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
    let result = Entity::new(ty, data).map_err(|e| HandlerError::Internal(e.to_string()))?;
    Ok(HandlerResult {
        status: STATUS_OK,
        result,
        included: std::collections::HashMap::new(),
    })
}

impl RevisionHandler {
    #[cfg_attr(feature = "perfile", allow(unreachable_code))]
    async fn handle_cherry_pick(&self, ctx: &HandlerContext) -> Result<HandlerResult, RevError> {
        let vop = decode_version_op_params(&ctx.params.data)?;
        if let Some(refused) = refuse_no_principal(ctx, "cherry-pick") {
            return Ok(refused);
        }
        // ⛔ Per-file §18.3: `strategy` is validated as `merge`'s is, before
        // anything is read.
        #[cfg(feature = "perfile")]
        let strategy = match perfile::pick::PickStrategy::from_call(vop.strategy.as_deref()) {
            Ok(s) => s,
            Err(reason) => {
                return Ok(error_result(
                    STATUS_BAD_REQUEST,
                    "invalid_strategy",
                    &reason,
                ))
            }
        };
        let prefix = vop.prefix;
        let version_hash = vop.version;

        let abs_prefix = resolve_prefix(&prefix, &self.local_peer_id);
        let ph = prefix_hash(&abs_prefix);

        let lock = self.get_prefix_lock(&prefix);
        let _guard = lock.lock().await;

        // ⛔ A-67 §1 (cherry-pick): the version is admitted — in this prefix's
        // history, which the caller may read — or answered as a version not
        // held, `404 version_not_found` (it was `400` for not held and the
        // version's trie for held). The parent ladder below then answers about
        // an ADMITTED version only, whose parents are history (§3's row).
        let Some(entry) = self.admit_version(ctx, &prefix, version_hash, None).await? else {
            return Ok(version_not_found("version"));
        };

        // Need parent to compute diff
        if entry.parents.is_empty() {
            return Ok(error_result(
                STATUS_BAD_REQUEST,
                "no_parent",
                "cannot cherry-pick initial version (no parents)",
            ));
        }

        // Per C7 (EXTENSION-REVISION v2.2 §4.4.15): parent selection
        let parent_hash = if let Some(specified) = vop.parent {
            // Validate that specified parent is in the version's parent list
            if !entry.parents.contains(&specified) {
                return Ok(error_result(
                    STATUS_BAD_REQUEST,
                    "invalid_parent",
                    "specified parent is not in version's parent list",
                ));
            }
            specified
        } else if entry.parents.len() > 1 {
            // Merge version with multiple parents requires explicit parent selection
            return Ok(error_result(
                STATUS_BAD_REQUEST,
                "ambiguous_parent",
                "merge version has multiple parents — specify which parent to diff against",
            ));
        } else {
            entry.parents[0]
        };

        // Get local head
        let head_path = rev_head_path(&self.local_peer_id, &ph);
        // §4.4.15/§4.4.16: `400 no_head`, the code these two own.
        let Some(local_head) = self.location_index.lookup(&head_path).await? else {
            return Ok(no_head());
        };

        // Three-way merge: ancestor = version's parent bindings, local = current, remote = version's bindings
        let ancestor_bindings = self.get_version_bindings(parent_hash).await?;
        let local_bindings = self.get_version_bindings(local_head).await?;
        let version_bindings = self.get_version_bindings(version_hash).await?;

        // ⛔ Per-file §18.3: one writing version or none, no record. 3.21's
        // pick below runs only in a build without `perfile`.
        #[cfg(feature = "perfile")]
        return self
            .perfile_pick(
                ctx,
                &prefix,
                &ph,
                PickOp::CherryPick,
                version_hash,
                local_head,
                &local_bindings,
                &ancestor_bindings,
                &version_bindings,
                strategy,
            )
            .await;

        let mut merge_result = merge_snapshots(
            Some(&ancestor_bindings),
            &local_bindings,
            &version_bindings,
            &prefix,
            None,
            self.content_store.as_ref(),
            self.location_index.as_ref(),
            local_head,
            version_hash,
            &self.local_peer_id,
        )
        .await?;
        // §5.3: delegate the paths whose strategy names a merge handler.
        self.delegate_to_merge_handlers(ctx, &mut merge_result)
            .await;

        // R4: fold additional_bindings into merged bindings
        for (path, hash) in merge_result.additional_bindings.drain(..) {
            merge_result.merged_bindings.insert(path, hash);
        }

        // ⛔ §9.5 *"no partial writes"* / H-13 *"before its first write"*:
        // every path the apply will write is checked BEFORE the version and
        // the head land — against the LOCAL HEAD's bindings, the apply's
        // baseline (invariant (1): the live tree is never one).
        if let Err(refusal) = self
            .authorize_snapshot_diff(ctx, &prefix, &local_bindings, &merge_result.merged_bindings)
            .await
        {
            return refusal.into_answer("cherry-pick");
        }

        // Build trie from merged bindings and create new revision entry
        // BEFORE applying bindings (PROPOSAL-REVISION-AUTO-VERSION-FIX §6A.2).
        let merged_root =
            trie::build_trie(self.content_store.as_ref(), &merge_result.merged_bindings)
                .map_err(HandlerError::Internal)?;

        let mut parents = vec![local_head];
        trie::sorted_parents(&mut parents);

        let entry_data = RevisionEntryData {
            root: merged_root,
            parents,
        };
        let ve = build_revision_entry(&entry_data).map_err(HandlerError::Internal)?;
        let new_vh = self
            .content_store
            .put(ve)
            .map_err(|e| HandlerError::Internal(e.to_string()))?;

        // H-11: the bindings, conditional on the local head's — a deletion is
        // the marker the merged trie binds, so the deletion set has no second
        // write road — then head (and the branch) once.
        let (cascade_warnings, stale) = match self
            .transcribe(
                ctx,
                &prefix,
                &ph,
                Some(local_head),
                &local_bindings,
                &merge_result.merged_bindings,
                new_vh,
            )
            .await?
        {
            Ok(Transcribed::Applied(w)) => (w, false),
            Ok(Transcribed::Stale) => (Vec::new(), true),
            Err(refusal) => return refusal.into_answer("cherry-pick"),
        };
        // A stale head adopted nothing: no conflict is recorded against it.
        let conflicts: &[merge::ConflictInfo] = if stale { &[] } else { &merge_result.conflicts };
        for conflict in conflicts {
            store_conflict_async(
                self.content_store.as_ref(),
                self.location_index.as_ref(),
                &ph,
                conflict,
                local_head,
                &self.local_peer_id,
            )
            .await?;
        }

        // ⛔ Stale: no `version` (kept-version §3q.3, our R-11e-1 taken): the
        // version built was not adopted, and the answer names none.
        let status = if stale {
            STALE_LOCAL_HEAD_RETRY
        } else if conflicts.is_empty() {
            "cherry_picked"
        } else {
            "cherry_picked_with_conflicts"
        };
        let paths: Vec<String> = conflicts.iter().map(|c| c.path.clone()).collect();
        pick_result(
            PickOp::CherryPick,
            version_hash,
            status,
            (!stale).then_some(new_vh),
            &cascade_warnings,
            &paths,
        )
    }
}

// ---------------------------------------------------------------------------
// Revert (§4.3.15)
// ---------------------------------------------------------------------------

impl RevisionHandler {
    #[cfg_attr(feature = "perfile", allow(unreachable_code))]
    async fn handle_revert(&self, ctx: &HandlerContext) -> Result<HandlerResult, RevError> {
        let vop = decode_version_op_params(&ctx.params.data)?;
        if let Some(refused) = refuse_no_principal(ctx, "revert") {
            return Ok(refused);
        }
        // ⛔ Per-file §18.3: `strategy` is validated as `merge`'s is, before
        // anything is read.
        #[cfg(feature = "perfile")]
        let strategy = match perfile::pick::PickStrategy::from_call(vop.strategy.as_deref()) {
            Ok(s) => s,
            Err(reason) => {
                return Ok(error_result(
                    STATUS_BAD_REQUEST,
                    "invalid_strategy",
                    &reason,
                ))
            }
        };
        let prefix = vop.prefix;
        let version_hash = vop.version;

        let abs_prefix = resolve_prefix(&prefix, &self.local_peer_id);
        let ph = prefix_hash(&abs_prefix);

        let lock = self.get_prefix_lock(&prefix);
        let _guard = lock.lock().await;

        // ⛔ A-67 §1 (revert), as cherry-pick.
        let Some(entry) = self.admit_version(ctx, &prefix, version_hash, None).await? else {
            return Ok(version_not_found("version"));
        };

        if entry.parents.is_empty() {
            return Ok(error_result(
                STATUS_BAD_REQUEST,
                "no_parent",
                "cannot revert initial version (no parents)",
            ));
        }

        // R1: parent selection — mirror cherry-pick validation
        let parent_hash = if let Some(specified) = vop.parent {
            if !entry.parents.contains(&specified) {
                return Ok(error_result(
                    STATUS_BAD_REQUEST,
                    "invalid_parent",
                    "specified parent is not in version's parent list",
                ));
            }
            specified
        } else if entry.parents.len() > 1 {
            return Ok(error_result(
                STATUS_BAD_REQUEST,
                "ambiguous_parent",
                "merge version has multiple parents — specify which parent to diff against",
            ));
        } else {
            entry.parents[0]
        };

        let head_path = rev_head_path(&self.local_peer_id, &ph);
        // §4.4.15/§4.4.16: `400 no_head`, the code these two own.
        let Some(local_head) = self.location_index.lookup(&head_path).await? else {
            return Ok(no_head());
        };
        let ancestor_bindings = self.get_version_bindings(version_hash).await?;
        let local_bindings = self.get_version_bindings(local_head).await?;
        let parent_bindings_raw = self.get_version_bindings(parent_hash).await?;

        // ⛔ Per-file §18.3, as cherry-pick: the change from the reverted
        // version to its parent. 3.21's pick below runs only without `perfile`.
        #[cfg(feature = "perfile")]
        return self
            .perfile_pick(
                ctx,
                &prefix,
                &ph,
                PickOp::Revert,
                version_hash,
                local_head,
                &local_bindings,
                &ancestor_bindings,
                &parent_bindings_raw,
                strategy,
            )
            .await;

        // EXTENSION-REVISION v3.1 §4.4.4 Amendment 3 + cross-impl
        // absorption (Rust SPEC-AMBIGUITIES Q2 → validator
        // `revert_file_removed` FAIL). Revert swaps merge roles —
        // ancestor = V_revert (the version being undone), remote = V_target
        // (the parent we're restoring to). Under v3.1 absence-is-preserve
        // semantics, paths V_revert added (present in ancestor, absent
        // from remote) would be preserved instead of unbound — the bug.
        // Fix: augment the remote view (V_target's bindings) with the
        // canonical deletion marker at every path V_revert added. The
        // merge classifier then sees "remote = marker" (intentional
        // delete signal) and routes the path through deletion_resolution.
        // Parallels Go's `revert.go::augmentTrieWithDeletionMarkers`.
        let parent_bindings = augment_bindings_with_markers(
            parent_bindings_raw,
            &ancestor_bindings,
            self.content_store.as_ref(),
        );

        let mut merge_result = merge_snapshots(
            Some(&ancestor_bindings),
            &local_bindings,
            &parent_bindings,
            &prefix,
            None,
            self.content_store.as_ref(),
            self.location_index.as_ref(),
            local_head,
            version_hash,
            &self.local_peer_id,
        )
        .await?;
        // §5.3: delegate the paths whose strategy names a merge handler.
        self.delegate_to_merge_handlers(ctx, &mut merge_result)
            .await;

        // R4: fold additional_bindings into merged bindings
        for (path, hash) in merge_result.additional_bindings.drain(..) {
            merge_result.merged_bindings.insert(path, hash);
        }

        // ⛔ §9.5 *"no partial writes"* / H-13 *"before its first write"*:
        // every path the apply will write is checked BEFORE the version and
        // the head land — against the LOCAL HEAD's bindings, the apply's
        // baseline (invariant (1): the live tree is never one).
        if let Err(refusal) = self
            .authorize_snapshot_diff(ctx, &prefix, &local_bindings, &merge_result.merged_bindings)
            .await
        {
            return refusal.into_answer("revert");
        }

        // Build trie from merged bindings and create new revision entry
        // BEFORE applying bindings (PROPOSAL-REVISION-AUTO-VERSION-FIX §6A.3).
        let merged_root =
            trie::build_trie(self.content_store.as_ref(), &merge_result.merged_bindings)
                .map_err(HandlerError::Internal)?;

        let mut parents = vec![local_head];
        trie::sorted_parents(&mut parents);

        let entry_data = RevisionEntryData {
            root: merged_root,
            parents,
        };
        let ve = build_revision_entry(&entry_data).map_err(HandlerError::Internal)?;
        let new_vh = self
            .content_store
            .put(ve)
            .map_err(|e| HandlerError::Internal(e.to_string()))?;

        // H-11: the bindings, conditional on the local head's — a deletion is
        // the marker the merged trie binds, so the deletion set has no second
        // write road — then head (and the branch) once.
        let (cascade_warnings, stale) = match self
            .transcribe(
                ctx,
                &prefix,
                &ph,
                Some(local_head),
                &local_bindings,
                &merge_result.merged_bindings,
                new_vh,
            )
            .await?
        {
            Ok(Transcribed::Applied(w)) => (w, false),
            Ok(Transcribed::Stale) => (Vec::new(), true),
            Err(refusal) => return refusal.into_answer("revert"),
        };
        // A stale head adopted nothing: no conflict is recorded against it.
        let conflicts: &[merge::ConflictInfo] = if stale { &[] } else { &merge_result.conflicts };
        for conflict in conflicts {
            store_conflict_async(
                self.content_store.as_ref(),
                self.location_index.as_ref(),
                &ph,
                conflict,
                local_head,
                &self.local_peer_id,
            )
            .await?;
        }

        // ⛔ Stale: no `version` (kept-version §3q.3, our R-11e-1 taken): the
        // version built was not adopted, and the answer names none.
        let status = if stale {
            STALE_LOCAL_HEAD_RETRY
        } else if conflicts.is_empty() {
            "reverted"
        } else {
            "reverted_with_conflicts"
        };
        let paths: Vec<String> = conflicts.iter().map(|c| c.path.clone()).collect();
        pick_result(
            PickOp::Revert,
            version_hash,
            status,
            (!stale).then_some(new_vh),
            &cascade_warnings,
            &paths,
        )
    }
}

// ---------------------------------------------------------------------------
// Fetch (§4.3.6) — read local head + walk history
// ---------------------------------------------------------------------------

impl RevisionHandler {
    /// `fetch` (§4.4.6). With `remote` it is the CLIENT half ([`Self::handle_fetch_client`]):
    /// this peer follows `remote` (REVISION DRAFT 2 R-1). Without it, this peer is the responder.
    async fn handle_fetch(&self, ctx: &HandlerContext) -> Result<HandlerResult, RevError> {
        let fp = decode_fetch_params(&ctx.params.data)?;
        if fp.remote.is_some() {
            return self.handle_fetch_client(ctx, fp).await;
        }
        let prefix = fp.prefix;
        // Landed §4.4.6: `depth` *"Default: unlimited"*. A default of 50 was a
        // shallow boundary every caller met unasked (R-3; our `-10-k`).
        let limit = fp.depth.unwrap_or(usize::MAX);
        // ⛔ -L Amendment 5 item 2 (go `-21-b` §1.3 item 4): `fetch` reads the
        // history from its head, so a caller without `get` on the prefix
        // itself is `403` — before the head is read.
        if let Some(refused) = self.history_refusal(ctx, &prefix, "fetch") {
            return Ok(refused);
        }

        // ⛔ H-12 (KEPT §3f.4): the walk begins AT each `frontier` version, inclusive, instead of
        // the head. Each must be a version of this prefix's history — its head, branches, tags
        // or remote pointers — or the answer is a version not held's. Asked before the head is
        // read: a follower that never committed has a history and no head.
        for v in &fp.frontier {
            if !self.in_history(&prefix, *v).await? {
                return Ok(version_not_found("frontier version"));
            }
        }
        let abs_prefix = resolve_prefix(&prefix, &self.local_peer_id);
        let ph = prefix_hash(&abs_prefix);
        let head_path = rev_head_path(&self.local_peer_id, &ph);
        let head = self.location_index.lookup(&head_path).await?;
        let starts = match (fp.frontier.is_empty(), head) {
            (false, _) => fp.frontier.clone(),
            (true, Some(h)) => vec![h],
            (true, None) => {
                // No head: nothing to fetch. `head` and `versions` are absent, never null or
                // `[]` (one value, one encoding).
                let result = transfer::fetch_result_entity(None, &[], false)?;
                let envelope = build_envelope_result(result, std::collections::HashMap::new());
                return Ok(HandlerResult::ok(envelope));
            }
        };
        let walk = dag::fetch_walk_with(
            self.content_store.as_ref(),
            &self.generations,
            &starts,
            !fp.frontier.is_empty(),
            &fp.since,
            limit,
        )
        .await?;

        // Collect version entities + root trie node entities in included.
        // ⛔ A-67 §14.1 (G-20d-4, *a mixed node*): a root with ANY binding
        // beneath it at a path the caller may not `get` is withheld — it
        // answers as not held, and a follower asking `fetch-entities` for it
        // is answered `missing`. A caller whose `get` covers the prefix gets
        // every root, as before.
        let mut versions = Vec::new();
        for h in &walk.versions {
            if let Some(entity) = self.content_store.load(h).await? {
                let root = decode_revision_entry(&entity).map(|e| e.root);
                versions.push((*h, entity, root));
            }
        }
        let roots: Vec<Hash> = versions.iter().filter_map(|(_, _, r)| *r).collect();
        let servable = self.servable(ctx, &prefix, &roots).await?;

        // ⛔ **The frame budget** (found reviewing R2): with no `depth` the answer was the whole
        // history in one envelope, unbudgeted, which the receiver must refuse (core §4.10 (a)).
        // Versions are taken in walk order while they fit, one at least, and a cut sets
        // `has_more` — exact, because a version that did not fit was not returned (§3f.4). A
        // follower continues with `frontier`.
        let mut used = FETCH_RESULT_OVERHEAD;
        let mut included = std::collections::HashMap::new();
        let mut listed = Vec::new();
        let mut has_more = walk.more;
        for (h, entity, root) in versions {
            let root_entity = match root.filter(|r| servable.serves(r) && !included.contains_key(r))
            {
                Some(r) => self.content_store.load(&r).await?.map(|e| (r, e)),
                None => None,
            };
            let cost = entity_handler::HASH_LIST_ENTRY_COST
                + entity_handler::included_entry_cost(&entity_store::Header::of(&entity))
                + root_entity.as_ref().map_or(0, |(_, e)| {
                    entity_handler::included_entry_cost(&entity_store::Header::of(e))
                });
            if !listed.is_empty() && used.saturating_add(cost) > self.fetch_frame_budget {
                has_more = true;
                break;
            }
            used = used.saturating_add(cost);
            if let Some((r, e)) = root_entity {
                included.insert(r, e);
            }
            included.insert(h, entity);
            listed.push(h);
        }

        let result = transfer::fetch_result_entity(head, &listed, has_more)?;
        let envelope = build_envelope_result(result, included);
        Ok(HandlerResult::ok(envelope))
    }

    /// ⛔ **Client-mode `fetch`: following** (REVISION DRAFT 2 R-1 §1.3; A-67 §14.1, the `fetch`
    /// client-mode row; Am. 1 §11.3). One page of the remote's history, its tries admitted and
    /// persisted, and `remotes/{peer_id}` written. **It binds nothing in the live tree and does
    /// not move `head`** `[MUST]`.
    ///
    /// ⛔ **Authorized as `pull` is**: it dials a third peer and writes this peer's pointer, so a
    /// caller holding only `fetch` — a grant to read THIS peer's history — is refused `403`
    /// before any outbound act. The dispatcher checked `fetch`; this checks `pull`, against the
    /// same resource.
    async fn handle_fetch_client(
        &self,
        ctx: &HandlerContext,
        fp: FetchParams,
    ) -> Result<HandlerResult, RevError> {
        if let Some(refused) = refuse_no_principal(ctx, "fetch") {
            return Ok(refused);
        }
        if let Some(refused) = self.pull_refusal(ctx, "fetch") {
            return Ok(refused);
        }
        let remote = match valid_remote(fp.remote.as_deref(), "fetch") {
            Ok(r) => r,
            Err(refused) => return Ok(*refused),
        };
        let local_prefix = resolve_prefix(&fp.prefix, &self.local_peer_id);
        let remote_prefix = fp
            .remote_prefix
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| fp.prefix.clone());
        let lock = self.get_prefix_lock(&fp.prefix);
        let _guard = lock.lock().await;
        let transfer = match self
            .transfer(
                ctx,
                transfer::TransferParams {
                    remote,
                    local_prefix: &local_prefix,
                    remote_prefix: &remote_prefix,
                    since: fp.since.clone(),
                    depth: fp.depth,
                    frontier: fp.frontier.clone(),
                    frontier_declared_by: None,
                    all_pages: false,
                    head: None,
                },
            )
            .await?
        {
            Ok(t) => t,
            Err(answer) => return Ok(answer),
        };
        let envelope =
            build_envelope_result(transfer.fetch_result()?, std::collections::HashMap::new());
        Ok(HandlerResult::ok(envelope))
    }

    /// ⛔ The `pull` authorization of an operation that dials and writes this peer's pointer
    /// (A-67 §14.1): the principal's capability must grant `pull` here, at the resource the
    /// request names. The peer's own act is not judged; a dispatch serving nobody was refused
    /// before this ([`refuse_no_principal`]).
    fn pull_refusal(&self, ctx: &HandlerContext, op: &str) -> Option<HandlerResult> {
        if ctx.peer_root {
            return None;
        }
        let allowed = ctx.principal_capability.as_ref().is_some_and(|principal| {
            entity_capability::check_permission(
                "pull",
                "system/revision",
                &self.local_peer_id,
                ctx.resource_target.as_ref(),
                principal,
                &self.local_peer_id,
            )
        });
        (!allowed).then(|| {
            error_result(
                STATUS_FORBIDDEN,
                "capability_denied",
                &format!("{op} with `remote` dials a peer and writes this peer's pointer: it is authorized as `pull`"),
            )
        })
    }
}

/// What a `fetch-result` envelope costs beyond its versions: the root entity's type, `head` and
/// `has_more`, and the envelope's own framing.
const FETCH_RESULT_OVERHEAD: u64 = 256;

/// ⛔ **The remote a client-mode `fetch`, `pull` or `push` names is a canonical peer id**
/// (Am. 1 §11.3): it is the dial target, and the pointer's segment verbatim, so it must be one
/// path segment that IS a peer id — never a string that names a path elsewhere. A spelling that
/// is not canonical can never be the authenticated responder, so it is refused here rather than
/// read as an unreachable remote once the dial fails. The dial refuses a responder whose proof
/// names another peer, so a pointer lands only under the authenticated responder's id.
fn valid_remote<'a>(remote: Option<&'a str>, op: &str) -> Result<&'a str, Box<HandlerResult>> {
    match remote {
        None | Some("") => Err(Box::new(error_result(
            STATUS_BAD_REQUEST,
            "invalid_params",
            &format!("remote peer-id is required for {op}"),
        ))),
        Some(r) if !entity_capability::is_canonical_peer_id(r) => Err(Box::new(error_result(
            STATUS_BAD_REQUEST,
            "invalid_params",
            &format!("remote must be a canonical peer-id: {r} is not one"),
        ))),
        Some(r) => Ok(r),
    }
}

// ---------------------------------------------------------------------------
// Push (§4.3.8)
// ---------------------------------------------------------------------------

impl RevisionHandler {
    /// ⛔ **R-8 (REVISION DRAFT 2 Am. 2 §12.2): `push` answers `501 unsupported_operation`
    /// until it sends, and writes nothing.** It bound `remotes/{peer_id_hex}` to the LOCAL head
    /// and answered `pushed` without sending anything, so the pointer named a version the remote
    /// never received; a later `pull` walked from it (H-15) and a follower read *in sync* of a
    /// remote that held none of it. The pointer is written only on evidence that the remote
    /// holds the version, which only a `push` that sends can have. What `push` is under R-1 is
    /// open (Q9), and nothing here designs it.
    async fn handle_push(&self, _ctx: &HandlerContext) -> Result<HandlerResult, RevError> {
        Ok(error_result(
            STATUS_NOT_SUPPORTED,
            "unsupported_operation",
            "push does not send yet, so it answers nothing and writes no remote pointer \
             (REVISION R-8); a peer follows this one with `fetch` or `pull`",
        ))
    }
}

// ---------------------------------------------------------------------------
// Fetch-entities (new operation)
// ---------------------------------------------------------------------------

impl RevisionHandler {
    async fn handle_fetch_entities(&self, ctx: &HandlerContext) -> Result<HandlerResult, RevError> {
        let (prefix, snapshot_root, hashes) = decode_fetch_entities_params(&ctx.params.data)?;

        // ⛔ I3, as A-67 §12.3 and §14.1 restate it: the snapshot is admitted
        // first — the root of a version reachable from a reference of this
        // prefix's history, which the caller may read — or the answer is a
        // snapshot not held's: `404 snapshot_not_found`, one answer per object.
        // It was `400` for a root outside the history and `404 no_head` for a
        // prefix with none, and it walked the head alone. `missing` is per
        // hash, inside an admitted snapshot only.
        if !self
            .admit_snapshot_root(ctx, &prefix, snapshot_root)
            .await?
        {
            return Ok(error_result(
                STATUS_NOT_FOUND,
                "snapshot_not_found",
                "snapshot not found",
            ));
        }

        // Collect all valid hashes from the trie. ⛔ K-41: a node held and
        // unreadable is `storage_error`, never its subtree's hashes answered
        // `missing` (*"not in content store"*, §4.4.7).
        let valid_hashes = match trie::collect_all_hashes_async(
            self.content_store.as_ref(),
            snapshot_root,
        )
        .await
        {
            Ok(hashes) => hashes,
            Err(e) => {
                return Ok(error_result(
                    STATUS_INTERNAL_ERROR,
                    "storage_error",
                    &format!("a node of the snapshot trie could not be read: {e}"),
                ))
            }
        };

        // ⛔ Readability (A-67 §14.1, G-20d-4; -L Amendment 3 item 6): a leaf
        // is served only if the caller may `get` a path it is bound at in this
        // trie, and a node only if it may read EVERY binding beneath it. An
        // unservable hash is answered exactly as a hash not in the trie —
        // `missing`, never a refusal of its own.
        let servable = match self.servable(ctx, &prefix, &[snapshot_root]).await {
            Ok(s) => s,
            Err(RevError::Store(e)) => {
                return Ok(error_result(
                    STATUS_INTERNAL_ERROR,
                    "storage_error",
                    &format!("a node of the snapshot trie could not be read: {e}"),
                ))
            }
            Err(e) => return Err(e),
        };

        let mut found = Vec::new();
        let mut missing = Vec::new();
        let mut deferred = Vec::new();
        let mut too_large = Vec::new();
        let mut included = std::collections::HashMap::new();
        let wire = |h: &Hash| entity_ecf::Value::Bytes(h.to_bytes().to_vec());

        // ⛔ The frame budget (the `deferred` proposal DRAFT 2, D-1, D-2, D-5):
        // §4.4.7 states none, and an unbounded response is one the receiver
        // must refuse (core §4.10 (a)). Every requested hash lands in exactly
        // one of `found`, `missing` or `deferred`; a hash not served is
        // `missing` at every budget, and is never placed. Each is costed by
        // its header, so a value kept on disk is read only if it is included.
        let served: Vec<Option<u64>> = hashes
            .iter()
            .map(|h| {
                (valid_hashes.contains(h) && servable.serves(h))
                    .then(|| self.content_store.header(h))
                    .flatten()
                    .map(|header| entity_handler::included_entry_cost(&header))
            })
            .collect();
        let placed = entity_handler::response_budget::plan(self.fetch_frame_budget, &served);

        for (h, placement) in hashes.iter().zip(placed) {
            match placement {
                None => {
                    missing.push(wire(h));
                    continue;
                }
                Some(entity_handler::Placement::Include) => {}
                Some(entity_handler::Placement::Defer) => {
                    deferred.push(wire(h));
                    continue;
                }
                Some(entity_handler::Placement::TooLarge) => {
                    missing.push(wire(h));
                    too_large.push(wire(h));
                    continue;
                }
            }
            match self.content_store.load(h).await {
                Ok(Some(entity)) => {
                    found.push(wire(h));
                    included.insert(*h, entity);
                }
                Ok(None) => missing.push(wire(h)),
                // ⛔ K-41: `missing` is *"not in content store (GC'd)"*
                // (§4.4.7); held and unreadable is core §3.3's
                // `storage_error`, so a pull is not told the value is gone.
                Err(e) => {
                    return Ok(error_result(
                        STATUS_INTERNAL_ERROR,
                        "storage_error",
                        &format!("{h} is held and could not be read: {e}"),
                    ))
                }
            }
        }

        // `deferred` and `too_large` are optional and absent when empty (one
        // value, one encoding).
        let mut fields = vec![
            (entity_ecf::text("found"), entity_ecf::Value::Array(found)),
            (
                entity_ecf::text("missing"),
                entity_ecf::Value::Array(missing),
            ),
        ];
        if !deferred.is_empty() {
            fields.push((
                entity_ecf::text("deferred"),
                entity_ecf::Value::Array(deferred),
            ));
        }
        if !too_large.is_empty() {
            fields.push((
                entity_ecf::text("too_large"),
                entity_ecf::Value::Array(too_large),
            ));
        }
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
        let result = Entity::new("system/revision/fetch-entities-result", data)
            .map_err(|e| HandlerError::Internal(e.to_string()))?;
        let envelope = build_envelope_result(result, included);
        Ok(HandlerResult::ok(envelope))
    }
}

// ---------------------------------------------------------------------------
// Fetch-diff (§4.4.19) — incremental closure transport rooted at base.
// EXTENSION-REVISION v3.4. Replaces the withdrawn tree:extract.since.
// ---------------------------------------------------------------------------

impl RevisionHandler {
    async fn handle_fetch_diff(&self, ctx: &HandlerContext) -> Result<HandlerResult, RevError> {
        // EXTENSION-REVISION v3.6 §4.4.19: fetch-diff is unambiguously
        // executor-local under any dispatch shape — the implicit target is
        // the executor peer's current head, the base lookup is in the
        // executor's content store. Cross-peer dispatch is well-defined and
        // implementations MUST NOT reject it. Both call patterns are valid:
        // local follow chain (cross-peer dispatched at the leader) and
        // cross-peer pull reconcile (caller pulls executor's diff for merge).
        // Shape B (single-dynamic-field, chain-expressible): target is the
        // handler peer's current head for `prefix`; caller supplies `base`
        // (the version they already have, or zero for full closure).
        let (prefix, base) = match decode_fetch_diff_params(&ctx.params.data) {
            Ok(p) => p,
            Err(_) => {
                return Ok(error_result(
                    STATUS_BAD_REQUEST,
                    "invalid_params",
                    "could not decode fetch-diff params",
                ));
            }
        };
        if prefix.is_empty() {
            return Ok(error_result(
                STATUS_BAD_REQUEST,
                "invalid_params",
                "prefix is required",
            ));
        }

        // ⛔ -L Amendment 5 item 2 (go `-21-b` §1.3 item 4): `fetch-diff`
        // reads the history from its head, so a caller without `get` on the
        // prefix itself is `403`, with a base and without one. Without a base
        // such a caller was served `200` with every leaf withheld, and a
        // follower converged to nothing (workbench-go `-21-b` §3).
        if let Some(refused) = self.history_refusal(ctx, &prefix, "fetch-diff") {
            return Ok(refused);
        }

        let abs_prefix = resolve_prefix(&prefix, &self.local_peer_id);
        let ph = prefix_hash(&abs_prefix);

        // Resolve local head → version entry → trie root (target).
        let head_path = rev_head_path(&self.local_peer_id, &ph);
        let head_hash = match self.location_index.lookup(&head_path).await? {
            Some(h) => h,
            None => {
                return Ok(error_result(
                    STATUS_NOT_FOUND,
                    "no_local_state",
                    &format!("no revision head bound for prefix: {}", abs_prefix),
                ));
            }
        };
        let target_root = match self
            .content_store
            .load(&head_hash)
            .await?
            .and_then(|e| decode_revision_entry(&e))
        {
            Some(entry) => entry.root,
            None => {
                return Ok(error_result(
                    STATUS_INTERNAL_ERROR,
                    "internal_error",
                    "revision head version entry missing or undecodable",
                ));
            }
        };

        // Resolve base. Zero/absent → full closure (empty skip set).
        //
        // ⛔ A-67 §3/§14.1 (fetch-diff, `base`): admitted only as a version of
        // this prefix's history, which the caller may read. Anything else —
        // not held, held for another history, or held and not a version — is
        // `404 base_not_found`, one answer for all three. **`base_not_a_version`
        // is retired**: beside `base_not_found` it was a three-valued oracle
        // over the store.
        let mut skip: std::collections::HashSet<Hash> = std::collections::HashSet::new();
        if let Some(base_hash) = base.filter(|h| !h.is_zero()) {
            let Some(base_entry) = self.admit_version(ctx, &prefix, base_hash, None).await? else {
                return Ok(error_result(
                    STATUS_NOT_FOUND,
                    "base_not_found",
                    "the specified base version is not held for this prefix's history; omit \
                     base for the full closure",
                ));
            };
            // ⛔ K-41: a base node held and unreadable is `storage_error`,
            // never a smaller *receiver already has* set (a larger diff
            // would be harmless; the read failing is not).
            skip =
                match trie::collect_all_hashes_async(self.content_store.as_ref(), base_entry.root)
                    .await
                {
                    Ok(hashes) => hashes,
                    Err(e) => return Ok(fetch_diff_unreadable("base", &e)),
                };
        }

        // ⛔ Readability, then completeness (A-67 §14.1: G-20d-4 and G-20d-8).
        // What the caller may not read — a leaf at no path it may `get`, a node
        // with any such binding beneath it — is withheld, which is answered as
        // the receiver already holding it: it joins `skip`, so it is neither
        // carried nor demanded. Everything else the closure must carry, and
        // one not held is `502 incomplete_walk`, declared by its node (the
        // head version for the root) — never a shorter envelope (§3.8 R1).
        // Judged AFTER the readable filter, so a leaf withheld from the caller
        // and one not held here answer alike (-L Amendment 3 item 5).
        let servable = match self.servable(ctx, &prefix, &[target_root]).await {
            Ok(s) => s,
            Err(RevError::Store(e)) => return Ok(fetch_diff_unreadable("target", &e)),
            Err(e) => return Err(e),
        };
        skip.extend(servable.withheld().iter().copied());
        let included_btree = match trie::collect_trie_entities_except_complete_async(
            self.content_store.as_ref(),
            target_root,
            head_hash,
            &skip,
        )
        .await
        {
            Ok(Ok(collected)) => collected,
            Ok(Err(walk)) => return Ok(incomplete_walk_result("fetch-diff", &walk)?),
            Err(e) => return Ok(fetch_diff_unreadable("target", &e)),
        };

        // The envelope root is a thin snapshot wrapper pointing at the
        // target trie root (matches tree:extract's wire shape).
        let snapshot_ent = build_snapshot_pointer(target_root)?;
        let included: std::collections::HashMap<Hash, Entity> =
            included_btree.into_iter().collect();
        let envelope = build_envelope_result(snapshot_ent, included);
        Ok(HandlerResult::ok(envelope))
    }
}

/// `fetch-diff`'s refusal for a trie it could not read to the end.
fn fetch_diff_unreadable(which: &str, e: &entity_store::StoreError) -> HandlerResult {
    error_result(
        STATUS_INTERNAL_ERROR,
        "storage_error",
        &format!("a node of the {which} version's trie could not be read: {e}"),
    )
}

/// ⛔ **`502 incomplete_walk`** (EXTENSION-TREE §3.8 R1/R3; A-67 §14.1
/// G-20d-8): a node or leaf the transfer must carry did not resolve. It names
/// `missing_hash` and `declared_by` (the cut point), and its message is a
/// function of those two and `op` alone, so a hash held for someone else and
/// one not held answer byte-identically (core -L L2).
fn incomplete_walk_result(
    op: &str,
    w: &trie::IncompleteWalk,
) -> Result<HandlerResult, HandlerError> {
    let entity = error_entity_with(
        "incomplete_walk",
        &format!(
            "{op}: {} declared by {} did not resolve",
            w.missing_hash, w.declared_by
        ),
        vec![
            (
                entity_ecf::text("missing_hash"),
                entity_ecf::Value::Bytes(w.missing_hash.to_bytes().to_vec()),
            ),
            (
                entity_ecf::text("declared_by"),
                entity_ecf::Value::Bytes(w.declared_by.to_bytes().to_vec()),
            ),
        ],
    )?;
    Ok(HandlerResult::error(STATUS_BAD_GATEWAY, entity))
}

/// ⛔ **`409 shallow_history`** (REVISION DRAFT 2 R-3 §3.3 item 1; Am. 1 §11.3): a merge base
/// cannot be chosen because a walk reached `version`, whose parents are not all held, before the
/// set of maximal common ancestors was established. `version` is the smallest such hash as
/// unsigned bytes ([`MergeBase::Shallow`]). A bare `merge` and `find-ancestor` answer it; `pull`
/// deepens instead (R4). So do `merge`'s relationship check and `status`, where the walk to a
/// remote head reached such a version before it could answer (FOLLOWING Am. 4 §14.1,
/// [`RelationshipAnswer::Shallow`]).
fn shallow_history_result(version: Hash) -> Result<HandlerResult, HandlerError> {
    let entity = error_entity_with(
        "shallow_history",
        &format!("the history below {version} is not held here, so no merge base can be chosen"),
        vec![(
            entity_ecf::text("version"),
            entity_ecf::Value::Bytes(version.to_bytes().to_vec()),
        )],
    )?;
    Ok(HandlerResult::error(STATUS_CONFLICT, entity))
}

/// A `system/protocol/error` with members beyond `{code, message}`.
fn error_entity_with(
    code: &str,
    message: &str,
    extra: Vec<(entity_ecf::Value, entity_ecf::Value)>,
) -> Result<Entity, HandlerError> {
    let mut fields = vec![
        (entity_ecf::text("code"), entity_ecf::text(code)),
        (entity_ecf::text("message"), entity_ecf::text(message)),
    ];
    fields.extend(extra);
    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
    Entity::new(entity_types::TYPE_ERROR, data).map_err(|e| HandlerError::Internal(e.to_string()))
}

fn build_snapshot_pointer(root: Hash) -> Result<Entity, HandlerError> {
    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
        entity_ecf::text("root"),
        entity_ecf::Value::Bytes(root.to_bytes().to_vec()),
    )]));
    Entity::new(entity_types::TYPE_TREE_SNAPSHOT, data)
        .map_err(|e| HandlerError::Internal(e.to_string()))
}

fn decode_fetch_diff_params(data: &[u8]) -> Result<(String, Option<Hash>), HandlerError> {
    if data.is_empty() {
        return Err(HandlerError::InvalidParams("params empty".into()));
    }
    let val: ciborium::Value = ciborium::from_reader(data)
        .map_err(|e| HandlerError::InvalidParams(format!("decode: {}", e)))?;
    let map = val
        .as_map()
        .ok_or_else(|| HandlerError::InvalidParams("params not a map".into()))?;

    let mut prefix = None;
    let mut base = None;
    for (k, v) in map {
        match k.as_text() {
            Some("prefix") => prefix = v.as_text().map(|s| s.to_string()),
            Some("base") => {
                if let ciborium::Value::Bytes(b) = v {
                    if !b.is_empty() {
                        base = Hash::from_bytes(b).ok();
                    }
                }
            }
            _ => {}
        }
    }
    let prefix = prefix.unwrap_or_default();
    Ok((prefix, base))
}

// ---------------------------------------------------------------------------
// Pull (§4.4.8) — convenience composition: cross-peer fetch + iterative
// fetch-entities trie walk + local merge. Folds the multi-round closure
// transport into a single op so the operation is chain-expressible
// (continuation transforms cannot iterate on the caller side; the
// iteration moves inside the handler).
// ---------------------------------------------------------------------------

impl RevisionHandler {
    /// `pull` (§4.4.8): **following and going in, in one operation** (REVISION DRAFT 2 R-1).
    /// The fetch half is [`Self::transfer`], every page of it (H-12), and writes the pointer; the
    /// merge half is `merge` of the pointer's version. **A refused merge half leaves the pointer
    /// standing** (Am. 1 §11.3): two acts.
    ///
    /// - **H-15:** with no `since`, the walk starts from the pointer for `remote`: the last head
    ///   this peer took from it, which the remote holds because it served it.
    /// - **R-3:** a merge base past a shallow boundary is not guessed. `pull` fetches the
    ///   boundary's missing ancestors from the same remote (H-12's `frontier`) and merges again;
    ///   a remote that does not serve them is `502 incomplete_walk` (Am. 1 §11.3).
    async fn handle_pull(&self, ctx: &HandlerContext) -> Result<HandlerResult, RevError> {
        let (params, per_call) = decode_pull_params(&ctx.params.data)?;
        if params.prefix.is_empty() {
            return Ok(error_result(
                STATUS_BAD_REQUEST,
                "invalid_params",
                "prefix is required",
            ));
        }
        let remote = match valid_remote(params.remote.as_deref(), "pull") {
            Ok(r) => r.to_string(),
            Err(refused) => return Ok(*refused),
        };
        // H-7 (§3c.3 item 4): a per-call rule outside §2.3's tables is refused
        // HERE, before the outbound fetch — the merge below would refuse it
        // too, but only after the remote had been dialled and its versions
        // ingested. The validated values are forwarded unchanged (item 1).
        if let Err(refusal) = per_call_rule_or_refusal(&per_call) {
            return Ok(*refusal);
        }
        // H-13: a pull serving no principal binds nothing — refused before any
        // outbound act.
        if let Some(refused) = refuse_no_principal(ctx, "pull") {
            return Ok(refused);
        }
        let local_prefix = resolve_prefix(&params.prefix, &self.local_peer_id);
        let ph = prefix_hash(&local_prefix);
        let remote_prefix = params
            .remote_prefix
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| params.prefix.clone());
        // H-15 (KEPT §3k.2 `[MUST]`): a caller's `since` is the caller's. ⛔ None is **the content
        // versions under the remote pointer** (3.21 §4.4.8 `[MUST]`; FOLLOWING §26): a cross-link
        // the remote has since replaced is in no reference's reach there, so the pointer itself
        // was a member the remote could not place, and every such pull was served the whole
        // history (go measured 24–33% of S8's first pages). The members never are.
        let since = if !params.since.is_empty() {
            params.since.clone()
        } else {
            match self
                .location_index
                .lookup(&rev_remote_path(&self.local_peer_id, &ph, &remote))
                .await?
            {
                None => Vec::new(),
                Some(pointer) => {
                    match dag::content_under(self.content_store.as_ref(), &[pointer]).await? {
                        Ok(under) => under,
                        // Where it holds one: a pointer it cannot place is passed as itself.
                        Err(_) => vec![pointer],
                    }
                }
            }
        };

        // 1–3. The fetch half: every page, every trie admitted, the bound set persisted and the
        //      pointer written — or an answer naming which party failed, and nothing kept.
        let transfer = {
            let lock = self.get_prefix_lock(&params.prefix);
            let _guard = lock.lock().await;
            match self
                .transfer(
                    ctx,
                    transfer::TransferParams {
                        remote: &remote,
                        local_prefix: &local_prefix,
                        remote_prefix: &remote_prefix,
                        since,
                        depth: params.depth,
                        frontier: Vec::new(),
                        frontier_declared_by: None,
                        all_pages: true,
                        head: None,
                    },
                )
                .await?
            {
                Ok(t) => t,
                Err(answer) => return Ok(answer),
            }
        };
        let Some(head) = transfer.head else {
            // §4.4.8 `[MUST]` (v3.13) — **an empty remote is a result, not an
            // error.** A zero head means the remote has nothing at this prefix;
            // nothing failed here, and *"a peer that answers `500
            // remote_empty` tells a caller its own machinery broke when the
            // honest answer is that the remote has nothing to send."* The
            // declared result type carries the outcome: `merge-result.status`,
            // with `version` specified absent for the outcomes that produce no
            // merge. Pull-only, per the vocabulary comment on `merge-result`.
            return Ok(merge_status_result("remote_empty", None, &[], 0, 0, &[]));
        };
        let mut received = transfer.received;

        // 4. The merge half, carrying the per-call rule unchanged (H-7 §3c.3 item 1): a value
        //    absent on the `pull` is absent on the `merge`.
        let mut deepened: std::collections::HashSet<Hash> = std::collections::HashSet::new();
        loop {
            let answer = self
                .merge_pulled(ctx, &local_prefix, head, &per_call, &received)
                .await?;
            // 5. R-3: deepen at a shallow boundary, once per boundary.
            let Some(boundary) = shallow_version(&answer) else {
                return Ok(answer);
            };
            let missing = self.unheld_parents(boundary).await?;
            let Some(&first) = missing.first() else {
                // Nothing below the boundary to ask for: the base's rule record is what is not
                // held (Am. 1 §11.2), and the transfer admitted every trie whole. As it is.
                return Ok(answer);
            };
            if !deepened.insert(boundary) {
                // The remote was asked for these and did not serve them (Am. 1 §11.3).
                return Ok(incomplete_walk_result(
                    "pull",
                    &trie::IncompleteWalk {
                        missing_hash: first,
                        declared_by: boundary,
                    },
                )?);
            }
            let lock = self.get_prefix_lock(&params.prefix);
            let _guard = lock.lock().await;
            let deeper = match self
                .transfer(
                    ctx,
                    transfer::TransferParams {
                        remote: &remote,
                        local_prefix: &local_prefix,
                        remote_prefix: &remote_prefix,
                        since: Vec::new(),
                        depth: None,
                        frontier: missing,
                        frontier_declared_by: Some(boundary),
                        all_pages: true,
                        head: Some(head),
                    },
                )
                .await?
            {
                Ok(t) => t,
                Err(answer) => return Ok(answer),
            };
            received.extend(deeper.received);
        }
    }

    /// `merge` of a pulled `head` into `local_prefix`, with what the pull received SUPPLIED.
    async fn merge_pulled(
        &self,
        ctx: &HandlerContext,
        local_prefix: &str,
        head: Hash,
        per_call: &PerCallMembers,
        received: &Supplied,
    ) -> Result<HandlerResult, RevError> {
        let mut merge_fields = vec![
            (entity_ecf::text("prefix"), entity_ecf::text(local_prefix)),
            (
                entity_ecf::text("remote_version"),
                entity_ecf::Value::Bytes(head.to_bytes().to_vec()),
            ),
        ];
        per_call.push_fields(&mut merge_fields);
        let merge_params_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(merge_fields));
        let merge_params_entity = Entity::new("system/revision/merge-params", merge_params_data)
            .map_err(|e| HandlerError::Internal(e.to_string()))?;
        let merge_ctx = clone_ctx_with(ctx, merge_params_entity, "merge".to_string());
        self.merge_supplied(&merge_ctx, Some(received)).await
    }

    /// The parents of `version` this peer does not hold as versions, smallest hash first: what a
    /// deepening `pull` asks the remote for (H-12's `frontier`).
    async fn unheld_parents(&self, version: Hash) -> Result<Vec<Hash>, RevError> {
        let Some(entry) = self
            .content_store
            .load(&version)
            .await?
            .and_then(|e| decode_revision_entry(&e))
        else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        for p in entry.parents {
            let held = self
                .content_store
                .load(&p)
                .await?
                .and_then(|e| decode_revision_entry(&e))
                .is_some();
            if !held {
                out.push(p);
            }
        }
        out.sort_by_key(|a| a.to_bytes());
        Ok(out)
    }
}

/// The `version` a `409 shallow_history` names; `None` for any other answer.
fn shallow_version(answer: &HandlerResult) -> Option<Hash> {
    if answer.status != STATUS_CONFLICT || answer.result.entity_type != entity_types::TYPE_ERROR {
        return None;
    }
    let v: ciborium::Value = ciborium::from_reader(answer.result.data.as_slice()).ok()?;
    let map = v.as_map()?;
    let field = |key: &str| {
        map.iter()
            .find(|(k, _)| k.as_text() == Some(key))
            .map(|(_, v)| v)
    };
    (field("code")?.as_text()? == "shallow_history").then_some(())?;
    Hash::from_bytes(field("version")?.as_bytes()?).ok()
}

/// Encode the `system/revision/fetch-params` a transfer sends the remote: `prefix` (the
/// remote's), and `since`, `depth` and H-12's `frontier` when set — each absent otherwise (one
/// value, one encoding).
fn build_fetch_params_entity(
    prefix: &str,
    since: &[Hash],
    depth: Option<usize>,
    frontier: &[Hash],
) -> Result<Entity, HandlerError> {
    let mut fields: Vec<(entity_ecf::Value, entity_ecf::Value)> = Vec::new();
    if let Some(d) = depth {
        fields.push((entity_ecf::text("depth"), entity_ecf::integer(d as i64)));
    }
    fields.push((entity_ecf::text("prefix"), entity_ecf::text(prefix)));
    // 3.21 §4.4.6: `since` is `array_of system/hash`, absent when empty (one value, one encoding).
    if !since.is_empty() {
        fields.push((
            entity_ecf::text("since"),
            entity_ecf::Value::Array(
                since
                    .iter()
                    .map(|h| entity_ecf::Value::Bytes(h.to_bytes().to_vec()))
                    .collect(),
            ),
        ));
    }
    if !frontier.is_empty() {
        fields.push((
            entity_ecf::text("frontier"),
            entity_ecf::Value::Array(
                frontier
                    .iter()
                    .map(|h| entity_ecf::Value::Bytes(h.to_bytes().to_vec()))
                    .collect(),
            ),
        ));
    }
    fields.sort_by(|(a, _), (b, _)| ecf_key_cmp(a, b));
    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
    Entity::new(entity_types::TYPE_REVISION_FETCH_PARAMS, data)
        .map_err(|e| HandlerError::Internal(e.to_string()))
}

/// Encode a `system/revision/fetch-entities-params` entity for outbound pull dispatch.
fn build_fetch_entities_params_entity(
    prefix: &str,
    snapshot: Hash,
    hashes: &[Hash],
) -> Result<Entity, HandlerError> {
    let mut fields: Vec<(entity_ecf::Value, entity_ecf::Value)> = vec![
        (
            entity_ecf::text("hashes"),
            entity_ecf::Value::Array(
                hashes
                    .iter()
                    .map(|h| entity_ecf::Value::Bytes(h.to_bytes().to_vec()))
                    .collect(),
            ),
        ),
        (entity_ecf::text("prefix"), entity_ecf::text(prefix)),
        (
            entity_ecf::text("snapshot"),
            entity_ecf::Value::Bytes(snapshot.to_bytes().to_vec()),
        ),
    ];
    fields.sort_by(|(a, _), (b, _)| ecf_key_cmp(a, b));
    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
    Entity::new("system/revision/fetch-entities-params", data)
        .map_err(|e| HandlerError::Internal(e.to_string()))
}

/// Decode an envelope's CBOR data into (root, included) pairs. The result
/// entity at `root` is reconstructed from the inline `{type, data, content_hash}`
/// shape produced by `build_envelope_result`/`entity_to_inline`.
fn decode_envelope(data: &[u8]) -> Result<(Entity, Vec<(Hash, Entity)>), HandlerError> {
    let val: ciborium::Value = ciborium::from_reader(data)
        .map_err(|e| HandlerError::Internal(format!("envelope decode: {}", e)))?;
    let map = val
        .as_map()
        .ok_or_else(|| HandlerError::Internal("envelope not a map".into()))?;

    let mut root = None;
    let mut included: Vec<(Hash, Entity)> = Vec::new();
    for (k, v) in map {
        match k.as_text() {
            Some("root") => {
                root = Some(inline_to_entity(v)?);
            }
            Some("included") => {
                if let Some(inc_map) = v.as_map() {
                    for (ik, iv) in inc_map {
                        let hash_bytes = ik.as_bytes().ok_or_else(|| {
                            HandlerError::Internal("envelope included key not bytes".into())
                        })?;
                        let h = Hash::from_bytes(hash_bytes)
                            .map_err(|e| HandlerError::Internal(e.to_string()))?;
                        included.push((h, inline_to_entity(iv)?));
                    }
                }
            }
            _ => {}
        }
    }
    let root = root.ok_or_else(|| HandlerError::Internal("envelope missing root".into()))?;
    Ok((root, included))
}

/// Reconstruct an Entity from the inline `{content_hash, data, type}` CBOR
/// shape produced by `entity_to_inline`.
fn inline_to_entity(v: &ciborium::Value) -> Result<Entity, HandlerError> {
    let m = v
        .as_map()
        .ok_or_else(|| HandlerError::Internal("inline entity not a map".into()))?;
    let mut entity_type: Option<String> = None;
    let mut data_value: Option<&ciborium::Value> = None;
    for (k, vv) in m {
        match k.as_text() {
            Some("type") => entity_type = vv.as_text().map(|s| s.to_string()),
            Some("data") => data_value = Some(vv),
            _ => {}
        }
    }
    let entity_type =
        entity_type.ok_or_else(|| HandlerError::Internal("inline entity missing type".into()))?;
    let data_value =
        data_value.ok_or_else(|| HandlerError::Internal("inline entity missing data".into()))?;
    let mut data_bytes = Vec::new();
    ciborium::into_writer(data_value, &mut data_bytes)
        .map_err(|e| HandlerError::Internal(format!("inline data encode: {}", e)))?;
    Entity::new(&entity_type, data_bytes).map_err(|e| HandlerError::Internal(e.to_string()))
}

/// Decode `head` from a `system/revision/fetch-result` entity's CBOR data.
fn decode_fetch_result_head(data: &[u8]) -> Option<Hash> {
    let val: ciborium::Value = ciborium::from_reader(data).ok()?;
    let map = val.as_map()?;
    for (k, v) in map {
        if k.as_text() == Some("head") {
            if let ciborium::Value::Bytes(b) = v {
                return Hash::from_bytes(b).ok();
            }
        }
    }
    None
}

/// The `system/hash` array at `key` of a result's CBOR map; empty when the key
/// is absent (one value, one encoding) or not an array of hashes.
fn hash_list_field(data: &[u8], key: &str) -> Vec<Hash> {
    let Ok(val) = ciborium::from_reader::<ciborium::Value, _>(data) else {
        return Vec::new();
    };
    let Some(map) = val.as_map() else {
        return Vec::new();
    };
    map.iter()
        .find(|(k, _)| k.as_text() == Some(key))
        .and_then(|(_, v)| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_bytes().and_then(|b| Hash::from_bytes(b).ok()))
                .collect()
        })
        .unwrap_or_default()
}

/// Walk the trie at `root` (of `version`), collecting each trie-node hash and leaf binding hash
/// not admitted or not held, **with what declared it**: the node naming it, or `version` for the
/// root — `incomplete_walk`'s `declared_by`, should it never arrive (EXTENSION-TREE §3.8 R3).
/// Mirrors Go's `collectMissingPullHashes` (entity-core-go/ext/revision/pull.go).
///
/// ⛔ **A trie node this peer holds and cannot READ is `Err`**, never a node
/// with nothing under it: skipping it requested none of its children, and the
/// pull completed over a closure it never had (K-41). The walk is the same
/// depth-first pre-order as before, kept on an explicit stack so it can wait.
pub(crate) async fn collect_missing_pull_hashes(
    store: &dyn ContentStore,
    version: Hash,
    root: Hash,
    admitted: &(dyn Fn(&Hash) -> bool + Sync),
) -> Result<Vec<(Hash, Hash)>, entity_store::StoreError> {
    if root.is_zero() {
        return Ok(Vec::new());
    }
    let mut seen: std::collections::HashSet<Hash> = std::collections::HashSet::new();
    let mut missing: Vec<(Hash, Hash)> = Vec::new();
    /// Enter node `h`, declared by `by`: its entries to walk, or none (already seen, not held —
    /// recorded missing —, a leaf, or not a node).
    async fn enter(
        store: &dyn ContentStore,
        h: Hash,
        by: Hash,
        admitted: &(dyn Fn(&Hash) -> bool + Sync),
        seen: &mut std::collections::HashSet<Hash>,
        missing: &mut Vec<(Hash, Hash)>,
    ) -> Result<Option<Vec<trie::Entry>>, entity_store::StoreError> {
        if h.is_zero() || !seen.insert(h) {
            return Ok(None);
        }
        // ⛔ Held is not admitted (-L L3): a node held here for someone else
        // and neither received nor readable is requested like a missing one.
        let header = if admitted(&h) { store.header(&h) } else { None };
        let Some(header) = header else {
            // Trie node not local yet (or not admitted) — request it.
            missing.push((h, by));
            return Ok(None);
        };
        if header.entity_type != trie::TYPE_TREE_SNAPSHOT_NODE {
            // Leaf data entity already present; nothing to walk, and its body
            // (which may be large) is not read.
            return Ok(None);
        }
        let Some(node_ent) = store.load(&h).await? else {
            return Ok(None);
        };
        Ok(trie::SnapshotNodeData::from_cbor(&node_ent.data).map(|nd| nd.data))
    }
    // HAMT v4.0 walk: each entry in `data` is either a bucket of
    // [key, value_hash] tuples (leaf-level) or a link to a sub-node.
    // Buckets contribute value-entity hashes; links descend.
    let mut stack: Vec<(Hash, std::vec::IntoIter<trie::Entry>)> = Vec::new();
    if let Some(entries) = enter(store, root, version, admitted, &mut seen, &mut missing).await? {
        stack.push((root, entries.into_iter()));
    }
    while let Some((node, top)) = stack.last_mut() {
        let node = *node;
        match top.next() {
            None => {
                stack.pop();
            }
            Some(trie::Entry::Bucket(tuples)) => {
                for (_, value_hash) in tuples {
                    if !value_hash.is_zero() && (!admitted(&value_hash) || !store.has(&value_hash))
                    {
                        missing.push((value_hash, node));
                    }
                }
            }
            Some(trie::Entry::Link(child)) => {
                if let Some(entries) =
                    enter(store, child, node, admitted, &mut seen, &mut missing).await?
                {
                    stack.push((child, entries.into_iter()));
                }
            }
        }
    }
    Ok(missing)
}

impl RevisionHandler {
    /// ⛔ K-34, EXTENSION-REVISION §5.3: **a path whose strategy names a merge
    /// handler is delegated to it before its conflict is recorded.** The merge
    /// (`merge::merge_snapshots*`) is pure and cannot dispatch, so it records the
    /// path as a conflict carrying its handler; this replaces each such conflict
    /// with the handler's entity when — and only when — it resolves. Every other
    /// outcome leaves the conflict entity, never a failed merge (go's A-6 E4
    /// dispositions 2 and 3, matched).
    async fn delegate_to_merge_handlers(
        &self,
        ctx: &HandlerContext,
        result: &mut merge::MergeResult,
    ) {
        if !result.conflicts.iter().any(|c| c.handler.is_some()) {
            return;
        }
        let mut kept = Vec::with_capacity(result.conflicts.len());
        for conflict in std::mem::take(&mut result.conflicts) {
            let resolved = match (&conflict.handler, conflict.local, conflict.remote) {
                (Some(handler), Some(local), Some(remote)) => self
                    .dispatch_merge_handler(
                        ctx,
                        handler,
                        &conflict.path,
                        (conflict.base, local, remote),
                    )
                    .await
                    .resolved(),
                _ => None,
            };
            match resolved {
                Some(hash) => {
                    result.merged_bindings.insert(conflict.path.clone(), hash);
                }
                None => kept.push(conflict),
            }
        }
        result.conflicts = kept;
    }

    /// One §5.3 delegation: `EXECUTE <handler> merge` with a
    /// `system/revision/merge-request`, read back a `merge-response`
    /// ([`MergeAnswer`]: a resolution, the handler's own none, or no answer).
    ///
    /// ⛔ **Authority `[MUST, v3.11]`: the merge handler runs under the CALLER's
    /// capability, never the revision handler's grant.** So the caller's own
    /// capability must authorize `merge` at `handler` (checked here, not left to
    /// the ceiling: a merge handler is handed hashes, not paths, so no path
    /// check inside it would ever read the principal), and it is presented as
    /// the child's §6.8 row-1 principal — verified again by the dispatcher
    /// before it is spent. The revision handler's ceiling still bounds the
    /// dispatch, so the result is the intersection: never wider than the
    /// caller. A peer-root merge is the peer acting as owner (§6.8 row 3). A
    /// merge serving NO caller (row 2: no principal, not peer-root) has no
    /// authority §5.3 accepts, so it does not delegate.
    ///
    /// The request is `(base, local, remote)`: a 3.21 conflict's sides, or a
    /// per-file frontier's two entities in content order (§10.2).
    pub(crate) async fn dispatch_merge_handler(
        &self,
        ctx: &HandlerContext,
        handler: &str,
        path: &str,
        (base, local, remote): (Option<Hash>, Hash, Hash),
    ) -> MergeAnswer {
        let Some(execute_fn) = ctx.execute_fn.as_ref() else {
            return MergeAnswer::Unanswered;
        };
        let presented = if ctx.peer_root {
            None
        } else {
            let Some(principal) = ctx.principal_capability.as_ref() else {
                tracing::info!(path = %path, handler, "§5.3: a merge serving no caller does not delegate — conflict entity");
                return MergeAnswer::Unanswered;
            };
            if !entity_capability::check_permission(
                "merge",
                handler,
                &self.local_peer_id,
                None,
                principal,
                &self.local_peer_id,
            ) {
                tracing::info!(path = %path, handler, "§5.3: the caller's capability does not reach this merge handler — conflict entity");
                return MergeAnswer::Unanswered;
            }
            let Ok(presented) = principal.to_entity() else {
                return MergeAnswer::Unanswered;
            };
            Some(presented)
        };
        let mut fields = vec![
            (
                entity_ecf::text("local"),
                entity_ecf::Value::Bytes(local.to_bytes().to_vec()),
            ),
            (
                entity_ecf::text("remote"),
                entity_ecf::Value::Bytes(remote.to_bytes().to_vec()),
            ),
        ];
        // `base` is optional (*"null if no ancestor"*): absent, never null.
        if let Some(base) = base {
            fields.push((
                entity_ecf::text("base"),
                entity_ecf::Value::Bytes(base.to_bytes().to_vec()),
            ));
        }
        let Ok(request) = Entity::new(
            entity_types::TYPE_REVISION_MERGE_REQUEST,
            entity_ecf::to_ecf(&entity_ecf::Value::Map(fields)),
        ) else {
            return MergeAnswer::Unanswered;
        };
        let opts = entity_handler::ExecuteOptions {
            capability: presented,
            ..Default::default()
        };
        let response = match execute_fn(handler.to_string(), "merge".to_string(), request, opts)
            .await
        {
            Ok(r) => r,
            Err(e) => {
                tracing::info!(path = %path, handler, error = %e, "§5.3: the merge handler could not be reached — conflict entity");
                return MergeAnswer::Unanswered;
            }
        };
        if response.status != STATUS_OK
            || response.result.entity_type != entity_types::TYPE_REVISION_MERGE_RESPONSE
        {
            tracing::info!(path = %path, handler, status = response.status, "§5.3: the merge handler did not answer a merge-response — conflict entity");
            return MergeAnswer::Unanswered;
        }
        let Some((resolved, entity)) = decode_merge_response(&response.result.data) else {
            return MergeAnswer::Unanswered;
        };
        if !resolved {
            return MergeAnswer::None;
        }
        let Some(hash) = entity else {
            return MergeAnswer::Unanswered;
        };
        // A hash the store cannot resolve never reaches the merged tree: a
        // handler claiming a merge it cannot produce must not bind one.
        if !self.content_store.has(&hash) {
            tracing::warn!(path = %path, handler, entity = %hash, "§5.3: the merge handler resolved to an entity this peer does not hold — conflict entity");
            return MergeAnswer::Unanswered;
        }
        MergeAnswer::Resolved(hash)
    }
}

/// What one §5.3 dispatch came back with.
///
/// ⛔ **A handler this peer does not serve is not a handler that returns none**
/// (per-file §23.7, `EXTENSION-REVISION` §5.1 *A missing handler stops
/// nothing*). Only [`MergeAnswer::None`] is the handler deciding, from its
/// input alone, so only it hands §5.1's cascade on to the next entry; every
/// other way back without a resolution depends on this peer (what it serves,
/// what the caller reaches here, what it holds) and ends the cascade at its
/// entry, the path open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MergeAnswer {
    /// `resolved: true`, naming an entity this peer holds.
    Resolved(Hash),
    /// A well-formed `merge-response` with `resolved: false`.
    None,
    /// Not served, not reached, refused, not a `merge-response`, or a
    /// resolution this peer cannot bind.
    Unanswered,
}

impl MergeAnswer {
    pub(crate) fn resolved(self) -> Option<Hash> {
        match self {
            MergeAnswer::Resolved(h) => Some(h),
            MergeAnswer::None | MergeAnswer::Unanswered => None,
        }
    }
}

/// `system/revision/merge-response`'s `{resolved, entity}`; `None` when it
/// does not decode as one (*did not resolve*).
fn decode_merge_response(data: &[u8]) -> Option<(bool, Option<Hash>)> {
    let value: ciborium::Value = ciborium::from_reader(data).ok()?;
    let mut resolved = None;
    let mut entity = None;
    for (k, v) in value.as_map()? {
        match k.as_text() {
            Some("resolved") => resolved = v.as_bool(),
            Some("entity") => entity = Some(Hash::from_bytes(v.as_bytes()?).ok()?),
            _ => {}
        }
    }
    Some((resolved?, entity))
}

/// Construct a synthetic HandlerContext for an internal handler-to-handler
/// invocation (e.g., pull invoking merge). All cap/auth/identity fields are
/// inherited from the parent context; only `params` and `operation` change.
fn clone_ctx_with(parent: &HandlerContext, params: Entity, operation: String) -> HandlerContext {
    HandlerContext {
        handler_grant: parent.handler_grant.clone(),
        caller_capability: parent.caller_capability.clone(),
        // §6.8 row 1's two authorities ride along unchanged, and that is right
        // **because this is not a new dispatch**: it is the same handler, the
        // same caller and the same serve bound, with one field (`operation`)
        // rewritten. A fresh dispatch re-derives both at the seam in
        // `connection.rs`; this one must not, or `pull`'s inner `merge` would
        // lose the principal that authorized `pull`.
        principal_capability: parent.principal_capability.clone(),
        serve_bound: parent.serve_bound.clone(),
        peer_root: parent.peer_root,
        execute: parent.execute.clone(),
        params,
        pattern: parent.pattern.clone(),
        suffix: parent.suffix.clone(),
        resource_target: parent.resource_target.clone(),
        author: parent.author,
        session_peer_id: parent.session_peer_id.clone(),
        request_id: parent.request_id.clone(),
        operation,
        execute_fn: parent.execute_fn.clone(),
        included: parent.included.clone(),
        matching_grant: parent.matching_grant.clone(),
        passing_grants: parent.passing_grants.clone(),
        capability_hash: parent.capability_hash,
        handler_grant_hash: parent.handler_grant_hash,
        // The same dispatch, so the same dispatching handler's grant.
        dispatching_grant: parent.dispatching_grant.clone(),
        // `SDK-OPERATIONS` §4.1.4 (open-only): the same dispatch, so the same mark.
        open_connection_only: parent.open_connection_only,
        bounds: parent.bounds.clone(),
        // PROPOSAL-CONVERGENT-MIRRORING §2.3 D4: propagate the parent's
        // external-origin flag so receiver-local-op rejection still fires
        // for inner ops dispatched from a wire-originated chain.
        is_external: parent.is_external,
        // reactive_trigger is per-dispatch (never inherited onto an onward
        // chain); a revision inner-op clone carries the parent's value
        // unchanged — neutral, since revision ops are never reactive triggers.
        reactive_trigger: parent.reactive_trigger,
        admit_carried: None,
    }
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

impl RevisionHandler {
    /// Read active branch name for a prefix hash. ⛔ `Err` when the pointer
    /// cannot be READ: answered as none, a commit or merge left the branch
    /// behind its head (K-41).
    async fn read_active_branch(
        &self,
        ph: &str,
    ) -> Result<Option<String>, entity_store::StoreError> {
        let ab_path = rev_active_branch_path(&self.local_peer_id, ph);
        let Some(hash) = self.location_index.lookup(&ab_path).await? else {
            return Ok(None);
        };
        let Some(entity) = self.content_store.load(&hash).await? else {
            return Ok(None);
        };
        Ok(engine::decode_active_branch_name(&entity))
    }

    /// Look up the effective auto-version + checkout policy for a prefix.
    /// Direct O(1) lookup at `/{pid}/system/revision/{ph}/config`.
    ///
    /// `ph` is the prefix hash (call `prefix_hash(resolve_prefix(...))` first).
    ///
    /// ⛔ `Err` when the config cannot be READ: answered as none, the prefix
    /// read as not auto-versioned with the default policies (K-41).
    async fn load_prefix_config(
        &self,
        ph: &str,
    ) -> Result<Option<engine::RevisionConfig>, entity_store::StoreError> {
        let cfg_path = rev_config_path(&self.local_peer_id, ph);
        let Some(hash) = self.location_index.lookup(&cfg_path).await? else {
            return Ok(None);
        };
        Ok(self
            .content_store
            .load(&hash)
            .await?
            .and_then(|entity| engine::decode_revision_config(&entity.data)))
    }

    async fn auto_version_policy_for(
        &self,
        prefix: &str,
    ) -> Result<(bool, String), entity_store::StoreError> {
        let abs_prefix = resolve_prefix(prefix, &self.local_peer_id);
        let ph = prefix_hash(&abs_prefix);
        Ok(if let Some(cfg) = self.load_prefix_config(&ph).await? {
            (cfg.auto_version, cfg.checkout_under_auto_version)
        } else {
            (false, engine::DEFAULT_CHECKOUT_POLICY.to_string())
        })
    }

    /// Set the active branch name for a prefix hash. ⛔ A bind the pipeline
    /// refused is `RevError::Refused`: a checkout is not answered as on a
    /// branch it is not on.
    async fn set_active_branch(&self, ph: &str, name: &str) -> Result<(), RevError> {
        let data = entity_ecf::to_ecf(&entity_ecf::cbor_map! {
            "name" => entity_ecf::text(name)
        });
        if let Ok(entity) = Entity::new("system/revision/active-branch", data) {
            if let Ok(hash) = self.content_store.put(entity) {
                let ab_path = rev_active_branch_path(&self.local_peer_id, ph);
                self.bind(&ab_path, hash).await?;
            }
        }
        Ok(())
    }

    /// Compute snapshot bindings for a prefix from the current tree (relative paths).
    ///
    /// Accepts a bare prefix (e.g., `"data/"`) — qualifies idempotently.
    async fn compute_snapshot_bindings(
        &self,
        prefix: &str,
    ) -> Result<BTreeMap<String, Hash>, RevError> {
        snapshot_bindings_from_tree(self.location_index.as_ref(), prefix, &self.local_peer_id).await
    }

    /// Get version's bindings from store via trie.
    ///
    /// Loads revision entry -> gets root hash -> flattens trie to bindings.
    ///
    /// ⛔ `RevError::Store` when the version cannot be READ (K-41); not held is
    /// the `HandlerError` it was.
    async fn get_version_bindings(
        &self,
        version_hash: Hash,
    ) -> Result<BTreeMap<String, Hash>, RevError> {
        let version_entity = self
            .content_store
            .load(&version_hash)
            .await?
            .ok_or_else(|| {
                HandlerError::Internal(format!("version entity not found: {}", version_hash))
            })?;
        let entry = decode_revision_entry(&version_entity)
            .ok_or_else(|| HandlerError::Internal("failed to decode revision entry".into()))?;

        // ⛔ Whole or refused (K-58): a partial snapshot made `checkout` unbind
        // the head's paths and answer `200`.
        Ok(
            trie::collect_all_bindings_async(self.content_store.as_ref(), entry.root)
                .await
                .map_err(entity_store::StoreError::from)?,
        )
    }

    /// ⛔ **§9.5: a binding write into the data namespace is the CALLER'S,
    /// checked per path, and one denial fails the whole operation**
    /// (G-20c-1 item 3). *"The handler MUST verify the caller's capability
    /// covers each write path, with the handler's serve bound as the ceiling,
    /// using `check_caller_path("put", path, …, "system/tree", …)` … If any
    /// path is denied, the entire operation MUST fail — no partial writes."*
    /// The apply wrote straight to the index with no check
    /// at all, so a caller holding revision rights could checkout, merge,
    /// cherry-pick or revert into paths it may not `put`.
    ///
    /// Every path the diff would remove or set is checked, with the filters
    /// the apply uses, BEFORE any write: a check inside the apply's loops would
    /// leave the paths ahead of the denied one written. Every road calls this
    /// before its first write (checkout and fast-forward before their head). A peer-root dispatch is the owner (§6.8 row 3): no check.
    async fn authorize_snapshot_diff(
        &self,
        hctx: &HandlerContext,
        prefix: &str,
        current: &BTreeMap<String, Hash>,
        target: &BTreeMap<String, Hash>,
    ) -> Result<(), ApplyRefusal> {
        if hctx.peer_root {
            return Ok(());
        }
        let tree_prefix = self.qualify_tree_prefix(prefix);
        let marker_hash = entity_entity::canonical_deletion_marker_hash();
        let removes = current
            .keys()
            .filter(|rel| !target.contains_key(*rel) || target.get(*rel) == Some(&marker_hash));
        let sets = target
            .iter()
            .filter(|(_, h)| **h != marker_hash)
            .map(|(rel, _)| rel);
        for rel_path in removes.chain(sets) {
            let full_path = format!("{}{}", tree_prefix, rel_path);
            if entity_hash::path_is_revision_reserved(&full_path) {
                continue;
            }
            if hctx
                .check_caller_path("put", &full_path, "system/tree", &self.local_peer_id)
                .is_err()
            {
                return Err(ApplyRefusal::Denied(full_path));
            }
        }
        Ok(())
    }

    /// ⛔ **H-11: apply a version's bindings as ONE act** (see
    /// [`transcribe`]): conditional on `from` (§3f.3), with auto-version
    /// suppressed for the prefix, then head CAS'd once from `from` to
    /// `version`, then the active branch. The caller has authorized every path
    /// (§9.5) and stored `version`; it holds the prefix lock.
    ///
    /// ⛔ **R18-2: a stale transcription applies nothing.** The check that
    /// head is `from`, every binding and the advance run in ONE head section
    /// ([`Transcribing::head_section`]), so no head writer moves head between
    /// them, and [`Transcribed::Stale`] is answered before the first binding.
    /// It was *"land, then swap"* (kept-version §3n.3, reversed): an emit that
    /// read head before the check advanced it after, and the merge's bindings
    /// stayed live under no version for the next write's emit to capture.
    #[allow(clippy::too_many_arguments)]
    async fn transcribe(
        &self,
        hctx: &HandlerContext,
        prefix: &str,
        ph: &str,
        from: Option<Hash>,
        from_bindings: &BTreeMap<String, Hash>,
        target: &BTreeMap<String, Hash>,
        version: Hash,
    ) -> Result<Result<Transcribed, ApplyRefusal>, RevError> {
        let head_path = rev_head_path(&self.local_peer_id, ph);
        let tree_prefix = self.qualify_tree_prefix(prefix);
        self.transcribing
            .head_section(async {
                if self.location_index.lookup(&head_path).await? != from {
                    return Ok(Ok(Transcribed::Stale));
                }
                // ⛔ Held through the head CAS and the branch, not only the
                // bindings: this task's own writes mint no version for the
                // prefix (H-11 item 1).
                let _held = self.transcribing.hold(&tree_prefix);
                // H-11 item 3: recorded before the first binding, removed after head.
                let armed = self
                    .arm_apply(hctx, &tree_prefix, ph, from, version)
                    .await?;
                let warnings = match self
                    .apply_steps(hctx, &tree_prefix, from_bindings, target, false)
                    .await?
                {
                    Ok(w) => w,
                    // The record stays: the apply is completed before the
                    // prefix is next served (H-11 item 3).
                    Err(applying::StepStop::Rejected(at)) => {
                        return Ok(Err(ApplyRefusal::Rejected(at)))
                    }
                    Err(applying::StepStop::Withdrawn) => {
                        return Ok(Err(ApplyRefusal::Denied(
                            "a first apply checked every binding before it".into(),
                        )))
                    }
                };
                // Inside the section no enumerated head writer moved head, so
                // a lost swap here is a write outside invariant (2)'s
                // enumeration; it is answered stale, as it always was.
                let advanced = self.advance_head(ph, from, version).await?;
                if let Some(armed) = armed {
                    self.end_record(&armed.path).await?;
                    entity_store::scope::commit_now().await?;
                }
                Ok(Ok(if advanced {
                    Transcribed::Applied(warnings)
                } else {
                    Transcribed::Stale
                }))
            })
            .await
    }

    /// ⛔ **The bindings that move `tree_prefix` from `from_bindings` to
    /// `target`, each CONDITIONAL on `from`** (§3f.3), on first apply and on
    /// a completion alike. `check`: a completion's row-1 check of each
    /// binding against the capability `hctx` is rooted at (§3j.2), before
    /// its write; a refusal stops the apply there.
    pub(crate) async fn apply_steps(
        &self,
        hctx: &HandlerContext,
        tree_prefix: &str,
        from_bindings: &BTreeMap<String, Hash>,
        target: &BTreeMap<String, Hash>,
        check: bool,
    ) -> Result<Result<Vec<CascadeWarning>, applying::StepStop>, RevError> {
        #[cfg(not(feature = "perfile"))]
        let steps = transcribe::steps(from_bindings, target);
        // ⛔ Per-file §11.2, §11.3: records and ended displays.
        #[cfg(feature = "perfile")]
        let steps = {
            let dir = format!("{tree_prefix}{}", perfile::CONFLICTS_DIR);
            let live: BTreeMap<String, Hash> =
                entity_store::scan_all(self.location_index.as_ref(), &dir)
                    .await?
                    .into_iter()
                    .filter_map(|e| {
                        e.path
                            .strip_prefix(tree_prefix)
                            .map(|k| (k.to_string(), e.hash))
                    })
                    .collect();
            perfile::live::transcription_steps(from_bindings, target, &live)
        };
        self.bind_steps(hctx, tree_prefix, steps, check).await
    }

    /// Each step bound only where the path still holds `step.expected`, and the
    /// check and the bind are ONE step (a compare-and-swap; FOLLOWING §25.2): a
    /// write landing after the read stands. Shared by [`Self::apply_steps`] and
    /// `checkout` (which binds its own diff, [`transcribe::checkout_steps`]).
    async fn bind_steps(
        &self,
        hctx: &HandlerContext,
        tree_prefix: &str,
        steps: Vec<transcribe::Step>,
        check: bool,
    ) -> Result<Result<Vec<CascadeWarning>, applying::StepStop>, RevError> {
        let ctx = working_tree_ctx(hctx, &self.local_peer_id);
        let mut warnings = Vec::new();
        for step in steps {
            let full_path = format!("{tree_prefix}{}", step.path);
            // ⛔ **S-7 rev 6 (#10): a revision operation LEAVES every reserved
            // subtree as it is, in BOTH directions `[MUST]`.** *"A revision
            // snapshot is not a delivery path for a statement."* A marker, a
            // withdrawal, a peer revocation, a succession, an operator's group
            // and a verified signature slot are each a statement someone made,
            // not state a branch carries: an unbind would resurrect what a
            // marker revoked, a bind would displace a verified signature. The
            // exclusion is here, at the operation, not at the write primitive
            // (our A-1 ask, ruled: a merge through the tree handler would bind
            // the other branch's signatures). ⚠ Tested on the QUALIFIED path: a
            // snapshot at `system/capability/` has the relative key
            // `revocations/{hex}`, which a relative test would let through.
            if entity_hash::path_is_revision_reserved(&full_path) {
                continue;
            }
            let live = self.location_index.lookup(&full_path).await?;
            // Already the target's, or moved by a live write: left alone.
            if live == step.to || live != step.expected {
                continue;
            }
            if check
                && hctx
                    .check_caller_path("put", &full_path, "system/tree", &self.local_peer_id)
                    .is_err()
            {
                return Ok(Err(applying::StepStop::Withdrawn));
            }
            let written = match (step.expected, step.to) {
                (None, Some(to)) => {
                    self.location_index
                        .compare_and_create_async(&full_path, to, ctx.clone())
                        .await
                }
                (Some(was), Some(to)) => {
                    self.location_index
                        .compare_and_swap_async(&full_path, was, to, ctx.clone())
                        .await
                }
                (Some(was), None) => self
                    .location_index
                    .compare_and_remove_async(&full_path, was, ctx.clone())
                    .await
                    .map(|(_, cascade)| cascade),
                (None, None) => continue,
            };
            let cascade = match written {
                Ok(cascade) => cascade,
                // A live write between the read and the swap: its value stays.
                Err(entity_store::CasError::Mismatch(_) | entity_store::CasError::NotFound) => {
                    continue
                }
                Err(entity_store::CasError::Refused(cascade)) => *cascade,
            };
            if let Err(rejected) = collect_cascade_warnings(&cascade, &full_path, &mut warnings) {
                return Ok(Err(applying::StepStop::Rejected(rejected)));
            }
        }
        Ok(Ok(warnings))
    }

    /// Head CAS'd once from `from` to `version` (H-11 item 2; invariant (2)),
    /// then the active branch. `false`: head was not `from`.
    pub(crate) async fn advance_head(
        &self,
        ph: &str,
        from: Option<Hash>,
        version: Hash,
    ) -> Result<bool, RevError> {
        let head_path = rev_head_path(&self.local_peer_id, ph);
        // Head, once, after the last binding (H-11 item 2; invariant (2)).
        let swapped = match from {
            Some(from) => {
                self.location_index
                    .compare_and_swap_async(&head_path, from, version, ExecutionContext::default())
                    .await
            }
            None => {
                self.location_index
                    .compare_and_create_async(&head_path, version, ExecutionContext::default())
                    .await
            }
        };
        match swapped {
            Ok(cascade) => committed(&cascade, &format!("system/revision: {head_path}"))?,
            Err(entity_store::CasError::Mismatch(_) | entity_store::CasError::NotFound) => {
                return Ok(false)
            }
            Err(entity_store::CasError::Refused(cascade)) => {
                committed(&cascade, &format!("system/revision: {head_path}"))?
            }
        }
        if let Some(branch_name) = self.read_active_branch(ph).await? {
            let branch_path = rev_branch_path(&self.local_peer_id, ph, &branch_name);
            self.bind(&branch_path, version).await?;
        }
        Ok(true)
    }
}

// ---------------------------------------------------------------------------
// Shared commit logic module
// ---------------------------------------------------------------------------

/// Augment `target` bindings with the canonical deletion marker at every
/// path present in `added_relative_to` but absent from `target`. Used by
/// operations that want to turn an additive-set difference into an
/// explicit deletion signal (currently: `revert`, per EXTENSION-REVISION
/// v3.1 §4.4.4 Amendment 3). Under v3.1 absence-is-preserve semantics,
/// the standard three-way merge would interpret "target absent at P" as
/// "no opinion" and preserve `local`'s binding — defeating the
/// caller's intent. Injecting markers makes those paths explicit
/// deletion signals, routing them correctly through the merge
/// classifier's deletion-vs-entity branch.
///
/// Idempotent: re-puts the canonical marker entity (same content hash);
/// no-op if `target` already has every path `added_relative_to` has.
fn augment_bindings_with_markers(
    target: BTreeMap<String, Hash>,
    added_relative_to: &BTreeMap<String, Hash>,
    content_store: &dyn ContentStore,
) -> BTreeMap<String, Hash> {
    let mut augmented = target;
    // Find paths in added_relative_to that aren't in target.
    let any_to_add = added_relative_to.keys().any(|p| !augmented.contains_key(p));
    if !any_to_add {
        return augmented;
    }
    // Ensure the canonical marker entity is in the content store.
    let _ = content_store.put(entity_entity::canonical_deletion_marker_entity());
    let marker_hash = entity_entity::canonical_deletion_marker_hash();
    for path in added_relative_to.keys() {
        augmented.entry(path.clone()).or_insert(marker_hash);
    }
    augmented
}

/// [`perfile::writer::writer_records`] over a store that may wait: one
/// statement, read by `commit` and by auto-version. A record the parent binds
/// and this peer does not hold is a refusal, never *no record* (§13.1).
///
/// ⛔ **The marker it binds at a written unit's record is stored here** (a
/// trie binds only what its peer holds, EXTENSION-TREE §3.8):
/// `augment_bindings_with_markers` stores it only for a path the live tree
/// dropped, so a writer that bound only §13.2's accept served a version whose
/// marker it did not hold, and every pull of it was `502 incomplete_walk`.
#[cfg(feature = "perfile")]
pub(crate) async fn perfile_writer_records(
    content_store: &dyn ContentStore,
    parent: &BTreeMap<String, Hash>,
    version: BTreeMap<String, Hash>,
) -> Result<BTreeMap<String, Hash>, entity_store::StoreError> {
    let bindings = entity_store::load_for_sync_walk(content_store, &Default::default(), |read| {
        perfile::writer::writer_records(parent, version.clone(), read)
    })
    .await?
    .map_err(|missing| {
        entity_store::StoreError::Internal(format!(
            "the conflict record {missing} the parent version binds is not held"
        ))
    })?;
    let marker = entity_entity::canonical_deletion_marker_hash();
    if bindings.values().any(|h| *h == marker) {
        content_store.put(entity_entity::canonical_deletion_marker_entity())?;
    }
    Ok(bindings)
}

pub(crate) mod commit_logic {
    use super::*;

    /// What [`perform_commit`] made: the version (head's, on dedup) and its root.
    pub(crate) struct Committed {
        pub version: Hash,
        pub root: Hash,
        /// ⛔ Per-file §11.2 (`commit (records)`): the steps that bring the
        /// live tree's `.conflicts/` to the records this version binds,
        /// checked against the caller before any write; the caller binds them
        /// once the head has moved.
        #[cfg(feature = "perfile")]
        pub records: Vec<transcribe::Step>,
    }

    /// Core commit logic shared by handler and engine.
    ///
    /// Snapshots the tree at `prefix`, builds a trie, creates a revision entry,
    /// updates head and active branch pointer.
    ///
    /// `prefix` is the bare prefix for version entity storage (interop).
    /// Tree data is looked up at `{local_peer_id}/{prefix}` (peer-qualified).
    ///
    /// Returns the [`Committed`] version: head's own when head already
    /// records this root (§6.2 dedup).
    ///
    /// ⛔ **Every read is `load`, and a failed one is `RevError::Store`**
    /// (PLAN-2026-11-18-a step 3, K-41) — each was a decision: an unreadable
    /// config committed the paths it excludes, an unreadable parent dropped
    /// its deletion markers, an unreadable head wrote a duplicate version, and
    /// an unreadable active-branch pointer left the branch behind. The branch
    /// pointer is read before anything is written, so a refusal writes nothing.
    ///
    /// `may_put`: whether the caller may `put` a qualified live-tree path
    /// (§9.5 row 1; always `true` for the peer's own act). Under per-file, a
    /// record step it denies is `Err(Denied)` before any write.
    pub(crate) async fn perform_commit<F: Fn(&str) -> bool>(
        content_store: &dyn ContentStore,
        location_index: &dyn entity_store::WritePipeline,
        prefix: &str,
        local_peer_id: &str,
        may_put: &F,
    ) -> Result<Result<Committed, ApplyRefusal>, RevError> {
        #[cfg(not(feature = "perfile"))]
        let _ = may_put;
        let abs_prefix = crate::resolve_prefix(prefix, local_peer_id);
        let ph = crate::prefix_hash(&abs_prefix);

        let raw_bindings =
            snapshot_bindings_from_tree(location_index, prefix, local_peer_id).await?;

        // S2: apply exclude/exclude_types filters from config
        let bindings = {
            let cfg_path = crate::rev_config_path(local_peer_id, &ph);
            let config = match location_index.lookup(&cfg_path).await? {
                Some(hash) => content_store
                    .load(&hash)
                    .await?
                    .and_then(|entity| crate::engine::decode_revision_config(&entity.data)),
                None => None,
            };
            if let Some(ref cfg) = config {
                let mut filtered = BTreeMap::new();
                for (path, hash) in &raw_bindings {
                    if cfg
                        .exclude
                        .iter()
                        .any(|pat| crate::engine::glob_match(pat, path))
                    {
                        continue;
                    }
                    if !cfg.exclude_types.is_empty() {
                        // The header, not the body: a cold large body is
                        // `None` to `get`, which would read as *not excluded*.
                        if let Some(header) = content_store.header(hash) {
                            // REV-GLOB-TYPES-1: §2.4's four forms apply to the
                            // type-name subject too — `app/*` and `*-draft` both
                            // match here. This was an exact comparison, which
                            // silently ignored every patterned exclude_types
                            // entry a peer had stored.
                            if cfg
                                .exclude_types
                                .iter()
                                .any(|pat| crate::engine::glob_match(pat, &header.entity_type))
                            {
                                continue;
                            }
                        }
                    }
                    filtered.insert(path.clone(), *hash);
                }
                filtered
            } else {
                raw_bindings
            }
        };

        // Get current head as parent
        let head_path = crate::rev_head_path(local_peer_id, &ph);
        let current_head = location_index.lookup(&head_path).await?;

        // EXTENSION-REVISION v3.1 §6.1 + v3.3 D3 deletion-marker emission.
        // Every path bound in the parent version's trie MUST have an
        // explicit entry in the new version's trie: a live binding if
        // still bound, or the canonical deletion marker (NATIVE-TYPE-
        // SYSTEM §4.9) if unbound between parent and commit. Markers are
        // canonical (same hash everywhere) so deletion-vs-deletion is
        // not divergent; carry-forward is automatic via the trie's
        // content-addressed dedup. v3.3 D3: augmentation MUST run BEFORE
        // the §6.2 dedup-against-prior-head check below.
        let bindings = if let Some(parent_hash) = current_head {
            let parent_root = content_store
                .load(&parent_hash)
                .await?
                .and_then(|e| decode_revision_entry(&e))
                .map(|e| e.root);
            if let Some(root) = parent_root {
                // Whole or refused (K-58): a lost parent subtree would be
                // committed as deletions.
                let parent_bindings = trie::collect_all_bindings_async(content_store, root)
                    .await
                    .map_err(entity_store::StoreError::from)?;
                let bindings =
                    crate::augment_bindings_with_markers(bindings, &parent_bindings, content_store);
                // ⛔ Per-file §12.3: the version binds its base state's records,
                // less the units it writes.
                #[cfg(feature = "perfile")]
                let bindings =
                    crate::perfile_writer_records(content_store, &parent_bindings, bindings)
                        .await?;
                bindings
            } else {
                bindings
            }
        } else {
            bindings
        };

        // ⛔ Per-file §11.2, §9.5 `commit (records)`: the live tree's records
        // move with the head, under the caller's capability, and a path it may
        // not `put` refuses the commit before its first write.
        #[cfg(feature = "perfile")]
        let records = {
            let tree_prefix = crate::qualify_tree_prefix(prefix, local_peer_id);
            let dir = format!("{tree_prefix}{}", perfile::CONFLICTS_DIR);
            let live: BTreeMap<String, Hash> = entity_store::scan_all(location_index, &dir)
                .await?
                .into_iter()
                .filter_map(|e| {
                    e.path
                        .strip_prefix(&tree_prefix)
                        .map(|k| (k.to_string(), e.hash))
                })
                .collect();
            let steps = perfile::live::commit_record_steps(&bindings, &live);
            for s in &steps {
                let full_path = format!("{tree_prefix}{}", s.path);
                if !may_put(&full_path) {
                    return Ok(Err(ApplyRefusal::Denied(full_path)));
                }
            }
            steps
        };

        // Build trie from bindings (replaces flat snapshot)
        let root_hash =
            trie::build_trie(content_store, &bindings).map_err(HandlerError::Internal)?;

        // §6.2 dedup (MUST per M4): if the current head already records this root,
        // return it without creating a redundant entry.
        if let Some(head_hash) = current_head {
            if let Some(head_entry) = content_store
                .load(&head_hash)
                .await?
                .and_then(|e| decode_revision_entry(&e))
            {
                if head_entry.root == root_hash {
                    return Ok(Ok(Committed {
                        version: head_hash,
                        root: root_hash,
                        #[cfg(feature = "perfile")]
                        records,
                    }));
                }
            }
        }

        let mut parents = match current_head {
            Some(h) => vec![h],
            None => vec![],
        };
        trie::sorted_parents(&mut parents);

        let entry_data = RevisionEntryData {
            root: root_hash,
            parents,
        };
        let version_entity = build_revision_entry(&entry_data).map_err(HandlerError::Internal)?;

        // The active branch, read before anything is written.
        let ab_path = crate::rev_active_branch_path(local_peer_id, &ph);
        let active_branch = match location_index.lookup(&ab_path).await? {
            Some(ab_hash) => content_store
                .load(&ab_hash)
                .await?
                .and_then(|ab_entity| crate::engine::decode_active_branch_name(&ab_entity)),
            None => None,
        };

        let version_hash = content_store
            .put(version_entity)
            .map_err(|e| HandlerError::Internal(e.to_string()))?;

        // Update head. ⛔ A head or branch bind the pipeline refused is that
        // refusal's answer, never a commit reported that no head names.
        let cascade = location_index
            .set_async(&head_path, version_hash, ExecutionContext::default())
            .await;
        committed(&cascade, "system/revision:commit: the head")?;

        // Update active branch pointer if one exists (read above).
        if let Some(branch_name) = active_branch {
            let branch_path = crate::rev_branch_path(local_peer_id, &ph, &branch_name);
            let cascade = location_index
                .set_async(&branch_path, version_hash, ExecutionContext::default())
                .await;
            committed(&cascade, "system/revision:commit: the branch")?;
        }

        Ok(Ok(Committed {
            version: version_hash,
            root: root_hash,
            #[cfg(feature = "perfile")]
            records,
        }))
    }
}

// ---------------------------------------------------------------------------
// Param decoders
// ---------------------------------------------------------------------------

fn decode_commit_params(data: &[u8]) -> Result<String, HandlerError> {
    let val: ciborium::Value = ciborium::from_reader(data)
        .map_err(|e| HandlerError::InvalidParams(format!("decode: {}", e)))?;
    let map = val
        .as_map()
        .ok_or_else(|| HandlerError::InvalidParams("params not a map".into()))?;

    let mut prefix = None;

    for (k, v) in map {
        if let Some("prefix") = k.as_text() {
            prefix = v.as_text().map(|s| s.to_string());
        }
    }

    prefix.ok_or_else(|| HandlerError::InvalidParams("missing 'prefix'".into()))
}

/// Decoded `system/revision/fetch-params` (also used by `pull`, §4.4.8).
///
/// Per EXTENSION-REVISION §4.1, both `fetch` and `pull` consume this type. `remote` names the
/// peer to follow: with it, `fetch` is the CLIENT half (REVISION DRAFT 2 R-1; A-67 §14.1, the
/// client-mode row) and `pull` its wrapper. Without it, `fetch` is the responder, and the remote
/// is implicit in the EXECUTE target URI.
struct FetchParams {
    prefix: String,
    remote_prefix: Option<String>,
    remote: Option<String>,
    /// 3.21 §4.4.6: `array_of system/hash`; empty is absent. 3.20's one hash reads as a list of one.
    since: Vec<Hash>,
    depth: Option<usize>,
    /// H-12's cursor (KEPT §3f.4): the walk begins AT each listed version. `fetch` reads it;
    /// `pull` drives its own and ignores a caller's (§3g.2).
    frontier: Vec<Hash>,
}

fn decode_fetch_params(data: &[u8]) -> Result<FetchParams, HandlerError> {
    let val: ciborium::Value = ciborium::from_reader(data)
        .map_err(|e| HandlerError::InvalidParams(format!("decode: {}", e)))?;
    let map = val
        .as_map()
        .ok_or_else(|| HandlerError::InvalidParams("params not a map".into()))?;

    let mut prefix = None;
    let mut remote_prefix = None;
    let mut remote = None;
    let mut since = Vec::new();
    let mut depth = None;
    let mut frontier = Vec::new();

    for (k, v) in map {
        match k.as_text() {
            Some("prefix") => prefix = v.as_text().map(|s| s.to_string()),
            Some("remote_prefix") => remote_prefix = v.as_text().map(|s| s.to_string()),
            Some("frontier") => {
                let bad =
                    || HandlerError::InvalidParams("'frontier' is an array of system/hash".into());
                for item in v.as_array().ok_or_else(bad)? {
                    let h = item
                        .as_bytes()
                        .and_then(|b| Hash::from_bytes(b).ok())
                        .ok_or_else(bad)?;
                    frontier.push(h);
                }
            }
            Some("remote") => remote = v.as_text().map(|s| s.to_string()),
            // ⛔ 3.21 §4.4.6 (FOLLOWING §26): `since` is an array of `system/hash`, and only
            // that. 3.20's one hash was read as a list of one while py still sent it; py sends
            // arrays from its `9201b10` and refuses the single form (py `-17-a` §4), so every
            // sender in the cohort writes the array: one value, one encoding. A member that
            // does not decode, or any other shape, is a malformed list.
            Some("since") => {
                let bad =
                    || HandlerError::InvalidParams("'since' is an array of system/hash".into());
                for item in v.as_array().ok_or_else(bad)? {
                    let h = item
                        .as_bytes()
                        .and_then(|b| Hash::from_bytes(b).ok())
                        .ok_or_else(bad)?;
                    since.push(h);
                }
            }
            Some("depth") | Some("limit") => {
                depth = v.as_integer().map(|i| i128::from(i) as usize);
            }
            _ => {}
        }
    }

    let prefix = prefix.ok_or_else(|| HandlerError::InvalidParams("missing 'prefix'".into()))?;
    Ok(FetchParams {
        prefix,
        remote_prefix,
        remote,
        since,
        depth,
        frontier,
    })
}

/// `system/revision/pull-params` (H-7, §3c.3 item 1): every field of
/// `fetch-params` with the same meaning — read by the one fetch-params decoder,
/// so the two cannot drift — plus the per-call rule members
/// ([`PerCallMembers`]), returned as received for `pull` to validate and
/// forward. A `fetch-params` entity decodes here with all of them absent.
fn decode_pull_params(data: &[u8]) -> Result<(FetchParams, PerCallMembers), HandlerError> {
    let mut fetch = decode_fetch_params(data)?;
    // §3g.2: `frontier` is the cursor `pull` drives itself; a caller's is not read.
    fetch.frontier.clear();
    let val: ciborium::Value = ciborium::from_reader(data)
        .map_err(|e| HandlerError::InvalidParams(format!("decode: {}", e)))?;
    let map = val
        .as_map()
        .ok_or_else(|| HandlerError::InvalidParams("params not a map".into()))?;
    let mut per_call = PerCallMembers::default();
    for (k, v) in map {
        if let Some(key) = k.as_text() {
            per_call.read(key, v)?;
        }
    }
    Ok((fetch, per_call))
}

/// `system/revision/log-params` (§4.4.2): `prefix`, optional `limit`, optional
/// `start_at`.
///
/// **`start_at`, never `since`.** The two operations that carried the name
/// `since` meant opposite directions with it, and their result sets are not
/// off-by-one — they are disjoint: `fetch(since: v2)` returns `[v3]` (newer
/// than the anchor, exclusive — a watermark), `log(since: v2)` returned
/// `[v2, v1]` (older, inclusive — a cursor). Both readings are right for their
/// own operation, so the collision is removed rather than adjudicated:
/// `fetch` keeps `since` (§4.4.6), `log` takes `start_at`, an INCLUSIVE anchor
/// that walks toward older versions.
///
/// A stray `since` on `log` is a **400**, not a silently-ignored key — there is
/// no installed base to migrate, and ignoring it would answer a watermark
/// question with a cursor's disjoint result set. §4.4.2: *"Implementations MUST
/// NOT accept `since` on `log`."*
fn decode_log_params(data: &[u8]) -> Result<(String, Option<usize>, Option<Hash>), HandlerError> {
    let val: ciborium::Value = ciborium::from_reader(data)
        .map_err(|e| HandlerError::InvalidParams(format!("decode: {}", e)))?;
    let map = val
        .as_map()
        .ok_or_else(|| HandlerError::InvalidParams("params not a map".into()))?;

    let mut prefix = None;
    let mut limit = None;
    let mut start_at = None;

    for (k, v) in map {
        match k.as_text() {
            Some("prefix") => prefix = v.as_text().map(|s| s.to_string()),
            Some("limit") | Some("depth") => {
                limit = v.as_integer().map(|i| i128::from(i) as usize);
            }
            Some("start_at") => {
                if let ciborium::Value::Bytes(b) = v {
                    start_at = Hash::from_bytes(b).ok();
                }
            }
            Some("since") => {
                return Err(HandlerError::InvalidParams(
                    "log does not accept 'since'; use 'start_at' (an inclusive anchor that \
                     walks toward older versions)"
                        .into(),
                ));
            }
            _ => {}
        }
    }

    let prefix = prefix.ok_or_else(|| HandlerError::InvalidParams("missing 'prefix'".into()))?;
    Ok((prefix, limit, start_at))
}

fn decode_prefix_only(data: &[u8]) -> Result<String, HandlerError> {
    let val: ciborium::Value = ciborium::from_reader(data)
        .map_err(|e| HandlerError::InvalidParams(format!("decode: {}", e)))?;
    let map = val
        .as_map()
        .ok_or_else(|| HandlerError::InvalidParams("params not a map".into()))?;

    for (k, v) in map {
        if k.as_text() == Some("prefix") {
            if let Some(s) = v.as_text() {
                return Ok(s.to_string());
            }
        }
    }
    Err(HandlerError::InvalidParams("missing 'prefix'".into()))
}

/// `system/revision/ancestor-params`: `{prefix, version_a, version_b}`, all
/// three required. ⚠ **`prefix` is new** (A-67 DRAFT 3 §12.2, G-20a-3; kept by
/// Amendment 1 §13.1 as *"a breaking change"*): it names the history both
/// versions are admitted in. An absent or empty one is `400 invalid_params`.
fn decode_ancestor_params(data: &[u8]) -> Result<(String, Hash, Hash), HandlerError> {
    let val: ciborium::Value = ciborium::from_reader(data)
        .map_err(|e| HandlerError::InvalidParams(format!("decode: {}", e)))?;
    let map = val
        .as_map()
        .ok_or_else(|| HandlerError::InvalidParams("params not a map".into()))?;

    let mut prefix = None;
    let mut a = None;
    let mut b = None;

    for (k, v) in map {
        match k.as_text() {
            Some("prefix") => prefix = v.as_text().map(|s| s.to_string()),
            Some("version_a") => {
                if let ciborium::Value::Bytes(bytes) = v {
                    a = Hash::from_bytes(bytes).ok();
                }
            }
            Some("version_b") => {
                if let ciborium::Value::Bytes(bytes) = v {
                    b = Hash::from_bytes(bytes).ok();
                }
            }
            _ => {}
        }
    }

    let prefix = prefix
        .filter(|p| !p.is_empty())
        .ok_or_else(|| HandlerError::InvalidParams("missing 'prefix'".into()))?;
    let a = a.ok_or_else(|| HandlerError::InvalidParams("missing 'version_a'".into()))?;
    let b = b.ok_or_else(|| HandlerError::InvalidParams("missing 'version_b'".into()))?;
    Ok((prefix, a, b))
}

fn decode_branch_params(
    data: &[u8],
) -> Result<(String, String, Option<String>, Option<Hash>), HandlerError> {
    let val: ciborium::Value = ciborium::from_reader(data)
        .map_err(|e| HandlerError::InvalidParams(format!("decode: {}", e)))?;
    let map = val
        .as_map()
        .ok_or_else(|| HandlerError::InvalidParams("params not a map".into()))?;

    let mut prefix = None;
    let mut action = None;
    let mut name = None;
    let mut from = None;

    for (k, v) in map {
        match k.as_text() {
            Some("prefix") => prefix = v.as_text().map(|s| s.to_string()),
            Some("action") => action = v.as_text().map(|s| s.to_string()),
            Some("name") => name = v.as_text().map(|s| s.to_string()),
            Some("from") => {
                if let ciborium::Value::Bytes(b) = v {
                    from = Hash::from_bytes(b).ok();
                }
            }
            _ => {}
        }
    }

    let prefix = prefix.ok_or_else(|| HandlerError::InvalidParams("missing 'prefix'".into()))?;
    let action = action.ok_or_else(|| HandlerError::InvalidParams("missing 'action'".into()))?;
    Ok((prefix, action, name, from))
}

fn decode_tag_params(
    data: &[u8],
) -> Result<(String, String, Option<String>, Option<Hash>), HandlerError> {
    let val: ciborium::Value = ciborium::from_reader(data)
        .map_err(|e| HandlerError::InvalidParams(format!("decode: {}", e)))?;
    let map = val
        .as_map()
        .ok_or_else(|| HandlerError::InvalidParams("params not a map".into()))?;

    let mut prefix = None;
    let mut action = None;
    let mut name = None;
    let mut version = None;

    for (k, v) in map {
        match k.as_text() {
            Some("prefix") => prefix = v.as_text().map(|s| s.to_string()),
            Some("action") => action = v.as_text().map(|s| s.to_string()),
            Some("name") => name = v.as_text().map(|s| s.to_string()),
            Some("version") => {
                if let ciborium::Value::Bytes(b) = v {
                    version = Hash::from_bytes(b).ok();
                }
            }
            _ => {}
        }
    }

    let prefix = prefix.ok_or_else(|| HandlerError::InvalidParams("missing 'prefix'".into()))?;
    let action = action.ok_or_else(|| HandlerError::InvalidParams("missing 'action'".into()))?;
    Ok((prefix, action, name, version))
}

fn decode_checkout_params(
    data: &[u8],
) -> Result<(String, Option<String>, Option<Hash>), HandlerError> {
    let val: ciborium::Value = ciborium::from_reader(data)
        .map_err(|e| HandlerError::InvalidParams(format!("decode: {}", e)))?;
    let map = val
        .as_map()
        .ok_or_else(|| HandlerError::InvalidParams("params not a map".into()))?;

    let mut prefix = None;
    let mut branch = None;
    let mut version = None;

    for (k, v) in map {
        match k.as_text() {
            Some("prefix") => prefix = v.as_text().map(|s| s.to_string()),
            Some("branch") => branch = v.as_text().map(|s| s.to_string()),
            Some("version") => {
                if let ciborium::Value::Bytes(b) = v {
                    version = Hash::from_bytes(b).ok();
                }
            }
            _ => {}
        }
    }

    let prefix = prefix.ok_or_else(|| HandlerError::InvalidParams("missing 'prefix'".into()))?;
    Ok((prefix, branch, version))
}

/// Decoded merge parameters.
struct MergeParams {
    prefix: String,
    remote_version: Hash,
    /// H-7's and H-8's per-call rule members.
    per_call: PerCallMembers,
    dry_run: bool,
    merge_order: Option<String>,
}

fn decode_merge_params(data: &[u8]) -> Result<MergeParams, HandlerError> {
    let val: ciborium::Value = ciborium::from_reader(data)
        .map_err(|e| HandlerError::InvalidParams(format!("decode: {}", e)))?;
    let map = val
        .as_map()
        .ok_or_else(|| HandlerError::InvalidParams("params not a map".into()))?;

    let mut prefix = None;
    let mut remote_version = None;
    let mut per_call = PerCallMembers::default();
    let mut dry_run = false;
    let mut merge_order = None;

    for (k, v) in map {
        match k.as_text() {
            Some("prefix") => prefix = v.as_text().map(|s| s.to_string()),
            Some("remote_version") => {
                if let ciborium::Value::Bytes(b) = v {
                    remote_version = Hash::from_bytes(b).ok();
                }
            }
            Some("dry_run") => dry_run = v.as_bool().unwrap_or(false),
            Some("merge_order") => merge_order = v.as_text().map(|s| s.to_string()),
            Some(key) => {
                per_call.read(key, v)?;
            }
            None => {}
        }
    }

    let prefix = prefix.ok_or_else(|| HandlerError::InvalidParams("missing 'prefix'".into()))?;
    let remote_version = remote_version
        .ok_or_else(|| HandlerError::InvalidParams("missing 'remote_version'".into()))?;
    Ok(MergeParams {
        prefix,
        remote_version,
        per_call,
        dry_run,
        merge_order,
    })
}

/// A per-call rule member (H-7) is a `primitive/string`. Any other CBOR type is
/// a malformed member, `400 invalid_params` — never read as absent, which would
/// resolve the merge by the cascade the caller asked to override.
fn per_call_text(v: &ciborium::Value, member: &str) -> Result<String, HandlerError> {
    v.as_text()
        .map(|s| s.to_string())
        .ok_or_else(|| HandlerError::InvalidParams(format!("'{member}' must be a string")))
}

/// The per-call rule members `merge-params` and `pull-params` carry, as
/// received (H-7 §3c.3 items 1–2; H-8 §3d.3 item 2): one decoder for both
/// operations and one encoder for `pull`'s forward, so a member cannot be read
/// by one and dropped by the other. Never written.
#[derive(Debug, Clone, Default)]
struct PerCallMembers {
    strategy: Option<String>,
    deletion_resolution: Option<String>,
    keep_both_fields: Option<Vec<String>>,
    keep_both_order: Option<String>,
    keep_both_order_beside: Option<String>,
}

impl PerCallMembers {
    /// Read `key` when it is one of the members. ⛔ A member of the wrong CBOR
    /// type is `400 invalid_params`, never absent (which would resolve the
    /// merge by the rule the caller asked to override). A `keep_both_fields`
    /// list that is empty or holds a non-text name is read as absent, as a rule
    /// record's is (KEPT §3p.1; `merge::keep_both_fields_of`, the one reader).
    fn read(&mut self, key: &str, v: &ciborium::Value) -> Result<(), HandlerError> {
        match key {
            "strategy" => self.strategy = Some(per_call_text(v, key)?),
            "deletion_resolution" => self.deletion_resolution = Some(per_call_text(v, key)?),
            "keep_both_order" => self.keep_both_order = Some(per_call_text(v, key)?),
            // KEPT §3r.1: a text value that is no clean relative directory is
            // read as absent where the merge reads it (`merge::beside_path_of`),
            // and is forwarded as received.
            "keep_both_order_beside" => self.keep_both_order_beside = Some(per_call_text(v, key)?),
            "keep_both_fields" => {
                let ciborium::Value::Array(names) = v else {
                    return Err(HandlerError::InvalidParams(
                        "'keep_both_fields' must be an array of strings".into(),
                    ));
                };
                self.keep_both_fields = merge::keep_both_fields_of(names);
            }
            _ => {}
        }
        Ok(())
    }

    /// The members present, for the `merge` a `pull` runs (H-7 item 1: a value
    /// absent on the `pull` is absent on the `merge`).
    fn push_fields(&self, fields: &mut Vec<(ciborium::Value, ciborium::Value)>) {
        let text = |name: &str, v: &Option<String>| {
            v.as_ref()
                .map(|s| (entity_ecf::text(name), entity_ecf::text(s)))
        };
        fields.extend(text("strategy", &self.strategy));
        fields.extend(text("deletion_resolution", &self.deletion_resolution));
        fields.extend(text("keep_both_order", &self.keep_both_order));
        fields.extend(text("keep_both_order_beside", &self.keep_both_order_beside));
        if let Some(names) = &self.keep_both_fields {
            fields.push((
                entity_ecf::text("keep_both_fields"),
                entity_ecf::Value::Array(names.iter().map(entity_ecf::text).collect()),
            ));
        }
    }
}

/// §3c.3 item 4, as `merge` and `pull` answer it: a per-call rule outside
/// §2.3's tables is `400 invalid_strategy`. One function, called first by both
/// operations, so the refusal precedes every fetch, merge and binding.
fn per_call_rule_or_refusal(
    per_call: &PerCallMembers,
) -> Result<merge::PerCallRule, Box<HandlerResult>> {
    merge::PerCallRule::from_call(
        per_call.strategy.as_deref(),
        per_call.deletion_resolution.as_deref(),
    )
    .map(|rule| {
        rule.with_keep_both(
            per_call.keep_both_fields.clone(),
            per_call.keep_both_order.clone(),
        )
        .with_keep_both_order_beside(per_call.keep_both_order_beside.clone())
    })
    .map_err(|reason| {
        Box::new(error_result(
            STATUS_BAD_REQUEST,
            "invalid_strategy",
            &reason,
        ))
    })
}

fn decode_resolve_params(data: &[u8]) -> Result<(String, String, Option<Hash>), HandlerError> {
    let val: ciborium::Value = ciborium::from_reader(data)
        .map_err(|e| HandlerError::InvalidParams(format!("decode: {}", e)))?;
    let map = val
        .as_map()
        .ok_or_else(|| HandlerError::InvalidParams("params not a map".into()))?;

    let mut prefix = None;
    let mut path = None;
    let mut resolved = None;

    for (k, v) in map {
        match k.as_text() {
            Some("prefix") => prefix = v.as_text().map(|s| s.to_string()),
            Some("path") => path = v.as_text().map(|s| s.to_string()),
            Some("resolved") => {
                if let ciborium::Value::Bytes(b) = v {
                    resolved = Hash::from_bytes(b).ok();
                }
            }
            _ => {}
        }
    }

    let prefix = prefix.ok_or_else(|| HandlerError::InvalidParams("missing 'prefix'".into()))?;
    let path = path.ok_or_else(|| HandlerError::InvalidParams("missing 'path'".into()))?;
    Ok((prefix, path, resolved))
}

fn decode_diff_params(data: &[u8]) -> Result<(String, Hash, Hash), HandlerError> {
    let val: ciborium::Value = ciborium::from_reader(data)
        .map_err(|e| HandlerError::InvalidParams(format!("decode: {}", e)))?;
    let map = val
        .as_map()
        .ok_or_else(|| HandlerError::InvalidParams("params not a map".into()))?;

    let mut prefix = None;
    let mut base = None;
    let mut target = None;

    for (k, v) in map {
        match k.as_text() {
            Some("prefix") => prefix = v.as_text().map(|s| s.to_string()),
            Some("base") => {
                if let ciborium::Value::Bytes(b) = v {
                    base = Hash::from_bytes(b).ok();
                }
            }
            Some("target") => {
                if let ciborium::Value::Bytes(b) = v {
                    target = Hash::from_bytes(b).ok();
                }
            }
            _ => {}
        }
    }

    let prefix = prefix.ok_or_else(|| HandlerError::InvalidParams("missing 'prefix'".into()))?;
    let base = base.ok_or_else(|| HandlerError::InvalidParams("missing 'base'".into()))?;
    let target = target.ok_or_else(|| HandlerError::InvalidParams("missing 'target'".into()))?;
    Ok((prefix, base, target))
}

/// Decoded params for cherry-pick and revert: {prefix, version, parent?}
struct VersionOpParams {
    prefix: String,
    version: Hash,
    parent: Option<Hash>,
    /// Per-file DRAFT 10 §18.3's per-call decision; read only by a per-file
    /// build (a default build's pick decides by 3.21's cascade).
    #[cfg_attr(not(feature = "perfile"), allow(dead_code))]
    strategy: Option<String>,
}

/// Decode params for cherry-pick and revert: {prefix, version, parent?, strategy?}
fn decode_version_op_params(data: &[u8]) -> Result<VersionOpParams, HandlerError> {
    let val: ciborium::Value = ciborium::from_reader(data)
        .map_err(|e| HandlerError::InvalidParams(format!("decode: {}", e)))?;
    let map = val
        .as_map()
        .ok_or_else(|| HandlerError::InvalidParams("params not a map".into()))?;

    let mut prefix = None;
    let mut version = None;
    let mut parent = None;
    let mut strategy = None;

    for (k, v) in map {
        match k.as_text() {
            Some("prefix") => prefix = v.as_text().map(|s| s.to_string()),
            Some("version") => {
                if let ciborium::Value::Bytes(b) = v {
                    version = Hash::from_bytes(b).ok();
                }
            }
            Some("parent") => {
                if let ciborium::Value::Bytes(b) = v {
                    parent = Hash::from_bytes(b).ok();
                }
            }
            Some("strategy") => {
                strategy = Some(v.as_text().map(str::to_string).ok_or_else(|| {
                    HandlerError::InvalidParams("'strategy' must be a string".into())
                })?)
            }
            _ => {}
        }
    }

    let prefix = prefix.ok_or_else(|| HandlerError::InvalidParams("missing 'prefix'".into()))?;
    let version = version.ok_or_else(|| HandlerError::InvalidParams("missing 'version'".into()))?;
    Ok(VersionOpParams {
        prefix,
        version,
        parent,
        strategy,
    })
}

/// Decode params for fetch-entities: {snapshot, hashes}
fn decode_fetch_entities_params(data: &[u8]) -> Result<(String, Hash, Vec<Hash>), HandlerError> {
    let val: ciborium::Value = ciborium::from_reader(data)
        .map_err(|e| HandlerError::InvalidParams(format!("decode: {}", e)))?;
    let map = val
        .as_map()
        .ok_or_else(|| HandlerError::InvalidParams("params not a map".into()))?;

    let mut prefix = None;
    let mut snapshot = None;
    let mut hashes = Vec::new();

    for (k, v) in map {
        match k.as_text() {
            Some("prefix") => prefix = v.as_text().map(|s| s.to_string()),
            Some("snapshot") => {
                if let ciborium::Value::Bytes(b) = v {
                    snapshot = Hash::from_bytes(b).ok();
                }
            }
            Some("hashes") => {
                if let ciborium::Value::Array(arr) = v {
                    for item in arr {
                        if let ciborium::Value::Bytes(b) = item {
                            if let Ok(h) = Hash::from_bytes(b) {
                                hashes.push(h);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let prefix = prefix.ok_or_else(|| HandlerError::InvalidParams("missing 'prefix'".into()))?;
    let snapshot =
        snapshot.ok_or_else(|| HandlerError::InvalidParams("missing 'snapshot'".into()))?;
    Ok((prefix, snapshot, hashes))
}

// ---------------------------------------------------------------------------
// Response builders
// ---------------------------------------------------------------------------

/// Build a `system/envelope` entity wrapping a domain result entity and its
/// included entities.  This replaces the old pattern of putting domain entities
/// directly in `HandlerResult.included`.
/// Encode an Entity as an inline CBOR value for embedding in a system/envelope.
///
/// Go's Entity struct uses `cbor.RawMessage` for data — the raw CBOR value is
/// written directly (NOT wrapped in a byte string). We must match: decode the
/// entity's data bytes back to a CBOR Value so it embeds as the native type
/// (typically a map), not as a byte string containing CBOR.
fn entity_to_inline(entity: &Entity) -> entity_ecf::Value {
    let data_value: entity_ecf::Value =
        ciborium::from_reader(entity.data.as_slice()).unwrap_or(entity_ecf::Value::Null);
    entity_ecf::Value::Map(vec![
        (
            entity_ecf::text("content_hash"),
            entity_ecf::Value::Bytes(entity.content_hash.to_bytes().to_vec()),
        ),
        (entity_ecf::text("data"), data_value),
        (
            entity_ecf::text("type"),
            entity_ecf::text(&entity.entity_type),
        ),
    ])
}

fn build_envelope_result(
    root: Entity,
    included: std::collections::HashMap<Hash, Entity>,
) -> Entity {
    let included_entries: Vec<_> = included
        .iter()
        .map(|(hash, entity)| {
            (
                entity_ecf::Value::Bytes(hash.to_bytes().to_vec()),
                entity_to_inline(entity),
            )
        })
        .collect();

    let mut envelope_fields = vec![(entity_ecf::text("root"), entity_to_inline(&root))];
    if !included.is_empty() {
        envelope_fields.push((
            entity_ecf::text("included"),
            entity_ecf::Value::Map(included_entries),
        ));
    }

    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(envelope_fields));
    Entity::new(entity_types::TYPE_ENVELOPE, data)
        .expect("envelope entity creation should not fail")
}

/// ⛔ **A CAS refusal names no current hash** (G-20c-1 item 2's rule, at REVISION's
/// three config CAS guards). A caller allowed to write a config is not thereby
/// allowed to read the one bound there; one that may `get` the path asks
/// `system/tree:get` for it.
const CAS_CONFLICT_MESSAGE: &str = "the bound value is not the expected hash";

/// A content store that **keeps nothing**: a dry-run merge's store (REVISION DRAFT 2 Am. 1
/// §11.1 item 4, *"a dry run stores no merged entity"*). A `put` names the entity and holds it in
/// memory for this operation's own reads — a virtual base's inner field merge mints an entity the
/// outer merge reads back (FOLLOWING Am. 12 §23.6), and a dry run answers as the merge would — and
/// stores nothing; every other read is the store's.
struct Unkept<'a> {
    store: &'a dyn ContentStore,
    held: Mutex<std::collections::HashMap<Hash, Entity>>,
}

impl<'a> Unkept<'a> {
    fn new(store: &'a dyn ContentStore) -> Self {
        Self {
            store,
            held: Mutex::new(std::collections::HashMap::new()),
        }
    }

    fn held(&self, hash: &Hash) -> Option<Entity> {
        self.held
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(hash)
            .cloned()
    }
}

impl ContentStore for Unkept<'_> {
    fn put(&self, entity: Entity) -> Result<Hash, entity_store::StoreError> {
        let hash = entity.content_hash;
        self.held
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(hash, entity);
        Ok(hash)
    }
    fn has(&self, hash: &Hash) -> bool {
        self.held(hash).is_some() || self.store.has(hash)
    }
    fn header(&self, hash: &Hash) -> Option<entity_store::Header> {
        match self.held(hash) {
            Some(entity) => Some(entity_store::Header::of(&entity)),
            None => self.store.header(hash),
        }
    }
    fn load<'a>(&'a self, hash: &'a Hash) -> entity_store::LoadFuture<'a> {
        match self.held(hash) {
            Some(entity) => Box::pin(std::future::ready(Ok(Some(entity)))),
            None => self.store.load(hash),
        }
    }
    fn load_now(&self, hash: &Hash) -> Option<entity_store::LoadResult> {
        match self.held(hash) {
            Some(entity) => Some(Ok(Some(entity))),
            None => self.store.load_now(hash),
        }
    }
    fn load_uncached<'a>(&'a self, hash: &'a Hash) -> entity_store::LoadFuture<'a> {
        match self.held(hash) {
            Some(entity) => Box::pin(std::future::ready(Ok(Some(entity)))),
            None => self.store.load_uncached(hash),
        }
    }
    fn remove(&self, _hash: &Hash) -> bool {
        false
    }
    fn len(&self) -> usize {
        self.store.len()
    }
}

/// `400 no_head` (EXTENSION-REVISION §4.4.15, §4.4.16): cherry-pick and
/// revert onto a prefix with no versions. Merge never answers it (§4.4.4's
/// first-ever sync, B-530).
fn no_head() -> HandlerResult {
    error_result(
        STATUS_BAD_REQUEST,
        "no_head",
        "no versions exist for this prefix",
    )
}

fn error_result(status: u32, code: &str, message: &str) -> HandlerResult {
    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
        (entity_ecf::text("code"), entity_ecf::text(code)),
        (entity_ecf::text("message"), entity_ecf::text(message)),
    ]));
    // ENTITY-NATIVE-TYPE-SYSTEM canonical error type is `system/protocol/error`
    // (matches Go's `TypeError`). Cross-impl SDKs (Go's entitysdk/errors.go
    // and Python's analog) only read `{code, message}` from the result entity
    // when its type matches; mismatch falls back to status-default codes
    // (404→"not_found", etc), masking spec-pinned codes like `base_not_found`.
    let result = Entity::new(entity_types::TYPE_ERROR, data).unwrap();
    HandlerResult {
        status,
        result,
        included: std::collections::HashMap::new(),
    }
}

fn merge_status_result(
    status: &str,
    version: Option<Hash>,
    conflict_paths: &[String],
    merged_count: usize,
    deleted_count: usize,
    warnings: &[CascadeWarning],
) -> HandlerResult {
    let mut fields = Vec::new();

    if let Some(warnings_val) = encode_cascade_warnings(warnings) {
        fields.push((entity_ecf::text("cascade_warnings"), warnings_val));
    }
    if !conflict_paths.is_empty() {
        fields.push((
            entity_ecf::text("conflicts"),
            entity_ecf::Value::Array(conflict_paths.iter().map(entity_ecf::text).collect()),
        ));
    }
    if deleted_count > 0 {
        fields.push((
            entity_ecf::text("deleted_count"),
            entity_ecf::integer(deleted_count as i64),
        ));
    }
    if merged_count > 0 {
        fields.push((
            entity_ecf::text("merged_count"),
            entity_ecf::integer(merged_count as i64),
        ));
    }
    fields.push((entity_ecf::text("status"), entity_ecf::text(status)));
    if let Some(h) = version {
        fields.push((
            entity_ecf::text("version"),
            entity_ecf::Value::Bytes(h.to_bytes().to_vec()),
        ));
    }

    fields.sort_by(|(a, _), (b, _)| ecf_key_cmp(a, b));

    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
    let result = Entity::new("system/revision/merge-result", data).unwrap();
    HandlerResult {
        status: STATUS_OK,
        result,
        included: std::collections::HashMap::new(),
    }
}

// ---------------------------------------------------------------------------
// Shared free functions for tree-prefix qualification and snapshot computation
// ---------------------------------------------------------------------------

/// Qualify a bare prefix for tree data operations. Idempotent — already-qualified
/// prefixes are not double-qualified.
/// The tree prefix a revision prefix names: resolved to absolute, in whatever
/// namespace it names (H-5). Was `/{local}/` + anything not already
/// `/{local}/`-qualified, which made `"/"` into `/{local}//` and a foreign
/// `/{X}/d/` into `/{local}//{X}/d/` — so a `commit` over either listed nothing.
fn qualify_tree_prefix(prefix: &str, local_peer_id: &str) -> String {
    entity_tree::root_tracker::absolute_prefix(prefix, local_peer_id)
}

/// Compute snapshot bindings from the tree for a given prefix.
///
/// Accepts bare or qualified prefix (idempotent). Returns relative paths as keys.
/// Filters out `system/revision/*` paths.
///
/// ⛔ `RevError::Store` when the listing could not be read — never a
/// snapshot missing what it could not list (a commit that records deletions
/// nobody made).
async fn snapshot_bindings_from_tree(
    location_index: &dyn LocationIndex,
    prefix: &str,
    local_peer_id: &str,
) -> Result<BTreeMap<String, Hash>, RevError> {
    let tree_prefix = qualify_tree_prefix(prefix, local_peer_id);
    let entries = entity_store::scan_all(location_index, &tree_prefix).await?;
    let mut bindings = BTreeMap::new();
    let revision_prefix = format!("/{}/system/revision/", local_peer_id);
    for entry in entries {
        if entry.path.starts_with(&revision_prefix) {
            continue;
        }
        let relative = entry.path.strip_prefix(&tree_prefix).unwrap_or(&entry.path);
        if !relative.is_empty() {
            bindings.insert(relative.to_string(), entry.hash);
        }
    }
    Ok(bindings)
}

// ---------------------------------------------------------------------------
// Utilities
// ---------------------------------------------------------------------------

/// Compare ECF map keys by length-first then lexicographic (CBOR deterministic key ordering).
fn ecf_key_cmp(a: &entity_ecf::Value, b: &entity_ecf::Value) -> std::cmp::Ordering {
    let a_text = if let entity_ecf::Value::Text(s) = a {
        s.as_str()
    } else {
        ""
    };
    let b_text = if let entity_ecf::Value::Text(s) = b {
        s.as_str()
    } else {
        ""
    };
    a_text
        .len()
        .cmp(&b_text.len())
        .then_with(|| a_text.cmp(b_text))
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
    use entity_handler::HandlerContext;
    use entity_store::{MemoryContentStore, MemoryLocationIndex};

    fn make_stores() -> (Arc<MemoryContentStore>, Arc<MemoryLocationIndex>) {
        (
            Arc::new(MemoryContentStore::new()),
            Arc::new(MemoryLocationIndex::new()),
        )
    }

    fn test_peer_id() -> String {
        // Real Base58 46-char peer ID (§5.4 validate_absolute_path requires
        // this shape on the first segment of every tree path).
        entity_crypto::Keypair::from_seed([42u8; 32])
            .peer_id()
            .as_str()
            .to_string()
    }

    /// The remote a pull or client-mode fetch names: a canonical peer id, as
    /// Am. 1 §11.3 requires of the pointer's segment.
    fn remote_peer_id() -> String {
        entity_crypto::Keypair::from_seed([43u8; 32])
            .peer_id()
            .as_str()
            .to_string()
    }

    fn test_ph(prefix: &str) -> String {
        prefix_hash(&resolve_prefix(prefix, &test_peer_id()))
    }

    fn make_handler(
        store: Arc<MemoryContentStore>,
        li: Arc<MemoryLocationIndex>,
    ) -> RevisionHandler {
        RevisionHandler::new(store, entity_store::Unhooked::over(li), test_peer_id())
    }

    fn make_params(prefix: &str, extra_fields: Vec<(&str, entity_ecf::Value)>) -> Entity {
        let mut fields: Vec<_> = extra_fields
            .into_iter()
            .map(|(k, v)| (entity_ecf::text(k), v))
            .collect();
        fields.push((entity_ecf::text("prefix"), entity_ecf::text(prefix)));
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
        Entity::new("system/revision/params", data).unwrap()
    }

    /// The owner acting (§6.8 row 3): a peer-root dispatch takes no row-1
    /// check. For rows about a revision operation's MECHANICS, which a
    /// hand-built context with no principal would now refuse at §9.5's
    /// per-path check (`authorize_snapshot_diff`), as it should.
    fn owner_ctx(operation: &str, params: Entity) -> HandlerContext {
        let mut ctx = make_ctx(operation, params);
        ctx.peer_root = true;
        ctx
    }

    /// Arm §6.8 row 1 as the dispatcher does: `principal` as the caller's
    /// capability and REVISION's declared `max_scope` as the ceiling.
    fn arm_row1(ctx: &mut HandlerContext, mut principal: entity_capability::CapabilityToken) {
        ctx.peer_root = false;
        // Row 1 resolves the principal's granter from the envelope (PR-8): the
        // local peer here, as `test_peer_id`'s key.
        let granter = entity_crypto::Keypair::from_seed([42u8; 32])
            .peer_entity()
            .unwrap();
        principal.granter = entity_capability::Granter::Single(granter.content_hash);
        ctx.included.insert(granter.content_hash, granter);
        ctx.serve_bound = Some(entity_capability::ServeBound::from_manifest_or_declared(
            None,
            Some(entity_capability::serve_bound_scope(
                &["system/tree"],
                &["get", "put"],
            )),
            &principal,
        ));
        ctx.principal_capability = Some(principal);
    }

    fn make_ctx(operation: &str, params: Entity) -> HandlerContext {
        let peer_id = test_peer_id();
        let qualified = format!("/{}/system/revision", peer_id);
        // Create a minimal EXECUTE entity for the context
        let exec_data = entity_ecf::to_ecf(&entity_ecf::cbor_map! {
            "handler" => entity_ecf::text(&qualified),
            "operation" => entity_ecf::text(operation)
        });
        let execute = Entity::new("system/protocol/execute", exec_data).unwrap();

        HandlerContext {
            open_connection_only: false,
            handler_grant: None,
            caller_capability: None,
            // Row-1 defaults for a hand-built context: no principal and no
            // ceiling, which DENIES at every §6.8 row-1 site. A fixture that
            // needs row 1 to pass arms both, the way the dispatcher does.
            principal_capability: None,
            serve_bound: None,
            peer_root: false,
            execute,
            params,
            pattern: qualified,
            suffix: String::new(),
            resource_target: None,
            author: Some(Hash::zero()),
            session_peer_id: None,
            request_id: "test-req".to_string(),
            operation: operation.to_string(),
            execute_fn: None,
            included: std::collections::HashMap::new(),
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

    fn put_entity(
        store: &dyn ContentStore,
        li: &dyn LocationIndex,
        path: &str,
        content: &str,
    ) -> Hash {
        let data = entity_ecf::to_ecf(&entity_ecf::text(content));
        let entity = Entity::new("test/type", data).unwrap();
        let hash = store.put(entity).unwrap();
        // Peer-qualify bare paths so they land under the test peer's tree
        // and are visible to perform_commit's snapshot_bindings_from_tree.
        let full = if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{}/{}", test_peer_id(), path)
        };
        li.set(&full, hash);
        hash
    }

    /// If the result is a system/envelope, unwrap to get the root entity.
    /// Otherwise return the entity as-is.
    fn unwrap_envelope(entity: &Entity) -> Entity {
        if entity.entity_type == entity_types::TYPE_ENVELOPE {
            let val: ciborium::Value = ciborium::from_reader(entity.data.as_slice()).unwrap();
            let map = val.as_map().unwrap();
            let root = map
                .iter()
                .find(|(k, _)| k.as_text() == Some("root"))
                .unwrap()
                .1
                .as_map()
                .unwrap();
            let entity_type = root
                .iter()
                .find(|(k, _)| k.as_text() == Some("type"))
                .unwrap()
                .1
                .as_text()
                .unwrap()
                .to_string();
            let data_value = &root
                .iter()
                .find(|(k, _)| k.as_text() == Some("data"))
                .unwrap()
                .1;
            let mut buf = Vec::new();
            ciborium::into_writer(data_value, &mut buf).unwrap();
            Entity::new(&entity_type, buf).unwrap()
        } else {
            entity.clone()
        }
    }

    fn decode_result_field(entity: &Entity, field: &str) -> Option<ciborium::Value> {
        let unwrapped = unwrap_envelope(entity);
        let val: ciborium::Value = ciborium::from_reader(unwrapped.data.as_slice()).ok()?;
        let map = val.as_map()?;
        for (k, v) in map {
            if k.as_text() == Some(field) {
                return Some(v.clone());
            }
        }
        None
    }

    /// ⛔ K-41: `fetch-entities`' `missing` is *"not in content store (GC'd)"*
    /// (§4.4.7). A value held and unreadable went there, so a pull was told it
    /// was gone; it is core §3.3's `500 storage_error`.
    #[tokio::test]
    async fn fetch_entities_answers_storage_error_for_a_held_value_it_cannot_read() {
        let cold = Arc::new(entity_store::testing::ColdBodiesStore::new());
        let li = Arc::new(MemoryLocationIndex::new());
        let handler = RevisionHandler::new(
            cold.clone() as Arc<dyn ContentStore>,
            entity_store::Unhooked::over(li.clone()),
            test_peer_id(),
        );
        let value = put_entity(cold.as_ref(), li.as_ref(), "data/foo", "unreadable");
        let committed = handler
            .handle(&owner_ctx("commit", make_params("data/", vec![])))
            .await
            .unwrap();
        assert_eq!(committed.status, STATUS_OK);
        let root = match decode_result_field(&committed.result, "root") {
            Some(ciborium::Value::Bytes(b)) => Hash::from_bytes(&b).unwrap(),
            other => panic!("commit root: {other:?}"),
        };
        cold.make_unreadable(value);
        let params = build_fetch_entities_params_entity("data/", root, &[value]).unwrap();
        let result = handler
            .handle(&owner_ctx("fetch-entities", params))
            .await
            .unwrap();
        assert_eq!(
            (
                result.status,
                entity_handler::decode_error_entity(&result.result).and_then(|(c, _)| c)
            ),
            (STATUS_INTERNAL_ERROR, Some("storage_error".to_string())),
            "a held, unreadable value was reported missing"
        );
    }

    /// A revision handler over a store whose bodies a row can make
    /// unreadable, with `data/` committed over `n` leaves: the handler, the
    /// store, the index, and the commit's root.
    async fn committed_over_cold(
        n: usize,
    ) -> (
        RevisionHandler,
        Arc<entity_store::testing::ColdBodiesStore>,
        Arc<MemoryLocationIndex>,
        Hash,
    ) {
        let cold = Arc::new(entity_store::testing::ColdBodiesStore::new());
        let li = Arc::new(MemoryLocationIndex::new());
        let handler = RevisionHandler::new(
            cold.clone() as Arc<dyn ContentStore>,
            entity_store::Unhooked::over(li.clone()),
            test_peer_id(),
        );
        for i in 0..n {
            put_entity(
                cold.as_ref(),
                li.as_ref(),
                &format!("data/leaf-{i:02}"),
                &format!("v0-{i}"),
            );
        }
        let root = commit_root(&handler).await;
        (handler, cold, li, root)
    }

    async fn commit_root(handler: &RevisionHandler) -> Hash {
        let committed = handler
            .handle(&owner_ctx("commit", make_params("data/", vec![])))
            .await
            .unwrap();
        assert_eq!(committed.status, STATUS_OK, "control: the commit lands");
        match decode_result_field(&committed.result, "root") {
            Some(ciborium::Value::Bytes(b)) => Hash::from_bytes(&b).unwrap(),
            other => panic!("commit root: {other:?}"),
        }
    }

    fn status_and_code(result: &HandlerResult) -> (u32, Option<String>) {
        (
            result.status,
            entity_handler::decode_error_entity(&result.result).and_then(|(c, _)| c),
        )
    }

    /// ⛔ Step 5 (d1), K-41: **a node of the snapshot trie `fetch-entities`
    /// validates against, held and unreadable, is `500 storage_error`.** The
    /// walk read the trie through the synchronous `get`, so the node read as
    /// absent and every hash beneath it was answered `missing` (*"not in
    /// content store"*, §4.4.7) — a pull told its values were gone.
    #[tokio::test]
    async fn fetch_entities_answers_storage_error_for_a_trie_node_it_cannot_read() {
        let (handler, cold, li, root) = committed_over_cold(3).await;
        let value = li
            .get(&format!("/{}/data/leaf-00", test_peer_id()))
            .expect("control: bound");
        let params = build_fetch_entities_params_entity("data/", root, &[value]).unwrap();
        let control = handler
            .handle(&owner_ctx("fetch-entities", params.clone()))
            .await
            .unwrap();
        assert_eq!(
            control.status, STATUS_OK,
            "control: a readable trie answers"
        );
        cold.make_unreadable(root);
        let result = handler
            .handle(&owner_ctx("fetch-entities", params))
            .await
            .unwrap();
        assert_eq!(
            status_and_code(&result),
            (STATUS_INTERNAL_ERROR, Some("storage_error".to_string())),
            "an unreadable trie node was read as absent"
        );
    }

    /// ⛔ Step 5 (d1), K-41: **a node of the TARGET trie `fetch-diff` walks,
    /// held and unreadable, is `500 storage_error`**, never a `200` envelope
    /// that lacks it and everything beneath it.
    #[tokio::test]
    async fn fetch_diff_answers_storage_error_for_a_target_trie_node_it_cannot_read() {
        let (handler, cold, _li, root) = committed_over_cold(3).await;
        let params = fetch_diff_params("data/", None);
        let control = handler
            .handle(&owner_ctx("fetch-diff", params.clone()))
            .await
            .unwrap();
        assert_eq!(
            control.status, STATUS_OK,
            "control: a readable trie answers"
        );
        cold.make_unreadable(root);
        let result = handler
            .handle(&owner_ctx("fetch-diff", params))
            .await
            .unwrap();
        assert_eq!(
            status_and_code(&result),
            (STATUS_INTERNAL_ERROR, Some("storage_error".to_string())),
            "an unreadable target node was left out of a 200 diff"
        );
    }

    /// ⛔ Step 5 (d1), K-41: **a node of the BASE version's trie, held and
    /// unreadable, is `500 storage_error`**, never a smaller *receiver
    /// already has* set answered as if the base were whole.
    #[tokio::test]
    async fn fetch_diff_answers_storage_error_for_a_base_trie_node_it_cannot_read() {
        let (handler, cold, li, base_root) = committed_over_cold(10).await;
        let base = li
            .get(&rev_head_path(&test_peer_id(), &test_ph("data/")))
            .expect("control: a head");
        put_entity(cold.as_ref(), li.as_ref(), "data/leaf-05", "v1");
        let target_root = commit_root(&handler).await;
        assert_ne!(base_root, target_root, "control: the target differs");
        let params = fetch_diff_params("data/", Some(base));
        let control = handler
            .handle(&owner_ctx("fetch-diff", params.clone()))
            .await
            .unwrap();
        assert_eq!(
            control.status, STATUS_OK,
            "control: a readable base answers"
        );
        cold.make_unreadable(base_root);
        let result = handler
            .handle(&owner_ctx("fetch-diff", params))
            .await
            .unwrap();
        assert_eq!(
            status_and_code(&result),
            (STATUS_INTERNAL_ERROR, Some("storage_error".to_string())),
            "an unreadable base node was read as absent"
        );
    }

    #[tokio::test]
    async fn test_commit_creates_version() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());

        // Put some data in the tree
        put_entity(store.as_ref(), li.as_ref(), "data/foo", "hello");
        put_entity(store.as_ref(), li.as_ref(), "data/bar", "world");

        let params = make_params("data/", vec![]);
        let ctx = owner_ctx("commit", params);
        let result = handler.handle(&ctx).await.unwrap();

        assert_eq!(result.status, STATUS_OK);
        assert_eq!(result.result.entity_type, "system/revision/commit-result");

        // Check root is present in result (EXTENSION-REVISION §4.3.1)
        let root = decode_result_field(&result.result, "root");
        assert!(root.is_some());

        // Head should now be set
        assert!(li
            .get(&rev_head_path(&test_peer_id(), &test_ph("data/")))
            .is_some());
    }

    fn make_merge_config_params(
        scope: &str,
        name: &str,
        action: &str,
        pattern: Option<&str>,
        strategy: Option<&str>,
        deletion_resolution: Option<&str>,
    ) -> Entity {
        let mut config_fields: Vec<(entity_ecf::Value, entity_ecf::Value)> = Vec::new();
        if let Some(p) = pattern {
            config_fields.push((entity_ecf::text("pattern"), entity_ecf::text(p)));
        }
        if let Some(s) = strategy {
            config_fields.push((entity_ecf::text("strategy"), entity_ecf::text(s)));
        }
        if let Some(dr) = deletion_resolution {
            config_fields.push((
                entity_ecf::text("deletion_resolution"),
                entity_ecf::text(dr),
            ));
        }
        let mut fields: Vec<(entity_ecf::Value, entity_ecf::Value)> = vec![
            (entity_ecf::text("scope"), entity_ecf::text(scope)),
            (entity_ecf::text("name"), entity_ecf::text(name)),
            (entity_ecf::text("action"), entity_ecf::text(action)),
        ];
        if action == "set" {
            fields.push((
                entity_ecf::text("config"),
                entity_ecf::Value::Map(config_fields),
            ));
        }
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
        Entity::new("system/revision/merge-config-params", data).unwrap()
    }

    #[tokio::test]
    async fn merge_config_set_rejects_deletion_resolution_lww() {
        // EXTENSION-REVISION v3.1 §2.3: `deletion_resolution: lww` MUST be
        // rejected at config-write time with `invalid_strategy`.
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let params = make_merge_config_params(
            "path",
            "test",
            "set",
            Some("*"),
            Some("three-way"),
            Some("lww"),
        );
        let ctx = owner_ctx("merge-config", params);
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_BAD_REQUEST, "lww must be rejected");
        // The error entity carries the canonical `invalid_strategy` code.
        let v: ciborium::Value = ciborium::from_reader(result.result.data.as_slice()).unwrap();
        let map = v.as_map().unwrap();
        let code = map
            .iter()
            .find_map(|(k, v)| {
                if k.as_text() == Some("code") {
                    v.as_text().map(|s| s.to_string())
                } else {
                    None
                }
            })
            .unwrap_or_default();
        assert_eq!(code, "invalid_strategy");
        // Binding MUST NOT have landed.
        let path = format!("/{}/system/revision/config/merge/path/test", test_peer_id());
        assert!(
            li.get(&path).is_none(),
            "rejected config MUST NOT be bound at the merge-config path"
        );
    }

    /// ⛔ **A config CAS conflict names no current hash** (G-20c-1 item 2's
    /// rule): `config` set, `config` delete and `merge-config` each answer `409`
    /// with the bound hash nowhere in the response, raw or as text.
    #[tokio::test]
    async fn a_config_cas_conflict_names_no_current_hash() {
        let wrong = Hash::compute("t", b"not the bound one");
        let with_expected = |e: Entity| -> Entity {
            let v: ciborium::Value = ciborium::from_reader(e.data.as_slice()).unwrap();
            let ciborium::Value::Map(mut fields) = v else {
                panic!("map")
            };
            fields.push((
                ciborium::Value::Text("expected_hash".into()),
                ciborium::Value::Bytes(wrong.to_bytes().to_vec()),
            ));
            let mut data = Vec::new();
            ciborium::into_writer(&ciborium::Value::Map(fields), &mut data).unwrap();
            Entity::new(&e.entity_type, data).unwrap()
        };
        let leaks = |r: &HandlerResult, bound: &Hash| -> bool {
            let bytes = &r.result.data;
            let raw = bound.to_bytes();
            bytes.windows(raw.len()).any(|w| w == raw.as_slice())
                || String::from_utf8_lossy(bytes).contains(&bound.to_hex())
                || String::from_utf8_lossy(bytes).contains(&format!("{:?}", bound))
        };
        let peer = test_peer_id();

        // config: set, then set and delete against a stale expected hash.
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let r = handler
            .handle(&owner_ctx(
                "config",
                config_params("p", "set", Some("project/")),
            ))
            .await
            .unwrap();
        assert_eq!(r.status, 200);
        let bound = li
            .get(&rev_config_path(&peer, &test_ph("project/")))
            .expect("bound");
        for action in ["set", "delete"] {
            // `delete` names its config by `prefix` (H-2), under the label.
            let p = if action == "set" {
                config_params("p", action, Some("project/"))
            } else {
                config_params_at("p", action, None, Some("project/"))
            };
            let r = handler
                .handle(&owner_ctx("config", with_expected(p)))
                .await
                .unwrap();
            assert_eq!(
                (r.status, error_code_of(&r).as_str()),
                (409, "config/concurrent-modification"),
                "config {action}"
            );
            assert!(
                !leaks(&r, &bound),
                "config {action}: the 409 named the bound hash"
            );
            assert_eq!(
                li.get(&rev_config_path(&peer, &test_ph("project/"))),
                Some(bound),
                "nothing moved"
            );
        }

        // merge-config: set, then set against a stale expected hash.
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let set =
            || make_merge_config_params("path", "test", "set", Some("*"), Some("three-way"), None);
        let r = handler
            .handle(&owner_ctx("merge-config", set()))
            .await
            .unwrap();
        assert_eq!(r.status, 200);
        let path = format!("/{}/system/revision/config/merge/path/test", peer);
        let bound = li.get(&path).expect("bound");
        let r = handler
            .handle(&owner_ctx("merge-config", with_expected(set())))
            .await
            .unwrap();
        assert_eq!(
            (r.status, error_code_of(&r).as_str()),
            (409, "stale_expected_hash")
        );
        assert!(
            !leaks(&r, &bound),
            "merge-config: the 409 named the bound hash"
        );
        assert_eq!(li.get(&path), Some(bound), "nothing moved");
    }

    /// Extract the `code` field of an error-entity result.
    fn error_code_of(result: &HandlerResult) -> String {
        let v: ciborium::Value = ciborium::from_reader(result.result.data.as_slice()).unwrap();
        v.as_map()
            .unwrap()
            .iter()
            .find_map(|(k, v)| {
                if k.as_text() == Some("code") {
                    v.as_text().map(|s| s.to_string())
                } else {
                    None
                }
            })
            .unwrap_or_default()
    }

    /// `MERGE-PATTERN-REJECT-1` (§4.4.18 **V7**, `[MUST, v3.12]`) — a
    /// path-scoped `pattern` outside §2.4's four forms is
    /// `400 config/invalid-merge-pattern` and **no binding lands**.
    ///
    /// This is V6's rule at V7's site, and the load-bearing half of the
    /// grammar: a peer that drops `**` from its *matcher* and a peer that
    /// rejects `**` at config *write* are indistinguishable until a config
    /// carries one — and then the two disagree about which strategy resolves
    /// a conflict, which decides the merged bytes, which are the version
    /// `root`.
    #[tokio::test]
    async fn merge_pattern_reject_1_rejects_patterns_outside_the_four_forms() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());

        for bad in ["**", "a/**/b", "a*b", "*a*"] {
            let params = make_merge_config_params(
                "path",
                "reject-me",
                "set",
                Some(bad),
                Some("three-way"),
                None,
            );
            let ctx = owner_ctx("merge-config", params);
            let result = handler.handle(&ctx).await.unwrap();
            assert_eq!(result.status, STATUS_BAD_REQUEST, "pattern {bad:?}");
            assert_eq!(
                error_code_of(&result),
                "config/invalid-merge-pattern",
                "pattern {bad:?}"
            );
            let path = format!(
                "/{}/system/revision/config/merge/path/reject-me",
                test_peer_id()
            );
            assert!(li.get(&path).is_none(), "no binding may land for {bad:?}");
        }

        // Control (required) — a rejection row without its acceptance control
        // passes trivially against a peer that rejects everything
        // (GUIDE-CONFORMANCE §2.4a).
        let params = make_merge_config_params(
            "path",
            "accept-me",
            "set",
            Some("docs/*"),
            Some("three-way"),
            None,
        );
        let ctx = owner_ctx("merge-config", params);
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, entity_handler::STATUS_OK, "control accepted");
        let path = format!(
            "/{}/system/revision/config/merge/path/accept-me",
            test_peer_id()
        );
        assert!(li.get(&path).is_some(), "control config MUST bind");
    }

    /// V7's `scope: "path"` guard is not decoration: a **type**-scoped config
    /// is keyed by the type name in its tree path and carries no `pattern` at
    /// all, so running the pattern rule against it would refuse the canonical
    /// shape. This is the same shape `find_merge_strategy` got wrong once in
    /// the other direction, by *requiring* `pattern` on the type-scoped read
    /// path and thereby skipping Step 1 entirely.
    #[tokio::test]
    async fn merge_pattern_v7_does_not_bind_type_scoped_configs() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let params =
            make_merge_config_params("type", "app/doc", "set", None, Some("three-way"), None);
        let ctx = owner_ctx("merge-config", params);
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(
            result.status,
            entity_handler::STATUS_OK,
            "a type-scoped config carries no pattern and MUST still be accepted"
        );
    }

    #[tokio::test]
    async fn merge_config_set_rejects_deletion_resolution_keep_both() {
        // EXTENSION-REVISION v3.1 §2.3: `deletion_resolution: keep-both` MUST
        // be rejected at config-write time.
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let params = make_merge_config_params(
            "path",
            "test",
            "set",
            Some("*"),
            Some("three-way"),
            Some("keep-both"),
        );
        let ctx = owner_ctx("merge-config", params);
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_BAD_REQUEST);
        let v: ciborium::Value = ciborium::from_reader(result.result.data.as_slice()).unwrap();
        let map = v.as_map().unwrap();
        let code = map
            .iter()
            .find_map(|(k, v)| {
                if k.as_text() == Some("code") {
                    v.as_text().map(|s| s.to_string())
                } else {
                    None
                }
            })
            .unwrap_or_default();
        assert_eq!(code, "invalid_strategy");
    }

    #[tokio::test]
    async fn merge_config_set_accepts_valid_deletion_resolution() {
        // Valid values (`preserve-on-conflict`, `deletion-wins`,
        // `three-way-fallthrough`, `deterministic`) MUST be accepted.
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        for dr in [
            "preserve-on-conflict",
            "deletion-wins",
            "three-way-fallthrough",
            "deterministic",
        ] {
            let params = make_merge_config_params(
                "path",
                "test",
                "set",
                Some("*"),
                Some("three-way"),
                Some(dr),
            );
            let ctx = owner_ctx("merge-config", params);
            let result = handler.handle(&ctx).await.unwrap();
            assert_eq!(
                result.status, STATUS_OK,
                "deletion_resolution={:?} MUST be accepted",
                dr
            );
        }
        // Binding is present at the canonical path.
        let path = format!("/{}/system/revision/config/merge/path/test", test_peer_id());
        assert!(li.get(&path).is_some());
    }

    /// Build merge-config params carrying the sentinel's companion `handler`
    /// field, which `make_merge_config_params` does not model.
    fn make_handler_config_params(name: &str, handler: Option<&str>) -> Entity {
        let mut config_fields: Vec<(entity_ecf::Value, entity_ecf::Value)> = vec![
            (entity_ecf::text("pattern"), entity_ecf::text(name)),
            (entity_ecf::text("strategy"), entity_ecf::text("handler")),
        ];
        if let Some(h) = handler {
            config_fields.push((entity_ecf::text("handler"), entity_ecf::text(h)));
        }
        let fields: Vec<(entity_ecf::Value, entity_ecf::Value)> = vec![
            (entity_ecf::text("scope"), entity_ecf::text("path")),
            (entity_ecf::text("name"), entity_ecf::text(name)),
            (entity_ecf::text("action"), entity_ecf::text("set")),
            (
                entity_ecf::text("config"),
                entity_ecf::Value::Map(config_fields),
            ),
        ];
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
        Entity::new("system/revision/merge-config-params", data).unwrap()
    }

    #[tokio::test]
    async fn merge_config_rejects_handler_sentinel_without_companion_path() {
        // EXTENSION-REVISION §2.3 (corrected v3.9): `strategy: "handler"` is
        // the sentinel; the companion `handler` field carries the target. A
        // sentinel with no target can never dispatch, so accepting it defers
        // the misconfiguration to some later merge on an unrelated path
        // instead of reporting it at the write that caused it.
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let ctx = owner_ctx("merge-config", make_handler_config_params("nopath", None));
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(
            result.status, STATUS_BAD_REQUEST,
            "sentinel without its companion path MUST be rejected at config-write time"
        );
        let v: ciborium::Value = ciborium::from_reader(result.result.data.as_slice()).unwrap();
        let code = v
            .as_map()
            .unwrap()
            .iter()
            .find_map(|(k, v)| {
                if k.as_text() == Some("code") {
                    v.as_text().map(|s| s.to_string())
                } else {
                    None
                }
            })
            .unwrap_or_default();
        assert_eq!(code, "invalid_strategy");
        let path = format!(
            "/{}/system/revision/config/merge/path/nopath",
            test_peer_id()
        );
        assert!(li.get(&path).is_none(), "rejected config MUST NOT be bound");
    }

    #[tokio::test]
    async fn merge_config_accepts_handler_sentinel_with_companion_path() {
        // The control for the row above: the same write with the companion
        // field present MUST be accepted, so the rejection is attributable to
        // the missing path and not to the sentinel itself.
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let ctx = owner_ctx(
            "merge-config",
            make_handler_config_params("withpath", Some("app/merge/text")),
        );
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);
        let path = format!(
            "/{}/system/revision/config/merge/path/withpath",
            test_peer_id()
        );
        assert!(li.get(&path).is_some(), "valid sentinel config must land");
    }

    #[tokio::test]
    async fn commit_emits_deletion_marker_for_unbound_paths() {
        // EXTENSION-REVISION v3.1 §6.1: every path bound in the parent
        // version's trie MUST appear in the new version's trie — either
        // as a live binding or as the canonical deletion marker. The
        // marker entity is the canonical zero-field
        // `system/deletion-marker` (NATIVE-TYPE-SYSTEM §4.9).
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());

        // Commit v1 with two paths bound.
        put_entity(store.as_ref(), li.as_ref(), "data/foo", "v1-foo");
        put_entity(store.as_ref(), li.as_ref(), "data/bar", "v1-bar");
        let ctx = owner_ctx("commit", make_params("data/", vec![]));
        handler.handle(&ctx).await.unwrap();
        let v1_head = li
            .get(&rev_head_path(&test_peer_id(), &test_ph("data/")))
            .expect("v1 head bound");

        // Unbind foo in the live tree. Commit v2.
        li.remove(&format!("/{}/data/foo", test_peer_id()));
        let ctx = owner_ctx("commit", make_params("data/", vec![]));
        handler.handle(&ctx).await.unwrap();
        let v2_head = li
            .get(&rev_head_path(&test_peer_id(), &test_ph("data/")))
            .expect("v2 head bound");
        assert_ne!(v1_head, v2_head, "v2 must be a distinct version");

        // The v2 trie MUST bind the unbound path to the canonical
        // deletion marker hash (relative paths; the trie is built from
        // bindings stripped of the prefix).
        let v2_bindings = handler
            .get_version_bindings(v2_head)
            .await
            .expect("v2 bindings");
        let marker = entity_entity::canonical_deletion_marker_hash();
        assert_eq!(
            v2_bindings.get("foo").copied(),
            Some(marker),
            "v2 trie MUST carry the deletion marker at the unbound path",
        );
        // `bar` still bound — must have its real entity hash, not a marker.
        let bar_hash = v2_bindings.get("bar").copied().expect("bar bound");
        assert_ne!(bar_hash, marker, "still-bound path must not carry a marker");
    }

    #[tokio::test]
    async fn test_commit_log_roundtrip() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());

        put_entity(store.as_ref(), li.as_ref(), "data/foo", "v1");
        let params = make_params("data/", vec![]);
        let ctx = owner_ctx("commit", params);
        handler.handle(&ctx).await.unwrap();

        put_entity(store.as_ref(), li.as_ref(), "data/foo", "v2");
        let params = make_params("data/", vec![]);
        let ctx = owner_ctx("commit", params);
        handler.handle(&ctx).await.unwrap();

        // Log should show 2 versions
        let params = make_params("data/", vec![]);
        let ctx = owner_ctx("log", params);
        let result = handler.handle(&ctx).await.unwrap();

        assert_eq!(result.status, STATUS_OK);
        let versions = decode_result_field(&result.result, "versions").unwrap();
        if let ciborium::Value::Array(arr) = versions {
            assert_eq!(arr.len(), 2);
        } else {
            panic!("versions should be array");
        }
    }

    /// ⛔ **A history is readable, with no principal, under REVISION's OWN
    /// grant — never the dispatching handler's** (binding-admits §16.4, §22.4;
    /// core §6.8 row 2; arch `-10-t` §6 R-10n-3). A handler's own sub-dispatch
    /// of `log`, its dispatching grant covering `system/tree` `get` on the
    /// prefix: under REVISION's compiled grant (no tree `get`) → `403
    /// capability_denied`; CONTROL, REVISION's grant covering that `get` →
    /// `200`. Before, no principal read nothing whatever the grant.
    ///
    /// Mutation: `check_readable_under`'s no-principal arm judging the
    /// dispatching grant → RED on the first arm (`200`).
    #[tokio::test]
    async fn an_own_behalf_log_reads_under_revisions_own_grant_not_the_dispatchers() {
        use entity_capability::{CapabilityToken, GrantEntry, Granter, IdScope, PathScope};
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        put_entity(store.as_ref(), li.as_ref(), "data/foo", "v1");
        handler
            .handle(&owner_ctx("commit", make_params("data/", vec![])))
            .await
            .unwrap();

        let pid = test_peer_id();
        let identity = entity_crypto::Keypair::from_seed([42u8; 32])
            .peer_entity()
            .unwrap()
            .content_hash;
        let self_grant = |grants: Vec<GrantEntry>| CapabilityToken {
            minted_under: None,
            grants,
            granter: Granter::Single(identity),
            grantee: identity,
            parent: None,
            created_at: 1,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        };
        let tree_get = GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["system/tree".into()]),
            resources: PathScope::new(vec![format!("/{pid}/data/"), format!("/{pid}/data/*")]),
            operations: IdScope::new(vec!["get".into()]),
            peers: None,
            constraints: None,
            allowances: None,
        };
        let dispatcher = self_grant(vec![tree_get.clone()]);
        let compiled = self_grant(handler.internal_scope().unwrap_or_default());
        let widened = {
            let mut g = handler.internal_scope().unwrap_or_default();
            g.push(tree_get);
            self_grant(g)
        };
        let log_as = |own: CapabilityToken| {
            let mut ctx = make_ctx("log", make_params("data/", vec![]));
            ctx.handler_grant = Some(own);
            ctx.dispatching_grant = Some((
                dispatcher.clone(),
                dispatcher.to_entity().unwrap().content_hash,
            ));
            assert!(
                matches!(
                    ctx.act_authority(),
                    entity_handler::ActAuthority::OwnBehalf { .. }
                ),
                "precondition: a handler's own sub-dispatch"
            );
            ctx
        };

        let r = handler.handle(&log_as(compiled)).await.unwrap();
        let code = entity_handler::decode_error_entity(&r.result).and_then(|(c, _)| c);
        assert_eq!(
            (r.status, code.as_deref()),
            (403, Some("capability_denied")),
            "the history was read under the DISPATCHING handler's grant (§22.4: the executing \
             handler's own grant, and only that)"
        );
        let r = handler.handle(&log_as(widened)).await.unwrap();
        assert_eq!(
            r.status,
            STATUS_OK,
            "control: under REVISION's own grant covering the prefix, log reads the history — {:?}",
            entity_handler::decode_error_entity(&r.result)
        );
    }

    /// §4.4.2 — `start_at` is an INCLUSIVE anchor: the walk begins AT it and
    /// moves toward older versions. Over v1→v2→v3, `log(start_at: v2)` returns
    /// `[v2, v1]` — not `[v3]` (the exclusive-floor reading the old `since`
    /// gave, which is `fetch`'s watermark) and not `[v3, v2]` (head-anchored
    /// with an inclusive floor).
    #[tokio::test]
    async fn log_start_at_is_an_inclusive_anchor_walking_older() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());

        let mut versions = Vec::new();
        for content in ["v1", "v2", "v3"] {
            put_entity(store.as_ref(), li.as_ref(), "data/foo", content);
            let ctx = owner_ctx("commit", make_params("data/", vec![]));
            let r = handler.handle(&ctx).await.unwrap();
            let ciborium::Value::Bytes(b) = decode_result_field(&r.result, "version").unwrap()
            else {
                panic!("version is bytes")
            };
            versions.push(Hash::from_bytes(&b).unwrap());
        }

        let params = make_params(
            "data/",
            vec![(
                "start_at",
                ciborium::Value::Bytes(versions[1].to_bytes().to_vec()),
            )],
        );
        let result = handler.handle(&owner_ctx("log", params)).await.unwrap();
        assert_eq!(result.status, STATUS_OK);

        let ciborium::Value::Array(arr) = decode_result_field(&result.result, "versions").unwrap()
        else {
            panic!("versions is an array")
        };
        let walked: Vec<Hash> = arr
            .iter()
            .map(|v| {
                let ciborium::Value::Bytes(b) = v else {
                    panic!("hash bytes")
                };
                Hash::from_bytes(b).unwrap()
            })
            .collect();
        assert_eq!(
            walked,
            vec![versions[1], versions[0]],
            "start_at: v2 over v1→v2→v3 must return [v2, v1] — the anchor first, then older"
        );
    }

    /// The other half of §4.4.2: *"Implementations MUST NOT accept `since` on
    /// `log`."* A stray `since` is a 400, not a key we silently ignore into the
    /// opposite direction's answer.
    #[tokio::test]
    async fn log_refuses_since_it_is_fetchs_watermark() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());

        put_entity(store.as_ref(), li.as_ref(), "data/foo", "v1");
        let r = handler
            .handle(&owner_ctx("commit", make_params("data/", vec![])))
            .await
            .unwrap();
        let ciborium::Value::Bytes(v1) = decode_result_field(&r.result, "version").unwrap() else {
            panic!("version is bytes")
        };

        let params = make_params("data/", vec![("since", ciborium::Value::Bytes(v1))]);
        match handler.handle(&owner_ctx("log", params)).await {
            Err(HandlerError::InvalidParams(m)) => assert!(
                m.contains("start_at"),
                "the refusal must name the field that replaced it: {m}"
            ),
            Err(other) => panic!("expected invalid_params, got {other:?}"),
            Ok(_) => panic!("`since` on log must be refused, not silently ignored"),
        }
    }

    /// `fetch` keeps `since` — the exclusive watermark. The two decoders were
    /// one function until the rename; this pins that the split did not take
    /// `since` away from the operation that owns it.
    #[tokio::test]
    async fn fetch_still_takes_since() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());

        put_entity(store.as_ref(), li.as_ref(), "data/foo", "v1");
        let r = handler
            .handle(&owner_ctx("commit", make_params("data/", vec![])))
            .await
            .unwrap();
        let ciborium::Value::Bytes(v1) = decode_result_field(&r.result, "version").unwrap() else {
            panic!("version is bytes")
        };
        put_entity(store.as_ref(), li.as_ref(), "data/foo", "v2");
        handler
            .handle(&owner_ctx("commit", make_params("data/", vec![])))
            .await
            .unwrap();

        let single = make_params("data/", vec![("since", ciborium::Value::Bytes(v1.clone()))]);
        match handler.handle(&owner_ctx("fetch", single)).await {
            Err(HandlerError::InvalidParams(m)) => assert!(m.contains("array"), "{m}"),
            Err(other) => panic!("expected invalid_params, got {other:?}"),
            Ok(r) => panic!(
                "3.20's single-hash `since` is a malformed list under 3.21 §4.4.6, \
                 never read as a list of one: answered {}",
                r.status
            ),
        }
        let params = make_params(
            "data/",
            vec![(
                "since",
                ciborium::Value::Array(vec![ciborium::Value::Bytes(v1)]),
            )],
        );
        let result = handler.handle(&owner_ctx("fetch", params)).await.unwrap();
        assert_eq!(result.status, STATUS_OK);
        let ciborium::Value::Array(arr) = decode_result_field(&result.result, "versions").unwrap()
        else {
            panic!("versions is an array")
        };
        assert_eq!(
            arr.len(),
            1,
            "fetch(since: v1) walks from head and stops AT v1 — the watermark is exclusive"
        );
    }

    #[tokio::test]
    async fn test_status_no_versions() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());

        let params = make_params("data/", vec![]);
        let ctx = owner_ctx("status", params);
        let result = handler.handle(&ctx).await.unwrap();

        assert_eq!(result.status, STATUS_OK);
        let conflicts = decode_result_field(&result.result, "conflicts").unwrap();
        assert_eq!(i128::from(conflicts.as_integer().unwrap()), 0);
    }

    #[tokio::test]
    async fn test_find_ancestor() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());

        // Create two commits
        put_entity(store.as_ref(), li.as_ref(), "data/foo", "v1");
        let params = make_params("data/", vec![]);
        let ctx = owner_ctx("commit", params);
        let r1 = handler.handle(&ctx).await.unwrap();
        let v1_bytes = decode_result_field(&r1.result, "version").unwrap();
        let v1 = if let ciborium::Value::Bytes(b) = v1_bytes {
            Hash::from_bytes(&b).unwrap()
        } else {
            panic!("expected bytes")
        };

        put_entity(store.as_ref(), li.as_ref(), "data/foo", "v2");
        let params = make_params("data/", vec![]);
        let ctx = owner_ctx("commit", params);
        let r2 = handler.handle(&ctx).await.unwrap();
        let v2_bytes = decode_result_field(&r2.result, "version").unwrap();
        let v2 = if let ciborium::Value::Bytes(b) = v2_bytes {
            Hash::from_bytes(&b).unwrap()
        } else {
            panic!("expected bytes")
        };

        // Find ancestor should return v1. `prefix` names the history both
        // versions are admitted in (A-67 §12.2, G-20a-3).
        let params_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("prefix"), entity_ecf::text("data/")),
            (
                entity_ecf::text("version_a"),
                entity_ecf::Value::Bytes(v1.to_bytes().to_vec()),
            ),
            (
                entity_ecf::text("version_b"),
                entity_ecf::Value::Bytes(v2.to_bytes().to_vec()),
            ),
        ]));
        let params = Entity::new("system/revision/ancestor-params", params_data).unwrap();
        let ctx = owner_ctx("find-ancestor", params);
        let result = handler.handle(&ctx).await.unwrap();

        assert_eq!(result.status, STATUS_OK);
        let ancestor = decode_result_field(&result.result, "ancestor");
        assert!(ancestor.is_some());
    }

    #[tokio::test]
    async fn test_branch_create_list_delete() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());

        // Create a commit first
        put_entity(store.as_ref(), li.as_ref(), "data/foo", "content");
        let params = make_params("data/", vec![]);
        let ctx = owner_ctx("commit", params);
        handler.handle(&ctx).await.unwrap();

        // Create branch
        let params = make_params(
            "data/",
            vec![
                ("action", entity_ecf::text("create")),
                ("name", entity_ecf::text("feature")),
            ],
        );
        let ctx = owner_ctx("branch", params);
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);

        // List branches
        let params = make_params("data/", vec![("action", entity_ecf::text("list"))]);
        let ctx = owner_ctx("branch", params);
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);

        let branches = decode_result_field(&result.result, "branches").unwrap();
        if let ciborium::Value::Map(m) = branches {
            assert!(!m.is_empty());
        }

        // Delete branch
        let params = make_params(
            "data/",
            vec![
                ("action", entity_ecf::text("delete")),
                ("name", entity_ecf::text("feature")),
            ],
        );
        let ctx = owner_ctx("branch", params);
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);
    }

    #[tokio::test]
    async fn test_tag_immutability() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());

        put_entity(store.as_ref(), li.as_ref(), "data/foo", "content");
        let params = make_params("data/", vec![]);
        let ctx = owner_ctx("commit", params);
        handler.handle(&ctx).await.unwrap();

        // Create tag
        let params = make_params(
            "data/",
            vec![
                ("action", entity_ecf::text("create")),
                ("name", entity_ecf::text("v1.0")),
            ],
        );
        let ctx = owner_ctx("tag", params);
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);

        // Try to create same tag again — should fail with 409
        let params = make_params(
            "data/",
            vec![
                ("action", entity_ecf::text("create")),
                ("name", entity_ecf::text("v1.0")),
            ],
        );
        let ctx = owner_ctx("tag", params);
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_CONFLICT);
    }

    #[tokio::test]
    async fn test_checkout_branch() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());

        // Setup: commit v1, create branch, commit v2 on main
        put_entity(store.as_ref(), li.as_ref(), "data/foo", "v1");
        let params = make_params("data/", vec![]);
        let ctx = owner_ctx("commit", params);
        handler.handle(&ctx).await.unwrap();

        // Create a branch at current head
        let params = make_params(
            "data/",
            vec![
                ("action", entity_ecf::text("create")),
                ("name", entity_ecf::text("feature")),
            ],
        );
        let ctx = owner_ctx("branch", params);
        handler.handle(&ctx).await.unwrap();

        // Modify and commit again
        put_entity(store.as_ref(), li.as_ref(), "data/foo", "v2");
        let params = make_params("data/", vec![]);
        let ctx = owner_ctx("commit", params);
        handler.handle(&ctx).await.unwrap();

        // Checkout the feature branch (should revert data/foo to v1)
        let params = make_params("data/", vec![("branch", entity_ecf::text("feature"))]);
        let ctx = owner_ctx("checkout", params);
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);
    }

    // -----------------------------------------------------------------------
    // Pull (§4.4.8) — precondition checks, plus the outcomes reachable with a
    // stub `execute_fn`.
    //
    // **This block used to say "End-to-end behavior requires a wire-connected
    // remote peer and is exercised by the cross-impl probe," and that sentence
    // cost us a shipped defect.** It was true and it was load-bearing: it read
    // as a reason not to try, so every row here drove a *precondition* failure
    // and the whole path past the outbound dispatch had no coverage — which is
    // where §4.4.8's `remote_empty` answered 500 for as long as pull has
    // existed, under a green `revision 103P/0F`. The named substitute did not
    // exist either; no probe drove that branch at any seat.
    //
    // A stub `execute_fn` returning the envelope a remote would send reaches
    // these branches in ~15 lines (see the `remote_empty` row). What genuinely
    // needs a live peer is the multi-round trie walk; say *that*, and name the
    // branch, rather than deferring the whole operation.
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_pull_missing_remote_returns_400() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        // Pull with only a prefix, no remote — MUST reject 400 invalid_params.
        let params = make_params("data/", vec![]);
        let ctx = owner_ctx("pull", params);
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_BAD_REQUEST);
        let val: ciborium::Value = ciborium::from_reader(result.result.data.as_slice()).unwrap();
        let code = val
            .as_map()
            .unwrap()
            .iter()
            .find(|(k, _)| k.as_text() == Some("code"))
            .unwrap()
            .1
            .as_text()
            .unwrap()
            .to_string();
        assert_eq!(code, "invalid_params");
    }

    #[tokio::test]
    async fn test_pull_no_execute_fn_returns_500() {
        // The test ctx has execute_fn=None. With remote set, pull MUST
        // surface this as 500 internal_error (handler context missing
        // execute_fn). Production wiring always provides one.
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let params = make_params(
            "data/",
            vec![("remote", entity_ecf::text(remote_peer_id()))],
        );
        let ctx = owner_ctx("pull", params);
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_INTERNAL_ERROR);
        let val: ciborium::Value = ciborium::from_reader(result.result.data.as_slice()).unwrap();
        let code = val
            .as_map()
            .unwrap()
            .iter()
            .find(|(k, _)| k.as_text() == Some("code"))
            .unwrap()
            .1
            .as_text()
            .unwrap()
            .to_string();
        assert_eq!(code, "internal_error");
    }

    /// §4.4.8 `[MUST]` (REVISION v3.13) — **an empty remote is a result, not an
    /// error.** A remote whose head at the prefix is the zero hash makes `pull`
    /// answer `200` with `merge-result.status = "remote_empty"` and `version`
    /// absent; it MUST NOT be a `500`.
    ///
    /// We shipped the 500 — and the reason it survived is written two tests up:
    /// *"End-to-end behavior requires a wire-connected remote peer."* Every pull
    /// row here drove a **precondition** failure, so the one branch past the
    /// dispatch had no row at all, and core-go's cross-impl read of our tree
    /// reported no `500 remote_empty` site existed. It did. What it took to
    /// reach the branch is a stub `execute_fn` returning the envelope a remote
    /// with nothing to send would return — cheaper than the comment implies, and
    /// the comment is why nobody tried.
    ///
    /// Mutation: restore the `error_result(STATUS_INTERNAL_ERROR,
    /// "remote_empty", …)` → RED on the status.
    #[tokio::test]
    async fn pull_against_an_empty_remote_is_200_remote_empty_not_500() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());

        // What a remote with no versions at the prefix sends back: an envelope
        // whose root is a fetch-result carrying the ZERO head. Driving the zero
        // hash specifically, not an absent `head` — the spec names the zero
        // head, and the two reach the same arm for different reasons.
        let empty_fetch_envelope = entity_ecf::to_ecf(&entity_ecf::cbor_map! {
            "root" => entity_ecf::cbor_map! {
                "type" => entity_ecf::text("system/revision/fetch-result"),
                "data" => entity_ecf::cbor_map! {
                    "head" => ciborium::Value::Bytes(Hash::zero().to_bytes().to_vec())
                }
            }
        });
        let envelope = Entity::new(entity_types::TYPE_ENVELOPE, empty_fetch_envelope).unwrap();
        let execute_fn: entity_handler::ExecuteFn =
            std::sync::Arc::new(move |_handler, _op, _params, _opts| {
                let envelope = envelope.clone();
                Box::pin(async move {
                    Ok(HandlerResult {
                        status: STATUS_OK,
                        result: envelope,
                        included: std::collections::HashMap::new(),
                    })
                })
            });

        let params = make_params(
            "data/",
            vec![("remote", entity_ecf::text(remote_peer_id()))],
        );
        let mut ctx = owner_ctx("pull", params);
        ctx.execute_fn = Some(execute_fn);

        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(
            result.status, STATUS_OK,
            "an empty remote is an outcome the declared result type can carry; \
             answering 500 tells the caller our machinery broke when the honest \
             answer is that the remote has nothing to send"
        );
        assert_eq!(
            result.result.entity_type, "system/revision/merge-result",
            "the outcome rides the declared result type, not an error entity"
        );
        let val: ciborium::Value = ciborium::from_reader(result.result.data.as_slice()).unwrap();
        let fields = val.as_map().unwrap();
        let status = fields
            .iter()
            .find(|(k, _)| k.as_text() == Some("status"))
            .and_then(|(_, v)| v.as_text());
        assert_eq!(status, Some("remote_empty"));
        assert!(
            !fields.iter().any(|(k, _)| k.as_text() == Some("version")),
            "§4.4.8 — `version` is absent for an outcome that produces no merge"
        );
    }

    #[tokio::test]
    async fn test_pull_advertised_in_operations() {
        // Regression guard for the spec dispatch advertisement —
        // CLAUDE.md "implement the spec literally" and EXTENSION-REVISION
        // §4.4.8 require `pull` to be a recognized operation.
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        assert!(handler.operations().contains(&"pull"));
    }

    #[tokio::test]
    async fn test_diff_between_versions() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());

        // Commit v1
        put_entity(store.as_ref(), li.as_ref(), "data/foo", "v1");
        let params = make_params("data/", vec![]);
        let ctx = owner_ctx("commit", params);
        let r1 = handler.handle(&ctx).await.unwrap();
        let v1 = extract_version_hash(&r1.result);

        // Commit v2
        put_entity(store.as_ref(), li.as_ref(), "data/foo", "v2");
        put_entity(store.as_ref(), li.as_ref(), "data/bar", "new");
        let params = make_params("data/", vec![]);
        let ctx = owner_ctx("commit", params);
        let r2 = handler.handle(&ctx).await.unwrap();
        let v2 = extract_version_hash(&r2.result);

        // Diff
        let params_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("base"),
                entity_ecf::Value::Bytes(v1.to_bytes().to_vec()),
            ),
            (entity_ecf::text("prefix"), entity_ecf::text("data/")),
            (
                entity_ecf::text("target"),
                entity_ecf::Value::Bytes(v2.to_bytes().to_vec()),
            ),
        ]));
        let params = Entity::new("system/revision/diff-params", params_data).unwrap();
        let ctx = owner_ctx("diff", params);
        let result = handler.handle(&ctx).await.unwrap();

        assert_eq!(result.status, STATUS_OK);
        assert_eq!(result.result.entity_type, "system/tree/diff");
    }

    #[tokio::test]
    async fn test_cherry_pick() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());

        // v1: base
        put_entity(store.as_ref(), li.as_ref(), "data/foo", "base");
        let params = make_params("data/", vec![]);
        let ctx = owner_ctx("commit", params);
        handler.handle(&ctx).await.unwrap();

        // v2: add bar
        put_entity(store.as_ref(), li.as_ref(), "data/bar", "bar_content");
        let params = make_params("data/", vec![]);
        let ctx = owner_ctx("commit", params);
        let r2 = handler.handle(&ctx).await.unwrap();
        let v2 = extract_version_hash(&r2.result);

        // v3: change foo (forget bar for now, but it's still there)
        put_entity(store.as_ref(), li.as_ref(), "data/foo", "modified");
        let params = make_params("data/", vec![]);
        let ctx = owner_ctx("commit", params);
        handler.handle(&ctx).await.unwrap();

        // Cherry-pick v2 (should be a no-op merge since bar is already there)
        let params_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("prefix"), entity_ecf::text("data/")),
            (
                entity_ecf::text("version"),
                entity_ecf::Value::Bytes(v2.to_bytes().to_vec()),
            ),
        ]));
        let params = Entity::new("system/revision/cherry-pick-params", params_data).unwrap();
        let ctx = owner_ctx("cherry-pick", params);
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);
    }

    #[tokio::test]
    async fn test_revert() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());

        // v1: foo=original
        put_entity(store.as_ref(), li.as_ref(), "data/foo", "original");
        let params = make_params("data/", vec![]);
        let ctx = owner_ctx("commit", params);
        handler.handle(&ctx).await.unwrap();

        // v2: foo=changed
        put_entity(store.as_ref(), li.as_ref(), "data/foo", "changed");
        let params = make_params("data/", vec![]);
        let ctx = owner_ctx("commit", params);
        let r2 = handler.handle(&ctx).await.unwrap();
        let v2 = extract_version_hash(&r2.result);

        // Revert v2
        let params_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("prefix"), entity_ecf::text("data/")),
            (
                entity_ecf::text("version"),
                entity_ecf::Value::Bytes(v2.to_bytes().to_vec()),
            ),
        ]));
        let params = Entity::new("system/revision/revert-params", params_data).unwrap();
        let ctx = owner_ctx("revert", params);
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);
    }

    #[tokio::test]
    async fn revert_unbinds_file_added_by_target_version() {
        // EXTENSION-REVISION v3.1 §4.4.4 Amendment 3 — version-
        // transcription apply MUST translate marker bindings to
        // live-tree unbinds. The validator vector `revert_file_removed`
        // commits v2 that adds a path, reverts v2, asserts the path is
        // unbound. Under v3.1 absence-is-preserve, the bug was that
        // V_target (parent) had no opinion on the path V_revert added,
        // so the merge preserved local's binding instead of unbinding.
        // Fix: `augment_bindings_with_markers` injects the canonical
        // marker into the remote view at V_revert-added paths.
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());

        // v1: only `foo`.
        put_entity(store.as_ref(), li.as_ref(), "data/foo", "v1-foo");
        let params = make_params("data/", vec![]);
        let ctx = owner_ctx("commit", params);
        handler.handle(&ctx).await.unwrap();

        // v2: adds `bar`.
        put_entity(store.as_ref(), li.as_ref(), "data/bar", "v2-bar-added");
        let params = make_params("data/", vec![]);
        let ctx = owner_ctx("commit", params);
        let r2 = handler.handle(&ctx).await.unwrap();
        let v2 = extract_version_hash(&r2.result);

        // Live tree pre-revert MUST have `bar` bound.
        let bar_path = format!("/{}/data/bar", test_peer_id());
        assert!(
            li.get(&bar_path).is_some(),
            "data/bar must be bound after v2 commit"
        );

        // Revert v2 — `bar` should disappear from the live tree.
        let params_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("prefix"), entity_ecf::text("data/")),
            (
                entity_ecf::text("version"),
                entity_ecf::Value::Bytes(v2.to_bytes().to_vec()),
            ),
        ]));
        let params = Entity::new("system/revision/revert-params", params_data).unwrap();
        let ctx = owner_ctx("revert", params);
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);

        assert!(
            li.get(&bar_path).is_none(),
            "v3.1 Amendment 3: revert MUST unbind data/bar from the live tree"
        );
        // `foo` remains.
        let foo_path = format!("/{}/data/foo", test_peer_id());
        assert!(li.get(&foo_path).is_some(), "data/foo must remain bound");
    }

    /// `REV-REVERT-REBINDS-DELETED` (FOLLOWING Am. 8 R18-5). The reverse road: a version that
    /// DELETED a path, reverted, binds it again. `from` (head)
    /// binds the deletion marker there and the live path is unbound, so the conditional bind
    /// (`EXTENSION-REVISION` 3.18 §4.4.4 `conditional_bind`) must read `from`'s marker as the
    /// unbound value it left in the live tree. Compared as the marker's hash, the unbound path
    /// reads as a live write and the restore is skipped.
    ///
    /// Mutation: `transcribe::steps`'s `live(from.get(path))` → `from.get(path).copied()` → RED.
    #[tokio::test]
    async fn revert_of_a_deletion_binds_the_path_again() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let foo_path = format!("/{}/data/foo", test_peer_id());

        // v1: foo bound.
        let original = put_entity(store.as_ref(), li.as_ref(), "data/foo", "original");
        handler
            .handle(&owner_ctx("commit", make_params("data/", vec![])))
            .await
            .unwrap();
        // v2: foo unbound, committed as the deletion marker.
        li.remove(&foo_path);
        let r2 = handler
            .handle(&owner_ctx("commit", make_params("data/", vec![])))
            .await
            .unwrap();
        let v2 = extract_version_hash(&r2.result);

        let params_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("prefix"), entity_ecf::text("data/")),
            (
                entity_ecf::text("version"),
                entity_ecf::Value::Bytes(v2.to_bytes().to_vec()),
            ),
        ]));
        let params = Entity::new("system/revision/revert-params", params_data).unwrap();
        let result = handler.handle(&owner_ctx("revert", params)).await.unwrap();
        assert_eq!(result.status, STATUS_OK);

        assert_eq!(
            li.get(&foo_path),
            Some(original),
            "reverting the deletion binds data/foo again, to its v1 value"
        );
    }

    #[tokio::test]
    async fn test_merge_fast_forward() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());

        // v1
        put_entity(store.as_ref(), li.as_ref(), "data/foo", "v1");
        let params = make_params("data/", vec![]);
        let ctx = owner_ctx("commit", params);
        let r1 = handler.handle(&ctx).await.unwrap();
        let v1 = extract_version_hash(&r1.result);

        // v2 (child of v1)
        put_entity(store.as_ref(), li.as_ref(), "data/foo", "v2");
        let params = make_params("data/", vec![]);
        let ctx = owner_ctx("commit", params);
        let r2 = handler.handle(&ctx).await.unwrap();
        let v2 = extract_version_hash(&r2.result);

        // Roll head back to v1
        li.set(&rev_head_path(&test_peer_id(), &test_ph("data/")), v1);

        // Merge v2 should fast-forward
        let params_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("prefix"), entity_ecf::text("data/")),
            (
                entity_ecf::text("remote_version"),
                entity_ecf::Value::Bytes(v2.to_bytes().to_vec()),
            ),
        ]));
        let params = Entity::new("system/revision/merge-params", params_data).unwrap();
        let ctx = owner_ctx("merge", params);
        let result = handler.handle(&ctx).await.unwrap();

        assert_eq!(result.status, STATUS_OK);
        let status_val = decode_result_field(&result.result, "status").unwrap();
        assert_eq!(status_val.as_text().unwrap(), "fast_forward");
    }

    #[tokio::test]
    async fn test_resolve_conflict() {
        let (store, li) = make_stores();

        // Manually create a conflict entry
        let conflict_data = entity_ecf::to_ecf(&entity_ecf::cbor_map! {
            "path" => entity_ecf::text("foo"),
            "strategy" => entity_ecf::text("three-way")
        });
        let conflict_entity = Entity::new("system/revision/conflict", conflict_data).unwrap();
        let conflict_hash = store.put(conflict_entity).unwrap();
        li.set(
            &rev_conflict_path(&test_peer_id(), &test_ph("data/"), "foo"),
            conflict_hash,
        );

        // Put a resolved entity
        let resolved_data = entity_ecf::to_ecf(&entity_ecf::text("resolved"));
        let resolved_entity = Entity::new("test/type", resolved_data).unwrap();
        let resolved_hash = store.put(resolved_entity).unwrap();

        let handler = make_handler(store.clone(), li.clone());

        let params_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("path"), entity_ecf::text("foo")),
            (entity_ecf::text("prefix"), entity_ecf::text("data/")),
            (
                entity_ecf::text("resolved"),
                entity_ecf::Value::Bytes(resolved_hash.to_bytes().to_vec()),
            ),
        ]));
        let params = Entity::new("system/revision/resolve-params", params_data).unwrap();
        let ctx = owner_ctx("resolve", params);
        let result = handler.handle(&ctx).await.unwrap();

        assert_eq!(result.status, STATUS_OK);
        // Conflict should be removed
        assert!(li
            .get(&rev_conflict_path(
                &test_peer_id(),
                &test_ph("data/"),
                "foo"
            ))
            .is_none());
        // Resolved entity should be at the qualified tree path
        assert_eq!(
            li.get(&format!("/{}/data/foo", test_peer_id())),
            Some(resolved_hash)
        );
    }

    fn extract_version_hash(result: &Entity) -> Hash {
        // All revision results carry the version under `version` per
        // EXTENSION-REVISION §4.3.x (commit, merge, cherry-pick, revert).
        let v_bytes = decode_result_field(result, "version").unwrap();
        if let ciborium::Value::Bytes(b) = v_bytes {
            Hash::from_bytes(&b).unwrap()
        } else {
            panic!("expected bytes for version hash")
        }
    }

    /// Reproduce Go validator issue #10: checkout doesn't remove files from prior version.
    /// Uses peer-qualified storage paths + bare prefix in params (matching production).
    #[tokio::test]
    async fn test_checkout_removes_files() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let pid = test_peer_id();

        // v1: file1, file2 (stored at qualified paths, bare prefix in params)
        put_entity(
            store.as_ref(),
            li.as_ref(),
            &format!("/{}/data/file1", pid),
            "content1",
        );
        put_entity(
            store.as_ref(),
            li.as_ref(),
            &format!("/{}/data/file2", pid),
            "content2",
        );
        let ctx = owner_ctx("commit", make_params("data/", vec![]));
        let r1 = handler.handle(&ctx).await.unwrap();
        let v1 = extract_version_hash(&r1.result);

        // v2: file1, file2, file3
        put_entity(
            store.as_ref(),
            li.as_ref(),
            &format!("/{}/data/file3", pid),
            "content3",
        );
        let ctx = owner_ctx("commit", make_params("data/", vec![]));
        handler.handle(&ctx).await.unwrap();

        // Checkout to v1
        let params_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("prefix"), entity_ecf::text("data/")),
            (
                entity_ecf::text("version"),
                entity_ecf::Value::Bytes(v1.to_bytes().to_vec()),
            ),
        ]));
        let params = Entity::new("system/revision/checkout-params", params_data).unwrap();
        let ctx = owner_ctx("checkout", params);
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);

        // file3 should be removed (check qualified path)
        assert!(
            li.get(&format!("/{}/data/file3", pid)).is_none(),
            "file3 should not exist after checkout to v1"
        );
        // file1, file2 should still exist
        assert!(
            li.get(&format!("/{}/data/file1", pid)).is_some(),
            "file1 should still exist"
        );
        assert!(
            li.get(&format!("/{}/data/file2", pid)).is_some(),
            "file2 should still exist"
        );
    }

    /// Same as above but with already-qualified prefix in params (idempotent qualification).
    #[tokio::test]
    async fn test_checkout_removes_files_qualified() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let pid = test_peer_id();
        let qualified_prefix = format!("/{}/data/", pid);

        // v1: file1, file2 (at qualified paths, qualified prefix in params)
        put_entity(
            store.as_ref(),
            li.as_ref(),
            &format!("{}file1", qualified_prefix),
            "content1",
        );
        put_entity(
            store.as_ref(),
            li.as_ref(),
            &format!("{}file2", qualified_prefix),
            "content2",
        );
        let ctx = owner_ctx("commit", make_params(&qualified_prefix, vec![]));
        let r1 = handler.handle(&ctx).await.unwrap();
        let v1 = extract_version_hash(&r1.result);

        // v2: add file3
        put_entity(
            store.as_ref(),
            li.as_ref(),
            &format!("{}file3", qualified_prefix),
            "content3",
        );
        let ctx = owner_ctx("commit", make_params(&qualified_prefix, vec![]));
        handler.handle(&ctx).await.unwrap();

        // Checkout to v1 (qualified prefix in params — tests idempotent qualification)
        let params_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (
                entity_ecf::text("prefix"),
                entity_ecf::text(&qualified_prefix),
            ),
            (
                entity_ecf::text("version"),
                entity_ecf::Value::Bytes(v1.to_bytes().to_vec()),
            ),
        ]));
        let params = Entity::new("system/revision/checkout-params", params_data).unwrap();
        let ctx = owner_ctx("checkout", params);
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);

        // file3 should be removed
        assert!(
            li.get(&format!("{}file3", qualified_prefix)).is_none(),
            "file3 should not exist after checkout to v1"
        );
        assert!(
            li.get(&format!("{}file1", qualified_prefix)).is_some(),
            "file1 should still exist"
        );
        assert!(
            li.get(&format!("{}file2", qualified_prefix)).is_some(),
            "file2 should still exist"
        );
    }

    // -------------------------------------------------------------------
    // Stage 4: head-advance ordering + active-branch advance on merge
    // (PROPOSAL-REVISION-AUTO-VERSION-FIX §6A)
    // -------------------------------------------------------------------

    /// Spy LocationIndex that records the order of set() calls so tests can
    /// assert head and branch writes precede tracked-prefix bindings.
    struct OrderingSpy {
        inner: Arc<MemoryLocationIndex>,
        log: std::sync::Mutex<Vec<String>>,
    }

    impl OrderingSpy {
        fn new(inner: Arc<MemoryLocationIndex>) -> Arc<Self> {
            Arc::new(Self {
                inner,
                log: std::sync::Mutex::new(Vec::new()),
            })
        }
        fn log(&self) -> Vec<String> {
            self.log.lock().unwrap().clone()
        }
    }

    impl entity_store::LocationIndex for OrderingSpy {
        fn set(&self, path: &str, hash: Hash) {
            self.log.lock().unwrap().push(format!("set {}", path));
            self.inner.set(path, hash);
        }
        fn get(&self, path: &str) -> Option<Hash> {
            self.inner.get(path)
        }
        fn has(&self, path: &str) -> bool {
            self.inner.has(path)
        }
        fn remove(&self, path: &str) -> Option<Hash> {
            self.log.lock().unwrap().push(format!("remove {}", path));
            self.inner.remove(path)
        }
        fn list(&self, prefix: &str) -> Vec<entity_store::LocationEntry> {
            self.inner.list(prefix)
        }
        fn len_prefix(&self, prefix: &str) -> usize {
            self.inner.len_prefix(prefix)
        }
    }

    fn position(log: &[String], needle: &str) -> Option<usize> {
        log.iter().position(|s| s.contains(needle))
    }

    /// ⛔ **H-11 item 2: a diverged merge advances head and the active branch
    /// ONCE, AFTER its last binding** (KEPT §3e.3; it was §6A.1's head-first
    /// order, which H-11 removes with the intermediates it protected). The
    /// branch advance is still the old regression's: merge left it lagging.
    ///
    /// ⚠ Re-taken, not ported: the old setup left the live tree holding the
    /// remote's values, which a conditional apply (§3f.3) rightly skips, so
    /// the live tree is put back to the local head's first.
    #[tokio::test]
    async fn merge_diverged_advances_head_and_branch_after_bindings() {
        let (store, inner_li) = make_stores();
        let spy = OrderingSpy::new(inner_li.clone());
        let li: Arc<dyn entity_store::LocationIndex> = spy.clone();
        let handler = Arc::new(RevisionHandler::new(
            store.clone(),
            entity_store::Unhooked::over(li.clone()),
            test_peer_id(),
        ));

        let peer = test_peer_id();
        let qp = |p: &str| format!("/{}/{}", peer, p);

        // Base version on a branch; both peers will diverge from it.
        put_entity(store.as_ref(), inner_li.as_ref(), &qp("data/base"), "v0");
        let ctx = owner_ctx("commit", make_params("data/", vec![]));
        let base = handler.handle(&ctx).await.unwrap();
        let base_v = extract_version_hash(&base.result);

        // Create a branch "main" pointing at base + mark as active.
        let tph = test_ph("data/");
        inner_li.set(&rev_branch_path(&peer, &tph, "main"), base_v);
        // Set active branch to main.
        let ab_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("name"),
            entity_ecf::text("main"),
        )]));
        let ab_entity = Entity::new("system/revision/active-branch", ab_data).unwrap();
        let ab_hash = store.put(ab_entity).unwrap();
        inner_li.set(&rev_active_branch_path(&peer, &tph), ab_hash);

        // Local diverges: modify base.
        put_entity(store.as_ref(), inner_li.as_ref(), &qp("data/base"), "local");
        let ctx = owner_ctx("commit", make_params("data/", vec![]));
        let local = handler.handle(&ctx).await.unwrap();

        // Build a remote divergent version: roll head back, write different data, commit, then push head forward.
        inner_li.set(&rev_head_path(&peer, &tph), base_v);
        put_entity(
            store.as_ref(),
            inner_li.as_ref(),
            &qp("data/base"),
            "remote",
        );
        put_entity(
            store.as_ref(),
            inner_li.as_ref(),
            &qp("data/extra"),
            "remote_only",
        );
        let ctx = owner_ctx("commit", make_params("data/", vec![]));
        let remote = handler.handle(&ctx).await.unwrap();
        let remote_v = extract_version_hash(&remote.result);

        // Restore head AND the live tree to local to set up the diverged state.
        let local_v = extract_version_hash(&local.result);
        inner_li.set(&rev_head_path(&peer, &tph), local_v);
        put_entity(store.as_ref(), inner_li.as_ref(), &qp("data/base"), "local");
        inner_li.remove(&qp("data/extra"));
        // Clear the spy log — we only want the merge's writes.
        spy.log.lock().unwrap().clear();

        // Merge remote into local.
        let params_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("prefix"), entity_ecf::text("data/")),
            (
                entity_ecf::text("remote_version"),
                entity_ecf::Value::Bytes(remote_v.to_bytes().to_vec()),
            ),
        ]));
        let params = Entity::new("system/revision/merge-params", params_data).unwrap();
        let ctx = owner_ctx("merge", params);
        let _ = handler.handle(&ctx).await.unwrap();

        let log = spy.log();
        let head_pos = position(&log, "/head").expect("head should be advanced");
        let branch_pos = position(&log, "/branches/main")
            .expect("active branch should be advanced — regression test");
        let last_data = log
            .iter()
            .rposition(|s| s.contains("/data/") && !s.contains("system/"))
            .expect("data binding should land");
        assert!(
            head_pos > last_data,
            "head must advance after the last binding (H-11 item 2); log = {:?}",
            log
        );
        assert!(
            branch_pos > last_data,
            "active branch must advance after the last binding; log = {:?}",
            log
        );
        assert_eq!(
            log.iter().filter(|s| s.contains("/head")).count(),
            1,
            "head is written once; log = {log:?}"
        );
    }

    /// One member's merge of `remote` from `head`, for the §21.7 rows: the
    /// answer's `status` and `version`, and the head after.
    async fn merge_from(
        handler: &RevisionHandler,
        li: &MemoryLocationIndex,
        head: Hash,
        remote: Hash,
        dry_run: bool,
    ) -> (String, Option<Hash>, Hash) {
        let head_path = rev_head_path(&test_peer_id(), &test_ph("data/"));
        li.set(&head_path, head);
        let mut fields = vec![
            (entity_ecf::text("prefix"), entity_ecf::text("data/")),
            (
                entity_ecf::text("remote_version"),
                entity_ecf::Value::Bytes(remote.to_bytes().to_vec()),
            ),
        ];
        if dry_run {
            fields.push((entity_ecf::text("dry_run"), entity_ecf::Value::Bool(true)));
        }
        fields.sort_by(|(a, _), (b, _)| ecf_key_cmp(a, b));
        let params = Entity::new(
            "system/revision/merge-params",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(fields)),
        )
        .unwrap();
        let result = handler.handle(&owner_ctx("merge", params)).await.unwrap();
        assert_eq!(result.status, STATUS_OK);
        let status = decode_result_field(&result.result, "status")
            .unwrap()
            .as_text()
            .unwrap()
            .to_string();
        let version = decode_result_field(&result.result, "version")
            .map(|v| Hash::from_bytes(v.as_bytes().unwrap()).unwrap());
        (status, version, li.get(&head_path).unwrap())
    }

    /// Commit `data/f = value` on `parent` (or on head when `None`), returning
    /// the version: content versions of one root are made by reaching one
    /// value through different histories (versions are structural).
    async fn commit_f_on(
        handler: &RevisionHandler,
        store: &MemoryContentStore,
        li: &MemoryLocationIndex,
        parent: Option<Hash>,
        value: &str,
    ) -> Hash {
        if let Some(p) = parent {
            li.set(&rev_head_path(&test_peer_id(), &test_ph("data/")), p);
        }
        put_entity(store, li, &format!("/{}/data/f", test_peer_id()), value);
        let ctx = owner_ctx("commit", make_params("data/", vec![]));
        extract_version_hash(&handler.handle(&ctx).await.unwrap().result)
    }

    async fn entry_of(store: &MemoryContentStore, v: Hash) -> RevisionEntryData {
        let entity = store.load(&v).await.unwrap().expect("held");
        decode_revision_entry(&entity).expect("a version")
    }

    /// ⛔ **REV-SAME-ROOT-ONE-CROSS-LINK and REV-SAME-ROOT-KEEPS-LINEAGE**
    /// (FOLLOWING Am. 10 §21.3, §21.7). Two content heads `a`, `b` of one root,
    /// neither descending: a merge each way leaves both heads at `{root,
    /// sorted[a, b]}`, one hash, `converged_identical` naming it; `a` and `b`
    /// are both under it; the next merge answers `already_in_sync`. A dry run
    /// answers the same and stores and moves nothing. Red under `max(local,
    /// remote)` (K-70's first build: head lands on `a` or `b`, the other's
    /// lineage dropped) and under a missing `version`.
    #[tokio::test]
    async fn two_heads_of_one_root_go_to_one_cross_link_and_keep_both_lineages() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let (h, s, l) = (&handler, store.as_ref(), li.as_ref());
        let base = commit_f_on(h, s, l, None, "0").await;
        let a = commit_f_on(h, s, l, Some(base), "1").await;
        let b00 = commit_f_on(h, s, l, Some(base), "7").await;
        let b = commit_f_on(h, s, l, Some(b00), "1").await;
        let root = entry_of(s, a).await.root;
        assert_eq!(entry_of(s, b).await.root, root, "control: one root");
        assert_ne!(a, b, "control: two content versions");

        let mut parents = vec![a, b];
        trie::sorted_parents(&mut parents);
        let x = build_revision_entry(&RevisionEntryData {
            root,
            parents: parents.clone(),
        })
        .unwrap()
        .content_hash;

        let (status, version, head) = merge_from(h, l, a, b, true).await;
        assert_eq!(
            (status.as_str(), version, head),
            ("converged_identical", Some(x), a)
        );
        assert!(!s.has(&x), "a dry run stores nothing");

        for (from, remote, who) in [(a, b, "a pulling b"), (b, a, "b pulling a")] {
            let (status, version, head) = merge_from(h, l, from, remote, false).await;
            assert_eq!(status, "converged_identical", "{who}");
            assert_eq!(
                version,
                Some(x),
                "{who}: the answer names the head after (§21.6)"
            );
            assert_eq!(head, x, "{who}: head is the cross-link, never max(a, b)");
            assert_eq!(entry_of(s, x).await.parents, parents, "{who}");
            for kept in [a, b] {
                assert!(
                    dag::is_ancestor(s, kept, head).await.unwrap(),
                    "{who}: lineage kept"
                );
            }
        }
        let (status, version, head) = merge_from(h, l, x, x, false).await;
        assert_eq!(
            (status.as_str(), version, head),
            ("already_in_sync", None, x)
        );
    }

    /// ⛔ **REV-SAME-ROOT-STALE** (§21.7): head is a cross-link of `a` and
    /// `b0`, and `b0` is an ancestor of `b`. Merged with `b`, head is `{root,
    /// sorted[a, b]}`, and no version names `b0` beside `b`. Red under a
    /// cross-link of the two heads (the storm's mint: `{X0, b}`) and under
    /// `max`. The history is go's wire row's (`revision_same_root.go`).
    #[tokio::test]
    async fn a_stale_cross_link_is_replaced_by_the_content_versions_under_it() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let (h, s, l) = (&handler, store.as_ref(), li.as_ref());
        let base = commit_f_on(h, s, l, None, "0").await;
        let a = commit_f_on(h, s, l, Some(base), "1").await;
        let b00 = commit_f_on(h, s, l, Some(base), "7").await;
        let b0 = commit_f_on(h, s, l, Some(b00), "1").await;
        let b1 = commit_f_on(h, s, l, Some(b0), "9").await;
        let b = commit_f_on(h, s, l, Some(b1), "1").await;

        let (_, x0, _) = merge_from(h, l, a, b0, false).await;
        let x0 = x0.expect("control: the first cross-link is named");
        assert_eq!(
            entry_of(s, x0).await.parents.len(),
            2,
            "control: x0 is {{a, b0}}"
        );

        let (status, version, head) = merge_from(h, l, x0, b, false).await;
        assert_eq!(status, "converged_identical");
        assert_eq!(version, Some(head));
        let mut want = vec![a, b];
        trie::sorted_parents(&mut want);
        assert_eq!(
            entry_of(s, head).await.parents,
            want,
            "{{a, b}}: never {{x0, b}}, never b0 beside b"
        );
        for kept in [a, b0, b] {
            assert!(dag::is_ancestor(s, kept, head).await.unwrap());
        }
    }

    /// ⛔ **REV-SAME-ROOT-RING** (§21.7; K-70, browser-rust `-27-d`): three
    /// members in a chain, each holding a content head of one root, each
    /// pulling its neighbours until nothing moves. Every member ends at one
    /// head with all three content versions under it. Before K-70 each kept
    /// its own head for good; under `max` they agreed and two lineages were
    /// dropped.
    #[tokio::test]
    async fn a_chain_of_three_heads_of_one_root_ends_at_one_head_over_all_three() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let (h, s, l) = (&handler, store.as_ref(), li.as_ref());
        let base = commit_f_on(h, s, l, None, "0").await;
        let mid = commit_f_on(h, s, l, Some(base), "2").await;
        let mid2 = commit_f_on(h, s, l, Some(base), "3").await;
        let contents = [
            commit_f_on(h, s, l, Some(mid), "1").await,
            commit_f_on(h, s, l, Some(base), "1").await,
            commit_f_on(h, s, l, Some(mid2), "1").await,
        ];
        let mut heads = contents;
        // Neighbours pull each other (A↔B, B↔C) until a full round moves nothing.
        for round in 0.. {
            assert!(round < 10, "the chain settles: {heads:?}");
            let before = heads;
            for (i, j) in [(1, 0), (2, 1), (1, 2), (0, 1)] {
                heads[i] = merge_from(h, l, heads[i], heads[j], false).await.2;
            }
            if heads == before {
                break;
            }
        }
        assert!(heads.iter().all(|&x| x == heads[0]), "one head: {heads:?}");
        for kept in contents {
            assert!(dag::is_ancestor(s, kept, heads[0]).await.unwrap());
        }
        let mut want = contents.to_vec();
        trie::sorted_parents(&mut want);
        assert_eq!(
            entry_of(s, heads[0]).await.parents,
            want,
            "named by the three content versions"
        );
    }

    /// ⛔ **H-11 item 2 for cherry-pick: head after the last binding.** ⚠
    /// Re-taken: the old row picked a change the head already held, so it
    /// wrote no binding and asserted nothing (`if let Some(first_data)`).
    #[tokio::test]
    async fn cherry_pick_advances_head_after_bindings() {
        let (store, inner_li) = make_stores();
        let spy = OrderingSpy::new(inner_li.clone());
        let li: Arc<dyn entity_store::LocationIndex> = spy.clone();
        let handler = Arc::new(RevisionHandler::new(
            store.clone(),
            entity_store::Unhooked::over(li.clone()),
            test_peer_id(),
        ));

        // v1 base; v2 adds bar on v1; v3 modifies foo on v1, without bar.
        put_entity(store.as_ref(), inner_li.as_ref(), "data/foo", "base");
        let r1 = handler
            .handle(&owner_ctx("commit", make_params("data/", vec![])))
            .await
            .unwrap();
        let v1 = extract_version_hash(&r1.result);

        put_entity(store.as_ref(), inner_li.as_ref(), "data/bar", "bar");
        let r2 = handler
            .handle(&owner_ctx("commit", make_params("data/", vec![])))
            .await
            .unwrap();
        let v2 = extract_version_hash(&r2.result);

        inner_li.set(&rev_head_path(&test_peer_id(), &test_ph("data/")), v1);
        inner_li.remove(&format!("/{}/data/bar", test_peer_id()));
        put_entity(store.as_ref(), inner_li.as_ref(), "data/foo", "modified");
        handler
            .handle(&owner_ctx("commit", make_params("data/", vec![])))
            .await
            .unwrap();

        spy.log.lock().unwrap().clear();
        let params_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("prefix"), entity_ecf::text("data/")),
            (
                entity_ecf::text("version"),
                entity_ecf::Value::Bytes(v2.to_bytes().to_vec()),
            ),
        ]));
        let params = Entity::new("system/revision/cherry-pick-params", params_data).unwrap();
        let _ = handler
            .handle(&owner_ctx("cherry-pick", params))
            .await
            .unwrap();

        let log = spy.log();
        let head_pos = position(&log, "/head").unwrap_or(usize::MAX);
        let data_writes: Vec<usize> = log
            .iter()
            .enumerate()
            .filter_map(|(i, s)| {
                if s.contains("/data/") && !s.contains("system/") {
                    Some(i)
                } else {
                    None
                }
            })
            .collect();
        let last_data = *data_writes
            .last()
            .unwrap_or_else(|| panic!("the pick writes bar; log = {log:?}"));
        assert!(
            head_pos > last_data && head_pos != usize::MAX,
            "head must follow the last binding (H-11 item 2); log = {:?}",
            log
        );
    }

    /// The fast-forward `merge` of `version` into `data/`, as the owner.
    async fn ff_merge(handler: &RevisionHandler, version: Hash) -> HandlerResult {
        let params_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("prefix"), entity_ecf::text("data/")),
            (
                entity_ecf::text("remote_version"),
                entity_ecf::Value::Bytes(version.to_bytes().to_vec()),
            ),
        ]));
        let params = Entity::new("system/revision/merge-params", params_data).unwrap();
        handler.handle(&owner_ctx("merge", params)).await.unwrap()
    }

    /// ⛔ **§3f.3: each binding is conditional on `from`** — a path a live
    /// write moved since `from` keeps the live value, and the path beside it
    /// that still holds `from`'s value moves to the target's. The version is
    /// adopted all the same: the live write is the next auto-version's.
    ///
    /// Mutation: the skip and the compare-and-swap replaced by plain writes →
    /// RED (`a` is overwritten).
    #[tokio::test]
    async fn a_transcription_leaves_a_live_write_it_would_overwrite() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let pid = test_peer_id();
        let path = |rel: &str| format!("/{pid}/data/{rel}");
        put_entity(store.as_ref(), li.as_ref(), "data/a", "a1");
        put_entity(store.as_ref(), li.as_ref(), "data/b", "b1");
        let v1 = extract_version_hash(
            &handler
                .handle(&owner_ctx("commit", make_params("data/", vec![])))
                .await
                .unwrap()
                .result,
        );
        put_entity(store.as_ref(), li.as_ref(), "data/a", "a2");
        let b2 = put_entity(store.as_ref(), li.as_ref(), "data/b", "b2");
        let v2 = extract_version_hash(
            &handler
                .handle(&owner_ctx("commit", make_params("data/", vec![])))
                .await
                .unwrap()
                .result,
        );
        // Back at v1, and `a` written live since (in flight, not versioned).
        li.set(&rev_head_path(&pid, &test_ph("data/")), v1);
        put_entity(store.as_ref(), li.as_ref(), "data/b", "b1");
        let live = put_entity(store.as_ref(), li.as_ref(), "data/a", "live");

        let r = ff_merge(&handler, v2).await;
        assert_eq!(r.status, STATUS_OK);
        assert_eq!(
            li.get(&path("a")),
            Some(live),
            "the live write was overwritten"
        );
        assert_eq!(
            li.get(&path("b")),
            Some(b2),
            "control: a path at from's value moves"
        );
        assert_eq!(li.get(&rev_head_path(&pid, &test_ph("data/"))), Some(v2));
    }

    /// An index where a put of `live` at `path` lands right AFTER its `at`-th read of `path`
    /// answers: the reader holds the value from before the put. Its compare-and-* are the inner
    /// index's own, atomic, so the seam never races the write it is measuring.
    struct PutAfterRead {
        inner: Arc<MemoryLocationIndex>,
        path: String,
        live: Hash,
        at: usize,
        reads: std::sync::atomic::AtomicUsize,
    }

    impl entity_store::LocationIndex for PutAfterRead {
        fn set(&self, path: &str, hash: Hash) {
            self.inner.set(path, hash)
        }
        fn get(&self, path: &str) -> Option<Hash> {
            let read = self.inner.get(path);
            if path == self.path
                && self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1 == self.at
            {
                self.inner.set(path, self.live);
            }
            read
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
        fn compare_and_swap(
            &self,
            path: &str,
            expected: Hash,
            new_hash: Hash,
        ) -> Result<(), entity_store::CasError> {
            self.inner.compare_and_swap(path, expected, new_hash)
        }
        fn compare_and_remove(
            &self,
            path: &str,
            expected: Hash,
        ) -> Result<Hash, entity_store::CasError> {
            self.inner.compare_and_remove(path, expected)
        }
        fn compare_and_create(
            &self,
            path: &str,
            new_hash: Hash,
        ) -> Result<(), entity_store::CasError> {
            self.inner.compare_and_create(path, new_hash)
        }
    }

    /// ⛔ **`REV-APPLY-CONDITION-IS-ATOMIC`** (go `-16-f` G-16f-2/-3; KEPT §3f.3, H-11 item 2): the
    /// check and the binding are ONE step. A put at `a` that lands AFTER the apply read `a` (still
    /// `from`'s `a1`) and before it binds stands, and the version is adopted all the same. Every
    /// read of `a` is tried as the one the put follows, and `live` must stand after each; the
    /// row requires the version adopted at least once. The row above lands its live write before
    /// the apply reads, so the skip alone keeps it green: this is the case only concurrency makes,
    /// the one go's harness found at 1 in 10–40 five-peer runs as a write no version ever held.
    ///
    /// Falsified: `apply_steps`' compare-and-swap replaced by a plain write (the read-then-write
    /// go had) → RED here, and `a_transcription_leaves_a_live_write_it_would_overwrite` stays
    /// green under it (executed 2026-12-16).
    #[tokio::test]
    async fn rev_apply_condition_is_atomic_a_put_after_the_read_stands() {
        let pid = test_peer_id();
        let path = |rel: &str| format!("/{pid}/data/{rel}");
        let mut adopted = 0;
        for at in 1.. {
            let (store, inner) = make_stores();
            let plain = make_handler(store.clone(), inner.clone());
            let commit = || async {
                extract_version_hash(
                    &plain
                        .handle(&owner_ctx("commit", make_params("data/", vec![])))
                        .await
                        .unwrap()
                        .result,
                )
            };
            let a1 = put_entity(store.as_ref(), inner.as_ref(), "data/a", "a1");
            let v1 = commit().await;
            let a2 = put_entity(store.as_ref(), inner.as_ref(), "data/a", "a2");
            let v2 = commit().await;
            inner.set(&rev_head_path(&pid, &test_ph("data/")), v1);
            inner.set(&path("a"), a1);
            let live =
                Entity::new("test/type", entity_ecf::to_ecf(&entity_ecf::text("live"))).unwrap();
            let live = store.put(live).unwrap();
            let seam = Arc::new(PutAfterRead {
                inner: inner.clone(),
                path: path("a"),
                live,
                at,
                reads: Default::default(),
            });
            let li: Arc<dyn entity_store::LocationIndex> = seam.clone();
            let handler =
                RevisionHandler::new(store.clone(), entity_store::Unhooked::over(li), pid.clone());
            let r = ff_merge(&handler, v2).await;
            let reads = seam.reads.load(std::sync::atomic::Ordering::SeqCst);
            if at > reads {
                break;
            }
            assert_eq!(r.status, STATUS_OK, "at={at}: {:?}", status_and_code(&r));
            let bound = inner.get(&path("a"));
            assert_ne!(
                bound,
                Some(a2),
                "at={at}: the apply overwrote a put after its read"
            );
            assert_eq!(bound, Some(live), "at={at}: the put stands");
            if inner.get(&rev_head_path(&pid, &test_ph("data/"))) == Some(v2) {
                adopted += 1;
            }
            // 3.21 §11.2a: *"… and the next auto-version holds it"*: the version the live tree
            // makes next binds the put, so no version ever loses it.
            let next = extract_version_hash(
                &plain
                    .handle(&owner_ctx("commit", make_params("data/", vec![])))
                    .await
                    .unwrap()
                    .result,
            );
            let held = plain.get_version_bindings(next).await.unwrap();
            assert_eq!(
                held.iter()
                    .find(|(k, _)| k.as_str() == "a" || k.ends_with("/data/a"))
                    .map(|(_, h)| *h),
                Some(live),
                "at={at}: the next version holds the put"
            );
        }
        assert!(adopted > 0, "no try adopted the version");
    }

    /// ⛔ **`REV-CHECKOUT-LEAVES-A-LIVE-WRITE`** (FOLLOWING §25.2; arch `-16-j` A-16j-2): the same
    /// seam inside a `checkout`, on both of its writes: `a` set back to `v1`'s value, and `b`
    /// (bound at `v2`, absent at `v1`) removed. A put landing after checkout read the path stands,
    /// whichever read it follows. `checkout` is in invariant (2)'s list of writers.
    ///
    /// Falsified: `bind_steps`' compare-and-swap replaced by a plain write → RED; checkout bound
    /// through `apply_snapshot_diff` (set/remove, no condition) until this row.
    #[tokio::test]
    async fn rev_checkout_leaves_a_live_write() {
        let pid = test_peer_id();
        let path = |rel: &str| format!("/{pid}/data/{rel}");
        for rel in ["a", "b"] {
            let mut checked_out = 0;
            for at in 1.. {
                let (store, inner) = make_stores();
                let plain = make_handler(store.clone(), inner.clone());
                let commit = || async {
                    extract_version_hash(
                        &plain
                            .handle(&owner_ctx("commit", make_params("data/", vec![])))
                            .await
                            .unwrap()
                            .result,
                    )
                };
                let a1 = put_entity(store.as_ref(), inner.as_ref(), "data/a", "a1");
                let v1 = commit().await;
                put_entity(store.as_ref(), inner.as_ref(), "data/a", "a2");
                put_entity(store.as_ref(), inner.as_ref(), "data/b", "b2");
                commit().await;
                let live = Entity::new("test/type", entity_ecf::to_ecf(&entity_ecf::text("live")))
                    .unwrap();
                let live = store.put(live).unwrap();
                let seam = Arc::new(PutAfterRead {
                    inner: inner.clone(),
                    path: path(rel),
                    live,
                    at,
                    reads: Default::default(),
                });
                let li: Arc<dyn entity_store::LocationIndex> = seam.clone();
                let handler = RevisionHandler::new(
                    store.clone(),
                    entity_store::Unhooked::over(li),
                    pid.clone(),
                );
                let params = Entity::new(
                    "system/revision/checkout-params",
                    entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                        (entity_ecf::text("prefix"), entity_ecf::text("data/")),
                        (
                            entity_ecf::text("version"),
                            entity_ecf::Value::Bytes(v1.to_bytes().to_vec()),
                        ),
                    ])),
                )
                .unwrap();
                let r = handler
                    .handle(&owner_ctx("checkout", params))
                    .await
                    .unwrap();
                let reads = seam.reads.load(std::sync::atomic::Ordering::SeqCst);
                if at > reads {
                    break;
                }
                assert_eq!(
                    r.status,
                    STATUS_OK,
                    "{rel} at={at}: {:?}",
                    status_and_code(&r)
                );
                assert_eq!(
                    inner.get(&path(rel)),
                    Some(live),
                    "{rel} at={at}: the checkout overwrote a put after its read"
                );
                if rel == "b" {
                    assert_eq!(inner.get(&path("a")), Some(a1), "at={at}: `a` checked out");
                }
                checked_out += 1;
            }
            assert!(checked_out > 0, "{rel}: no read of the path was seamed");
        }
    }

    /// An index whose head reads `moved` from its `at`-th read of `head` on.
    struct HeadMovesAt {
        inner: Arc<MemoryLocationIndex>,
        head: String,
        moved: Hash,
        at: usize,
        reads: std::sync::atomic::AtomicUsize,
    }

    impl entity_store::LocationIndex for HeadMovesAt {
        fn set(&self, path: &str, hash: Hash) {
            self.inner.set(path, hash)
        }
        fn get(&self, path: &str) -> Option<Hash> {
            if path == self.head
                && self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1 == self.at
            {
                self.inner.set(path, self.moved);
            }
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
    }

    /// ⛔ **ARM-REPLAY-1 at `arm_apply`'s replacing bind** (binding-admission §24.1): an
    /// `applying` record the next apply's bind REPLACES is disarmed, so its bytes bound again by
    /// a `put` arm nothing. Normal roads end the old record first (§3l: completed before the
    /// prefix is next served); this row is the bind's own guarantee, found by the enders sweep
    /// (2026-12-12), where `bind` was a bare set that never read what it replaced. Control: the
    /// first record arms before it is replaced.
    ///
    /// Mutation (executed 2026-12-12): the disarm of `replaced` removed → RED (`Armed`).
    #[tokio::test]
    async fn arm_replay_1_an_applying_record_the_next_apply_replaces_arms_nothing() {
        let (store, li) = make_stores();
        let keypair = entity_crypto::Keypair::from_seed([42u8; 32]);
        let identity = keypair.peer_entity().unwrap();
        let handler = make_handler(store.clone(), li.clone())
            .with_signer(entity_crypto::IdentityKeypair::Ed25519(keypair));
        let ph = test_ph("data/");
        let abs = qualify_tree_prefix("data/", &test_peer_id());
        let ctx = owner_ctx("merge", make_params("data/", vec![]));
        let pending = || async {
            applying::pending_at(
                li.as_ref(),
                store.as_ref(),
                &test_peer_id(),
                Some(&identity),
                &ph,
            )
            .await
            .unwrap()
        };
        let first = handler
            .arm_apply(&ctx, &abs, &ph, None, Hash::compute("test/type", b"v1"))
            .await
            .unwrap()
            .expect("a signer is wired");
        let old = li.get(&first.path).unwrap();
        assert!(
            matches!(pending().await, applying::Pending::Armed(_)),
            "control: the first record arms"
        );
        handler
            .arm_apply(&ctx, &abs, &ph, None, Hash::compute("test/type", b"v2"))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(li.get(&first.path), Some(old), "the next apply replaced it");
        li.set(&first.path, old);
        assert!(
            matches!(pending().await, applying::Pending::Unarmed(_)),
            "⛔ §24.1: a record the next apply replaced, bound again, arms"
        );
    }

    /// ⛔ **REV-STALE-PICK-1** (kept-version §3q.3; in process by §3s.2, since no wire caller
    /// can order a head move between the read and the swap): a `cherry-pick` or `revert` whose
    /// head moved after it was read answers `200 stale_local_head_retry` with **no `version`**
    /// (the version built was not adopted, so the answer names none), `source` / `reverted` as
    /// the request named them, and head where the other writer put it. This row's move is made
    /// INSIDE the index, by no head writer, so it reaches reads the head section (R18-2) closes
    /// to every writer invariant (2) enumerates: it pins the answer's shape. That a stale
    /// transcription applies nothing is rowed by
    /// `a_head_that_moved_before_the_apply_answers_stale_and_applies_nothing` here and, against
    /// a real concurrent emit, by `core/peer/tests/rev_one_act_is_one_version.rs`.
    ///
    /// Head is read more than once on the way to the swap, so every read is tried as the one
    /// after which head moves; the row requires one to land stale, and asserts each that does.
    ///
    /// Mutation (2026-12-12): the stale answers fill `version` with the version built → RED.
    #[tokio::test]
    async fn rev_stale_pick_1_a_stale_cherry_pick_or_revert_names_no_version() {
        for (op, named) in [("cherry-pick", "source"), ("revert", "reverted")] {
            let mut landed = 0;
            for at in 1..=8 {
                let (store, inner) = make_stores();
                let handler = make_handler(store.clone(), inner.clone());
                let pid = test_peer_id();
                let head = rev_head_path(&pid, &test_ph("data/"));
                let commit = || async {
                    extract_version_hash(
                        &handler
                            .handle(&owner_ctx("commit", make_params("data/", vec![])))
                            .await
                            .unwrap()
                            .result,
                    )
                };
                put_entity(store.as_ref(), inner.as_ref(), "data/b", "b1");
                let v1 = commit().await;
                put_entity(store.as_ref(), inner.as_ref(), "data/b", "b2");
                let v2 = commit().await;
                // cherry-pick: head at v1, pick v2's change. revert: head at v2, revert it.
                if op == "cherry-pick" {
                    inner.set(&head, v1);
                    put_entity(store.as_ref(), inner.as_ref(), "data/b", "b1");
                }
                let other = Hash::new(0, [0x77; 32]);
                let li: Arc<dyn entity_store::LocationIndex> = Arc::new(HeadMovesAt {
                    inner: inner.clone(),
                    head: head.clone(),
                    moved: other,
                    at,
                    reads: Default::default(),
                });
                let handler = RevisionHandler::new(
                    store.clone(),
                    entity_store::Unhooked::over(li),
                    pid.clone(),
                );
                let params = make_params(
                    "data/",
                    vec![("version", entity_ecf::Value::Bytes(v2.to_bytes().to_vec()))],
                );
                // A move before head is first read leaves an unheld head to start from: not
                // the window this row is about.
                let Ok(r) = handler.handle(&owner_ctx(op, params)).await else {
                    continue;
                };
                let status = decode_result_field(&r.result, "status");
                if status.as_ref().and_then(|s| s.as_text()) != Some(STALE_LOCAL_HEAD_RETRY) {
                    continue;
                }
                landed += 1;
                assert_eq!(r.status, STATUS_OK, "{op} at read {at}");
                assert_eq!(
                    decode_result_field(&r.result, "version"),
                    None,
                    "⛔ {op} at read {at}: a stale answer names no version"
                );
                assert_eq!(
                    decode_result_field(&r.result, named)
                        .and_then(|v| v.as_bytes().and_then(|b| Hash::from_bytes(b).ok())),
                    Some(v2),
                    "{op} at read {at}: `{named}` as the request named it"
                );
                assert_eq!(
                    inner.get(&head),
                    Some(other),
                    "{op} at read {at}: the other writer's head stays"
                );
            }
            assert!(
                landed > 0,
                "{op}: no read of head landed stale — the row reached nothing"
            );
        }
    }

    /// ⛔ **§4.4.4 invariant (2), §3f.3: a head that moved since the merge read
    /// it answers `200 stale_local_head_retry` before anything is applied**,
    /// and the head another writer put there stays.
    ///
    /// Mutation: the pre-check in `transcribe` removed → RED (bindings land;
    /// the answer is the head CAS's stale after them, so `b` moved).
    #[tokio::test]
    async fn a_head_that_moved_before_the_apply_answers_stale_and_applies_nothing() {
        let (store, inner) = make_stores();
        let handler = make_handler(store.clone(), inner.clone());
        let pid = test_peer_id();
        let head = rev_head_path(&pid, &test_ph("data/"));
        put_entity(store.as_ref(), inner.as_ref(), "data/b", "b1");
        let v1 = extract_version_hash(
            &handler
                .handle(&owner_ctx("commit", make_params("data/", vec![])))
                .await
                .unwrap()
                .result,
        );
        put_entity(store.as_ref(), inner.as_ref(), "data/b", "b2");
        let v2 = extract_version_hash(
            &handler
                .handle(&owner_ctx("commit", make_params("data/", vec![])))
                .await
                .unwrap()
                .result,
        );
        inner.set(&head, v1);
        let b1 = put_entity(store.as_ref(), inner.as_ref(), "data/b", "b1");
        let other = Hash::new(0, [0x77; 32]);
        let li: Arc<dyn entity_store::LocationIndex> = Arc::new(HeadMovesAt {
            inner: inner.clone(),
            head: head.clone(),
            moved: other,
            at: 2,
            reads: Default::default(),
        });
        let handler =
            RevisionHandler::new(store.clone(), entity_store::Unhooked::over(li), pid.clone());

        let r = ff_merge(&handler, v2).await;
        assert_eq!(r.status, STATUS_OK);
        let status = decode_result_field(&r.result, "status");
        assert_eq!(
            status.as_ref().and_then(|s| s.as_text()),
            Some(STALE_LOCAL_HEAD_RETRY),
            "{status:?}"
        );
        assert_eq!(
            inner.get(&format!("/{pid}/data/b")),
            Some(b1),
            "nothing was applied"
        );
        assert_eq!(
            inner.get(&head),
            Some(other),
            "the other writer's head stays"
        );
    }

    #[tokio::test]
    async fn checkout_advances_head_before_bindings() {
        let (store, inner_li) = make_stores();
        let spy = OrderingSpy::new(inner_li.clone());
        let li: Arc<dyn entity_store::LocationIndex> = spy.clone();
        let handler = Arc::new(RevisionHandler::new(
            store.clone(),
            entity_store::Unhooked::over(li.clone()),
            test_peer_id(),
        ));

        put_entity(store.as_ref(), inner_li.as_ref(), "data/file1", "v1");
        let r1 = handler
            .handle(&owner_ctx("commit", make_params("data/", vec![])))
            .await
            .unwrap();
        let v1 = extract_version_hash(&r1.result);

        put_entity(store.as_ref(), inner_li.as_ref(), "data/file2", "v2");
        handler
            .handle(&owner_ctx("commit", make_params("data/", vec![])))
            .await
            .unwrap();

        spy.log.lock().unwrap().clear();
        let params_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("prefix"), entity_ecf::text("data/")),
            (
                entity_ecf::text("version"),
                entity_ecf::Value::Bytes(v1.to_bytes().to_vec()),
            ),
        ]));
        let params = Entity::new("system/revision/checkout-params", params_data).unwrap();
        let _ = handler
            .handle(&owner_ctx("checkout", params))
            .await
            .unwrap();

        let log = spy.log();
        let head_pos = position(&log, "/head").unwrap_or(usize::MAX);
        if let Some(first_data) = log
            .iter()
            .position(|s| s.contains("/data/") && !s.contains("system/"))
        {
            assert!(
                head_pos < first_data,
                "head must precede data writes; log = {:?}",
                log
            );
        }
    }

    /// §6.2 SHOULD — `revision/commit` with no tree changes returns the
    /// current head instead of creating a redundant entry whose root matches.
    #[tokio::test]
    async fn commit_dedup_returns_current_head_when_root_unchanged() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());

        put_entity(store.as_ref(), li.as_ref(), "data/file", "v1");
        let r1 = handler
            .handle(&owner_ctx("commit", make_params("data/", vec![])))
            .await
            .unwrap();
        let v1 = extract_version_hash(&r1.result);

        // Second commit with no changes — must dedup to v1.
        let r2 = handler
            .handle(&owner_ctx("commit", make_params("data/", vec![])))
            .await
            .unwrap();
        let v2 = extract_version_hash(&r2.result);
        assert_eq!(
            v1, v2,
            "second commit must return current head, not a new entry"
        );

        // Log should show exactly one version.
        let log_result = handler
            .handle(&owner_ctx("log", make_params("data/", vec![])))
            .await
            .unwrap();
        let versions = decode_result_field(&log_result.result, "versions").unwrap();
        if let ciborium::Value::Array(arr) = versions {
            assert_eq!(arr.len(), 1, "no redundant entry should be created");
        } else {
            panic!("versions not an array");
        }
    }

    fn config_params(name: &str, action: &str, prefix: Option<&str>) -> Entity {
        let mut fields = vec![
            (entity_ecf::text("action"), entity_ecf::text(action)),
            (entity_ecf::text("name"), entity_ecf::text(name)),
        ];
        if let Some(p) = prefix {
            fields.push((
                entity_ecf::text("config"),
                entity_ecf::Value::Map(vec![
                    (entity_ecf::text("auto_version"), entity_ecf::bool_val(true)),
                    (entity_ecf::text("prefix"), entity_ecf::text(p)),
                ]),
            ));
        }
        Entity::new(
            "system/revision/config-params",
            entity_ecf::to_ecf(&entity_ecf::Value::Map(fields)),
        )
        .unwrap()
    }

    /// K-19, the write half. REVISION §1: *"stored and hashed prefixes are
    /// always absolute."* A relative prefix is resolved at `set`, and both
    /// spellings of one prefix land on one config path and one tracking-config.
    #[tokio::test]
    async fn config_set_stores_the_prefix_absolute_and_both_spellings_are_one_config() {
        let peer = test_peer_id();
        let absolute = format!("/{}/project/", peer);
        let mut seen = Vec::new();
        for spelling in ["project/", absolute.as_str()] {
            let (store, li) = make_stores();
            let handler = make_handler(store.clone(), li.clone());
            let r = handler
                .handle(&owner_ctx(
                    "config",
                    config_params("p", "set", Some(spelling)),
                ))
                .await
                .unwrap();
            assert_eq!(r.status, 200, "{spelling}");

            let cfg_path = rev_config_path(&peer, &test_ph(spelling));
            let stored = store
                .load(&li.get(&cfg_path).expect("config bound"))
                .await
                .unwrap()
                .unwrap();
            let cfg = engine::decode_revision_config(&stored.data).unwrap();
            assert_eq!(cfg.prefix, absolute, "stored absolute, from {spelling:?}");

            let tracking = engine::tracking_config_path_for(&peer, "project/");
            assert!(li.get(&tracking).is_some(), "tracking-config at {tracking}");
            seen.push(cfg_path);
        }
        assert_eq!(seen[0], seen[1]);
    }

    /// The §6.1 required excludes judge the prefix as this peer resolves it.
    /// `/{peer}/` used to canonicalize to `{peer}`, encompass no engine path,
    /// and be accepted with no excludes at all, through the handler.
    #[tokio::test]
    async fn config_set_holds_a_peer_qualified_prefix_to_the_required_excludes() {
        let (store, li) = make_stores();
        let handler = make_handler(store, li);
        let whole = format!("/{}/", test_peer_id());
        let r = handler
            .handle(&owner_ctx(
                "config",
                config_params("p", "set", Some(&whole)),
            ))
            .await
            .unwrap();
        assert_eq!(r.status, STATUS_BAD_REQUEST);
        let err: ciborium::Value = ciborium::from_reader(r.result.data.as_slice()).unwrap();
        let code = err
            .as_map()
            .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("code")))
            .and_then(|(_, v)| v.as_text().map(String::from));
        assert_eq!(code.as_deref(), Some("config/missing-required-exclude"));
    }

    /// `config-params` with H-2's `prefix` member beside a label `name`.
    fn config_params_at(
        name: &str,
        action: &str,
        cfg_prefix: Option<&str>,
        params_prefix: Option<&str>,
    ) -> Entity {
        let base = config_params(name, action, cfg_prefix);
        let mut v: ciborium::Value = ciborium::from_reader(base.data.as_slice()).unwrap();
        if let (Some(p), ciborium::Value::Map(m)) = (params_prefix, &mut v) {
            m.push((entity_ecf::text("prefix"), entity_ecf::text(p)));
        }
        Entity::new("system/revision/config-params", entity_ecf::to_ecf(&v)).unwrap()
    }

    fn error_code(r: &HandlerResult) -> Option<String> {
        let err: ciborium::Value = ciborium::from_reader(r.result.data.as_slice()).ok()?;
        err.as_map()?
            .iter()
            .find(|(k, _)| k.as_text() == Some("code"))
            .and_then(|(_, v)| v.as_text().map(String::from))
    }

    /// `REV-CONFIG-ROUNDTRIP` (REVISION 3.17 DRAFT 3 H-2): set and delete one
    /// prefix through the handler, **by `prefix`, under a label `name` that is
    /// not the prefix** — the §4.4.17 example that could not round-trip. Re-taken
    /// from the K-18 row that passed the prefix as `name`; that spelling is now
    /// refused (D1), which is the half that proves `name` addresses nothing.
    #[tokio::test]
    async fn config_set_then_delete_by_prefix_under_a_label_round_trips() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let peer = test_peer_id();

        let r = handler
            .handle(&owner_ctx(
                "config",
                config_params("my-project", "set", Some("project/")),
            ))
            .await
            .unwrap();
        assert_eq!(r.status, 200);
        let cfg_path = rev_config_path(&peer, &test_ph("project/"));
        let tracking = engine::tracking_config_path_for(&peer, "project/");
        assert!(li.get(&cfg_path).is_some() && li.get(&tracking).is_some());

        // D1: no `prefix` — and `name` is not read in its place, even when it
        // spells the prefix.
        for name in ["my-project", "project/"] {
            let r = handler
                .handle(&owner_ctx("config", config_params(name, "delete", None)))
                .await
                .unwrap();
            assert_eq!(
                (r.status, error_code(&r).as_deref()),
                (STATUS_BAD_REQUEST, Some("config/invalid-prefix")),
                "a delete with no prefix, name {name:?}"
            );
            assert!(li.get(&cfg_path).is_some(), "nothing unbound by {name:?}");
        }

        let r = handler
            .handle(&owner_ctx(
                "config",
                config_params_at("my-project", "delete", None, Some("project/")),
            ))
            .await
            .unwrap();
        assert_eq!(r.status, 200);
        assert!(li.get(&cfg_path).is_none(), "config unbound");
        assert!(li.get(&tracking).is_none(), "tracking-config unbound");

        // D2: the second delete finds nothing.
        let r = handler
            .handle(&owner_ctx(
                "config",
                config_params_at("my-project", "delete", None, Some("project/")),
            ))
            .await
            .unwrap();
        assert_eq!(
            (r.status, error_code(&r).as_deref()),
            (STATUS_NOT_FOUND, Some("config/not-found"))
        );
    }

    /// H-2 V7: a `set`'s params `prefix` must resolve to the same absolute path
    /// as `config.data.prefix`. The peer-relative and absolute spellings of one
    /// prefix agree (control); a different prefix is refused and writes nothing.
    #[tokio::test]
    async fn config_set_params_prefix_must_name_the_configs_own_prefix() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let peer = test_peer_id();
        let absolute = format!("/{peer}/project/");

        let r = handler
            .handle(&owner_ctx(
                "config",
                config_params_at("p", "set", Some("project/"), Some(&absolute)),
            ))
            .await
            .unwrap();
        assert_eq!(r.status, 200, "one prefix, two spellings");

        let r = handler
            .handle(&owner_ctx(
                "config",
                config_params_at("p", "set", Some("other/"), Some("project/")),
            ))
            .await
            .unwrap();
        assert_eq!(
            (r.status, error_code(&r).as_deref()),
            (STATUS_BAD_REQUEST, Some("config/invalid-prefix"))
        );
        assert!(
            li.get(&rev_config_path(&peer, &test_ph("other/")))
                .is_none(),
            "a V7 refusal writes nothing"
        );
    }

    /// Checkout under auto_version:true with policy "deny" must reject.
    #[tokio::test]
    async fn checkout_denied_under_auto_version_deny_policy() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let peer = test_peer_id();

        // Commit a version first so a target exists.
        put_entity(store.as_ref(), li.as_ref(), "data/f", "v1");
        let r1 = handler
            .handle(&owner_ctx("commit", make_params("data/", vec![])))
            .await
            .unwrap();
        let v1 = extract_version_hash(&r1.result);

        // Install a config with auto_version:true + policy deny.
        let cfg_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("auto_version"), entity_ecf::bool_val(true)),
            (
                entity_ecf::text("checkout_under_auto_version"),
                entity_ecf::text("deny"),
            ),
            (entity_ecf::text("prefix"), entity_ecf::text("data/")),
        ]));
        let cfg_entity = Entity::new("system/revision/config", cfg_data).unwrap();
        let cfg_hash = store.put(cfg_entity).unwrap();
        li.set(&rev_config_path(&peer, &test_ph("data/")), cfg_hash);

        let params_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("prefix"), entity_ecf::text("data/")),
            (
                entity_ecf::text("version"),
                entity_ecf::Value::Bytes(v1.to_bytes().to_vec()),
            ),
        ]));
        let params = Entity::new("system/revision/checkout-params", params_data).unwrap();
        let result = handler
            .handle(&owner_ctx("checkout", params))
            .await
            .unwrap();
        assert_eq!(result.status, STATUS_BAD_REQUEST);
    }

    /// R4: handler-level keep-both merge — mirrors Go validator checks
    /// keep_both_strategy_applied, keep_both_additional_binding, keep_both_original_entity
    #[tokio::test]
    async fn test_merge_keep_both_handler() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let pid = test_peer_id();
        let qp = |p: &str| format!("/{}/{}", pid, p);

        // v1: base state
        put_entity(store.as_ref(), li.as_ref(), &qp("data/shared"), "base");
        let ctx = owner_ctx("commit", make_params("data/", vec![]));
        let r = handler.handle(&ctx).await.unwrap();
        let v1 = extract_version_hash(&r.result);

        // v2: local edits shared
        put_entity(
            store.as_ref(),
            li.as_ref(),
            &qp("data/shared"),
            "local_edit",
        );
        let ctx = owner_ctx("commit", make_params("data/", vec![]));
        let r = handler.handle(&ctx).await.unwrap();
        let v2_local = extract_version_hash(&r.result);

        // Roll head back to v1, create divergent remote version
        li.set(&rev_head_path(&pid, &test_ph("data/")), v1);
        put_entity(
            store.as_ref(),
            li.as_ref(),
            &qp("data/shared"),
            "remote_edit",
        );
        let ctx = owner_ctx("commit", make_params("data/", vec![]));
        let r = handler.handle(&ctx).await.unwrap();
        let v2_remote = extract_version_hash(&r.result);

        // Restore head to local
        li.set(&rev_head_path(&pid, &test_ph("data/")), v2_local);

        // Merge with strategy=keep-both
        let params_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("prefix"), entity_ecf::text("data/")),
            (
                entity_ecf::text("remote_version"),
                entity_ecf::Value::Bytes(v2_remote.to_bytes().to_vec()),
            ),
            (entity_ecf::text("strategy"), entity_ecf::text("keep-both")),
        ]));
        let params = Entity::new("system/revision/merge-params", params_data).unwrap();
        let ctx = owner_ctx("merge", params);
        let result = handler.handle(&ctx).await.unwrap();

        assert_eq!(result.status, STATUS_OK);

        // keep_both_strategy_applied: status must be "merged" (no conflicts)
        let status = decode_result_field(&result.result, "status").unwrap();
        assert_eq!(
            status.as_text().unwrap(),
            "merged",
            "keep-both should resolve edit-vs-edit without conflicts"
        );

        // keep_both_original_entity: one side's entity at original path
        let original_binding = li.get(&qp("data/shared"));
        assert!(
            original_binding.is_some(),
            "original path should have a binding"
        );

        // keep_both_additional_binding: other side at .keep-both-{hex} path
        let tree_entries = li.list(&qp("data/"));
        let keep_both_entries: Vec<_> = tree_entries
            .iter()
            .filter(|e| e.path.contains(".keep-both-"))
            .collect();
        assert_eq!(
            keep_both_entries.len(),
            1,
            "should have exactly 1 keep-both binding, got: {:?}",
            keep_both_entries
                .iter()
                .map(|e| &e.path)
                .collect::<Vec<_>>()
        );
        let kb_path = &keep_both_entries[0].path;
        assert!(
            kb_path.contains("data/shared.keep-both-"),
            "keep-both path should be based on original: {}",
            kb_path
        );
        // Hash suffix should be 8 hex chars
        let suffix = kb_path.split(".keep-both-").nth(1).unwrap();
        assert_eq!(suffix.len(), 8, "hash prefix suffix should be 8 hex chars");
    }

    // -----------------------------------------------------------------------
    // EXTENSION-REVISION v3.4 §4.4.19 — fetch-diff
    // -----------------------------------------------------------------------

    fn fetch_diff_params(prefix: &str, base: Option<Hash>) -> Entity {
        let mut extras: Vec<(&str, entity_ecf::Value)> = Vec::new();
        if let Some(b) = base {
            extras.push(("base", entity_ecf::Value::Bytes(b.to_bytes().to_vec())));
        }
        make_params(prefix, extras)
    }

    #[tokio::test]
    async fn test_fetch_diff_full_closure_zero_base() {
        // §4.4.19: with no `base`, return the full closure for the current
        // head — every trie node + every binding entity reachable.
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());

        put_entity(store.as_ref(), li.as_ref(), "data/a", "alpha");
        put_entity(store.as_ref(), li.as_ref(), "data/b", "bravo");
        put_entity(store.as_ref(), li.as_ref(), "data/c", "charlie");

        let commit = handler
            .handle(&owner_ctx("commit", make_params("data/", vec![])))
            .await
            .unwrap();
        assert_eq!(commit.status, STATUS_OK);

        let ctx = owner_ctx("fetch-diff", fetch_diff_params("data/", None));
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);
        assert_eq!(result.result.entity_type, entity_types::TYPE_ENVELOPE);

        // Envelope must contain at least: trie root node + 3 leaf entities.
        let val: ciborium::Value = ciborium::from_reader(result.result.data.as_slice()).unwrap();
        let map = val.as_map().unwrap();
        let included = map
            .iter()
            .find(|(k, _)| k.as_text() == Some("included"))
            .map(|(_, v)| v.as_map().unwrap());
        let n = included.map(|m| m.len()).unwrap_or(0);
        assert!(n >= 3, "full closure must include trie + leaves, got {}", n);
    }

    #[tokio::test]
    async fn test_fetch_diff_incremental_bandwidth() {
        // §4.4.19: with `base` set to the head before a single change, the
        // returned closure MUST be materially smaller than the full closure.
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());

        for i in 0..10 {
            put_entity(
                store.as_ref(),
                li.as_ref(),
                &format!("data/leaf-{:02}", i),
                &format!("v0-{}", i),
            );
        }
        // First commit becomes the base.
        let commit1 = handler
            .handle(&owner_ctx("commit", make_params("data/", vec![])))
            .await
            .unwrap();
        assert_eq!(commit1.status, STATUS_OK);
        let base_hash = {
            let ph = test_ph("data/");
            li.get(&format!("/{}/system/revision/{}/head", test_peer_id(), ph))
                .unwrap()
        };

        // Change one leaf, commit again.
        put_entity(store.as_ref(), li.as_ref(), "data/leaf-05", "v1");
        let commit2 = handler
            .handle(&owner_ctx("commit", make_params("data/", vec![])))
            .await
            .unwrap();
        assert_eq!(commit2.status, STATUS_OK);

        let full = handler
            .handle(&owner_ctx("fetch-diff", fetch_diff_params("data/", None)))
            .await
            .unwrap();
        let incr = handler
            .handle(&owner_ctx(
                "fetch-diff",
                fetch_diff_params("data/", Some(base_hash)),
            ))
            .await
            .unwrap();
        assert_eq!(full.status, STATUS_OK);
        assert_eq!(incr.status, STATUS_OK);

        let included_len = |e: &Entity| -> usize {
            let val: ciborium::Value = ciborium::from_reader(e.data.as_slice()).unwrap();
            let map = val.as_map().unwrap();
            map.iter()
                .find(|(k, _)| k.as_text() == Some("included"))
                .map(|(_, v)| v.as_map().unwrap().len())
                .unwrap_or(0)
        };
        let full_n = included_len(&full.result);
        let incr_n = included_len(&incr.result);
        assert!(
            incr_n < full_n,
            "incremental ({}) must be smaller than full ({})",
            incr_n,
            full_n
        );
    }

    /// EXTENSION-REVISION v3.6 §4.4.19: fetch-diff is unambiguously
    /// executor-local — cross-peer dispatch MUST NOT be rejected. The
    /// earlier defensive guard inherited framing from the deferred
    /// PROPOSAL-REVISION-DIFF-SINCE-LOCAL-HEAD (a different op with
    /// ambiguous-local semantics); v3.6 rescinded it. Regression guard
    /// against accidentally re-introducing the gate.
    #[tokio::test]
    async fn test_fetch_diff_accepts_cross_peer_dispatch() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());

        put_entity(store.as_ref(), li.as_ref(), "data/a", "alpha");
        handler
            .handle(&owner_ctx("commit", make_params("data/", vec![])))
            .await
            .unwrap();

        let mut ctx = owner_ctx("fetch-diff", fetch_diff_params("data/", None));
        ctx.is_external = true;

        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(
            result.status, STATUS_OK,
            "fetch-diff MUST accept cross-peer dispatch per v3.6 §4.4.19"
        );
    }

    #[tokio::test]
    async fn test_fetch_diff_no_local_state() {
        // §4.4.19: no revision head bound for prefix → 404 no_local_state.
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());

        let ctx = owner_ctx("fetch-diff", fetch_diff_params("data/", None));
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_NOT_FOUND);

        let val: ciborium::Value = ciborium::from_reader(result.result.data.as_slice()).unwrap();
        let code = val
            .as_map()
            .unwrap()
            .iter()
            .find(|(k, _)| k.as_text() == Some("code"))
            .unwrap()
            .1
            .as_text()
            .unwrap()
            .to_string();
        assert_eq!(code, "no_local_state");
    }

    #[tokio::test]
    async fn test_fetch_diff_base_not_found() {
        // §4.4.19: base hash absent from local store → 404 base_not_found.
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());

        put_entity(store.as_ref(), li.as_ref(), "data/a", "alpha");
        handler
            .handle(&owner_ctx("commit", make_params("data/", vec![])))
            .await
            .unwrap();

        // Use a clearly bogus base hash (zero-type, all-ones digest).
        let bogus = Hash::compute("test/type", b"some-bogus-data-that-is-never-stored");
        let ctx = owner_ctx("fetch-diff", fetch_diff_params("data/", Some(bogus)));
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_NOT_FOUND);

        let val: ciborium::Value = ciborium::from_reader(result.result.data.as_slice()).unwrap();
        let code = val
            .as_map()
            .unwrap()
            .iter()
            .find(|(k, _)| k.as_text() == Some("code"))
            .unwrap()
            .1
            .as_text()
            .unwrap()
            .to_string();
        assert_eq!(code, "base_not_found");
    }

    /// ⛔ Re-taken, not ported (A-67 §3/§14.1): **`base_not_a_version` is
    /// retired.** A held base that is not a version is answered exactly as a
    /// base not held — `404 base_not_found`, the same bytes — because the two
    /// codes beside each other were a three-valued oracle over the store. The
    /// row this replaces asserted `400 base_not_a_version`.
    #[tokio::test]
    async fn a_fetch_diff_base_that_is_not_a_version_answers_as_a_base_not_held() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());

        put_entity(store.as_ref(), li.as_ref(), "data/a", "alpha");
        handler
            .handle(&owner_ctx("commit", make_params("data/", vec![])))
            .await
            .unwrap();

        // Insert a non-revision entity into the store, use its hash as base.
        let bogus_data = entity_ecf::to_ecf(&entity_ecf::text("not-a-version"));
        let bogus_entity = Entity::new("test/bogus", bogus_data).unwrap();
        let bogus_hash = store.put(bogus_entity).unwrap();
        let unheld = Hash::compute("test/type", b"some-bogus-data-that-is-never-stored");

        let held = handler
            .handle(&owner_ctx(
                "fetch-diff",
                fetch_diff_params("data/", Some(bogus_hash)),
            ))
            .await
            .unwrap();
        let not_held = handler
            .handle(&owner_ctx(
                "fetch-diff",
                fetch_diff_params("data/", Some(unheld)),
            ))
            .await
            .unwrap();
        assert_eq!(
            status_and_code(&held),
            (STATUS_NOT_FOUND, Some("base_not_found".to_string()))
        );
        assert_eq!(
            (held.status, held.result.content_hash),
            (not_held.status, not_held.result.content_hash),
            "a held non-version base answers byte-identically to a base not held"
        );
    }

    // -----------------------------------------------------------------------
    // H-7 — a merge rule for one call (`PROPOSAL-A-KEPT-VERSION-KEEPS-EVERY-
    // BYTE-IT-NAMES-AND-A-CONFIG-DELETE-NAMES-ITS-PREFIX` DRAFT 4 §3c). Every row
    // drives `handler.handle` — the operation's real entry — never
    // `PerCallRule::from_call` or `merge_snapshots_with_rule` directly, so a
    // row stays red if the call site that reads the rule is deleted.
    // -----------------------------------------------------------------------

    fn h7_head(li: &MemoryLocationIndex) -> Option<Hash> {
        li.get(&rev_head_path(&test_peer_id(), &test_ph("data/")))
    }

    async fn h7_commit(handler: &RevisionHandler) -> Hash {
        let r = handler
            .handle(&owner_ctx("commit", make_params("data/", vec![])))
            .await
            .unwrap();
        assert_eq!(r.status, STATUS_OK, "setup commit");
        extract_version_hash(&r.result)
    }

    fn h7_merge_ctx(remote_version: Hash, rule: &[(&str, &str)]) -> HandlerContext {
        let mut fields = vec![
            (entity_ecf::text("prefix"), entity_ecf::text("data/")),
            (
                entity_ecf::text("remote_version"),
                entity_ecf::Value::Bytes(remote_version.to_bytes().to_vec()),
            ),
        ];
        for (k, v) in rule {
            fields.push((entity_ecf::text(*k), entity_ecf::text(*v)));
        }
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
        // The owner, so §9.5's row-1 check passes; a row about a caller
        // arms one (`arm_row1`).
        owner_ctx(
            "merge",
            Entity::new("system/revision/merge-params", data).unwrap(),
        )
    }

    async fn h7_merge_config(
        handler: &RevisionHandler,
        pattern: &str,
        s: Option<&str>,
        dr: Option<&str>,
    ) {
        let p = make_merge_config_params("path", "h7", "set", Some(pattern), s, dr);
        let r = handler.handle(&owner_ctx("merge-config", p)).await.unwrap();
        assert_eq!(r.status, STATUS_OK, "setup merge-config");
    }

    fn h7_code(result: &HandlerResult) -> Option<String> {
        let val: ciborium::Value = ciborium::from_reader(result.result.data.as_slice()).ok()?;
        val.as_map()?
            .iter()
            .find(|(k, _)| k.as_text() == Some("code"))
            .and_then(|(_, v)| v.as_text().map(str::to_string))
    }

    fn h7_status(result: &HandlerResult) -> String {
        decode_result_field(&result.result, "status")
            .and_then(|v| v.as_text().map(str::to_string))
            .unwrap_or_default()
    }

    /// Two branches off `v0 = {a.md: base, b: b0}`: BOTH edit `a.md`, the local
    /// edits `b` too. `a.md` is a real divergence, so the strategy decides it —
    /// a `*.md` `manual` path config conflicts, `source-wins` merges. ⛔ A path
    /// only ONE side changed never reaches a strategy (§4.4.4, K-72): this
    /// fixture was one-sided until K-72, and its control conflicted only
    /// because of that defect. Head is left at the local branch; returns the
    /// remote branch's version.
    async fn h7_diverge_on_md(
        handler: &RevisionHandler,
        store: &MemoryContentStore,
        li: &MemoryLocationIndex,
    ) -> Hash {
        put_entity(store, li, "data/a.md", "base");
        put_entity(store, li, "data/b", "b0");
        let v0 = h7_commit(handler).await;
        put_entity(store, li, "data/a.md", "remote-edit");
        let vr = h7_commit(handler).await;
        li.set(&rev_head_path(&test_peer_id(), &test_ph("data/")), v0);
        put_entity(store, li, "data/a.md", "local-edit");
        put_entity(store, li, "data/b", "b-local");
        h7_commit(handler).await;
        vr
    }

    /// Two branches off `v0 = {f: base, s: stable}`: the remote edits `f`, the
    /// local UNBINDS `f` and commits — so the local version binds `f` to the
    /// canonical deletion marker (§6.1 Amendment 2). Delete against edit. Head is
    /// left at the local branch; returns the remote branch's version.
    async fn h7_delete_against_edit(
        handler: &RevisionHandler,
        store: &MemoryContentStore,
        li: &MemoryLocationIndex,
    ) -> Hash {
        put_entity(store, li, "data/f", "base");
        put_entity(store, li, "data/s", "stable");
        let v0 = h7_commit(handler).await;
        put_entity(store, li, "data/f", "remote-edit");
        let vr = h7_commit(handler).await;
        li.set(&rev_head_path(&test_peer_id(), &test_ph("data/")), v0);
        li.remove(&format!("/{}/data/f", test_peer_id()));
        let vl = h7_commit(handler).await;
        assert_eq!(
            handler.get_version_bindings(vl).await.unwrap().get("f"),
            Some(&entity_entity::canonical_deletion_marker_hash()),
            "setup: the local commit must bind f to the marker, or this is not a delete"
        );
        vr
    }

    /// `REV-PER-CALL-OUTRANKS-PATH` (§3c.4; §3c.3 item 3): a `*.md` path config
    /// with `strategy: manual` makes a divergent `.md` edit a conflict; the same
    /// merge carrying `strategy: source-wins` merges it (go's
    /// `rev_per_call_outranks_path` shape). And the call wrote nothing: the
    /// config binding is unchanged afterwards.
    ///
    /// Falsified: `merge::merge_snapshots_with_rule`'s edit-vs-edit arm reading
    /// `find_merge_strategy(path, None, …)` regardless of `rule.strategy` → RED
    /// on the per-call arm's status.
    #[tokio::test]
    async fn h7_a_per_call_strategy_outranks_a_path_config_for_that_merge_only() {
        for (rule, want) in [
            (&[][..], "merged_with_conflicts"),
            (&[("strategy", "source-wins")][..], "merged"),
        ] {
            let (store, li) = make_stores();
            let handler = make_handler(store.clone(), li.clone());
            h7_merge_config(&handler, "*.md", Some("manual"), None).await;
            let cfg_path = format!("/{}/system/revision/config/merge/path/h7", test_peer_id());
            let cfg_before = li.get(&cfg_path);
            let vr = h7_diverge_on_md(&handler, &store, &li).await;
            let r = handler.handle(&h7_merge_ctx(vr, rule)).await.unwrap();
            assert_eq!(r.status, STATUS_OK);
            assert_eq!(
                h7_status(&r),
                want,
                "rule {rule:?} under a *.md manual path config: a per-call strategy \
                 outranks every step of §5.1 (H-7 §3c.3 item 3); with none, the config \
                 governs (the control)"
            );
            assert_eq!(
                li.get(&cfg_path),
                cfg_before,
                "a per-call rule is never written"
            );
        }
    }

    /// K-72 through `merge` itself (the shape browser-rust's soak found): under
    /// a match-all `keep-both` config — FILES' default — one side edits `a.md`
    /// and the other adds `c`. `a.md` only changed on one side, so it takes that
    /// side's edit, whichever side made it, and no `.keep-both-` copy is made.
    /// Asserted on the merge version's bindings and on the live tree.
    #[tokio::test]
    async fn a_one_sided_edit_under_keep_both_stays_at_its_path_through_merge() {
        for local_edits in [true, false] {
            let (store, li) = make_stores();
            let handler = make_handler(store.clone(), li.clone());
            let (s, l) = (store.as_ref(), li.as_ref());
            let head = rev_head_path(&test_peer_id(), &test_ph("data/"));
            h7_merge_config(&handler, "*", Some("keep-both"), None).await;
            let h_base = put_entity(s, l, "data/a.md", "round 0");
            let v0 = h7_commit(&handler).await;
            // One branch edits `a.md`, the other adds `c` — each from v0.
            let edit = |s, l| put_entity(s, l, "data/a.md", "round 1");
            let add = |s, l| put_entity(s, l, "data/c", "added");
            let h_edit = if local_edits { add(s, l) } else { edit(s, l) };
            let vr = h7_commit(&handler).await;
            li.set(&head, v0);
            li.set(&format!("/{}/data/a.md", test_peer_id()), h_base);
            li.remove(&format!("/{}/data/c", test_peer_id()));
            let h_edit = if local_edits { edit(s, l) } else { h_edit };
            if !local_edits {
                add(s, l);
            }
            h7_commit(&handler).await;
            let r = handler.handle(&h7_merge_ctx(vr, &[])).await.unwrap();
            assert_eq!(r.status, STATUS_OK);
            assert_eq!(h7_status(&r), "merged");
            let at = if local_edits {
                "local edited"
            } else {
                "remote edited"
            };
            let merged = handler
                .get_version_bindings(h7_head(&li).unwrap())
                .await
                .unwrap();
            assert_eq!(merged.get("a.md"), Some(&h_edit), "{at}: {merged:?}");
            assert!(merged.contains_key("c"), "{at}: {merged:?}");
            assert!(
                !merged.keys().any(|k| k.contains(".keep-both-")),
                "{at}: a one-sided edit made a kept copy: {merged:?}"
            );
            let live = format!("/{}/data/", test_peer_id());
            assert_eq!(li.get(&format!("{live}a.md")), Some(h_edit), "{at}: live");
            assert!(
                !li.entries()
                    .iter()
                    .any(|(p, _)| p.starts_with(&live) && p.contains(".keep-both-")),
                "{at}: a kept copy in the live tree"
            );
        }
    }

    /// `REV-PULL-PER-CALL-RULE`'s merge half (§3c.4; §3c.3 items 2–3): under a
    /// match-all `deletion_resolution: preserve-on-conflict` config a
    /// delete-against-edit keeps the edit; the same merge carrying
    /// `deletion_resolution: deletion-wins` binds the marker in the merge
    /// version and unbinds the live path. A per-call `strategy` alone is the
    /// OTHER half and must not decide the delete. The config is never written.
    ///
    /// Falsified: the delete-vs-edit arm reading `find_deletion_resolution`
    /// regardless of `rule.deletion_resolution` → RED on the deletion-wins arm.
    #[tokio::test]
    async fn h7_a_per_call_deletion_resolution_outranks_a_match_all_config() {
        let marker = entity_entity::canonical_deletion_marker_hash();
        for (rule, want_deleted) in [
            (&[][..], false),
            (&[("deletion_resolution", "deletion-wins")][..], true),
            (&[("strategy", "source-wins")][..], false),
        ] {
            let (store, li) = make_stores();
            let handler = make_handler(store.clone(), li.clone());
            h7_merge_config(&handler, "*", None, Some("preserve-on-conflict")).await;
            let cfg_path = format!("/{}/system/revision/config/merge/path/h7", test_peer_id());
            let cfg_before = li.get(&cfg_path);
            let vr = h7_delete_against_edit(&handler, &store, &li).await;
            let r = handler.handle(&h7_merge_ctx(vr, rule)).await.unwrap();
            assert_eq!(r.status, STATUS_OK, "rule {rule:?}");
            let merged = extract_version_hash(&r.result);
            let f = handler
                .get_version_bindings(merged)
                .await
                .unwrap()
                .get("f")
                .copied();
            let live = li.get(&format!("/{}/data/f", test_peer_id()));
            if want_deleted {
                assert_eq!(
                    f,
                    Some(marker),
                    "rule {rule:?}: the merge version binds the marker"
                );
                assert_eq!(
                    live, None,
                    "rule {rule:?}: the delete reaches the live tree"
                );
            } else {
                assert!(
                    f.is_some() && f != Some(marker),
                    "rule {rule:?}: preserve-on-conflict keeps the edit — a per-call \
                     strategy is the edit-against-edit half and does not decide a delete"
                );
                assert!(live.is_some(), "rule {rule:?}: the edit stays live");
            }
            assert_eq!(
                li.get(&cfg_path),
                cfg_before,
                "a per-call rule is never written"
            );
        }
    }

    /// `REV-DELETE-VS-EDIT-DEFAULT` through `merge` itself (FOLLOWING Am. 8 R18-3), both
    /// sides deleting: with no per-call value, no record and no config, a delete against an
    /// edit is `preserve-on-conflict`: `200 merged`, no conflict, the edit bound in the merge
    /// version AND in the live tree. go's `TestRevDeleteVsEditDefault` arms one and two;
    /// `merge.rs` holds the record arm.
    ///
    /// Falsified: the marker-vs-entity arm taking the remote side's hash whichever side
    /// deleted (`entity_side_hash = *r`) → RED on the remote-deleting arm only, which is why
    /// it is here.
    #[tokio::test]
    async fn a_delete_against_an_edit_keeps_the_edit_whichever_side_deleted() {
        let marker = entity_entity::canonical_deletion_marker_hash();
        for local_deletes in [true, false] {
            let at = if local_deletes {
                "local deleted"
            } else {
                "remote deleted"
            };
            let (store, li) = make_stores();
            let handler = make_handler(store.clone(), li.clone());
            let (s, l) = (store.as_ref(), li.as_ref());
            let live_f = format!("/{}/data/f", test_peer_id());
            let (vr, edit) = if local_deletes {
                let vr = h7_delete_against_edit(&handler, &store, &li).await;
                let edit = handler.get_version_bindings(vr).await.unwrap()["f"];
                (vr, edit)
            } else {
                put_entity(s, l, "data/f", "base");
                put_entity(s, l, "data/s", "stable");
                let v0 = h7_commit(&handler).await;
                li.remove(&live_f);
                let vr = h7_commit(&handler).await;
                assert_eq!(
                    handler.get_version_bindings(vr).await.unwrap().get("f"),
                    Some(&marker),
                    "setup: the remote commit must bind f to the marker"
                );
                li.set(&rev_head_path(&test_peer_id(), &test_ph("data/")), v0);
                let edit = put_entity(s, l, "data/f", "local-edit");
                h7_commit(&handler).await;
                (vr, edit)
            };
            let r = handler.handle(&h7_merge_ctx(vr, &[])).await.unwrap();
            assert_eq!(r.status, STATUS_OK, "{at}");
            assert_eq!(h7_status(&r), "merged", "{at}: no conflict");
            let merged = handler
                .get_version_bindings(h7_head(&li).unwrap())
                .await
                .unwrap();
            assert_eq!(merged.get("f"), Some(&edit), "{at}: the merge version");
            assert_eq!(li.get(&live_f), Some(edit), "{at}: the live tree");
        }
    }

    /// `REV-PER-CALL-REJECTS` on `merge` (§3c.3 item 4). ⛔ **An order row that
    /// fails two steps**: every input here is a merge that WOULD land — the
    /// branches diverge, so an admitted call creates a version and moves the
    /// head (the twin at the bottom proves it) — and carries a value outside
    /// §2.3's tables. The answer is `400 invalid_strategy`, asserted as the
    /// pair, with no head move, no new content-store entry and no binding.
    ///
    /// Falsified: `handle_merge`'s `per_call_rule_or_refusal` call removed (the
    /// rule built leniently) → RED: `200` and a moved head.
    #[tokio::test]
    async fn h7_a_per_call_rule_outside_the_tables_is_refused_before_merge_moves_anything() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let vr = h7_delete_against_edit(&handler, &store, &li).await;
        let head = h7_head(&li);
        let entries = store.len();
        let bindings = li.list("/").len();
        for rule in [
            &[("deletion_resolution", "keep-both")][..],
            &[("deletion_resolution", "lww")][..],
            &[("deletion_resolution", "app/merge/delete-handler")][..],
            &[("deletion_resolution", "")][..],
            &[("strategy", "handler")][..],
            &[("strategy", "field-level")][..],
            &[("strategy", "")][..],
            &[
                ("strategy", "three-way"),
                ("deletion_resolution", "keep-both"),
            ][..],
        ] {
            let r = handler.handle(&h7_merge_ctx(vr, rule)).await.unwrap();
            assert_eq!(
                (r.status, h7_code(&r).as_deref()),
                (STATUS_BAD_REQUEST, Some("invalid_strategy")),
                "merge carrying {rule:?} (H-7 §3c.3 item 4)"
            );
            assert_eq!(
                h7_head(&li),
                head,
                "{rule:?}: a refused rule moved the head"
            );
            assert_eq!(
                store.len(),
                entries,
                "{rule:?}: a refused rule stored something"
            );
            assert_eq!(
                li.list("/").len(),
                bindings,
                "{rule:?}: a refused rule bound something"
            );
        }
        // The admitted twin — `lww` IS a per-call strategy (v3.10: accepted,
        // degrades to a conflict entity) — so the refusals above are the
        // rule's, not the request shape's.
        let r = handler
            .handle(&h7_merge_ctx(
                vr,
                &[
                    ("strategy", "lww"),
                    ("deletion_resolution", "deletion-wins"),
                ],
            ))
            .await
            .unwrap();
        assert_eq!(r.status, STATUS_OK);
        assert_ne!(h7_head(&li), head, "the admitted twin merges");
    }

    // --- K-34: §5.3 custom merge handlers ---

    /// Two branches off `v0 = {f: base}` that both edit `f`, and a path config
    /// for `f` naming the merge handler `app/merge/test`. Head is left at the
    /// local branch; returns the remote branch's version.
    async fn k34_diverged(
        handler: &RevisionHandler,
        store: &MemoryContentStore,
        li: &MemoryLocationIndex,
    ) -> (Hash, Hash, Hash, Hash) {
        let r = handler
            .handle(&owner_ctx(
                "merge-config",
                make_handler_config_params("f", Some("app/merge/test")),
            ))
            .await
            .unwrap();
        assert_eq!(r.status, STATUS_OK, "setup: the handler config lands");
        let base = put_entity(store, li, "data/f", "base");
        let v0 = h7_commit(handler).await;
        let remote = put_entity(store, li, "data/f", "remote-edit");
        let vr = h7_commit(handler).await;
        // The remote side is kept on a branch: a version no reference reaches
        // is outside the history and a caller cannot name it (-L Am. 3 item 4).
        li.set(
            &rev_branch_path(&test_peer_id(), &test_ph("data/"), "remote"),
            vr,
        );
        li.set(&rev_head_path(&test_peer_id(), &test_ph("data/")), v0);
        let local = put_entity(store, li, "data/f", "local-edit");
        h7_commit(handler).await;
        (vr, base, local, remote)
    }

    /// One call the stub saw: handler, operation, params data, a capability presented.
    type K34Call = (String, String, Vec<u8>, bool);

    /// What the stub merge handler was asked, and with what presented authority.
    #[derive(Default)]
    struct K34Calls {
        calls: std::sync::Mutex<Vec<K34Call>>,
    }

    /// A dispatcher standing in for the peer's: a call to `app/merge/test`
    /// `merge` stores `merged` and answers `merge-response {resolved, entity}`
    /// naming `answer` (which need not be held).
    fn k34_execute_fn(
        seen: Arc<K34Calls>,
        store: Arc<MemoryContentStore>,
        merged: Entity,
        answer: Hash,
    ) -> entity_handler::ExecuteFn {
        Arc::new(move |h, op, params, opts| {
            seen.calls.lock().unwrap().push((
                h.clone(),
                op.clone(),
                params.data.clone(),
                opts.capability.is_some(),
            ));
            let _ = store.put(merged.clone());
            let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("entity"),
                    entity_ecf::Value::Bytes(answer.to_bytes().to_vec()),
                ),
                (entity_ecf::text("resolved"), entity_ecf::bool_val(true)),
            ]));
            let response = Entity::new(entity_types::TYPE_REVISION_MERGE_RESPONSE, data).unwrap();
            let routed = h == "app/merge/test" && op == "merge";
            Box::pin(async move {
                if routed {
                    Ok(HandlerResult::ok(response))
                } else {
                    Err(HandlerError::Internal(format!("no handler at {h}")))
                }
            })
        })
    }

    fn k34_merged() -> Entity {
        Entity::new(
            "test/type",
            entity_ecf::to_ecf(&entity_ecf::text("merged-by-handler")),
        )
        .unwrap()
    }

    /// A capability whose grants name `handlers`, every operation, every path.
    fn k34_cap(handlers: &[&str]) -> entity_capability::CapabilityToken {
        let id = Hash::zero();
        entity_capability::CapabilityToken {
            minted_under: None,
            grants: vec![entity_capability::GrantEntry {
                readable: true,
                handlers: entity_capability::PathScope::new(
                    handlers.iter().map(|h| h.to_string()).collect(),
                ),
                resources: entity_capability::PathScope::new(vec!["/*/*".into()]),
                operations: entity_capability::IdScope::all(),
                peers: Some(entity_capability::IdScope::all()),
                constraints: None,
                allowances: None,
            }],
            granter: entity_capability::Granter::Single(id),
            grantee: id,
            parent: None,
            created_at: 1,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        }
    }

    /// A caller capability reaching `system/revision` and `system/tree` over
    /// `resources` only.
    fn row1_cap(resources: &[&str]) -> entity_capability::CapabilityToken {
        let mut cap = k34_cap(&["system/revision", "system/tree"]);
        cap.grants[0].resources =
            entity_capability::PathScope::new(resources.iter().map(|r| r.to_string()).collect());
        cap
    }

    /// A caller that may READ everything — so it may name a version of the
    /// history (-L Amendment 5 item 2) — and `put` only under `other/`. The
    /// §9.5 rows' subject is the PUT denial; before core -L their caller held
    /// no `get` on the prefix either, and that is now refused one step
    /// earlier, as a version not held, which would make them measure the
    /// wrong step.
    fn put_denied_cap() -> entity_capability::CapabilityToken {
        let pid = test_peer_id();
        let mut cap = row1_cap(&[&format!("/{pid}/other/*")]);
        let mut read = cap.grants[0].clone();
        read.handlers = entity_capability::PathScope::new(vec!["system/tree".into()]);
        read.operations = entity_capability::IdScope::new(vec!["get".into()]);
        read.resources = entity_capability::PathScope::new(vec!["/*/*".into()]);
        cap.grants.push(read);
        cap
    }

    fn bound_at(li: &MemoryLocationIndex, rel: &str) -> Option<Hash> {
        li.get(&format!("/{}/{}", test_peer_id(), rel))
    }

    fn assert_capability_denied(r: &HandlerResult, label: &str) {
        assert_eq!(
            (
                r.status,
                entity_handler::decode_error_entity(&r.result)
                    .and_then(|(c, _)| c)
                    .as_deref()
            ),
            (403, Some("capability_denied")),
            "{label}"
        );
    }

    /// ⛔ G-20c-1 item 3 (EXTENSION-REVISION §9.5): checkout's and merge's
    /// binding writes are the CALLER'S — *"`check_caller_path("put", path, …)`
    /// … If any path is denied, the entire operation MUST fail — no partial
    /// writes."* A caller holding revision rights whose capability does not
    /// cover `put` at `data/foo` is refused `403 capability_denied`, and
    /// NOTHING moves: not the binding, and on fast-forward not the head either
    /// (it was written ahead of the bindings). A covering caller is the
    /// control. Before the fix every arm answered 200 and wrote `data/foo`.
    #[tokio::test]
    async fn a_checkout_or_merge_into_a_path_the_caller_may_not_put_writes_nothing() {
        let pid = test_peer_id();
        for covered in [true, false] {
            let cap = || {
                if covered {
                    row1_cap(&["/*/*"])
                } else {
                    put_denied_cap()
                }
            };
            // checkout: v1 on branch `feature`, v2 on main; check out feature.
            let (store, li) = make_stores();
            let handler = make_handler(store.clone(), li.clone());
            put_entity(store.as_ref(), li.as_ref(), "data/foo", "v1");
            handler
                .handle(&owner_ctx("commit", make_params("data/", vec![])))
                .await
                .unwrap();
            let branch = make_params(
                "data/",
                vec![
                    ("action", entity_ecf::text("create")),
                    ("name", entity_ecf::text("feature")),
                ],
            );
            handler.handle(&owner_ctx("branch", branch)).await.unwrap();
            put_entity(store.as_ref(), li.as_ref(), "data/foo", "v2");
            handler
                .handle(&owner_ctx("commit", make_params("data/", vec![])))
                .await
                .unwrap();
            let before = bound_at(&li, "data/foo");
            let checkout_head = rev_head_path(&pid, &test_ph("data/"));
            let head_before = li.get(&checkout_head);
            let mut ctx = owner_ctx(
                "checkout",
                make_params("data/", vec![("branch", entity_ecf::text("feature"))]),
            );
            arm_row1(&mut ctx, cap());
            let r = handler.handle(&ctx).await.unwrap();
            if covered {
                assert_eq!(r.status, STATUS_OK, "control: a covering caller checks out");
                assert_ne!(bound_at(&li, "data/foo"), before, "control: data/foo moved");
                assert_ne!(
                    li.get(&checkout_head),
                    head_before,
                    "control: the head moved"
                );
            } else {
                assert_capability_denied(&r, "checkout by a caller who may not put data/foo");
                assert_eq!(bound_at(&li, "data/foo"), before, "checkout wrote data/foo");
                // ⛔ Refused before the FIRST write (H-13, §9.5): the head
                // was bound ahead of the apply whose check refused.
                assert_eq!(
                    li.get(&checkout_head),
                    head_before,
                    "checkout moved the head"
                );
            }

            // merge, fast-forward: head at v1, merge v2.
            let (store, li) = make_stores();
            let handler = make_handler(store.clone(), li.clone());
            put_entity(store.as_ref(), li.as_ref(), "data/foo", "v1");
            let r1 = handler
                .handle(&owner_ctx("commit", make_params("data/", vec![])))
                .await
                .unwrap();
            let v1 = extract_version_hash(&r1.result);
            put_entity(store.as_ref(), li.as_ref(), "data/foo", "v2");
            let r2 = handler
                .handle(&owner_ctx("commit", make_params("data/", vec![])))
                .await
                .unwrap();
            let v2 = extract_version_hash(&r2.result);
            let head_path = rev_head_path(&pid, &test_ph("data/"));
            // -L Amendment 3 item 4: a version no reference reaches is outside
            // the history, so the side merged in is KEPT on a branch before
            // the head moves away from it (go's validator does the same).
            li.set(&rev_branch_path(&pid, &test_ph("data/"), "ahead"), v2);
            li.set(&head_path, v1);
            put_entity(store.as_ref(), li.as_ref(), "data/foo", "v1");
            let before = bound_at(&li, "data/foo");
            let params = Entity::new(
                "system/revision/merge-params",
                entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                    (entity_ecf::text("prefix"), entity_ecf::text("data/")),
                    (
                        entity_ecf::text("remote_version"),
                        entity_ecf::Value::Bytes(v2.to_bytes().to_vec()),
                    ),
                ])),
            )
            .unwrap();
            let mut ctx = owner_ctx("merge", params);
            arm_row1(&mut ctx, cap());
            let r = handler.handle(&ctx).await.unwrap();
            if covered {
                assert_eq!(
                    r.status, STATUS_OK,
                    "control: a covering caller fast-forwards"
                );
                assert_eq!(li.get(&head_path), Some(v2), "control: head moved to v2");
            } else {
                assert_capability_denied(&r, "fast-forward by a caller who may not put data/foo");
                assert_eq!(li.get(&head_path), Some(v1), "fast-forward moved head");
                assert_eq!(
                    bound_at(&li, "data/foo"),
                    before,
                    "fast-forward wrote data/foo"
                );
            }
        }
    }

    /// G-20c-1 item 3, the other two binding roads (§9.5's table): cherry-pick
    /// and revert. Same caller, same answer, `data/foo` unmoved.
    #[tokio::test]
    async fn a_cherry_pick_or_revert_into_a_path_the_caller_may_not_put_writes_nothing() {
        let pid = test_peer_id();
        for op in ["cherry-pick", "revert"] {
            let (store, li) = make_stores();
            let handler = make_handler(store.clone(), li.clone());
            put_entity(store.as_ref(), li.as_ref(), "data/foo", "original");
            handler
                .handle(&owner_ctx("commit", make_params("data/", vec![])))
                .await
                .unwrap();
            put_entity(store.as_ref(), li.as_ref(), "data/foo", "changed");
            let r2 = handler
                .handle(&owner_ctx("commit", make_params("data/", vec![])))
                .await
                .unwrap();
            let v2 = extract_version_hash(&r2.result);
            put_entity(store.as_ref(), li.as_ref(), "data/foo", "later");
            handler
                .handle(&owner_ctx("commit", make_params("data/", vec![])))
                .await
                .unwrap();
            let before = bound_at(&li, "data/foo");
            let params = Entity::new(
                &format!("system/revision/{op}-params"),
                entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                    (entity_ecf::text("prefix"), entity_ecf::text("data/")),
                    (
                        entity_ecf::text("version"),
                        entity_ecf::Value::Bytes(v2.to_bytes().to_vec()),
                    ),
                ])),
            )
            .unwrap();
            let mut ctx = owner_ctx(op, params);
            arm_row1(&mut ctx, put_denied_cap());
            let head_path = rev_head_path(&pid, &test_ph("data/"));
            let head_before = li.get(&head_path);
            let r = handler.handle(&ctx).await.unwrap();
            assert_capability_denied(&r, &format!("{op} by a caller who may not put data/foo"));
            assert_eq!(bound_at(&li, "data/foo"), before, "{op} wrote data/foo");
            // ⛔ H-13 / §9.5: refused BEFORE the first write — the head too.
            // The apply's own check ran after the head moved.
            assert_eq!(li.get(&head_path), head_before, "{op} moved the head");
        }
    }

    /// ⛔ K-34: a path whose strategy names a merge handler is DELEGATED (§5.3):
    /// `EXECUTE app/merge/test merge` with `{base, local, remote}`, and the
    /// handler's entity is what the path merges to — no conflict. It was a
    /// conflict entity for every such path, the delegation unbuilt. Peer-root
    /// (the owner) presents no capability; a caller presents its own.
    #[tokio::test]
    async fn a_path_whose_strategy_names_a_merge_handler_merges_to_what_the_handler_answers() {
        for as_caller in [false, true] {
            let (store, li) = make_stores();
            let handler = make_handler(store.clone(), li.clone());
            let (vr, base, local, remote) = k34_diverged(&handler, &store, &li).await;
            let merged = k34_merged();
            let seen = Arc::new(K34Calls::default());
            let mut ctx = h7_merge_ctx(vr, &[]);
            ctx.execute_fn = Some(k34_execute_fn(
                seen.clone(),
                store.clone(),
                merged.clone(),
                merged.content_hash,
            ));
            if as_caller {
                // §9.5: the caller's capability also covers the bindings the
                // merge writes, under `system/tree`.
                arm_row1(
                    &mut ctx,
                    k34_cap(&["system/revision", "app/merge/test", "system/tree"]),
                );
            }
            let r = handler.handle(&ctx).await.unwrap();
            assert_eq!(r.status, STATUS_OK, "as_caller={as_caller}");
            assert_eq!(
                h7_status(&r),
                "merged",
                "as_caller={as_caller}: the handler resolved f"
            );
            assert_eq!(
                li.get(&format!("/{}/data/f", test_peer_id())),
                Some(merged.content_hash),
                "as_caller={as_caller}: f is the handler's entity"
            );
            let calls = seen.calls.lock().unwrap();
            assert_eq!(calls.len(), 1, "as_caller={as_caller}: one delegation");
            let (h, op, params, presented) = &calls[0];
            assert_eq!((h.as_str(), op.as_str()), ("app/merge/test", "merge"));
            assert_eq!(
                *presented, as_caller,
                "the caller's capability is what is presented"
            );
            let v: ciborium::Value = ciborium::from_reader(params.as_slice()).unwrap();
            let field = |k: &str| {
                v.as_map()
                    .unwrap()
                    .iter()
                    .find(|(key, _)| key.as_text() == Some(k))
                    .and_then(|(_, v)| v.as_bytes().map(|b| Hash::from_bytes(b).unwrap()))
            };
            // The two sides are the MERGE's (normalized under the deterministic
            // order, K-33), so every peer asks the handler the same question.
            assert_eq!(
                field("base"),
                Some(base),
                "the merge-request names the base"
            );
            let mut sides = [field("local").unwrap(), field("remote").unwrap()];
            sides.sort();
            let mut want = [local, remote];
            want.sort();
            assert_eq!(sides, want, "the merge-request names both sides");
        }
    }

    /// ⛔ K-34 authority `[MUST, v3.11]`: the merge handler runs under the
    /// CALLER's capability, never the revision handler's grant. A caller whose
    /// capability reaches `system/revision` but not the merge handler, and a
    /// merge serving no caller at all, do not delegate: `f` stays a conflict
    /// entity and the handler is never dispatched.
    #[tokio::test]
    async fn a_merge_handler_the_caller_cannot_reach_is_not_dispatched() {
        for (label, principal) in [
            (
                "caller without the merge handler",
                Some(k34_cap(&["system/revision", "system/tree"])),
            ),
            ("no caller (row 2)", None),
        ] {
            let (store, li) = make_stores();
            let handler = make_handler(store.clone(), li.clone());
            let (vr, _, _, _) = k34_diverged(&handler, &store, &li).await;
            let merged = k34_merged();
            let seen = Arc::new(K34Calls::default());
            let mut ctx = h7_merge_ctx(vr, &[]);
            ctx.execute_fn = Some(k34_execute_fn(
                seen.clone(),
                store.clone(),
                merged.clone(),
                merged.content_hash,
            ));
            let row2 = principal.is_none();
            match principal {
                Some(p) => arm_row1(&mut ctx, p),
                None => ctx.peer_root = false,
            }
            let r = handler.handle(&ctx).await.unwrap();
            if row2 {
                // §9.5 + §6.3: a merge serving no caller has no authority for
                // its binding writes (*"if authority is null … DENY"*), so it
                // binds nothing — before G-20c-1 it bound them unchecked. Since
                // H-13 (KEPT §3f.5) the refusal is the operation's FIRST step,
                // ahead of the merge and of any delegation.
                assert_eq!(
                    (
                        r.status,
                        entity_handler::decode_error_entity(&r.result)
                            .and_then(|(c, _)| c)
                            .as_deref()
                    ),
                    (403, Some("capability_denied")),
                    "{label}: a merge with no caller writes no binding"
                );
            } else {
                assert_eq!(r.status, STATUS_OK, "{label}");
                assert_eq!(
                    h7_status(&r),
                    "merged_with_conflicts",
                    "{label}: f stays a conflict"
                );
            }
            assert!(
                seen.calls.lock().unwrap().is_empty(),
                "{label}: the merge handler was dispatched without the caller's authority"
            );
            assert_ne!(
                li.get(&format!("/{}/data/f", test_peer_id())),
                Some(merged.content_hash),
                "{label}: f took the undelegated handler's entity"
            );
        }
    }

    /// K-34, go's A-6 E4 dispositions 2 and 3: a handler that cannot be reached,
    /// or that resolves to an entity this peer does not hold, leaves the
    /// conflict entity — never a failed merge, never an unresolvable hash bound.
    #[tokio::test]
    async fn an_unreachable_or_unholdable_merge_handler_leaves_the_conflict() {
        for label in ["unreachable", "resolves to an entity not held"] {
            let (store, li) = make_stores();
            let handler = make_handler(store.clone(), li.clone());
            let (vr, _, _, _) = k34_diverged(&handler, &store, &li).await;
            let seen = Arc::new(K34Calls::default());
            let mut ctx = h7_merge_ctx(vr, &[]);
            ctx.peer_root = true;
            let merged = k34_merged();
            let unheld = Hash::new(0, [0xab; 32]);
            ctx.execute_fn = Some(if label == "unreachable" {
                Arc::new(|h: String, _op, _p, _o| {
                    Box::pin(
                        async move { Err(HandlerError::Internal(format!("no handler at {h}"))) },
                    )
                        as std::pin::Pin<Box<dyn std::future::Future<Output = _> + Send>>
                })
            } else {
                k34_execute_fn(seen.clone(), store.clone(), merged.clone(), unheld)
            });
            let r = handler.handle(&ctx).await.unwrap();
            assert_eq!(r.status, STATUS_OK, "{label}: not a failed merge");
            assert_eq!(h7_status(&r), "merged_with_conflicts", "{label}");
            let f = li.get(&format!("/{}/data/f", test_peer_id()));
            assert_ne!(f, Some(merged.content_hash), "{label}");
            assert_ne!(f, Some(unheld), "{label}: an unheld hash was bound");
        }
    }

    /// A stub remote that counts what it is asked for: `pull` must refuse a bad
    /// rule before it dials.
    fn h7_counting_execute_fn(
        calls: Arc<std::sync::atomic::AtomicUsize>,
    ) -> entity_handler::ExecuteFn {
        Arc::new(move |_h, _op, _p, _o| {
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async move { Err(HandlerError::Internal("the remote was dialled".into())) })
        })
    }

    fn h7_pull_ctx(rule: &[(&str, &str)]) -> HandlerContext {
        let mut extra = vec![("remote", entity_ecf::text(remote_peer_id()))];
        for (k, v) in rule {
            extra.push((*k, entity_ecf::text(*v)));
        }
        // The owner, as `h7_merge_ctx`.
        owner_ctx("pull", make_params("data/", extra))
    }

    /// `REV-PER-CALL-REJECTS` on `pull` (§3c.3 item 4): *"before anything is
    /// fetched or merged"*. Two steps fail on every input: the remote is
    /// reachable (a counting stub), and the rule is outside §2.3's tables. The
    /// answer is the rule's `400 invalid_strategy` and the stub saw **zero**
    /// calls — the merge would refuse it too, but only after the dial; only the
    /// count tells the two sites apart. The valid twin dials.
    ///
    /// Falsified: `handle_pull`'s `per_call_rule_or_refusal` call removed → RED:
    /// the stub is dialled and the answer is the dial's `503 service_unavailable`.
    #[tokio::test]
    async fn h7_pull_refuses_a_bad_rule_before_it_fetches() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        for rule in [
            &[("deletion_resolution", "keep-both")][..],
            &[("deletion_resolution", "lww")][..],
            &[("strategy", "handler")][..],
            &[("strategy", "not-a-strategy")][..],
        ] {
            let mut ctx = h7_pull_ctx(rule);
            ctx.execute_fn = Some(h7_counting_execute_fn(calls.clone()));
            let r = handler.handle(&ctx).await.unwrap();
            assert_eq!(
                (r.status, h7_code(&r).as_deref()),
                (STATUS_BAD_REQUEST, Some("invalid_strategy")),
                "pull carrying {rule:?}"
            );
            assert_eq!(
                calls.load(std::sync::atomic::Ordering::SeqCst),
                0,
                "pull carrying {rule:?} dialled the remote before refusing the rule"
            );
        }
        let mut ctx = h7_pull_ctx(&[("deletion_resolution", "deletion-wins")]);
        ctx.execute_fn = Some(h7_counting_execute_fn(calls.clone()));
        let r = handler.handle(&ctx).await.unwrap();
        // The stub fails the dial: §3o.1's no-responder answer.
        assert_eq!(
            (r.status, h7_code(&r).as_deref()),
            (
                entity_handler::STATUS_UNAVAILABLE,
                Some("service_unavailable")
            ),
            "the valid twin reaches the stub"
        );
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// An `execute_fn` that routes `pull`'s outbound `fetch` / `fetch-entities`
    /// to a second, real `RevisionHandler` over its own stores — the remote.
    fn h7_route_to(remote: Arc<RevisionHandler>) -> entity_handler::ExecuteFn {
        Arc::new(move |_h, op, params, _o| {
            let remote = remote.clone();
            Box::pin(async move { remote.handle(&owner_ctx(&op, params)).await })
        })
    }

    /// Two peers that share `v0`, then diverge: the remote edits `f` (or `a.md`)
    /// and the local deletes `f` (or edits `b`). Version identity is `{root,
    /// parents}`, so committing the same bytes on both yields the same `v0`.
    async fn h7_two_peers(
        delete: bool,
    ) -> (
        RevisionHandler,
        Arc<MemoryLocationIndex>,
        Arc<RevisionHandler>,
    ) {
        let (rs, rl) = make_stores();
        let remote = Arc::new(make_handler(rs.clone(), rl.clone()));
        let (ls, ll) = make_stores();
        let local = make_handler(ls.clone(), ll.clone());
        let (edited, other) = if delete {
            ("data/f", "data/s")
        } else {
            ("data/a.md", "data/b")
        };
        for (s, l, h) in [(&rs, &rl, remote.as_ref()), (&ls, &ll, &local)] {
            put_entity(s.as_ref(), l.as_ref(), edited, "base");
            put_entity(s.as_ref(), l.as_ref(), other, "other");
            h7_commit(h).await;
        }
        assert_eq!(
            h7_head(&rl),
            h7_head(&ll),
            "setup: both peers hold the same v0"
        );
        put_entity(rs.as_ref(), rl.as_ref(), edited, "remote-edit");
        h7_commit(&remote).await;
        if delete {
            ll.remove(&format!("/{}/{}", test_peer_id(), edited));
        } else {
            // Both sides edit `a.md`, so a strategy decides it — a one-sided
            // edit never reaches one (§4.4.4, K-72).
            put_entity(ls.as_ref(), ll.as_ref(), edited, "local-edit");
            put_entity(ls.as_ref(), ll.as_ref(), other, "local-edit");
        }
        h7_commit(&local).await;
        (local, ll, remote)
    }

    /// Two peers that share `v0`; then the remote adds `extra` leaves and the
    /// local edits `b`. The local's `pull` must receive every new leaf.
    async fn deferring_two_peers(
        extra: usize,
    ) -> (
        RevisionHandler,
        Arc<MemoryLocationIndex>,
        Arc<RevisionHandler>,
        Vec<Hash>,
    ) {
        let (local, ll, remote, _rl, leaves) =
            deferring_two_peers_at(extra, entity_handler::DEFAULT_RESPONSE_FRAME_BUDGET).await;
        (local, ll, remote, leaves)
    }

    /// [`deferring_two_peers`], the remote's own `fetch-entities` bounded at
    /// `budget`; the remote's index too.
    async fn deferring_two_peers_at(
        extra: usize,
        budget: u64,
    ) -> (
        RevisionHandler,
        Arc<MemoryLocationIndex>,
        Arc<RevisionHandler>,
        Arc<MemoryLocationIndex>,
        Vec<Hash>,
    ) {
        let (rs, rl) = make_stores();
        let remote = Arc::new(make_handler(rs.clone(), rl.clone()).with_frame_budget(budget));
        let (ls, ll) = make_stores();
        let local = make_handler(ls.clone(), ll.clone());
        for (s, l, h) in [(&rs, &rl, remote.as_ref()), (&ls, &ll, &local)] {
            put_entity(s.as_ref(), l.as_ref(), "data/a", "base");
            put_entity(s.as_ref(), l.as_ref(), "data/b", "other");
            h7_commit(h).await;
        }
        let leaves = (0..extra)
            .map(|i| {
                put_entity(
                    rs.as_ref(),
                    rl.as_ref(),
                    &format!("data/n{i}"),
                    &format!("n{i}"),
                )
            })
            .collect();
        h7_commit(&remote).await;
        put_entity(ls.as_ref(), ll.as_ref(), "data/b", "local-edit");
        h7_commit(&local).await;
        (local, ll, remote, rl, leaves)
    }

    /// The remote, behind a responder that stops at a frame budget of
    /// `per_response` entities on `fetch-entities`: what it serves past that is
    /// listed in `deferred`, and `too_large` is answered in `missing` and
    /// `too_large` (the `deferred` proposal DRAFT 2, D-1, D-5). Records every
    /// `fetch-entities` request.
    fn deferring_route(
        remote: Arc<RevisionHandler>,
        per_response: usize,
        too_large: Option<Hash>,
        asks: Arc<std::sync::Mutex<Vec<Vec<Hash>>>>,
    ) -> entity_handler::ExecuteFn {
        let route = h7_route_to(remote);
        Arc::new(move |h, op, params, o| {
            let fetch = route(h, op.clone(), params.clone(), o);
            let asks = asks.clone();
            Box::pin(async move {
                let r = fetch.await?;
                if op != "fetch-entities" || r.status != STATUS_OK {
                    return Ok(r);
                }
                let (_, _, asked) = decode_fetch_entities_params(&params.data).unwrap();
                asks.lock().unwrap().push(asked.clone());
                let (_, included) = decode_envelope(&r.result.data).unwrap();
                let held: std::collections::HashMap<Hash, Entity> = included.into_iter().collect();
                let (mut found, mut missing, mut deferred, mut big) =
                    (Vec::new(), Vec::new(), Vec::new(), Vec::new());
                let mut served = std::collections::HashMap::new();
                for h in asked {
                    match held.get(&h) {
                        _ if Some(h) == too_large => {
                            missing.push(h);
                            big.push(h);
                        }
                        Some(e) if found.len() < per_response => {
                            found.push(h);
                            served.insert(h, e.clone());
                        }
                        Some(_) => deferred.push(h),
                        None => missing.push(h),
                    }
                }
                let list = |hs: &[Hash]| {
                    entity_ecf::Value::Array(
                        hs.iter()
                            .map(|h| entity_ecf::Value::Bytes(h.to_bytes().to_vec()))
                            .collect(),
                    )
                };
                let mut fields = vec![
                    (entity_ecf::text("found"), list(&found)),
                    (entity_ecf::text("missing"), list(&missing)),
                ];
                if !deferred.is_empty() {
                    fields.push((entity_ecf::text("deferred"), list(&deferred)));
                }
                if !big.is_empty() {
                    fields.push((entity_ecf::text("too_large"), list(&big)));
                }
                let root = Entity::new(
                    "system/revision/fetch-entities-result",
                    entity_ecf::to_ecf(&entity_ecf::Value::Map(fields)),
                )
                .unwrap();
                Ok(HandlerResult::ok(build_envelope_result(root, served)))
            })
        })
    }

    /// ⛔ **A `pull` completes a closure its remote defers one entity at a
    /// time** (the `deferred` proposal DRAFT 2, D-2, D-4): 40 new leaves over a
    /// responder that serves one per `fetch-entities` take more than 40 rounds.
    /// Each round makes progress, and the pull merges every leaf.
    ///
    /// Mutation run: the round loop bounded at 32 rounds again → RED (a `502`,
    /// *did not arrive whole*; `incomplete_walk` since R4).
    #[tokio::test]
    async fn a_pull_completes_a_closure_deferred_one_entity_per_response() {
        let (local, ll, remote, leaves) = deferring_two_peers(40).await;
        let asks = Arc::default();
        let mut ctx = h7_pull_ctx(&[]);
        ctx.execute_fn = Some(deferring_route(remote, 1, None, asks));
        let r = local.handle(&ctx).await.unwrap();
        assert_eq!(r.status, STATUS_OK, "{:?}", status_and_code(&r));
        let head = h7_head(&ll).unwrap();
        let bound = local.get_version_bindings(head).await.unwrap();
        for (i, h) in leaves.iter().enumerate() {
            assert_eq!(bound.get(&format!("n{i}")), Some(h), "n{i} was not merged");
        }
    }

    /// The remote's own answer to a `fetch-entities` for `hashes` against its
    /// head at `data/`: the result's lists, by name.
    async fn fetch_lists(
        remote: &RevisionHandler,
        rl: &MemoryLocationIndex,
        hashes: &[Hash],
    ) -> std::collections::HashMap<String, Vec<Hash>> {
        let head = h7_head(rl).unwrap();
        let version = remote.content_store.load(&head).await.unwrap().unwrap();
        let root = decode_revision_entry(&version).unwrap().root;
        let params = build_fetch_entities_params_entity("data/", root, hashes).unwrap();
        let r = remote
            .handle(&owner_ctx("fetch-entities", params))
            .await
            .unwrap();
        assert_eq!(r.status, STATUS_OK, "{:?}", status_and_code(&r));
        let (root_entity, _) = decode_envelope(&r.result.data).unwrap();
        ["found", "missing", "deferred", "too_large"]
            .into_iter()
            .map(|k| (k.to_string(), hash_list_field(&root_entity.data, k)))
            .collect()
    }

    /// ⛔ **DEFER-FETCH-ENTITIES at the responder** (the `deferred` proposal
    /// DRAFT 2, D-1): `fetch-entities` respects its frame budget. Over it, a
    /// request-order prefix is `found`, every other servable hash `deferred`,
    /// and nothing it serves is `missing`. And a `pull` from that bounded
    /// remote — a real responder, not a rewritten answer — merges every leaf.
    ///
    /// Mutation run: the `Placement::Defer` arm in `handle_fetch_entities`
    /// replaced by `Include` → RED (unbounded: nothing deferred); pushing to
    /// `missing` instead → RED (the pull is short).
    #[tokio::test]
    async fn a_bounded_fetch_entities_defers_and_a_pull_from_it_completes() {
        let (local, ll, remote, rl, leaves) = deferring_two_peers_at(40, 2048).await;
        let lists = fetch_lists(&remote, &rl, &leaves).await;
        assert!(!lists["found"].is_empty(), "progress");
        assert!(
            !lists["deferred"].is_empty(),
            "control: the budget bounds it"
        );
        assert!(
            lists["missing"].is_empty(),
            "a servable hash is never missing"
        );
        assert_eq!(lists["found"], leaves[..lists["found"].len()], "a prefix");
        assert_eq!(
            lists["deferred"],
            leaves[lists["found"].len()..],
            "the rest"
        );

        let mut ctx = h7_pull_ctx(&[]);
        ctx.execute_fn = Some(h7_route_to(remote));
        let r = local.handle(&ctx).await.unwrap();
        assert_eq!(r.status, STATUS_OK, "{:?}", status_and_code(&r));
        let bound = local
            .get_version_bindings(h7_head(&ll).unwrap())
            .await
            .unwrap();
        for (i, h) in leaves.iter().enumerate() {
            assert_eq!(bound.get(&format!("n{i}")), Some(h), "n{i} was not merged");
        }
    }

    /// ⛔ **DEFER-TERMINAL + DEFER-TOO-LARGE at `fetch-entities`** (D-1, D-5):
    /// a hash not in the snapshot is `missing` and never `deferred`, before and
    /// after the budget fills; an entity alone over the budget is `missing` +
    /// `too_large`, and the response goes on past it.
    #[tokio::test]
    async fn fetch_entities_says_too_large_and_never_defers_what_it_does_not_serve() {
        let (_local, _ll, remote, rl, leaves) = deferring_two_peers_at(12, 900).await;
        let stranger = Entity::new("system/peer", b"\x40".to_vec())
            .unwrap()
            .content_hash;
        let mut ask = vec![stranger];
        ask.extend(&leaves);
        ask.push(stranger);
        let lists = fetch_lists(&remote, &rl, &ask).await;
        assert!(!lists["deferred"].is_empty(), "control: the budget filled");
        assert_eq!(lists["missing"], vec![stranger, stranger]);
        assert!(!lists["deferred"].contains(&stranger));
        assert_eq!(
            lists["found"].len() + lists["missing"].len() + lists["deferred"].len(),
            ask.len(),
            "every requested hash in exactly one list"
        );

        let tiny = RevisionHandler::new(
            remote.content_store.clone(),
            remote.location_index.clone(),
            test_peer_id(),
        )
        .with_frame_budget(64 + 2 * entity_handler::HASH_LIST_ENTRY_COST);
        let lists = fetch_lists(&tiny, &rl, &leaves[..2]).await;
        assert_eq!(lists["too_large"], leaves[..2], "alone over the budget");
        assert_eq!(lists["missing"], leaves[..2]);
        assert!(lists["found"].is_empty() && lists["deferred"].is_empty());
    }

    /// ⛔ **`too_large` ends the `pull` on this connection and says so** (D-5):
    /// one new leaf is too large for the connection. The answer is `502
    /// entity_too_large` (DRAFT 3) naming it, and no request after the one that
    /// answered it names it again.
    ///
    /// Mutation run: the `too_large` check in `handle_pull` removed → RED
    /// (asked twice; the message is *did not arrive whole*).
    #[tokio::test]
    async fn a_pull_stops_at_a_too_large_entity_and_does_not_ask_again() {
        let (local, _ll, remote, leaves) = deferring_two_peers(3).await;
        let big = leaves[1];
        let asks: Arc<std::sync::Mutex<Vec<Vec<Hash>>>> = Arc::default();
        let mut ctx = h7_pull_ctx(&[]);
        ctx.execute_fn = Some(deferring_route(remote, usize::MAX, Some(big), asks.clone()));
        let r = local.handle(&ctx).await.unwrap();
        assert_eq!(
            status_and_code(&r),
            (STATUS_BAD_GATEWAY, Some("entity_too_large".to_string())),
            "DRAFT 3 D-5: distinct from the `incomplete_walk` of a trie that did not arrive"
        );
        let message = decode_result_field(&r.result, "message")
            .and_then(|v| v.as_text().map(str::to_string))
            .unwrap_or_default();
        assert!(
            message.contains("too large") && message.contains(&big.to_string()),
            "the refusal does not say why: {message}"
        );
        let asks = asks.lock().unwrap();
        assert_eq!(
            asks.iter().filter(|a| a.contains(&big)).count(),
            1,
            "the too-large leaf was asked for again: {asks:?}"
        );
    }

    /// `REV-PULL-PER-CALL-RULE` (§3c.4) and §3c.3 item 1 — **`pull` forwards
    /// both halves to its merge, unchanged.** Two real handlers, the follower's
    /// outbound fetch routed to the remote's. Under a match-all
    /// `preserve-on-conflict` config, a `pull` carrying `deletion-wins` resolves
    /// the delete-against-edit as a delete; the same pull without it keeps the
    /// edit. Under a `*.md` `manual` config, a `pull` carrying `source-wins`
    /// merges a divergent `.md` edit; without it, a conflict.
    ///
    /// This is the row go's `4e3df87` said it had and did not (`7df2c2c`): the
    /// merge's own override and pull's refusal are each covered above, and
    /// neither can see a `pull` that validates the rule and then drops it.
    ///
    /// Falsified: the two `merge_fields.push` lines in `handle_pull` removed →
    /// RED on both forwarding arms.
    #[tokio::test]
    async fn h7_pull_forwards_the_per_call_rule_to_its_merge() {
        let marker = entity_entity::canonical_deletion_marker_hash();
        for (rule, want_deleted) in [
            (&[][..], false),
            (&[("deletion_resolution", "deletion-wins")][..], true),
        ] {
            let (local, ll, remote) = h7_two_peers(true).await;
            h7_merge_config(&local, "*", None, Some("preserve-on-conflict")).await;
            let mut ctx = h7_pull_ctx(rule);
            ctx.execute_fn = Some(h7_route_to(remote));
            let r = local.handle(&ctx).await.unwrap();
            // Status and merge-result status asserted apart: `merged` is a
            // result value, not a refusal code, and the vocabulary gate reads
            // a `STATUS_*` constant followed by a literal as an emit site.
            assert_eq!(r.status, STATUS_OK, "pull {rule:?}");
            assert_eq!(h7_status(&r), "merged", "pull {rule:?}");
            let f = local
                .get_version_bindings(h7_head(&ll).unwrap())
                .await
                .unwrap()
                .get("f")
                .copied();
            assert_eq!(
                f == Some(marker),
                want_deleted,
                "pull carrying {rule:?} under a match-all preserve-on-conflict config: \
                 f = {f:?} — pull forwards deletion_resolution to its merge (§3c.3 item 1)"
            );
        }
        for (rule, want) in [
            (&[][..], "merged_with_conflicts"),
            (&[("strategy", "source-wins")][..], "merged"),
        ] {
            let (local, _ll, remote) = h7_two_peers(false).await;
            h7_merge_config(&local, "*.md", Some("manual"), None).await;
            let mut ctx = h7_pull_ctx(rule);
            ctx.execute_fn = Some(h7_route_to(remote));
            let r = local.handle(&ctx).await.unwrap();
            assert_eq!(
                (r.status, h7_status(&r).as_str()),
                (STATUS_OK, want),
                "pull carrying {rule:?} under a *.md manual config — pull forwards \
                 strategy to its merge (§3c.3 item 1)"
            );
        }
    }

    // -----------------------------------------------------------------------
    // B-530 (REVISION track R1, `DESIGN-2026-12-10-b`), against landed 3.17: a
    // prefix with no head is §4.4.4's first-ever sync, and the default
    // three-way merges by field (§5.2). Every row drives `handler.handle`.
    // -----------------------------------------------------------------------

    /// A map entity of `fields` at `path`, bound in the live tree.
    fn b530_put_map(
        store: &dyn ContentStore,
        li: &dyn LocationIndex,
        path: &str,
        fields: &[(&str, entity_ecf::Value)],
    ) -> Hash {
        let entity = b530_map("test/doc", fields);
        let hash = store.put(entity).unwrap();
        li.set(&format!("/{}/{}", test_peer_id(), path), hash);
        hash
    }

    fn b530_map(ty: &str, fields: &[(&str, entity_ecf::Value)]) -> Entity {
        let data = entity_ecf::to_ecf(&entity_ecf::map_from_iter(
            fields.iter().map(|(k, v)| (k.to_string(), v.clone())),
        ));
        Entity::new(ty, data).unwrap()
    }

    fn b530_text(s: &str) -> entity_ecf::Value {
        entity_ecf::text(s)
    }

    /// Two branches off `v0 = {doc: base}` on one handler: the remote commits
    /// `remote`, the local `local`. Head is left at the local branch; returns
    /// the remote branch's version.
    async fn b530_diverge(
        handler: &RevisionHandler,
        store: &MemoryContentStore,
        li: &MemoryLocationIndex,
        base: &[(&str, entity_ecf::Value)],
        local: &[(&str, entity_ecf::Value)],
        remote: &[(&str, entity_ecf::Value)],
    ) -> Hash {
        b530_put_map(store, li, "data/doc", base);
        put_entity(store, li, "data/other", "stable");
        let v0 = h7_commit(handler).await;
        b530_put_map(store, li, "data/doc", remote);
        let vr = h7_commit(handler).await;
        li.set(&rev_head_path(&test_peer_id(), &test_ph("data/")), v0);
        b530_put_map(store, li, "data/doc", local);
        h7_commit(handler).await;
        vr
    }

    /// What the merge left bound at `data/doc`, read from the merge's own
    /// version (the bytes the peer committed, not the status).
    async fn b530_doc_in_head(handler: &RevisionHandler, li: &MemoryLocationIndex) -> Option<Hash> {
        let head = h7_head(li)?;
        handler
            .get_version_bindings(head)
            .await
            .unwrap()
            .get("doc")
            .copied()
    }

    /// `REV-FIRST-SYNC` (§4.4.4, landed): a `pull` into a prefix with no head
    /// fast-forwards from the empty trie — head is the remote's version, the
    /// live tree binds its paths, a path the remote's version DELETED is not
    /// bound, and a live path neither trie names is left alone (in-flight,
    /// §4.4.4's transcription invariant).
    ///
    /// Falsified: `merge_supplied`'s pre-admission `400 no_head` restored →
    /// RED (`(400, no_head)`); the `None` baseline taken as the live tree →
    /// RED on `untracked`.
    #[tokio::test]
    async fn b530_a_pull_into_a_prefix_with_no_head_fast_forwards_from_the_empty_trie() {
        let (rs, rl) = make_stores();
        let remote = Arc::new(make_handler(rs.clone(), rl.clone()));
        put_entity(rs.as_ref(), rl.as_ref(), "data/a", "a");
        put_entity(rs.as_ref(), rl.as_ref(), "data/gone", "soon deleted");
        h7_commit(&remote).await;
        let b = put_entity(rs.as_ref(), rl.as_ref(), "data/b", "b");
        rl.remove(&format!("/{}/data/gone", test_peer_id()));
        let remote_head = h7_commit(&remote).await;
        let a = rl.get(&format!("/{}/data/a", test_peer_id())).unwrap();

        let (ls, ll) = make_stores();
        let local = make_handler(ls.clone(), ll.clone());
        let untracked = put_entity(ls.as_ref(), ll.as_ref(), "data/untracked", "mine");
        assert_eq!(h7_head(&ll), None, "setup: the local prefix has no head");

        let mut ctx = h7_pull_ctx(&[]);
        ctx.execute_fn = Some(h7_route_to(remote));
        let r = local.handle(&ctx).await.unwrap();
        assert_eq!(
            (r.status, h7_code(&r)),
            (STATUS_OK, None),
            "a first pull is not refused"
        );
        assert_eq!(h7_status(&r), "fast_forward");
        assert_eq!(
            h7_head(&ll),
            Some(remote_head),
            "head is the remote's version"
        );
        let at = |p: &str| ll.get(&format!("/{}/data/{p}", test_peer_id()));
        assert_eq!(
            (at("a"), at("b")),
            (Some(a), Some(b)),
            "the remote's paths are bound"
        );
        assert_eq!(at("gone"), None, "a path the remote deleted is not bound");
        assert_eq!(
            at("untracked"),
            Some(untracked),
            "a live path neither trie names is kept"
        );
    }

    /// `merge` with no head and nothing supplied is refused by ADMISSION,
    /// `404 version_not_found`, as any version outside the history is — never
    /// `400 no_head`, which is cherry-pick's and revert's. Two steps fail on
    /// this input (no head; version not held), and the answer is admission's.
    #[tokio::test]
    async fn b530_a_merge_with_no_head_is_refused_by_admission_never_no_head() {
        let (store, li) = make_stores();
        let handler = make_handler(store, li);
        let r = handler
            .handle(&h7_merge_ctx(Hash::compute("test/type", b"\x00"), &[]))
            .await
            .unwrap();
        assert_eq!(
            (r.status, h7_code(&r).as_deref()),
            (STATUS_NOT_FOUND, Some("version_not_found"))
        );
    }

    /// §4.4.15/§4.4.16: cherry-pick and revert onto a prefix with no head
    /// answer `400 no_head` — the code they own. The version is admitted (the
    /// active branch keeps it in the history), so the head is the one step
    /// that fails. It was `400 invalid_params`: the status agreed and the code
    /// did not, which only the pair sees.
    #[tokio::test]
    async fn b530_cherry_pick_and_revert_with_no_head_are_400_no_head() {
        for op in ["cherry-pick", "revert"] {
            let (store, li) = make_stores();
            let handler = make_handler(store.clone(), li.clone());
            put_entity(store.as_ref(), li.as_ref(), "data/a", "a0");
            h7_commit(&handler).await;
            put_entity(store.as_ref(), li.as_ref(), "data/a", "a1");
            let v1 = h7_commit(&handler).await;
            li.remove(&rev_head_path(&test_peer_id(), &test_ph("data/")));
            let params = make_params(
                "data/",
                vec![("version", entity_ecf::Value::Bytes(v1.to_bytes().to_vec()))],
            );
            let r = handler.handle(&owner_ctx(op, params)).await.unwrap();
            assert_eq!(
                (r.status, h7_code(&r).as_deref()),
                (STATUS_BAD_REQUEST, Some("no_head")),
                "{op}"
            );
        }
    }

    /// §4.4.4: a dry-run fast-forward answers `fast_forward` with the version,
    /// and moves nothing. It answered `would_merge`, which §4.4.4 gives only
    /// the three-way arm.
    #[tokio::test]
    async fn b530_a_dry_run_fast_forward_answers_fast_forward_and_moves_nothing() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        put_entity(store.as_ref(), li.as_ref(), "data/a", "a0");
        let v0 = h7_commit(&handler).await;
        let a1 = put_entity(store.as_ref(), li.as_ref(), "data/a", "a1");
        let v1 = h7_commit(&handler).await;
        li.set(&rev_head_path(&test_peer_id(), &test_ph("data/")), v0);
        let a0 = put_entity(store.as_ref(), li.as_ref(), "data/a", "a0");
        // `dry_run` is a bool on the wire, so the params are built here.
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("prefix"), entity_ecf::text("data/")),
            (
                entity_ecf::text("remote_version"),
                entity_ecf::Value::Bytes(v1.to_bytes().to_vec()),
            ),
            (entity_ecf::text("dry_run"), entity_ecf::Value::Bool(true)),
        ]));
        let ctx = owner_ctx(
            "merge",
            Entity::new("system/revision/merge-params", data).unwrap(),
        );
        let r = handler.handle(&ctx).await.unwrap();
        assert_eq!(r.status, STATUS_OK);
        assert_eq!(h7_status(&r), "fast_forward");
        assert_eq!(h7_head(&li), Some(v0), "a dry run moves no head");
        let live = li.get(&format!("/{}/data/a", test_peer_id()));
        assert_eq!(live, Some(a0), "a dry run binds nothing");
        assert_ne!(live, Some(a1));
    }

    /// `REV-THREE-WAY-FIELDS`' same-side half (§5.1 step 3 → §5.2): one entity
    /// changed in DIFFERENT fields on the two sides merges by field — status
    /// `merged`, no conflict entity, and the path binds exactly the entity
    /// `{title: remote's, body: local's}`, authored under the home format.
    ///
    /// Falsified: the `ThreeWay` arm's `three_way_fields` call removed → RED
    /// (`merged_with_conflicts`, the local entity bound).
    #[tokio::test]
    async fn b530_a_three_way_merge_of_one_entity_changed_in_different_fields_merges_by_field() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let t = b530_text;
        let vr = b530_diverge(
            &handler,
            &store,
            &li,
            &[("title", t("t0")), ("body", t("b0"))],
            &[("title", t("t0")), ("body", t("b-local"))],
            &[("title", t("t-remote")), ("body", t("b0"))],
        )
        .await;
        let r = handler.handle(&h7_merge_ctx(vr, &[])).await.unwrap();
        assert_eq!(r.status, STATUS_OK);
        assert_eq!(h7_status(&r), "merged");
        let want = b530_map(
            "test/doc",
            &[("title", t("t-remote")), ("body", t("b-local"))],
        );
        assert_eq!(
            b530_doc_in_head(&handler, &li).await,
            Some(want.content_hash)
        );
        assert_eq!(
            li.get(&format!("/{}/data/doc", test_peer_id())),
            Some(want.content_hash),
            "the live tree binds the merged entity"
        );
        assert!(
            store.load(&want.content_hash).await.unwrap().is_some(),
            "the merged entity is held"
        );
        let conflicts = format!(
            "/{}/system/revision/{}/conflicts/",
            test_peer_id(),
            test_ph("data/")
        );
        assert!(
            entity_store::scan_all(li.as_ref(), &conflicts)
                .await
                .unwrap()
                .is_empty(),
            "no conflict entity"
        );
    }

    /// The control: one FIELD changed two ways is still a conflict, and the
    /// local entity stays bound.
    #[tokio::test]
    async fn b530_the_same_field_changed_two_ways_still_conflicts() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let t = b530_text;
        let local = [("title", t("t-local")), ("body", t("b0"))];
        let vr = b530_diverge(
            &handler,
            &store,
            &li,
            &[("title", t("t0")), ("body", t("b0"))],
            &local,
            &[("title", t("t-remote")), ("body", t("b0"))],
        )
        .await;
        let r = handler.handle(&h7_merge_ctx(vr, &[])).await.unwrap();
        assert_eq!(r.status, STATUS_OK);
        assert_eq!(h7_status(&r), "merged_with_conflicts");
        // A conflict keeps the side `merge_order: deterministic` ranks first
        // (§2.4): one of the two entities as they were, never a merged one.
        let sides = [
            b530_map("test/doc", &local).content_hash,
            b530_map("test/doc", &[("title", t("t-remote")), ("body", t("b0"))]).content_hash,
        ];
        let got = b530_doc_in_head(&handler, &li).await.unwrap();
        assert!(sides.contains(&got), "{got:?} is neither side");
    }

    /// `A-RV-1`: a key one side REMOVED and the other left alone is absent
    /// from the merged data — never written `null` (§4.4.4's null = absent;
    /// one value, one encoding). Local drops `note`, remote edits `title`.
    #[tokio::test]
    async fn b530_a_field_removed_on_one_side_is_omitted() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let t = b530_text;
        let vr = b530_diverge(
            &handler,
            &store,
            &li,
            &[("title", t("t0")), ("note", t("n0"))],
            &[("title", t("t0"))],
            &[("title", t("t-remote")), ("note", t("n0"))],
        )
        .await;
        let r = handler.handle(&h7_merge_ctx(vr, &[])).await.unwrap();
        assert_eq!(r.status, STATUS_OK);
        assert_eq!(h7_status(&r), "merged");
        let want = b530_map("test/doc", &[("title", t("t-remote"))]);
        assert_eq!(
            b530_doc_in_head(&handler, &li).await,
            Some(want.content_hash)
        );
    }

    /// R-7's **null arm** (Am. 1 §11.1): a key bound to `null` is not a removed
    /// key. Local binds `note` to null, remote removes it: two different
    /// changes to one key, so the path is not resolved — a conflict.
    #[tokio::test]
    async fn b530_a_key_bound_to_null_against_a_removal_conflicts() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let t = b530_text;
        let vr = b530_diverge(
            &handler,
            &store,
            &li,
            &[("title", t("t0")), ("note", t("n0"))],
            &[("title", t("t0")), ("note", entity_ecf::Value::Null)],
            &[("title", t("t0"))],
        )
        .await;
        let r = handler.handle(&h7_merge_ctx(vr, &[])).await.unwrap();
        assert_eq!(r.status, STATUS_OK);
        assert_eq!(h7_status(&r), "merged_with_conflicts");
    }

    /// R-7's **type arm** (Am. 1 §11.1 item 2): both sides change the entity in
    /// different fields and one also changes its TYPE. A field means what its
    /// type says, so there is no field merge across types: a conflict, never a
    /// merged entity of either type.
    #[tokio::test]
    async fn b530_a_type_change_on_one_side_is_never_merged_by_field() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let t = b530_text;
        let doc = format!("/{}/data/doc", test_peer_id());
        let bind = |ty: &str, f: &[(&str, entity_ecf::Value)]| {
            li.set(&doc, store.put(b530_map(ty, f)).unwrap());
        };
        bind("test/doc", &[("title", t("t0")), ("body", t("b0"))]);
        put_entity(store.as_ref(), li.as_ref(), "data/other", "stable");
        let v0 = h7_commit(&handler).await;
        bind(
            "test/other-type",
            &[("title", t("t-remote")), ("body", t("b0"))],
        );
        let vr = h7_commit(&handler).await;
        li.set(&rev_head_path(&test_peer_id(), &test_ph("data/")), v0);
        bind("test/doc", &[("title", t("t0")), ("body", t("b-local"))]);
        h7_commit(&handler).await;
        let r = handler.handle(&h7_merge_ctx(vr, &[])).await.unwrap();
        assert_eq!(r.status, STATUS_OK);
        assert_eq!(h7_status(&r), "merged_with_conflicts");
        for ty in ["test/doc", "test/other-type"] {
            let merged = b530_map(ty, &[("title", t("t-remote")), ("body", t("b-local"))]);
            assert_ne!(
                b530_doc_in_head(&handler, &li).await,
                Some(merged.content_hash),
                "merged by field as {ty}"
            );
        }
    }

    /// Am. 1 §11.1 item 4: a dry run's field merge **stores no merged entity**.
    /// The same merge applied stores it (the control).
    #[tokio::test]
    async fn b530_a_dry_run_three_way_stores_no_merged_entity() {
        let t = b530_text;
        let merged = b530_map(
            "test/doc",
            &[("title", t("t-remote")), ("body", t("b-local"))],
        );
        for dry in [true, false] {
            let (store, li) = make_stores();
            let handler = make_handler(store.clone(), li.clone());
            let vr = b530_diverge(
                &handler,
                &store,
                &li,
                &[("title", t("t0")), ("body", t("b0"))],
                &[("title", t("t0")), ("body", t("b-local"))],
                &[("title", t("t-remote")), ("body", t("b0"))],
            )
            .await;
            let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                (entity_ecf::text("prefix"), entity_ecf::text("data/")),
                (
                    entity_ecf::text("remote_version"),
                    entity_ecf::Value::Bytes(vr.to_bytes().to_vec()),
                ),
                (entity_ecf::text("dry_run"), entity_ecf::Value::Bool(dry)),
            ]));
            let ctx = owner_ctx(
                "merge",
                Entity::new("system/revision/merge-params", data).unwrap(),
            );
            let r = handler.handle(&ctx).await.unwrap();
            assert_eq!(r.status, STATUS_OK);
            assert_eq!(
                h7_status(&r),
                if dry { "would_merge" } else { "merged" },
                "dry={dry}"
            );
            assert_eq!(
                store.has(&merged.content_hash),
                !dry,
                "dry={dry}: the merged entity is stored only by a merge that applies"
            );
        }
    }

    /// Every road to the three-way strategy merges by field (*"a step wired
    /// into one road does not run on another"*): a per-path config naming
    /// `three-way`, a per-type config naming it, and a per-call `strategy:
    /// three-way`. Each was a conflict before the field merge.
    #[tokio::test]
    async fn b530_field_merge_runs_on_every_three_way_road() {
        let t = b530_text;
        let want = b530_map(
            "test/doc",
            &[("title", t("t-remote")), ("body", t("b-local"))],
        );
        for road in ["path-config", "type-config", "per-call"] {
            let (store, li) = make_stores();
            let handler = make_handler(store.clone(), li.clone());
            let vr = b530_diverge(
                &handler,
                &store,
                &li,
                &[("title", t("t0")), ("body", t("b0"))],
                &[("title", t("t0")), ("body", t("b-local"))],
                &[("title", t("t-remote")), ("body", t("b0"))],
            )
            .await;
            let rule: &[(&str, &str)] = match road {
                "path-config" => {
                    h7_merge_config(&handler, "doc", Some("three-way"), None).await;
                    &[]
                }
                "type-config" => {
                    let p = make_merge_config_params(
                        "type",
                        "test/doc",
                        "set",
                        None,
                        Some("three-way"),
                        None,
                    );
                    let r = handler.handle(&owner_ctx("merge-config", p)).await.unwrap();
                    assert_eq!(r.status, STATUS_OK, "setup type config");
                    &[]
                }
                _ => &[("strategy", "three-way")],
            };
            let r = handler.handle(&h7_merge_ctx(vr, rule)).await.unwrap();
            assert_eq!(r.status, STATUS_OK, "{road}");
            assert_eq!(h7_status(&r), "merged", "{road}");
            assert_eq!(
                b530_doc_in_head(&handler, &li).await,
                Some(want.content_hash),
                "{road}"
            );
        }
    }

    /// `REV-THREE-WAY-FIELDS`, the two-peer shape on one lineage: two peers
    /// hold the same `v0`, `vL` and `vR` (version identity is `{root,
    /// parents}`), one with head `vL` merging `vR`, the other with head `vR`
    /// merging `vL`. Both commit ONE version hash, binding the field-merged
    /// entity.
    #[tokio::test]
    async fn b530_two_peers_merging_one_pair_by_field_make_one_version() {
        let t = b530_text;
        let base = [("title", t("t0")), ("body", t("b0"))];
        let left = [("title", t("t0")), ("body", t("b-left"))];
        let right = [("title", t("t-right")), ("body", t("b0"))];
        let mut heads = Vec::new();
        for (first, second) in [(&right, &left), (&left, &right)] {
            let (store, li) = make_stores();
            let handler = make_handler(store.clone(), li.clone());
            // b530_diverge commits `remote` first and leaves head at `local`.
            let other = b530_diverge(&handler, &store, &li, &base, second, first).await;
            let r = handler.handle(&h7_merge_ctx(other, &[])).await.unwrap();
            assert_eq!(r.status, STATUS_OK);
            assert_eq!(h7_status(&r), "merged");
            heads.push((h7_head(&li).unwrap(), b530_doc_in_head(&handler, &li).await));
        }
        assert_eq!(
            heads[0], heads[1],
            "one pair of heads, one version, at both peers"
        );
        let want = b530_map(
            "test/doc",
            &[("title", t("t-right")), ("body", t("b-left"))],
        );
        assert_eq!(heads[0].1, Some(want.content_hash));
    }

    /// Byte fidelity: values of every kind the field merge does not touch —
    /// a nested map, a byte string, a float, a negative integer — reach the
    /// merged entity with their own ECF bytes.
    #[tokio::test]
    async fn b530_untouched_field_values_keep_their_bytes() {
        let t = b530_text;
        let nested = entity_ecf::map_from_iter([
            ("z".to_string(), entity_ecf::integer(1)),
            (
                "a".to_string(),
                entity_ecf::array(vec![t("x"), entity_ecf::bool_val(true)]),
            ),
        ]);
        let kept = [
            ("nested", nested),
            ("raw", entity_ecf::bytes(vec![0u8, 255, 7])),
            ("ratio", entity_ecf::Value::Float(1.5)),
            ("delta", entity_ecf::integer(-42)),
        ];
        let with = |title: &str, body: &str| {
            let mut f: Vec<(&str, entity_ecf::Value)> = kept.to_vec();
            f.push(("title", t(title)));
            f.push(("body", t(body)));
            f
        };
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let vr = b530_diverge(
            &handler,
            &store,
            &li,
            &with("t0", "b0"),
            &with("t0", "b-local"),
            &with("t-remote", "b0"),
        )
        .await;
        let r = handler.handle(&h7_merge_ctx(vr, &[])).await.unwrap();
        assert_eq!(r.status, STATUS_OK);
        assert_eq!(h7_status(&r), "merged");
        let want = b530_map("test/doc", &with("t-remote", "b-local"));
        let got = b530_doc_in_head(&handler, &li).await.unwrap();
        assert_eq!(got, want.content_hash);
        assert_eq!(store.load(&got).await.unwrap().unwrap().data, want.data);
    }

    /// Byte fidelity's other half: `data` that is not its own canonical
    /// encoding (a map whose keys are out of ECF order) is never merged by
    /// field — re-encoding it would change bytes nobody asked to change — so
    /// the divergence stays a conflict.
    #[tokio::test]
    async fn b530_non_canonical_data_is_never_merged_by_field() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        // {"title": .., "a": ..} written in that order: "a" sorts first in
        // ECF, so these bytes do not re-encode to themselves.
        let raw = |title: &str, a: &str| {
            let mut out = Vec::new();
            ciborium::into_writer(
                &entity_ecf::Value::Map(vec![(t("title"), t(title)), (t("a"), t(a))]),
                &mut out,
            )
            .unwrap();
            assert_ne!(
                entity_ecf::to_ecf(
                    &ciborium::from_reader::<entity_ecf::Value, _>(&out[..]).unwrap()
                ),
                out,
                "setup: the bytes are not canonical"
            );
            Entity::new("test/doc", out).unwrap()
        };
        fn t(s: &str) -> entity_ecf::Value {
            entity_ecf::text(s)
        }
        let doc = format!("/{}/data/doc", test_peer_id());
        let bind = |e: Entity| li.set(&doc, store.put(e).unwrap());
        bind(raw("t0", "a0"));
        let v0 = h7_commit(&handler).await;
        bind(raw("t-remote", "a0"));
        let vr = h7_commit(&handler).await;
        li.set(&rev_head_path(&test_peer_id(), &test_ph("data/")), v0);
        let local = raw("t0", "a-local");
        let sides = [local.content_hash, raw("t-remote", "a0").content_hash];
        bind(local);
        h7_commit(&handler).await;
        let r = handler.handle(&h7_merge_ctx(vr, &[])).await.unwrap();
        assert_eq!(r.status, STATUS_OK);
        assert_eq!(h7_status(&r), "merged_with_conflicts");
        let got = b530_doc_in_head(&handler, &li).await.unwrap();
        assert!(
            sides.contains(&got),
            "{got:?} is neither side: re-encoded and merged"
        );
    }

    // -----------------------------------------------------------------------
    // R2 (REVISION DRAFT 2 R-3, Am. 1 §11.3; `DESIGN-2026-12-10-b`): one merge
    // base, the smallest maximal common ancestor; no merge across a shallow
    // boundary. Each row builds its DAG version by version and drives
    // `handler.handle`.
    // -----------------------------------------------------------------------

    /// A version binding `bindings` (path → text), with `parents`, stored.
    fn r2_version(store: &MemoryContentStore, bindings: &[(&str, &str)], parents: &[Hash]) -> Hash {
        let mut map = std::collections::BTreeMap::new();
        for (path, text) in bindings {
            let leaf =
                Entity::new("test/type", entity_ecf::to_ecf(&entity_ecf::text(*text))).unwrap();
            map.insert(path.to_string(), store.put(leaf).unwrap());
        }
        let root = trie::build_trie(store, &map).unwrap();
        let mut parents = parents.to_vec();
        trie::sorted_parents(&mut parents);
        store
            .put(build_revision_entry(&RevisionEntryData { root, parents }).unwrap())
            .unwrap()
    }

    /// `head` is the prefix's head; each of `others` is kept in its history by a branch.
    fn r2_anchor(li: &MemoryLocationIndex, head: Hash, others: &[Hash]) {
        let ph = test_ph("data/");
        li.set(&rev_head_path(&test_peer_id(), &ph), head);
        for (i, v) in others.iter().enumerate() {
            li.set(&rev_branch_path(&test_peer_id(), &ph, &format!("b{i}")), *v);
        }
    }

    async fn r2_find_ancestor(handler: &RevisionHandler, a: Hash, b: Hash) -> HandlerResult {
        let params = make_params(
            "data/",
            vec![
                ("version_a", entity_ecf::Value::Bytes(a.to_bytes().to_vec())),
                ("version_b", entity_ecf::Value::Bytes(b.to_bytes().to_vec())),
            ],
        );
        handler
            .handle(&owner_ctx("find-ancestor", params))
            .await
            .unwrap()
    }

    fn r2_ancestor(r: &HandlerResult) -> Option<Hash> {
        decode_result_field(&r.result, "ancestor")
            .and_then(|v| v.as_bytes().and_then(|b| Hash::from_bytes(b).ok()))
    }

    /// The bytes a `409 shallow_history` names as `version`.
    fn r2_shallow_version(r: &HandlerResult) -> Option<Hash> {
        let val: ciborium::Value = ciborium::from_reader(r.result.data.as_slice()).ok()?;
        val.as_map()?
            .iter()
            .find(|(k, _)| k.as_text() == Some("version"))
            .and_then(|(_, v)| v.as_bytes().and_then(|b| Hash::from_bytes(b).ok()))
    }

    /// R-3: the base is a **maximal** common ancestor, never one below another.
    /// `R ← X ← A`, `X ← Y`, `B = merge(R, Y)`: both `R` and `X` are common, and
    /// `X` is the one not below another. The walk this replaced met `R` first
    /// whatever the hashes, and merged on it: `f` changed `1 → 2` on A's side
    /// and `1 → 3` on B's, a conflict; against `X` (`f = 2`) only B changed it.
    #[tokio::test]
    async fn r2_a_merge_base_is_never_a_non_maximal_common_ancestor() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        // `R` is built until its hash is the SMALLER of the two common
        // ancestors, so a base chosen by hash alone, maximality dropped,
        // answers `R` and is seen.
        let (r, x) = (0..)
            .map(|salt| {
                let r = r2_version(&store, &[("f", "1"), ("salt", &salt.to_string())], &[]);
                (r, r2_version(&store, &[("f", "2")], &[r]))
            })
            .find(|(r, x)| r.to_bytes() < x.to_bytes())
            .unwrap();
        let a = r2_version(&store, &[("f", "2"), ("a", "a")], &[x]);
        let y = r2_version(&store, &[("f", "3")], &[x]);
        let b = r2_version(&store, &[("f", "3")], &[r, y]);
        r2_anchor(&li, a, &[b]);

        let got = r2_find_ancestor(&handler, a, b).await;
        assert_eq!(got.status, STATUS_OK);
        assert_eq!(
            r2_ancestor(&got),
            Some(x),
            "find-ancestor answers the maximal one"
        );

        let merged = handler.handle(&h7_merge_ctx(b, &[])).await.unwrap();
        assert_eq!(merged.status, STATUS_OK);
        assert_eq!(
            h7_status(&merged),
            "merged",
            "merged on X, nothing conflicts"
        );
        let bound = handler
            .get_version_bindings(h7_head(&li).unwrap())
            .await
            .unwrap();
        let f3 = Entity::new("test/type", entity_ecf::to_ecf(&entity_ecf::text("3"))).unwrap();
        assert_eq!(bound.get("f"), Some(&f3.content_hash), "only B changed f");
    }

    /// R-3 as FOLLOWING Am. 11 §22.4 / Am. 13 §24.3 rule it, a criss-cross: two maximal common
    /// ancestors `P` and `Q`, and `find-ancestor` answers the VIRTUAL base,
    /// `{root, parents: [P, Q]}` — never either member. Built twice with the sides' depths
    /// swapped and asked from both ends, so a walk that answers whichever it meets first, or a
    /// fold that reads which side asked, answers two names. Both members changed `f`, so the
    /// inner merge decides nothing and the root binds the inner base's `o` there.
    ///
    /// Re-taken twice, not ported: it asserted the member with the smaller hash (R-3), which §22.4
    /// replaced, then §23.2's `low`, which §24.3 withdrew.
    #[tokio::test]
    async fn r2_a_criss_cross_answers_one_virtual_base_whatever_the_walk() {
        for swapped in [false, true] {
            let (store, li) = make_stores();
            let handler = make_handler(store.clone(), li.clone());
            let o = r2_version(&store, &[("f", "o")], &[]);
            let p = r2_version(&store, &[("f", "p")], &[o]);
            let q = r2_version(&store, &[("f", "q")], &[o]);
            let p2 = r2_version(&store, &[("f", "p2")], &[p]);
            let q2 = r2_version(&store, &[("f", "q2")], &[q]);
            let (pa, pb) = if swapped {
                ([p, q2], [p2, q])
            } else {
                ([p2, q], [p, q2])
            };
            let a = r2_version(&store, &[("f", "a")], &pa);
            let b = r2_version(&store, &[("f", "b")], &pb);
            r2_anchor(&li, a, &[b]);
            let want = am11_virtual_name(&store, &[("f", r3_text(&store, "o"))], &[p, q]);
            for (x, y) in [(a, b), (b, a)] {
                let got = r2_find_ancestor(&handler, x, y).await;
                assert_eq!(got.status, STATUS_OK);
                assert_eq!(r2_ancestor(&got), Some(want), "swapped={swapped}");
            }
            assert!(!store.has(&want), "find-ancestor stores no virtual base");
        }
    }

    // -----------------------------------------------------------------------
    // FOLLOWING Am. 11 §22.3, §22.4, Am. 12 §23.3–§23.6 and Am. 13 §24 (EXTENSION-REVISION
    // 3.21): no choice at a path reads a version hash, and a criss-cross merges against a
    // virtual base that decides nothing. Rows named as arch's §22.7 / §23.8 / §24.7.
    // -----------------------------------------------------------------------

    /// `(low, high)`: §22.3's order of two floor-format entity hashes.
    fn am11_low_high(a: Hash, b: Hash) -> (Hash, Hash) {
        if a.to_bytes() <= b.to_bytes() {
            (a, b)
        } else {
            (b, a)
        }
    }

    /// The name of the virtual version `{root: trie(bindings), parents: sorted(members)}`,
    /// computed here without storing it.
    fn am11_virtual_name(
        store: &MemoryContentStore,
        bindings: &[(&str, Hash)],
        members: &[Hash],
    ) -> Hash {
        let map: std::collections::BTreeMap<String, Hash> =
            bindings.iter().map(|(p, h)| (p.to_string(), *h)).collect();
        let root = trie::build_trie(&Unkept::new(store), &map).unwrap();
        let mut parents = members.to_vec();
        trie::sorted_parents(&mut parents);
        build_revision_entry(&RevisionEntryData { root, parents })
            .unwrap()
            .content_hash
    }

    /// The copy `keep-both` keeps `high` under at `path` (H-8 item 4).
    fn am11_copy(path: &str, high: Hash) -> String {
        let hex8: String = high.digest()[0..4]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        merge::keep_both_name(path, &hex8)
    }

    /// Every conflict entity this peer holds for `data/`: `(path, entity)`.
    async fn am11_conflicts(
        li: &MemoryLocationIndex,
        store: &MemoryContentStore,
    ) -> Vec<(String, Entity)> {
        let prefix = rev_conflicts_prefix(&test_peer_id(), &test_ph("data/"));
        let mut out = Vec::new();
        for entry in entity_store::scan_all(li, &prefix).await.unwrap() {
            let entity = store.load(&entry.hash).await.unwrap().unwrap();
            out.push((entry.path[prefix.len()..].to_string(), entity));
        }
        out
    }

    /// A hash member of a conflict entity.
    fn am11_field(entity: &Entity, key: &str) -> Option<Hash> {
        decode_result_field(entity, key)
            .and_then(|v| v.as_bytes().and_then(|b| Hash::from_bytes(b).ok()))
    }

    /// The world of §22.7's two-orders rows. `O` binds `doc` = `z` and `.merge-rule` = `rule`;
    /// `X` writes `x` at `doc` (or `x_doc`, the deletion marker for a delete), `Y` writes `y`.
    /// `H` is `Y` already merged with an unrelated change `c{salt}` (`other`), salted until the
    /// version order between the side holding `x` and the side holding `y` is OPPOSITE in the
    /// two merges `X ⋈ Y` and `X ⋈ H`: a rule reading the version order binds two sides.
    /// Returns `(X, Y, H)`.
    fn am11_two_orders(
        store: &MemoryContentStore,
        rule: &Entity,
        x_doc: Hash,
        y_doc: Hash,
    ) -> (Hash, Hash, Hash) {
        let rule = store.put(rule.clone()).unwrap();
        let z = r3_text(store, "z");
        let o = r3_version(store, &[("doc", z), (".merge-rule", rule)], &[]);
        let x = r3_version(store, &[("doc", x_doc), (".merge-rule", rule)], &[o]);
        let y = r3_version(store, &[("doc", y_doc), (".merge-rule", rule)], &[o]);
        for salt in 0.. {
            let c = r3_text(store, &format!("c{salt}"));
            let side = r3_version(
                store,
                &[("doc", z), ("other", c), (".merge-rule", rule)],
                &[o],
            );
            let h = r3_version(
                store,
                &[("doc", y_doc), ("other", c), (".merge-rule", rule)],
                &[y, side],
            );
            if (x.to_bytes() < y.to_bytes()) != (x.to_bytes() < h.to_bytes()) {
                return (x, y, h);
            }
        }
        unreachable!()
    }

    /// ⛔ `REV-KEEP-BOTH-BY-CONTENT` (FOLLOWING Am. 11 §22.3 `[MUST]`): concurrent writes `x`, `y`
    /// at `doc` under `keep-both`, met through two pairs of heads whose version order is
    /// opposite (`X ⋈ Y`, `X ⋈ H`), each merged from both ends: every result binds `low` at the
    /// path and `high` beside it under one name.
    ///
    /// Falsified: the fallback ranking version hashes (`keep_both_ranked`'s `local_low` from the
    /// versions) → RED in one of the two orders.
    #[tokio::test]
    async fn am11_rev_keep_both_by_content_one_entity_at_the_path_in_every_order() {
        let rule = r3_rule(&[&[("pattern", "*"), ("strategy", "keep-both")]], None);
        let probe = MemoryContentStore::new();
        let (xe, ye) = (r3_text(&probe, "x"), r3_text(&probe, "y"));
        let (low, high) = am11_low_high(xe, ye);
        for (arm, pick) in [("X ⋈ Y", false), ("X ⋈ H", true)] {
            for at_x in [true, false] {
                let (store, li) = make_stores();
                let handler = make_handler(store.clone(), li.clone());
                let (x, y, h) =
                    am11_two_orders(&store, &rule, r3_text(&store, "x"), r3_text(&store, "y"));
                let other = if pick { h } else { y };
                let (head, theirs) = if at_x { (x, other) } else { (other, x) };
                let (r, merged) = r3_merge(&handler, &li, head, theirs, None).await;
                assert_eq!(
                    r.status,
                    STATUS_OK,
                    "{arm} at_x={at_x}: {:?}",
                    status_and_code(&r)
                );
                let bound = handler.get_version_bindings(merged).await.unwrap();
                assert_eq!(
                    bound.get("doc"),
                    Some(&low),
                    "{arm} at_x={at_x}: `low` at the path"
                );
                let copies: Vec<_> = bound
                    .iter()
                    .filter(|(k, _)| k.contains(".keep-both-"))
                    .collect();
                assert_eq!(
                    copies,
                    vec![(&am11_copy("doc", high), &high)],
                    "{arm} at_x={at_x}: `high` beside it, one name"
                );
            }
        }
    }

    /// ⛔ **§22.3's `low` is read in the FLOOR format** (*"floor format, compared as unsigned
    /// bytes"*): `X` homed at SHA-384, salted until its floor hash is the smaller of the two while
    /// its own bytes rank after `Y`'s (the algorithm code leads them). Under `keep-both` with no
    /// order, `X` keeps the path and `Y` goes beside it.
    ///
    /// Falsified: `floor_order_key` comparing the bindings' own bytes → RED.
    #[tokio::test]
    async fn am11_low_is_read_in_the_floor_format() {
        let rule = r3_rule(&[&[("pattern", "*"), ("strategy", "keep-both")]], None);
        let ye = Entity::new("test/type", entity_ecf::to_ecf(&entity_ecf::text("y"))).unwrap();
        let xe = (0..)
            .map(|salt| {
                Entity::new_with_format(
                    "test/type",
                    entity_ecf::to_ecf(&entity_ecf::text(format!("x{salt}"))),
                    entity_hash::HASH_ALGORITHM_SHA384,
                )
                .unwrap()
            })
            .find(|x| {
                let floor = Hash::compute_format(
                    &x.entity_type,
                    &x.data,
                    entity_hash::HASH_ALGORITHM_SHA256,
                )
                .unwrap();
                floor.to_bytes() < ye.content_hash.to_bytes()
                    && x.content_hash.to_bytes() > ye.content_hash.to_bytes()
            })
            .unwrap();
        for at_x in [true, false] {
            let (store, li) = make_stores();
            let handler = make_handler(store.clone(), li.clone());
            let (x_h, y_h) = (
                store.put(xe.clone()).unwrap(),
                store.put(ye.clone()).unwrap(),
            );
            let (x, y, _) = am11_two_orders(&store, &rule, x_h, y_h);
            let (head, other) = if at_x { (x, y) } else { (y, x) };
            let (r, merged) = r3_merge(&handler, &li, head, other, None).await;
            assert_eq!(r.status, STATUS_OK, "{:?}", status_and_code(&r));
            let bound = handler.get_version_bindings(merged).await.unwrap();
            assert_eq!(bound.get("doc"), Some(&x_h), "at_x={at_x}: X is `low`");
            assert_eq!(bound.get(&am11_copy("doc", y_h)), Some(&y_h), "at_x={at_x}");
        }
    }

    /// ⛔ `REV-CONFLICT-SIDE-BY-CONTENT` (§22.3 `[MUST]`): one unresolved conflict (`manual`)
    /// reached through two pairs of heads whose version order is opposite: `low` at the path in
    /// both results, and the conflict entity's `local` is `low`, `version_local` the version
    /// holding it, and `caller_side` which of the two the caller's head is — per path.
    ///
    /// Falsified: the per-path order removed (sides as `normalize_merge_sides` gave them) → RED;
    /// `caller_side` from the version order (3.18's merge-wide swap) → RED.
    #[tokio::test]
    async fn am11_rev_conflict_side_by_content_one_entity_at_the_path_in_every_order() {
        let rule = r3_rule(&[&[("pattern", "*"), ("strategy", "manual")]], None);
        for pick in [false, true] {
            for at_x in [true, false] {
                let (store, li) = make_stores();
                let handler = make_handler(store.clone(), li.clone());
                let (xe, ye) = (r3_text(&store, "x"), r3_text(&store, "y"));
                let (x, y, h) = am11_two_orders(&store, &rule, xe, ye);
                let other = if pick { h } else { y };
                let (head, theirs) = if at_x { (x, other) } else { (other, x) };
                let (r, merged) = r3_merge(&handler, &li, head, theirs, None).await;
                assert_eq!(
                    h7_status(&r),
                    "merged_with_conflicts",
                    "pick={pick} at_x={at_x}"
                );
                let (low, high) = am11_low_high(xe, ye);
                let bound = handler.get_version_bindings(merged).await.unwrap();
                assert_eq!(bound.get("doc"), Some(&low), "pick={pick} at_x={at_x}");
                let conflicts = am11_conflicts(&li, &store).await;
                assert_eq!(conflicts.len(), 1);
                let c = &conflicts[0].1;
                assert_eq!(am11_field(c, "local"), Some(low));
                assert_eq!(am11_field(c, "remote"), Some(high));
                let holds_low = if low == xe { x } else { other };
                assert_eq!(
                    am11_field(c, "version_local"),
                    Some(holds_low),
                    "each side keeps its own version"
                );
                let caller = decode_result_field(c, "caller_side")
                    .and_then(|v| v.as_text().map(str::to_string));
                let want = if holds_low == head { "local" } else { "remote" };
                assert_eq!(caller.as_deref(), Some(want), "pick={pick} at_x={at_x}");
            }
        }
    }

    /// ⛔ `REV-FALLTHROUGH-EDIT-HOLDS` (FOLLOWING Am. 12 §23.3 `[MUST]`): `X` deletes `doc`, `Y`
    /// edits it, under `three-way-fallthrough`, met through two pairs of heads whose version
    /// order is opposite: the EDIT is bound in every result, and the conflict entity's `local`
    /// is the edit, `remote` absent, `version_local` the version holding the edit. Our R-16a-1.
    ///
    /// The edit is salted until it sorts ABOVE the marker (go `-16-c` §2: the marker has a content
    /// hash, so a build ranking it with the edit binds the marker whenever the edit sorts after).
    ///
    /// Falsified: binding the version-ordered side (the placeholder it was) → RED in one order;
    /// binding `low` by content (ranking the marker) → RED; recording the marker as `remote` → RED.
    #[tokio::test]
    async fn am12_rev_fallthrough_edit_holds_in_every_order() {
        let rule = r3_rule(
            &[&[
                ("pattern", "*"),
                ("strategy", "manual"),
                ("deletion_resolution", "three-way-fallthrough"),
            ]],
            None,
        );
        let marker = entity_entity::canonical_deletion_marker_hash();
        for pick in [false, true] {
            for at_x in [true, false] {
                let (store, li) = make_stores();
                let handler = make_handler(store.clone(), li.clone());
                let edit = (0..)
                    .map(|salt| r3_text(&store, &format!("y{salt}")))
                    .find(|e| e.to_bytes() > marker.to_bytes())
                    .unwrap();
                let (x, y, h) = am11_two_orders(&store, &rule, marker, edit);
                let other = if pick { h } else { y };
                let (head, theirs) = if at_x { (x, other) } else { (other, x) };
                let (r, merged) = r3_merge(&handler, &li, head, theirs, None).await;
                assert_eq!(
                    h7_status(&r),
                    "merged_with_conflicts",
                    "pick={pick} at_x={at_x}: {:?}",
                    status_and_code(&r)
                );
                let bound = handler.get_version_bindings(merged).await.unwrap();
                assert_eq!(
                    bound.get("doc"),
                    Some(&edit),
                    "pick={pick} at_x={at_x}: the edit holds"
                );
                let conflicts = am11_conflicts(&li, &store).await;
                assert_eq!(conflicts.len(), 1);
                let c = &conflicts[0].1;
                assert_eq!(am11_field(c, "local"), Some(edit));
                assert_eq!(am11_field(c, "remote"), None, "the deletion is absent");
                assert_eq!(am11_field(c, "version_local"), Some(other));
                assert_eq!(am11_field(c, "version_remote"), Some(x));
            }
        }
    }

    /// The criss-cross of §23.1 (G-16a-1) at ONE path. `R` binds `doc` = `z` and `.merge-rule`;
    /// `P` writes `x`, `Q` writes `y`; `S1` and `S2` each merged `P` and `Q` (each with an
    /// unrelated change of its own, so they are two versions) and bind what that merge binds:
    /// `low` at `doc`, and under `keep-both` `high` beside it. `P` and `Q` are salted until the
    /// member with the smaller version hash holds `high`, so a base picked by hash binds the
    /// side that lost. Returns `(store, P, Q, S1, S2, low, high, copy path, rule hash)`.
    #[allow(clippy::type_complexity)]
    fn am12_criss_cross(
        store: &MemoryContentStore,
        strategy: &str,
    ) -> (Hash, Hash, Hash, Hash, Hash, Hash, String, Hash) {
        let rule = store
            .put(r3_rule(
                &[&[("pattern", "*"), ("strategy", strategy)]],
                None,
            ))
            .unwrap();
        let z = r3_text(store, "z");
        for salt in 0.. {
            let r = r3_version(store, &[("doc", z), (".merge-rule", rule)], &[]);
            let (xe, ye) = (r3_text(store, &format!("x{salt}")), r3_text(store, "y"));
            let p = r3_version(store, &[("doc", xe), (".merge-rule", rule)], &[r]);
            let q = r3_version(store, &[("doc", ye), (".merge-rule", rule)], &[r]);
            let (low, high) = am11_low_high(xe, ye);
            let smaller_holds = if p.to_bytes() < q.to_bytes() { xe } else { ye };
            if smaller_holds != high {
                continue;
            }
            let copy = am11_copy("doc", high);
            let merged = |tag: &str| {
                let mut b = vec![
                    ("doc", low),
                    (".merge-rule", rule),
                    (tag, r3_text(store, tag)),
                ];
                if strategy == "keep-both" {
                    b.push((copy.as_str(), high));
                }
                r3_version(store, &b, &[p, q])
            };
            let (s1, s2) = (merged("s1"), merged("s2"));
            return (p, q, s1, s2, low, high, copy, rule);
        }
        unreachable!()
    }

    /// `S1` with `doc` bound to `doc` and `copy` to `copy_to` (`None`: as `S1` had it).
    fn am12_edit(
        store: &MemoryContentStore,
        s1: Hash,
        rule: Hash,
        doc: Hash,
        copy: (&str, Option<Hash>),
    ) -> Hash {
        let mut b = vec![
            ("doc", doc),
            (".merge-rule", rule),
            ("s1", r3_text(store, "s1")),
        ];
        if let (path, Some(h)) = copy {
            b.push((path, h));
        }
        r3_version(store, &b, &[s1])
    }

    /// ⛔ **The cost §24.3 accepts, pinned as ONE RESULT** (FOLLOWING Am. 13 §24.3; G-16a-1).
    /// `S1` and `S2` each merged `P` and `Q` alike, and the virtual base binds the inner base's
    /// `z` at `doc`, so both read as changed against it. Three shapes: `S1` edits `doc` after its
    /// merge (`keep-both`, `manual`), and `S1` deletes the kept copy (`keep-both`: the copy can come
    /// back). Whatever each binds, the merge from either end makes ONE version (22.3), and under
    /// `keep-both` `doc` holds the lower of the two entities.
    ///
    /// Re-takes the withdrawn §23.2 rows (`REV-CRISS-CROSS-SAME-PATH`,
    /// `REV-VIRTUAL-BASE-KEEPS-A-RESOLUTION`), which asserted the cost away.
    #[tokio::test]
    async fn am13_deciding_nothing_costs_a_copy_or_a_conflict_and_makes_one_version() {
        let marker = entity_entity::canonical_deletion_marker_hash();
        for (strategy, delete_copy) in
            [("keep-both", false), ("manual", false), ("keep-both", true)]
        {
            let mut heads = Vec::new();
            for at_s1 in [true, false] {
                let (store, li) = make_stores();
                let handler = make_handler(store.clone(), li.clone());
                let (_, _, s1, s2, low, high, copy, rule) = am12_criss_cross(&store, strategy);
                let kept_copy = (strategy == "keep-both").then_some(high);
                let (doc, copy_to) = if delete_copy {
                    (low, Some(marker))
                } else {
                    (r3_text(&store, "x-prime"), kept_copy)
                };
                let s1e = am12_edit(&store, s1, rule, doc, (&copy, copy_to));
                let (head, other) = if at_s1 { (s1e, s2) } else { (s2, s1e) };
                let (r, merged) = r3_merge(&handler, &li, head, other, None).await;
                let tag = format!("{strategy} delete_copy={delete_copy} at_s1={at_s1}");
                assert_eq!(r.status, STATUS_OK, "{tag}: {:?}", status_and_code(&r));
                let want = if strategy == "manual" {
                    "merged_with_conflicts"
                } else {
                    "merged"
                };
                assert_eq!(h7_status(&r), want, "{tag}");
                let bound = handler.get_version_bindings(merged).await.unwrap();
                if strategy == "keep-both" && !delete_copy {
                    let (lo, _) = am11_low_high(doc, low);
                    assert_eq!(bound.get("doc"), Some(&lo), "{tag}: the lower at the path");
                }
                heads.push(merged);
            }
            assert_eq!(
                heads[0], heads[1],
                "{strategy} delete_copy={delete_copy}: one version from both ends"
            );
        }
    }

    /// `find-ancestor` of `a` and `b` as the owner, with `execute_fn` as the dispatcher.
    async fn am13_find_ancestor_with(
        handler: &RevisionHandler,
        (a, b): (Hash, Hash),
        execute_fn: Option<entity_handler::ExecuteFn>,
    ) -> HandlerResult {
        let params = make_params(
            "data/",
            vec![
                ("version_a", entity_ecf::Value::Bytes(a.to_bytes().to_vec())),
                ("version_b", entity_ecf::Value::Bytes(b.to_bytes().to_vec())),
            ],
        );
        let mut ctx = owner_ctx("find-ancestor", params);
        ctx.execute_fn = execute_fn;
        handler.handle(&ctx).await.unwrap()
    }

    /// ⛔ `REV-VIRTUAL-BASE-DECIDES-NOTHING` (FOLLOWING Am. 13 §24.3, §24.7 `[MUST]`; restores and
    /// widens `-INVENTS-NOTHING`). An inner merge whose members `P`, `Q` both changed a path, under
    /// three kinds of decision: `k` under the record's `keep-both`, `f` a record each changed in
    /// another field (the default three-way's field merge), and a §5.3 handler (the next row).
    /// The virtual base binds the inner base `R`'s entity at each and no `.keep-both-` path.
    ///
    /// Falsified: §23.2's inner result (the fold merging, `d9d77b49`'s `base.rs`) → RED (`low` and
    /// a copy at `k`, `{A, B}` at `f`); a decision at a two-sided path (`low`, nothing beside —
    /// the scratch repair) → RED.
    #[tokio::test]
    async fn am13_rev_virtual_base_decides_nothing() {
        let rec = |a: &str, b: &str| {
            r3_map(
                "test/record",
                vec![("a", entity_ecf::text(a)), ("b", entity_ecf::text(b))],
            )
        };
        // The record world: `k` and `f`.
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let rule = store
            .put(r3_rule(
                &[&[("pattern", "k"), ("strategy", "keep-both")]],
                None,
            ))
            .unwrap();
        let t = |s: &str| r3_text(&store, s);
        let put = |e: Entity| store.put(e).unwrap();
        let (z, f0) = (t("z"), put(rec("a0", "b0")));
        let r = r3_version(&store, &[("k", z), ("f", f0), (".merge-rule", rule)], &[]);
        let p = r3_version(
            &store,
            &[
                ("k", t("x")),
                ("f", put(rec("A", "b0"))),
                (".merge-rule", rule),
            ],
            &[r],
        );
        let q = r3_version(
            &store,
            &[
                ("k", t("y")),
                ("f", put(rec("a0", "B"))),
                (".merge-rule", rule),
            ],
            &[r],
        );
        let side = |tag: &str| {
            r3_version(
                &store,
                &[
                    ("k", t("x")),
                    ("f", put(rec("A", "B"))),
                    (".merge-rule", rule),
                    (tag, t(tag)),
                ],
                &[p, q],
            )
        };
        let (s1, s2) = (side("s1"), side("s2"));
        r2_anchor(&li, s1, &[s2]);
        let want = am11_virtual_name(
            &store,
            &[("k", z), ("f", f0), (".merge-rule", rule)],
            &[p, q],
        );
        for (a, b) in [(s1, s2), (s2, s1)] {
            let got = r2_find_ancestor(&handler, a, b).await;
            assert_eq!(got.status, STATUS_OK, "{:?}", status_and_code(&got));
            assert_eq!(
                r2_ancestor(&got),
                Some(want),
                "keep-both and field merge decide nothing"
            );
        }
    }

    /// ⛔ `REV-VIRTUAL-BASE-DECIDES-NOTHING`, its handler arm (§24.3; R-16e-2, our `A-F12-1`): no
    /// record, so this peer's own `merge-config` names a §5.3 handler at `h`, which `P` and `Q`
    /// both changed. `find-ancestor` asked with a dispatcher that resolves it and with none names
    /// ONE hash, binding `R`'s `z`, and the dispatcher is never called.
    ///
    /// Falsified: §23.2's inner result → RED (the handler's entity with the dispatcher).
    #[tokio::test]
    async fn am13_rev_virtual_base_decides_nothing_under_a_handler() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let configured = handler
            .handle(&owner_ctx(
                "merge-config",
                make_handler_config_params("h", Some("app/merge/test")),
            ))
            .await
            .unwrap();
        assert_eq!(
            configured.status, STATUS_OK,
            "setup: the handler config lands"
        );
        let t = |s: &str| r3_text(&store, s);
        let z = t("z");
        let r = r3_version(&store, &[("h", z)], &[]);
        let (p, q) = (
            r3_version(&store, &[("h", t("x"))], &[r]),
            r3_version(&store, &[("h", t("y"))], &[r]),
        );
        let side = |tag: &str| r3_version(&store, &[("h", t("xy")), (tag, t(tag))], &[p, q]);
        let (s1, s2) = (side("s1"), side("s2"));
        r2_anchor(&li, s1, &[s2]);
        let want = am11_virtual_name(&store, &[("h", z)], &[p, q]);
        let merged = k34_merged();
        for resolves in [true, false] {
            let seen = Arc::new(K34Calls::default());
            let execute_fn = resolves.then(|| {
                k34_execute_fn(
                    seen.clone(),
                    store.clone(),
                    merged.clone(),
                    merged.content_hash,
                )
            });
            let got = am13_find_ancestor_with(&handler, (s1, s2), execute_fn).await;
            assert_eq!(got.status, STATUS_OK, "{:?}", status_and_code(&got));
            assert_eq!(
                r2_ancestor(&got),
                Some(want),
                "resolves={resolves}: one hash"
            );
            assert!(
                seen.calls.lock().unwrap().is_empty(),
                "resolves={resolves}: no handler is dispatched in an inner merge"
            );
        }
    }

    /// ⛔ `REV-VIRTUAL-BASE-CLEAN-TAKE` (FOLLOWING Am. 13 §24.3, §24.7 `[MUST]`): an inner merge
    /// where one member changed a path and the other did not binds the change — `a` (`P`'s edit),
    /// `b` (`Q`'s edit), `d` (`P`'s delete: the marker, no deletion resolution read) — beside `c`,
    /// which both changed and keeps `R`'s `c0`. Asked from both ends.
    ///
    /// Falsified: the inner base's entity at every differing path → RED (`a0`, `b0`, `d0`).
    #[tokio::test]
    async fn am13_rev_virtual_base_clean_take() {
        let marker = entity_entity::canonical_deletion_marker_hash();
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let t = |s: &str| r3_text(&store, s);
        let (a0, b0, c0, d0) = (t("a0"), t("b0"), t("c0"), t("d0"));
        let r = r3_version(&store, &[("a", a0), ("b", b0), ("c", c0), ("d", d0)], &[]);
        let p = r3_version(
            &store,
            &[("a", t("A")), ("b", b0), ("c", t("cp")), ("d", marker)],
            &[r],
        );
        let q = r3_version(
            &store,
            &[("a", a0), ("b", t("B")), ("c", t("cq")), ("d", d0)],
            &[r],
        );
        let side = |tag: &str| {
            r3_version(
                &store,
                &[
                    ("a", t("A")),
                    ("b", t("B")),
                    ("c", t("cpq")),
                    ("d", marker),
                    (tag, t(tag)),
                ],
                &[p, q],
            )
        };
        let (s1, s2) = (side("s1"), side("s2"));
        r2_anchor(&li, s1, &[s2]);
        let want = am11_virtual_name(
            &store,
            &[("a", t("A")), ("b", t("B")), ("c", c0), ("d", marker)],
            &[p, q],
        );
        for (x, y) in [(s1, s2), (s2, s1)] {
            let got = r2_find_ancestor(&handler, x, y).await;
            assert_eq!(got.status, STATUS_OK, "{:?}", status_and_code(&got));
            assert_eq!(r2_ancestor(&got), Some(want));
        }
    }

    /// ⛔ `REV-KEEP-BOTH-FALLTHROUGH-EDIT-HOLDS` (FOLLOWING Am. 13 §24.4, §24.7 `[MUST]`): `X`
    /// deletes `doc`, `Y` edits it, under `three-way-fallthrough` and `keep-both`, the edit salted
    /// to sort ABOVE the marker, met through two pairs of heads whose version order is opposite and
    /// merged from both ends: the edit at the path, no `.keep-both-` path, no conflict entity.
    ///
    /// Falsified: the marker ranked with the edit by content hash → RED (the marker binds);
    /// fallthrough not reading the path's strategy (23.3's open conflict) → RED (a conflict entity).
    #[tokio::test]
    async fn am13_rev_keep_both_fallthrough_edit_holds_in_every_order() {
        let rule = r3_rule(
            &[&[
                ("pattern", "*"),
                ("strategy", "keep-both"),
                ("deletion_resolution", "three-way-fallthrough"),
            ]],
            None,
        );
        let marker = entity_entity::canonical_deletion_marker_hash();
        for pick in [false, true] {
            for at_x in [true, false] {
                let (store, li) = make_stores();
                let handler = make_handler(store.clone(), li.clone());
                let edit = (0..)
                    .map(|salt| r3_text(&store, &format!("y{salt}")))
                    .find(|e| e.to_bytes() > marker.to_bytes())
                    .unwrap();
                let (x, y, h) = am11_two_orders(&store, &rule, marker, edit);
                let other = if pick { h } else { y };
                let (head, theirs) = if at_x { (x, other) } else { (other, x) };
                let (r, merged) = r3_merge(&handler, &li, head, theirs, None).await;
                let tag = format!("pick={pick} at_x={at_x}");
                assert_eq!(h7_status(&r), "merged", "{tag}: {:?}", status_and_code(&r));
                let bound = handler.get_version_bindings(merged).await.unwrap();
                assert_eq!(bound.get("doc"), Some(&edit), "{tag}: the edit holds");
                assert!(
                    !bound.keys().any(|k| k.contains(".keep-both-")),
                    "{tag}: nothing beside it"
                );
                assert!(
                    am11_conflicts(&li, &store).await.is_empty(),
                    "{tag}: no conflict"
                );
            }
        }
    }

    /// ⛔ `REV-CRISS-CROSS-VIRTUAL-BASE` (§22.7, two paths): `P` writes `A` at `a`, `Q` writes `B`
    /// at `b`, both resolved on both sides (`S1`, `S2`), and a later `A'` at `a` on `S1`: the
    /// merge binds `A'`, `B`, no conflict and no copy. `P`/`Q` salted so the smaller version is
    /// `Q`, which holds `B` and `a` = `a0`.
    ///
    /// Falsified: the smallest-hash member as the base → RED (both sides changed `a` from `a0`).
    #[tokio::test]
    async fn am11_rev_criss_cross_virtual_base_two_paths() {
        for strategy in ["keep-both", "manual"] {
            let (store, li) = make_stores();
            let handler = make_handler(store.clone(), li.clone());
            let rule = store
                .put(r3_rule(
                    &[&[("pattern", "*"), ("strategy", strategy)]],
                    None,
                ))
                .unwrap();
            let t = |s: &str| r3_text(&store, s);
            let (a0, b0, aa, bb) = (t("a0"), t("b0"), t("A"), t("B"));
            let (p, q, s) = (0..)
                .map(|salt| {
                    let s = t(&salt.to_string());
                    let r = r3_version(
                        &store,
                        &[("a", a0), ("b", b0), (".merge-rule", rule), ("salt", s)],
                        &[],
                    );
                    let rb = |a, b| {
                        r3_version(
                            &store,
                            &[("a", a), ("b", b), (".merge-rule", rule), ("salt", s)],
                            &[r],
                        )
                    };
                    (rb(aa, b0), rb(a0, bb), s)
                })
                .find(|(p, q, _)| q.to_bytes() < p.to_bytes())
                .unwrap();
            let side = |tag: &str, a: Hash, parents: &[Hash]| {
                r3_version(
                    &store,
                    &[
                        ("a", a),
                        ("b", bb),
                        (".merge-rule", rule),
                        ("salt", s),
                        (tag, t(tag)),
                    ],
                    parents,
                )
            };
            let (s1, s2) = (side("s1", aa, &[p, q]), side("s2", aa, &[p, q]));
            let a2 = t("A-prime");
            let s1e = side("s1", a2, &[s1]);
            let (r, merged) = r3_merge(&handler, &li, s1e, s2, None).await;
            assert_eq!(
                h7_status(&r),
                "merged",
                "{strategy}: {:?}",
                status_and_code(&r)
            );
            let bound = handler.get_version_bindings(merged).await.unwrap();
            assert_eq!(
                (bound.get("a"), bound.get("b")),
                (Some(&a2), Some(&bb)),
                "{strategy}"
            );
            assert!(
                !bound.keys().any(|k| k.contains(".keep-both-")),
                "{strategy}: no copy"
            );
            assert!(
                am11_conflicts(&li, &store).await.is_empty(),
                "{strategy}: no conflict"
            );
        }
    }

    /// ⛔ `REV-VIRTUAL-BASE-ORDER` (§22.4, §23.5): *M* of three members — `P`, `Q`, `U` writing
    /// three paths — answers one name from both ends, `{root: R + a + b + c, parents: sorted(M)}`;
    /// and with `U` replaced by `Pp`, a second version of `P`'s ROOT, the two fold in as one step
    /// and the name's parents still name all three members.
    #[tokio::test]
    async fn am11_rev_virtual_base_order_three_members_one_name() {
        for shared_root in [false, true] {
            let (store, li) = make_stores();
            let handler = make_handler(store.clone(), li.clone());
            let t = |s: &str| r3_text(&store, s);
            let (a0, b0, c0) = (t("a0"), t("b0"), t("c0"));
            let r = r3_version(&store, &[("a", a0), ("b", b0), ("c", c0)], &[]);
            let z = r3_version(&store, &[("z", t("z"))], &[]);
            let p = r3_version(&store, &[("a", t("A")), ("b", b0), ("c", c0)], &[r]);
            let q = r3_version(&store, &[("a", a0), ("b", t("B")), ("c", c0)], &[r]);
            let u = if shared_root {
                r3_version(&store, &[("a", t("A")), ("b", b0), ("c", c0)], &[r, z])
            } else {
                r3_version(&store, &[("a", a0), ("b", b0), ("c", t("C"))], &[r])
            };
            let c = if shared_root { c0 } else { t("C") };
            let head = |tag: &str| {
                r3_version(
                    &store,
                    &[("a", t("A")), ("b", t("B")), ("c", c), ("own", t(tag))],
                    &[p, q, u],
                )
            };
            let (s1, s2) = (head("s1"), head("s2"));
            r2_anchor(&li, s1, &[s2]);
            let want = am11_virtual_name(
                &store,
                &[("a", t("A")), ("b", t("B")), ("c", c)],
                &[p, q, u],
            );
            for (x, y) in [(s1, s2), (s2, s1)] {
                let got = r2_find_ancestor(&handler, x, y).await;
                assert_eq!(got.status, STATUS_OK, "{:?}", status_and_code(&got));
                assert_eq!(r2_ancestor(&got), Some(want), "shared_root={shared_root}");
            }
        }
    }

    /// ⛔ **A dry run answers as the merge would over a virtual base** (R-7 §11.1 item 4). `P` and
    /// `Q` change two fields of `doc`; both sides changed `doc` again, two other fields. Under
    /// §24.3 the inner merge decides nothing, so the virtual base binds `R`'s `doc` and mints no
    /// entity (the `{A, B}` record §23.2 minted is never held); the outer field merge runs against
    /// `R`'s, and `dry_run` answers `would_merge`, as the merge answers `merged`.
    ///
    /// Re-taken under §24.3: it was §23.6's row for an entity an inner field merge minted, which
    /// no longer arises; the falsifier it named (`Unkept` keeping nothing) no longer reaches it.
    #[tokio::test]
    async fn am13_a_dry_run_answers_as_the_merge_over_a_virtual_base() {
        let doc = |a: &str, b: &str, c: &str, d: &str| {
            r3_map(
                "test/record",
                vec![
                    ("a", entity_ecf::text(a)),
                    ("b", entity_ecf::text(b)),
                    ("c", entity_ecf::text(c)),
                    ("d", entity_ecf::text(d)),
                ],
            )
        };
        for dry_run in [true, false] {
            let (store, li) = make_stores();
            let handler = make_handler(store.clone(), li.clone());
            let put = |e: Entity| store.put(e).unwrap();
            let r = r3_version(&store, &[("doc", put(doc("a0", "b0", "c0", "d0")))], &[]);
            let p = r3_version(&store, &[("doc", put(doc("A", "b0", "c0", "d0")))], &[r]);
            let q = r3_version(&store, &[("doc", put(doc("a0", "B", "c0", "d0")))], &[r]);
            let own = |tag: &str| r3_text(&store, tag);
            let s1 = r3_version(
                &store,
                &[("doc", put(doc("A", "B", "C", "d0"))), ("s1", own("s1"))],
                &[p, q],
            );
            let s2 = r3_version(
                &store,
                &[("doc", put(doc("A", "B", "c0", "D"))), ("s2", own("s2"))],
                &[p, q],
            );
            let m = doc("A", "B", "c0", "d0").content_hash;
            assert!(!store.has(&m), "control: §23.2's inner entity is not held");
            r2_anchor(&li, s1, &[s2]);
            let mut ctx = h7_merge_ctx(s2, &[]);
            if dry_run {
                let mut fields: Vec<(ciborium::Value, ciborium::Value)> =
                    ciborium::from_reader::<ciborium::Value, _>(ctx.params.data.as_slice())
                        .unwrap()
                        .into_map()
                        .unwrap();
                fields.push((entity_ecf::text("dry_run"), entity_ecf::Value::Bool(true)));
                fields.sort_by(|(a, _), (b, _)| ecf_key_cmp(a, b));
                ctx.params = Entity::new(
                    "system/revision/merge-params",
                    entity_ecf::to_ecf(&entity_ecf::Value::Map(fields)),
                )
                .unwrap();
            }
            let r = handler.handle(&ctx).await.unwrap();
            assert_eq!(r.status, STATUS_OK, "{:?}", status_and_code(&r));
            let want = if dry_run { "would_merge" } else { "merged" };
            assert_eq!(h7_status(&r), want, "dry_run={dry_run}");
            if !dry_run {
                let bound = handler
                    .get_version_bindings(h7_head(&li).unwrap())
                    .await
                    .unwrap();
                assert_eq!(
                    bound.get("doc"),
                    Some(&doc("A", "B", "C", "D").content_hash)
                );
            }
            assert!(
                !store.has(&m),
                "dry_run={dry_run}: an inner merge mints nothing"
            );
        }
    }

    /// FOLLOWING Am. 4 §14.1's fixture: a follower at `v0` whose remote pointer is `r`, two
    /// versions above it (`r ← v1 ← v0`). At full depth `v1` is held; fetched at depth 1 it is
    /// not, and `r` is the boundary.
    fn rel_fixture(full_depth: bool) -> (RevisionHandler, Arc<MemoryLocationIndex>, Hash, Hash) {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let elsewhere = MemoryContentStore::new();
        let v0 = r2_version(&store, &[("f", "0")], &[]);
        let v1 = r2_version(
            if full_depth { &store } else { &elsewhere },
            &[("f", "1")],
            &[v0],
        );
        let r = r2_version(&store, &[("f", "2")], &[v1]);
        let ph = test_ph("data/");
        li.set(&rev_head_path(&test_peer_id(), &ph), v0);
        li.set(&rev_remote_path(&test_peer_id(), &ph, "the-remote"), r);
        (handler, li, v0, r)
    }

    async fn rel_status(handler: &RevisionHandler) -> HandlerResult {
        handler
            .handle(&owner_ctx("status", make_params("data/", vec![])))
            .await
            .unwrap()
    }

    /// ⛔ **REV-SHALLOW-RELATION-1** (FOLLOWING Am. 4 §14.1, Am. 6 §16.1): a follower two
    /// versions behind, fetched at depth 1, asks `merge` of the pointer → `409 shallow_history`
    /// naming the boundary: its walk stopped at `r`, and an absence read from a cut walk is no
    /// `diverged`. `status` at the same state → `200`: it returns no relationship, so it walks
    /// nothing. Control: the same at full depth, `merge` answers `fast_forward` to `r`.
    #[tokio::test]
    async fn rev_shallow_relation_1_merge_at_a_boundary_is_409_and_status_walks_nothing() {
        let (handler, li, v0, r) = rel_fixture(true);
        assert_eq!(
            check_relationship(handler.content_store.as_ref(), v0, r)
                .await
                .unwrap(),
            RelationshipAnswer::Found(Relationship::Behind),
            "control: the walk from the pointer reaches the head"
        );
        let merged = handler.handle(&h7_merge_ctx(r, &[])).await.unwrap();
        assert_eq!(merged.status, STATUS_OK, "control: full depth");
        assert_eq!(h7_status(&merged), "fast_forward", "control: full depth");
        assert_eq!(h7_head(&li), Some(r), "control: head moved to the pointer");

        let (handler, li, v0, r) = rel_fixture(false);
        let got = rel_status(&handler).await;
        assert_eq!(
            (got.status, h7_code(&got)),
            (STATUS_OK, None),
            "⛔ §16.1: `status` walks nothing, so a cut walk does not refuse it"
        );
        assert_eq!(
            check_relationship(handler.content_store.as_ref(), v0, r)
                .await
                .unwrap(),
            RelationshipAnswer::Shallow(r),
            "⛔ never `diverged`: the walk did not finish"
        );
        let merged = handler.handle(&h7_merge_ctx(r, &[])).await.unwrap();
        assert_eq!(
            (merged.status, h7_code(&merged).as_deref()),
            (STATUS_CONFLICT, Some("shallow_history")),
            "⛔ a cut walk has no relationship to act on — assert the PAIR"
        );
        assert_eq!(
            r2_shallow_version(&merged),
            Some(r),
            "the boundary the walk reached"
        );
        assert_eq!(h7_head(&li), Some(v0), "nothing moved");
    }

    /// **REV-SHALLOW-RELATION-2** (§14.1, Am. 6 §16.1): a follower whose head descends from the
    /// pointer, its own history below the pointer not held, is `ahead`: the walk from its head
    /// finds the pointer, and a found answer is never refused for a boundary below it. `merge`
    /// of the pointer answers `already_ahead`; `status` answers `200` beside it.
    #[tokio::test]
    async fn rev_shallow_relation_2_a_found_answer_is_never_refused() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let missing = Hash::compute("test/type", b"below the pointer, never fetched");
        let p = r2_version(&store, &[("f", "p")], &[missing]);
        let l = r2_version(&store, &[("f", "l")], &[p]);
        let ph = test_ph("data/");
        li.set(&rev_head_path(&test_peer_id(), &ph), l);
        li.set(&rev_remote_path(&test_peer_id(), &ph, "the-remote"), p);
        assert_eq!(
            check_relationship(store.as_ref(), l, p).await.unwrap(),
            RelationshipAnswer::Found(Relationship::Ahead)
        );
        assert_eq!(
            check_relationship(store.as_ref(), p, l).await.unwrap(),
            RelationshipAnswer::Found(Relationship::Behind)
        );
        let merged = handler.handle(&h7_merge_ctx(p, &[])).await.unwrap();
        assert_eq!(merged.status, STATUS_OK);
        assert_eq!(h7_status(&merged), "already_ahead");
        assert_eq!(h7_head(&li), Some(l), "nothing moved");
        assert_eq!(rel_status(&handler).await.status, STATUS_OK);
    }

    /// §14.1: `diverged` is two COMPLETE walks, independent histories included; with a boundary
    /// on either side it is `shallow`, naming the smaller boundary as unsigned bytes.
    #[tokio::test]
    async fn diverged_needs_two_complete_walks() {
        let (store, _li) = make_stores();
        let a = r2_version(&store, &[("f", "a")], &[]);
        let b = r2_version(&store, &[("f", "b")], &[]);
        assert_eq!(
            check_relationship(store.as_ref(), a, b).await.unwrap(),
            RelationshipAnswer::Found(Relationship::Diverged),
            "independent, complete histories are `diverged`"
        );
        let gone = [
            Hash::compute("test/type", b"one unfetched parent"),
            Hash::compute("test/type", b"another unfetched parent"),
        ];
        let x = r2_version(&store, &[("f", "x")], &[gone[0]]);
        let y = r2_version(&store, &[("f", "y")], &[gone[1]]);
        let want = std::cmp::min_by_key(x, y, |h| h.to_bytes());
        for (l, r) in [(x, y), (y, x)] {
            assert_eq!(
                check_relationship(store.as_ref(), l, r).await.unwrap(),
                RelationshipAnswer::Shallow(want),
                "the smaller boundary, whichever side is local"
            );
        }
        assert_eq!(
            check_relationship(store.as_ref(), a, x).await.unwrap(),
            RelationshipAnswer::Shallow(x),
            "one boundary is enough to withhold `diverged`"
        );
    }

    /// ⛔ R-3: a merge whose walk reaches a version whose parents are not held,
    /// before the maximal common ancestors are known, does not merge on a guess.
    /// `A ← A1 ← (not held)`; B's history shares nothing held. `409
    /// shallow_history` naming `A1`, at `merge` and at `find-ancestor`. It
    /// merged with an empty base: every path both sides held conflicted.
    #[tokio::test]
    async fn r2_a_merge_across_a_shallow_boundary_is_409_shallow_history() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let missing = Hash::compute("test/type", b"a version this peer never fetched");
        let a1 = r2_version(&store, &[("f", "a1")], &[missing]);
        let a = r2_version(&store, &[("f", "a")], &[a1]);
        let b = r2_version(&store, &[("f", "b")], &[]);
        r2_anchor(&li, a, &[b]);

        let merged = handler.handle(&h7_merge_ctx(b, &[])).await.unwrap();
        assert_eq!(
            (merged.status, h7_code(&merged).as_deref()),
            (STATUS_CONFLICT, Some("shallow_history"))
        );
        assert_eq!(r2_shallow_version(&merged), Some(a1));
        assert_eq!(h7_head(&li), Some(a), "nothing moved");

        let got = r2_find_ancestor(&handler, a, b).await;
        assert_eq!(
            (got.status, h7_code(&got).as_deref()),
            (STATUS_CONFLICT, Some("shallow_history"))
        );
        assert_eq!(r2_shallow_version(&got), Some(a1));
    }

    /// ⛔ **REV-SHALLOW-RELATION-3** (FOLLOWING Am. 6 §16.2), and **REV-SHALLOW-COMMON-1's
    /// second control** at `find-ancestor` and `merge`: two diverged heads over a common `X`
    /// whose parent is not held, `X` the only held maximal common ancestor. Both walks reach
    /// `X`, and a boundary both reach is an ancestor of both heads, so it hides neither:
    /// `find-ancestor` answers `X` and `merge` merges on it, no `409`. Control: `b2 → {X, Y}`,
    /// `Y`'s parent not held, so only `b2`'s walk reaches `Y` → `409 shallow_history` naming
    /// `Y`, never `X` (both walks reach `X`; the union this replaced named the smaller).
    #[tokio::test]
    async fn rev_shallow_relation_3_a_boundary_both_walks_reach_hides_neither_head() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let missing = Hash::compute("test/type", b"older than anything fetched");
        let x = r2_version(&store, &[("f", "x"), ("g", "x")], &[missing]);
        let a = r2_version(&store, &[("f", "a"), ("g", "x")], &[x]);
        let b = r2_version(&store, &[("f", "x"), ("g", "b")], &[x]);
        r2_anchor(&li, a, &[b]);
        assert_eq!(
            check_relationship(store.as_ref(), a, b).await.unwrap(),
            RelationshipAnswer::Found(Relationship::Diverged)
        );
        let got = r2_find_ancestor(&handler, a, b).await;
        assert_eq!((got.status, h7_code(&got)), (STATUS_OK, None));
        assert_eq!(r2_ancestor(&got), Some(x));
        let merged = handler.handle(&h7_merge_ctx(b, &[])).await.unwrap();
        assert_eq!(
            (merged.status, h7_code(&merged)),
            (STATUS_OK, None),
            "⛔ §16.2: X is reached by both walks, so no 409"
        );
        assert_eq!(
            h7_status(&merged),
            "merged",
            "merged on X, nothing conflicts"
        );
        let bound = handler
            .get_version_bindings(h7_head(&li).unwrap())
            .await
            .unwrap();
        let value = |v: &str| {
            Entity::new("test/type", entity_ecf::to_ecf(&entity_ecf::text(v)))
                .unwrap()
                .content_hash
        };
        assert_eq!(bound.get("f"), Some(&value("a")), "a's side, against X");
        assert_eq!(bound.get("g"), Some(&value("b")), "b's side, against X");

        // Control: a boundary only one walk reaches. `Y` is built LARGER than `X`, and `X` is
        // still a boundary both reach, so a rule that names the smallest of the union answers
        // `X` and is seen.
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let x = r2_version(&store, &[("f", "x"), ("g", "x")], &[missing]);
        let other = Hash::compute("test/type", b"below Y, never fetched");
        let y = (0..)
            .map(|salt| r2_version(&store, &[("y", &salt.to_string())], &[other]))
            .find(|y| y.to_bytes() > x.to_bytes())
            .unwrap();
        let a = r2_version(&store, &[("f", "a"), ("g", "x")], &[x]);
        let b2 = r2_version(&store, &[("f", "x"), ("g", "b")], &[x, y]);
        r2_anchor(&li, a, &[b2]);
        assert_eq!(
            check_relationship(store.as_ref(), a, b2).await.unwrap(),
            RelationshipAnswer::Shallow(y),
            "control: only b2's walk reaches Y"
        );
        let merged = handler.handle(&h7_merge_ctx(b2, &[])).await.unwrap();
        assert_eq!(
            (merged.status, h7_code(&merged).as_deref()),
            (STATUS_CONFLICT, Some("shallow_history")),
            "control"
        );
        assert_eq!(r2_shallow_version(&merged), Some(y), "control: Y, never X");
        assert_eq!(h7_head(&li), Some(a), "control: nothing moved");
    }

    /// ⛔ R-3 (`A-RV-6`): a boundary that IS a common ancestor still decides when
    /// another held-maximal common ancestor is not above it. `a → {B, P}`,
    /// `b → {B, Q}`, `B → Y1 → (not held)`, `P → z`, `Q → z`: the held *M* is
    /// `{B, z}`, but `z` may lie under `Y1`'s missing parent, and a peer holding
    /// it answers `B`. `z` is built smaller than `B`, so the answer this
    /// replaced (`Base(z)`) is seen; now `409 shallow_history` naming `Y1`, at
    /// `find-ancestor` and at `merge`. Control: `rev_shallow_relation_3_a_boundary_both_walks_reach_hides_neither_head`.
    #[tokio::test]
    async fn r2_a_common_boundary_that_may_hide_an_ancestor_is_409_shallow_history() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let missing = Hash::compute("test/type", b"between Y1 and z, never fetched");
        let y1 = r2_version(&store, &[("f", "y1")], &[missing]);
        let base = r2_version(&store, &[("f", "B")], &[y1]);
        let z = (0..)
            .map(|salt| r2_version(&store, &[("f", "z"), ("salt", &salt.to_string())], &[]))
            .find(|z| z.to_bytes() < base.to_bytes())
            .unwrap();
        let p = r2_version(&store, &[("f", "p")], &[z]);
        let q = r2_version(&store, &[("f", "q")], &[z]);
        let a = r2_version(&store, &[("f", "a")], &[base, p]);
        let b = r2_version(&store, &[("f", "b")], &[base, q]);
        r2_anchor(&li, a, &[b]);

        assert_eq!(
            dag::merge_base(store.as_ref(), a, b).await.unwrap(),
            dag::MergeBase::Shallow(y1)
        );
        let got = r2_find_ancestor(&handler, a, b).await;
        assert_eq!(
            (got.status, h7_code(&got).as_deref()),
            (STATUS_CONFLICT, Some("shallow_history"))
        );
        assert_eq!(r2_shallow_version(&got), Some(y1));
        let merged = handler.handle(&h7_merge_ctx(b, &[])).await.unwrap();
        assert_eq!(
            (merged.status, h7_code(&merged).as_deref()),
            (STATUS_CONFLICT, Some("shallow_history"))
        );
        assert_eq!(h7_head(&li), Some(a), "nothing moved");
    }

    /// Landed §4.4.6: `fetch`'s `depth` is *"Default: unlimited"*. It was 50, a
    /// shallow boundary every caller met unasked.
    #[tokio::test]
    async fn r2_fetch_with_no_depth_answers_the_whole_history() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        for i in 0..60 {
            put_entity(store.as_ref(), li.as_ref(), "data/n", &format!("{i}"));
            h7_commit(&handler).await;
        }
        let r = handler
            .handle(&owner_ctx("fetch", make_params("data/", vec![])))
            .await
            .unwrap();
        assert_eq!(r.status, STATUS_OK);
        let versions = decode_result_field(&r.result, "versions")
            .and_then(|v| v.as_array().map(|a| a.len()))
            .unwrap_or(0);
        assert_eq!(versions, 60);
        assert_eq!(
            decode_result_field(&r.result, "has_more").and_then(|v| v.as_bool()),
            Some(false)
        );
    }

    // -----------------------------------------------------------------------
    // R3 (REVISION DRAFT 2 R-4, Am. 1 §11.2; H-8's field-first `keep-both`;
    // `DESIGN-2026-12-10-b`): the merge base's rule record. Each row builds
    // its DAG version by version and drives `handler.handle`; a row about two
    // peers builds the same DAG in two stores, each with its own local config.
    // -----------------------------------------------------------------------

    fn r3_text(store: &MemoryContentStore, s: &str) -> Hash {
        store
            .put(Entity::new("test/type", entity_ecf::to_ecf(&entity_ecf::text(s))).unwrap())
            .unwrap()
    }

    fn r3_map(entity_type: &str, members: Vec<(&str, entity_ecf::Value)>) -> Entity {
        let value = entity_ecf::map_from_iter(members.into_iter().map(|(k, v)| (k.to_string(), v)));
        Entity::new(entity_type, entity_ecf::to_ecf(&value)).unwrap()
    }

    /// A `system/revision/merge-rule` whose `rules` are `entries`, each a map of
    /// text members.
    fn r3_rule(entries: &[&[(&str, &str)]], keep_both_fields: Option<&[&str]>) -> Entity {
        r3_rule_typed("system/revision/merge-rule", entries, keep_both_fields)
    }

    fn r3_rule_typed(
        entity_type: &str,
        entries: &[&[(&str, &str)]],
        keep_both_fields: Option<&[&str]>,
    ) -> Entity {
        let rules = entries
            .iter()
            .map(|e| {
                entity_ecf::map_from_iter(
                    e.iter().map(|(k, v)| (k.to_string(), entity_ecf::text(*v))),
                )
            })
            .collect();
        let mut members = vec![("rules", entity_ecf::Value::Array(rules))];
        if let Some(f) = keep_both_fields {
            members.push((
                "keep_both_fields",
                entity_ecf::Value::Array(f.iter().map(|n| entity_ecf::text(*n)).collect()),
            ));
        }
        r3_map(entity_type, members)
    }

    /// A version binding `bindings` (path → hash), with `parents`, stored.
    fn r3_version(store: &MemoryContentStore, bindings: &[(&str, Hash)], parents: &[Hash]) -> Hash {
        let map: std::collections::BTreeMap<String, Hash> =
            bindings.iter().map(|(p, h)| (p.to_string(), *h)).collect();
        let root = trie::build_trie(store, &map).unwrap();
        let mut parents = parents.to_vec();
        trie::sorted_parents(&mut parents);
        store
            .put(build_revision_entry(&RevisionEntryData { root, parents }).unwrap())
            .unwrap()
    }

    /// `merge` of `other` into a prefix whose head is `head`: the answer, and
    /// the head after it.
    async fn r3_merge(
        handler: &RevisionHandler,
        li: &MemoryLocationIndex,
        head: Hash,
        other: Hash,
        execute_fn: Option<entity_handler::ExecuteFn>,
    ) -> (HandlerResult, Hash) {
        r2_anchor(li, head, &[other]);
        let mut ctx = h7_merge_ctx(other, &[]);
        ctx.execute_fn = execute_fn;
        let r = handler.handle(&ctx).await.unwrap();
        (r, h7_head(li).unwrap())
    }

    /// REV-RULE-FROM-BASE's world at one peer. The base `O` binds `a.md`,
    /// `b.md`, `c.md` and whatever `base_extra` adds (a rule record, or not);
    /// `X` edits `a.md` and `b.md` and deletes `c.md`, `Y` edits all three.
    /// This peer's own path config (`*`) decides every path its own way. The
    /// head is `X` or `Y` (`at_y`), and the other is merged into it. Returns
    /// the merge's status and the bindings of the version it made.
    async fn r3_rule_world(
        local: (&str, &str),
        base_extra: &[(&str, Entity)],
        at_y: bool,
    ) -> (String, Hash, std::collections::BTreeMap<String, Hash>) {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        h7_merge_config(&handler, "*", Some(local.0), Some(local.1)).await;
        let t = |s: &str| r3_text(&store, s);
        let extra: Vec<(&str, Hash)> = base_extra
            .iter()
            .map(|(p, e)| (*p, store.put(e.clone()).unwrap()))
            .collect();
        let with_extra = |own: Vec<(&'static str, Hash)>| [own, extra.clone()].concat();
        let o = r3_version(
            &store,
            &with_extra(vec![
                ("a.md", t("a0")),
                ("b.md", t("b0")),
                ("c.md", t("c0")),
            ]),
            &[],
        );
        let marker = entity_entity::canonical_deletion_marker_hash();
        let x = r3_version(
            &store,
            &with_extra(vec![
                ("a.md", t("a-x")),
                ("b.md", t("b-x")),
                ("c.md", marker),
            ]),
            &[o],
        );
        let y = r3_version(
            &store,
            &with_extra(vec![
                ("a.md", t("a-y")),
                ("b.md", t("b-y")),
                ("c.md", t("c-y")),
            ]),
            &[o],
        );
        let (head, other) = if at_y { (y, x) } else { (x, y) };
        let (r, merged) = r3_merge(&handler, &li, head, other, None).await;
        assert_eq!(r.status, STATUS_OK, "{local:?}");
        let bound = handler.get_version_bindings(merged).await.unwrap();
        (h7_status(&r), merged, bound)
    }

    /// The two peers' local configs: every path decided two different ways.
    const R3_PEER_A: (&str, &str) = ("target-wins", "preserve-on-conflict");
    const R3_PEER_B: (&str, &str) = ("source-wins", "deletion-wins");

    /// ⛔ `REV-RULE-FROM-BASE` (R-4 §4.3 items 1–3, §6): two peers configured
    /// differently merge one pair of heads whose base binds `.merge-rule`, and
    /// make **one** version. `a.md` and `c.md` (a delete against an edit) are
    /// decided by the record's entries; `b.md` matches no entry and is decided
    /// by the default three-way at both, **never by either peer's own config**
    /// (arm 2). Control: with no record, the two peers make two versions.
    ///
    /// Falsified: `merge_supplied` passing `None` for the base rule → RED (two
    /// versions); `strategy_for` falling to `find_merge_strategy` for an
    /// unmatched path → RED (arm 2).
    #[tokio::test]
    async fn r3_rule_from_base_two_peers_configured_differently_make_one_version() {
        let rule = r3_rule(
            &[
                &[("pattern", "a.md"), ("strategy", "source-wins")],
                &[
                    ("pattern", "c.md"),
                    ("strategy", "three-way"),
                    ("deletion_resolution", "deletion-wins"),
                ],
            ],
            None,
        );
        let base = [(".merge-rule", rule)];
        let (sa, va, bound) = r3_rule_world(R3_PEER_A, &base, false).await;
        let (sb, vb, _) = r3_rule_world(R3_PEER_B, &base, true).await;
        assert_eq!(va, vb, "two peers, one base rule: one version");
        assert_eq!(
            (sa.as_str(), sb.as_str()),
            ("merged_with_conflicts", "merged_with_conflicts"),
            "arm 2: b.md, which no entry matches, is the default three-way's conflict at both"
        );
        assert_eq!(
            bound.get("c.md"),
            Some(&entity_entity::canonical_deletion_marker_hash()),
            "the record's deletion-wins decided c.md, at both"
        );

        let (_, va, _) = r3_rule_world(R3_PEER_A, &[], false).await;
        let (_, vb, _) = r3_rule_world(R3_PEER_B, &[], true).await;
        assert_ne!(va, vb, "control: with no record each peer's config decides");
    }

    /// ⛔ `REV-CONFLICT-CALLER-SIDE` (`EXTENSION-REVISION` 3.18 §11.2a, §2.2; KEPT H-9): both
    /// orders of one two-sided edit. The conflict records the merge's ORDERED sides — under
    /// `deterministic`, `version_local` the lower version — and `caller_side` names the side that
    /// is the merging peer's own entity and head, in each order.
    ///
    /// Mutation: `conflict_entity`'s swapped arm naming `"local"` → RED.
    #[tokio::test]
    async fn rev_conflict_caller_side_names_the_merging_peers_own_entity_in_either_order() {
        let mut named = Vec::new();
        for at_x in [true, false] {
            let (store, li) = make_stores();
            let handler = make_handler(store.clone(), li.clone());
            let t = |s: &str| r3_text(&store, s);
            let o = r3_version(&store, &[("a.md", t("a0"))], &[]);
            let x = r3_version(&store, &[("a.md", t("a-x"))], &[o]);
            let y = r3_version(&store, &[("a.md", t("a-y"))], &[o]);
            let (head, other, mine) = if at_x {
                (x, y, t("a-x"))
            } else {
                (y, x, t("a-y"))
            };
            let (r, _) = r3_merge(&handler, &li, head, other, None).await;
            assert_eq!(h7_status(&r), "merged_with_conflicts");

            let at = li
                .get(&rev_conflict_path(
                    &test_peer_id(),
                    &test_ph("data/"),
                    "a.md",
                ))
                .expect("the conflict is recorded");
            let conflict = store.load(&at).await.unwrap().unwrap();
            let hash = |k: &str| {
                decode_result_field(&conflict, k)
                    .and_then(|v| v.as_bytes().and_then(|b| Hash::from_bytes(b).ok()))
            };
            let side = decode_result_field(&conflict, "caller_side")
                .and_then(|v| v.as_text().map(str::to_string))
                .expect("caller_side is required");
            let version_of = |s: &str| hash(&format!("version_{s}")).unwrap();
            assert!(
                version_of("local") < version_of("remote"),
                "deterministic: the versions are recorded in the merge's order"
            );
            assert_eq!(
                hash(&side),
                Some(mine),
                "caller_side names this peer's entity"
            );
            assert_eq!(version_of(&side), head, "and this peer's head");
            named.push(side);
        }
        named.sort();
        assert_eq!(
            named,
            ["local", "remote"],
            "control: the two orders exercise both arms"
        );
    }

    /// ⛔ `REV-RULE-MARKER-1` (`EXTENSION-REVISION` 3.18 §11.2a, §2.3a): a merge base binding the
    /// deletion marker at `.merge-rule` binds no rule record. Step 0 is skipped, and the merge is
    /// not refused `409 shallow_history` for a record body no store holds; this peer's own config
    /// decides.
    ///
    /// Mutation: `classify_merge`'s marker guard removed → RED (`409`, naming the base).
    #[tokio::test]
    async fn rev_rule_marker_1_a_marker_at_the_bases_merge_rule_is_no_record() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        h7_merge_config(&handler, "*", Some("source-wins"), None).await;
        let t = |s: &str| r3_text(&store, s);
        let marker = entity_entity::canonical_deletion_marker_hash();
        let o = r3_version(&store, &[("a.md", t("a0")), (".merge-rule", marker)], &[]);
        let x = r3_version(&store, &[("a.md", t("a-x")), (".merge-rule", marker)], &[o]);
        let y = r3_version(&store, &[("a.md", t("a-y")), (".merge-rule", marker)], &[o]);
        assert!(
            !store.has(&marker),
            "control: the marker's body is not held"
        );

        let (r, merged) = r3_merge(&handler, &li, x, y, None).await;
        assert_eq!(
            r.status,
            STATUS_OK,
            "{:?}",
            entity_handler::decode_error_entity(&r.result)
        );
        assert_eq!(h7_status(&r), "merged");
        let bound = handler.get_version_bindings(merged).await.unwrap();
        let high = std::cmp::max_by_key(t("a-x"), t("a-y"), |h| h.to_bytes());
        assert_eq!(
            bound.get("a.md"),
            Some(&high),
            "step 0 skipped: this peer's `*` source-wins decided a.md (`high`, §22.3)"
        );
    }

    /// `REV-RULE-FROM-BASE` arm 3 (§4.3 item 1): an entity of another type at
    /// `.merge-rule`, and a real record at `notes/.merge-rule`, are neither read
    /// as a rule. The two peers' configs decide, so two versions.
    #[tokio::test]
    async fn r3_a_wrong_type_or_a_nested_merge_rule_is_no_rule_record() {
        let entries: &[&[(&str, &str)]] = &[&[("pattern", "*"), ("strategy", "manual")]];
        let base = [
            (
                ".merge-rule",
                r3_rule_typed("test/not-a-rule", entries, None),
            ),
            ("notes/.merge-rule", r3_rule(entries, None)),
        ];
        let (_, va, _) = r3_rule_world(R3_PEER_A, &base, false).await;
        let (_, vb, _) = r3_rule_world(R3_PEER_B, &base, true).await;
        assert_ne!(va, vb, "neither binding was read as the prefix's rule");
    }

    /// ⛔ `REV-RULE-NAMES-NO-HANDLER` (R-4 §4.3 item 5, a security ruling): the
    /// base's record names a handler three ways — the sentinel, a `handler`
    /// member beside a built-in strategy, and a `deletion_resolution` that is a
    /// path — and this peer has that handler configured locally for the same
    /// paths, behind a counting `execute_fn`. No `merge-request` is sent, and
    /// every path is bound as it is with those entries removed.
    ///
    /// Falsified: `RuleEntry::read`'s handler skips removed → RED (the count
    /// moves, and `b.md` is bound by `source-wins`).
    #[tokio::test]
    async fn r3_a_rule_record_never_names_a_handler() {
        /// The count, and every binding the merge made but the record itself
        /// (the two runs bind two records).
        async fn run(
            entries: &[&[(&str, &str)]],
        ) -> (usize, std::collections::BTreeMap<String, Hash>) {
            let (store, li) = make_stores();
            let handler = make_handler(store.clone(), li.clone());
            for path in ["a.md", "b.md"] {
                let p = make_handler_config_params(path, Some("app/merge/h"));
                let r = handler.handle(&owner_ctx("merge-config", p)).await.unwrap();
                assert_eq!(r.status, STATUS_OK, "setup: the local handler config");
            }
            let t = |s: &str| r3_text(&store, s);
            let rule = store.put(r3_rule(entries, None)).unwrap();
            let marker = entity_entity::canonical_deletion_marker_hash();
            let o = r3_version(
                &store,
                &[
                    ("a.md", t("a0")),
                    ("b.md", t("b0")),
                    ("c.md", t("c0")),
                    (".merge-rule", rule),
                ],
                &[],
            );
            let x = r3_version(
                &store,
                &[
                    ("a.md", t("a-x")),
                    ("b.md", t("b-x")),
                    ("c.md", marker),
                    (".merge-rule", rule),
                ],
                &[o],
            );
            let y = r3_version(
                &store,
                &[
                    ("a.md", t("a-y")),
                    ("b.md", t("b-y")),
                    ("c.md", t("c-y")),
                    (".merge-rule", rule),
                ],
                &[o],
            );
            let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let (r, merged) = r3_merge(
                &handler,
                &li,
                x,
                y,
                Some(h7_counting_execute_fn(calls.clone())),
            )
            .await;
            assert_eq!(r.status, STATUS_OK);
            let mut bound = handler.get_version_bindings(merged).await.unwrap();
            bound.remove(merge::MERGE_RULE_PATH);
            (calls.load(std::sync::atomic::Ordering::SeqCst), bound)
        }
        let kept: &[(&str, &str)] = &[("pattern", "c.md"), ("strategy", "three-way")];
        let (calls, with_handlers) = run(&[
            &[
                ("pattern", "a.md"),
                ("strategy", "handler"),
                ("handler", "app/merge/h"),
            ],
            &[
                ("pattern", "b.md"),
                ("strategy", "source-wins"),
                ("handler", "app/merge/h"),
            ],
            &[
                ("pattern", "c.md"),
                ("strategy", "three-way"),
                ("deletion_resolution", "app/merge/h"),
            ],
            kept,
        ])
        .await;
        assert_eq!(calls, 0, "a handler the base's record names was dispatched");
        let (_, without) = run(&[kept]).await;
        assert_eq!(
            with_handlers, without,
            "an entry naming a handler decides nothing: every path is bound as without it"
        );
    }

    /// `REV-RULE-CHANGES-AT-BASE` (R-4 §4.2): the record is read from the merge
    /// base, never a head. The base says `a.md` is `manual`; `X` changes the
    /// record to `keep-both`. The first merge reads `manual` (a conflict, no
    /// kept copy) though the head carries `keep-both`; the next merge, whose
    /// base carries the change, keeps both.
    ///
    /// Falsified: reading `.merge-rule` from the local head's bindings → RED on
    /// the first merge.
    #[tokio::test]
    async fn r3_a_change_to_the_rule_record_decides_from_the_first_base_that_holds_it() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let t = |s: &str| r3_text(&store, s);
        let manual = store
            .put(r3_rule(
                &[&[("pattern", "a.md"), ("strategy", "manual")]],
                None,
            ))
            .unwrap();
        let keep = store
            .put(r3_rule(
                &[&[("pattern", "a.md"), ("strategy", "keep-both")]],
                None,
            ))
            .unwrap();
        let kept_copy = |b: &std::collections::BTreeMap<String, Hash>| {
            b.keys()
                .any(|k| k.starts_with("a.keep-both-") && k.ends_with(".md"))
        };
        let o = r3_version(&store, &[("a.md", t("a0")), (".merge-rule", manual)], &[]);
        let x = r3_version(&store, &[("a.md", t("a-x")), (".merge-rule", keep)], &[o]);
        let y = r3_version(&store, &[("a.md", t("a-y")), (".merge-rule", manual)], &[o]);
        let (r, m1) = r3_merge(&handler, &li, x, y, None).await;
        assert_eq!(
            h7_status(&r),
            "merged_with_conflicts",
            "the base's manual decided"
        );
        let b1 = handler.get_version_bindings(m1).await.unwrap();
        assert!(!kept_copy(&b1), "the head's keep-both was not read");
        assert_eq!(
            b1.get(".merge-rule"),
            Some(&keep),
            "the record merged like any path"
        );

        let x2 = r3_version(&store, &[("a.md", t("a-x2")), (".merge-rule", keep)], &[m1]);
        let y2 = r3_version(&store, &[("a.md", t("a-y2")), (".merge-rule", keep)], &[m1]);
        let (r, m2) = r3_merge(&handler, &li, x2, y2, None).await;
        assert_eq!(h7_status(&r), "merged", "the base now carries keep-both");
        let b2 = handler.get_version_bindings(m2).await.unwrap();
        assert!(kept_copy(&b2), "keep-both, read from the new base");
    }

    /// ⛔ Am. 1 §11.2: a base that binds `.merge-rule` to a body this peer does
    /// not hold is never skipped — `409 shallow_history` naming the base, on a
    /// dry run too, and nothing moves. Control: the body held, it merges.
    ///
    /// Falsified: skipping an unheld record (`None` for the rule) → RED: the
    /// merge answers `200` on the peer-local cascade.
    #[tokio::test]
    async fn r3_a_rule_record_not_held_is_409_shallow_history_naming_the_base() {
        for held in [false, true] {
            let (store, li) = make_stores();
            let handler = make_handler(store.clone(), li.clone());
            let t = |s: &str| r3_text(&store, s);
            let record = r3_rule(&[&[("pattern", "*"), ("strategy", "source-wins")]], None);
            let rule = if held {
                store.put(record).unwrap()
            } else {
                record.content_hash
            };
            let o = r3_version(&store, &[("a.md", t("a0")), (".merge-rule", rule)], &[]);
            let x = r3_version(&store, &[("a.md", t("a-x")), (".merge-rule", rule)], &[o]);
            let y = r3_version(&store, &[("a.md", t("a-y")), (".merge-rule", rule)], &[o]);
            for dry_run in [true, false] {
                r2_anchor(&li, x, &[y]);
                let mut fields = vec![
                    (entity_ecf::text("prefix"), entity_ecf::text("data/")),
                    (
                        entity_ecf::text("remote_version"),
                        entity_ecf::Value::Bytes(y.to_bytes().to_vec()),
                    ),
                ];
                if dry_run {
                    fields.push((entity_ecf::text("dry_run"), entity_ecf::Value::Bool(true)));
                }
                let params = Entity::new(
                    "system/revision/merge-params",
                    entity_ecf::to_ecf(&entity_ecf::Value::Map(fields)),
                )
                .unwrap();
                let r = handler.handle(&owner_ctx("merge", params)).await.unwrap();
                if held {
                    assert_eq!(r.status, STATUS_OK, "control, dry_run={dry_run}");
                    continue;
                }
                assert_eq!(
                    (r.status, h7_code(&r).as_deref()),
                    (STATUS_CONFLICT, Some("shallow_history")),
                    "dry_run={dry_run}"
                );
                assert_eq!(r2_shallow_version(&r), Some(o), "version names the base");
                assert_eq!(h7_head(&li), Some(x), "nothing moved");
            }
        }
    }

    /// R-4 step 0 on `pull`'s road (Am. 1 §11.2: *"merge and the `pull` that
    /// wraps it"*), through a real remote: the shared base binds a record that
    /// keeps both sides of `a.md`, and this peer's own config says `manual`. The
    /// record decides: a kept copy, no conflict. Control: no record, the local
    /// `manual` decides and nothing is kept.
    #[tokio::test]
    async fn r3_pull_reads_the_merge_bases_rule_record() {
        for with_record in [false, true] {
            let (rs, rl) = make_stores();
            let remote = Arc::new(make_handler(rs.clone(), rl.clone()));
            let (ls, ll) = make_stores();
            let local = make_handler(ls.clone(), ll.clone());
            h7_merge_config(&local, "*", Some("manual"), None).await;
            let rule = r3_rule(&[&[("pattern", "a.md"), ("strategy", "keep-both")]], None);
            for (s, l, h) in [(&rs, &rl, remote.as_ref()), (&ls, &ll, &local)] {
                put_entity(s.as_ref(), l.as_ref(), "data/a.md", "base");
                if with_record {
                    let at = format!("/{}/data/.merge-rule", test_peer_id());
                    l.set(&at, s.put(rule.clone()).unwrap());
                }
                h7_commit(h).await;
            }
            assert_eq!(h7_head(&rl), h7_head(&ll), "setup: one shared base");
            put_entity(rs.as_ref(), rl.as_ref(), "data/a.md", "remote-edit");
            h7_commit(&remote).await;
            put_entity(ls.as_ref(), ll.as_ref(), "data/a.md", "local-edit");
            h7_commit(&local).await;

            let mut ctx = h7_pull_ctx(&[]);
            ctx.execute_fn = Some(h7_route_to(remote));
            let r = local.handle(&ctx).await.unwrap();
            assert_eq!(r.status, STATUS_OK, "{:?}", status_and_code(&r));
            let bound = local
                .get_version_bindings(h7_head(&ll).unwrap())
                .await
                .unwrap();
            let kept = bound
                .keys()
                .any(|k| k.starts_with("a.keep-both-") && k.ends_with(".md"));
            assert_eq!(
                kept, with_record,
                "with_record={with_record}: the base's record decides on pull's road"
            );
        }
    }

    /// H-8 (§3d.3 item 1) under a rule record: `keep-both` merges field by
    /// field first, and keeps both only where a field `keep_both_fields` names
    /// conflicts. Records `{content, mt}`; `first` is the side with the smaller
    /// version hash, which keeps the path when both are kept.
    ///
    /// | arm | X | Y | fields | expected |
    /// |---|---|---|---|---|
    /// | a | content | mt | `[content]` | one merged record, no copy |
    /// | b | content | content | `[content]` | both kept, `first`'s at the path |
    /// | c | mt, content | mt | `[content]` | one record: X's content, `first`'s mt, no copy |
    /// | d | mt | mt | absent | both kept (absent = every field) |
    ///
    /// Falsified: the keep-both arm without `keep_both_fields_merge` → RED on a
    /// and c (a copy appears); ignoring the list → RED on c.
    #[tokio::test]
    async fn r3_keep_both_merges_by_field_and_keeps_both_only_on_a_named_field() {
        fn rec(content: &str, mt: &str) -> Entity {
            r3_map(
                "test/rec",
                vec![
                    ("content", entity_ecf::text(content)),
                    ("mt", entity_ecf::text(mt)),
                ],
            )
        }
        type Arm = (
            &'static str,
            Entity,
            Entity,
            Option<&'static [&'static str]>,
        );
        let arms: [Arm; 4] = [
            ("a", rec("cx", "m0"), rec("c0", "my"), Some(&["content"])),
            ("b", rec("cx", "m0"), rec("cy", "m0"), Some(&["content"])),
            ("c", rec("cx", "mx"), rec("c0", "my"), Some(&["content"])),
            ("d", rec("c0", "mx"), rec("c0", "my"), None),
        ];
        for (arm, xr, yr, fields) in arms {
            let (store, li) = make_stores();
            let handler = make_handler(store.clone(), li.clone());
            let rule = store
                .put(r3_rule(
                    &[&[("pattern", "*"), ("strategy", "keep-both")]],
                    fields,
                ))
                .unwrap();
            let base = store.put(rec("c0", "m0")).unwrap();
            let (xh, yh) = (
                store.put(xr.clone()).unwrap(),
                store.put(yr.clone()).unwrap(),
            );
            let o = r3_version(&store, &[("r", base), (".merge-rule", rule)], &[]);
            let x = r3_version(&store, &[("r", xh), (".merge-rule", rule)], &[o]);
            let y = r3_version(&store, &[("r", yh), (".merge-rule", rule)], &[o]);
            // FOLLOWING Am. 11 §22.3: `low` keeps the path.
            let (first, second) = if xr.content_hash.to_bytes() <= yr.content_hash.to_bytes() {
                (&xr, &yr)
            } else {
                (&yr, &xr)
            };
            let (r, merged) = r3_merge(&handler, &li, x, y, None).await;
            assert_eq!(r.status, STATUS_OK, "arm {arm}");
            let bound = handler.get_version_bindings(merged).await.unwrap();
            let copies: Vec<_> = bound
                .keys()
                .filter(|k| k.starts_with("r.keep-both-"))
                .collect();
            let at = bound.get("r").copied();
            match arm {
                "a" => {
                    assert!(copies.is_empty(), "arm a: {copies:?}");
                    assert_eq!(
                        at,
                        Some(rec("cx", "my").content_hash),
                        "arm a merged by field"
                    );
                }
                "b" | "d" => {
                    assert_eq!(copies.len(), 1, "arm {arm}: both kept");
                    assert_eq!(
                        at,
                        Some(first.content_hash),
                        "arm {arm}: first keeps the path"
                    );
                    assert_eq!(
                        bound.get(copies[0]),
                        Some(&second.content_hash),
                        "arm {arm}: the other beside it"
                    );
                }
                _ => {
                    assert!(copies.is_empty(), "arm c: mt is not named: {copies:?}");
                    let mt = if std::ptr::eq(first, &xr) { "mx" } else { "my" };
                    assert_eq!(
                        at,
                        Some(rec("cx", mt).content_hash),
                        "arm c: X's content change kept, the unnamed conflict from first"
                    );
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // H-8 items 2–3 (KEPT §3d.3, §3p.1): per-call `keep_both_fields` and
    // `keep_both_order` on `merge` and `pull` (our `CR-10u-2`, first half).
    // -----------------------------------------------------------------------

    /// A FILES-shaped record: `content`, and `modified_at` as given (absent
    /// when `None`).
    fn h8_rec(content: &str, modified_at: Option<entity_ecf::Value>) -> Entity {
        let mut members = vec![("content", entity_ecf::text(content))];
        if let Some(m) = modified_at {
            members.push(("modified_at", m));
        }
        r3_map("test/file", members)
    }

    /// The base `{c0, 0}` and the two edits `X`/`Y` at `r`, built into `store`
    /// (deterministic, so every store builds one set of hashes), under
    /// `extra` bindings (a rule record, or none).
    fn h8_world(
        store: &MemoryContentStore,
        xr: &Entity,
        yr: &Entity,
        extra: &[(&str, Hash)],
    ) -> (Hash, Hash) {
        let with = |r: Hash| [vec![("r", r)], extra.to_vec()].concat();
        let base = store
            .put(h8_rec("c0", Some(entity_ecf::integer(0))))
            .unwrap();
        let o = r3_version(store, &with(base), &[]);
        let x = r3_version(store, &with(store.put(xr.clone()).unwrap()), &[o]);
        let y = r3_version(store, &with(store.put(yr.clone()).unwrap()), &[o]);
        (x, y)
    }

    /// `X` and `Y` changing `content` two ways, carrying `mx`/`my` as
    /// `modified_at`, salted until `X`'s CONTENT hash is the greater and its
    /// VERSION hash the smaller: `low` (FOLLOWING Am. 11 §22.3) then keeps `Y`
    /// at the path, so an arm where `X` keeps it was decided by
    /// `keep_both_order` and nothing else, and a fallback ranking versions
    /// keeps `X` where the rule keeps `Y`.
    fn h8_x_second(
        mx: Option<entity_ecf::Value>,
        my: Option<entity_ecf::Value>,
    ) -> (Entity, Entity) {
        for salt in 0.. {
            let xr = h8_rec(&format!("cx{salt}"), mx.clone());
            let yr = h8_rec("cy", my.clone());
            let (x, y) = h8_world(&MemoryContentStore::new(), &xr, &yr, &[]);
            if xr.content_hash.to_bytes() > yr.content_hash.to_bytes()
                && x.to_bytes() < y.to_bytes()
            {
                return (xr, yr);
            }
        }
        unreachable!()
    }

    fn h8_merge_ctx(remote_version: Hash, members: &[(&str, entity_ecf::Value)]) -> HandlerContext {
        let mut fields = vec![
            ("prefix".to_string(), entity_ecf::text("data/")),
            (
                "remote_version".to_string(),
                entity_ecf::Value::Bytes(remote_version.to_bytes().to_vec()),
            ),
        ];
        fields.extend(members.iter().map(|(k, v)| (k.to_string(), v.clone())));
        let data = entity_ecf::to_ecf(&entity_ecf::map_from_iter(fields));
        owner_ctx(
            "merge",
            Entity::new("system/revision/merge-params", data).unwrap(),
        )
    }

    /// A fresh peer at `X` merging `Y` (or at `Y` merging `X`, `at_y`) under
    /// `members`: the answer and the merged bindings.
    async fn h8_merge(
        xr: &Entity,
        yr: &Entity,
        extra: &[(&str, Entity)],
        at_y: bool,
        members: &[(&str, entity_ecf::Value)],
    ) -> (
        HandlerResult,
        Hash,
        std::collections::BTreeMap<String, Hash>,
    ) {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let extra: Vec<(&str, Hash)> = extra
            .iter()
            .map(|(p, e)| (*p, store.put(e.clone()).unwrap()))
            .collect();
        let (x, y) = h8_world(&store, xr, yr, &extra);
        let (head, other) = if at_y { (y, x) } else { (x, y) };
        r2_anchor(&li, head, &[other]);
        let r = handler.handle(&h8_merge_ctx(other, members)).await.unwrap();
        let merged = h7_head(&li).unwrap();
        let bound = handler.get_version_bindings(merged).await.unwrap();
        (r, merged, bound)
    }

    /// ⛔ **A merge whose result has an existing version's root and other parents is a
    /// cross-link, and is COMMITTED** (§4.4.4 invariant (3), kept by FOLLOWING Am. 8 R18-6 as a
    /// merge rule when it retired the oscillation branch). `X` merges `Y` with `target-wins`,
    /// so the merged root is the `low` side's own; parents `{X, Y}` are a lineage no version has.
    /// Re-taken from `dag::test_cross_link_same_root_different_parents_is_not_oscillation`,
    /// which rowed the rule through the retired `detect_oscillation`.
    ///
    /// Mutation: a root-only check refusing a result whose root is the local head's → RED.
    #[tokio::test]
    async fn r18_6_a_merge_keeping_the_local_root_is_a_cross_link_and_is_committed() {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let (cx, cy) = (h8_rec("cx", None), h8_rec("cy", None));
        let (x, y) = h8_world(&store, &cx, &cy, &[]);
        r2_anchor(&li, x, &[y]);
        // `target-wins` takes `low` (FOLLOWING Am. 11 §22.3): `X`'s own root where `cx` is low.
        let kept = if cx.content_hash.to_bytes() < cy.content_hash.to_bytes() {
            x
        } else {
            y
        };
        let x_root = decode_revision_entry(&store.load(&kept).await.unwrap().unwrap())
            .unwrap()
            .root;
        let r = handler
            .handle(&h8_merge_ctx(
                y,
                &[("strategy", entity_ecf::text("target-wins"))],
            ))
            .await
            .unwrap();
        assert_eq!(r.status, STATUS_OK, "{:?}", status_and_code(&r));
        let head = h7_head(&li).unwrap();
        assert_ne!(head, x, "the cross-link was committed: {:?}", r.result);
        let entry = decode_revision_entry(&store.load(&head).await.unwrap().unwrap()).unwrap();
        assert_eq!(entry.root, x_root, "the merged root is the kept side's");
        let mut parents = vec![x, y];
        trie::sorted_parents(&mut parents);
        assert_eq!(entry.parents, parents);
    }

    fn h8_keep_both(order: Option<&str>) -> Vec<(&'static str, entity_ecf::Value)> {
        let mut m = vec![
            ("strategy", entity_ecf::text("keep-both")),
            (
                "keep_both_fields",
                entity_ecf::Value::Array(vec![entity_ecf::text("content")]),
            ),
        ];
        if let Some(o) = order {
            m.push(("keep_both_order", entity_ecf::text(o)));
        }
        m
    }

    /// ⛔ `REV-KEEP-BOTH-ORDER` (H-8 item 3 `[MUST]`): two records colliding on
    /// `content`, the later `modified_at` on the side `low` ranks SECOND
    /// (FOLLOWING Am. 11 §22.3), whose version ranks first. With
    /// `keep_both_order: "modified_at"` the later one keeps the path and the
    /// other is kept beside it; every other arm is `low`'s, `Y`: no
    /// `keep_both_order`; `Y` lacks the field (so absent is not zero); `X` holds
    /// text, not a `primitive/uint`; the two are equal.
    ///
    /// Falsified: `keep_both_ranked` ignoring `order` → RED (the order arm);
    /// reading a text value as a number, or absent as zero → RED on those arms;
    /// the fallback ranking VERSION hashes → RED on the four fallback arms.
    #[tokio::test]
    async fn h8_keep_both_order_keeps_the_later_change_at_the_path() {
        let n = |v: i64| Some(entity_ecf::integer(v));
        /// `(arm, X's modified_at, Y's, keep_both_order, X keeps the path)`.
        type Arm = (
            &'static str,
            Option<entity_ecf::Value>,
            Option<entity_ecf::Value>,
            Option<&'static str>,
            bool,
        );
        let arms: [Arm; 5] = [
            ("order", n(20), n(10), Some("modified_at"), true),
            ("no order", n(20), n(10), None, false),
            ("y lacks it", n(20), None, Some("modified_at"), false),
            (
                "x holds text",
                Some(entity_ecf::text("99")),
                n(10),
                Some("modified_at"),
                false,
            ),
            ("equal", n(10), n(10), Some("modified_at"), false),
        ];
        for (arm, mx, my, order, x_keeps) in arms {
            let (xr, yr) = h8_x_second(mx, my);
            let (r, _, bound) = h8_merge(&xr, &yr, &[], false, &h8_keep_both(order)).await;
            assert_eq!(r.status, STATUS_OK, "{arm}: {:?}", status_and_code(&r));
            let (kept, beside) = if x_keeps { (&xr, &yr) } else { (&yr, &xr) };
            assert_eq!(
                bound.get("r"),
                Some(&kept.content_hash),
                "{arm}: at the path"
            );
            let copies: Vec<_> = bound
                .iter()
                .filter(|(k, _)| k.starts_with("r.keep-both-"))
                .map(|(_, h)| *h)
                .collect();
            assert_eq!(copies, vec![beside.content_hash], "{arm}: beside it");
        }
    }

    /// ⛔ `REV-KEEP-BOTH-CONVERGES` (H-8 `[MUST]`): two peers each merging the
    /// other's pre-merge head under the same per-call fields and order make
    /// ONE version — the order is a function of the two entities, never of
    /// which side merges.
    #[tokio::test]
    async fn h8_two_peers_merging_each_others_head_make_one_version() {
        let n = |v: i64| Some(entity_ecf::integer(v));
        let (xr, yr) = h8_x_second(n(20), n(10));
        let members = h8_keep_both(Some("modified_at"));
        let (_, at_x, bx) = h8_merge(&xr, &yr, &[], false, &members).await;
        let (_, at_y, by) = h8_merge(&xr, &yr, &[], true, &members).await;
        assert_eq!(bx, by, "one set of bindings");
        assert_eq!(at_x, at_y, "one version");
    }

    // -----------------------------------------------------------------------
    // KEPT §3r.1 / FOLLOWING Am. 5: the order's field read BESIDE the entry,
    // from each side's own head, per call or from the merge base's record.
    // -----------------------------------------------------------------------

    /// A declaration beside an entry (FILES A14-2's shape, any type).
    fn k3r1_decl(modified_at: i64) -> Entity {
        r3_map(
            "test/declaration",
            vec![("modified_at", entity_ecf::integer(modified_at))],
        )
    }

    /// One side of a k3r1 world: its entry at `r`, and its own declarations
    /// as `(key under .d/{entry_hex}/, modified_at)`.
    type K3r1Side<'a> = (&'a Entity, &'a [(&'a str, i64)]);

    /// The base `{c0}` and the two edits `X`/`Y` at `r`, each version binding
    /// its own entry's declarations under `.d/{entry_hex}/` (`entry_hex` the
    /// floor hex), under `base_extra` (a rule record) in all three. Returns
    /// `(X, Y)`.
    fn k3r1_world(
        store: &MemoryContentStore,
        x: K3r1Side<'_>,
        y: K3r1Side<'_>,
        base_extra: &[(&str, Entity)],
    ) -> (Hash, Hash) {
        let extra: Vec<(String, Hash)> = base_extra
            .iter()
            .map(|(p, e)| (p.to_string(), store.put(e.clone()).unwrap()))
            .collect();
        let side = |entry: &Entity, decls: &[(&str, i64)]| {
            let hex = Hash::compute_format(
                &entry.entity_type,
                &entry.data,
                entity_hash::HASH_ALGORITHM_SHA256,
            )
            .unwrap()
            .to_hex();
            let mut b: Vec<(String, Hash)> = vec![("r".into(), store.put(entry.clone()).unwrap())];
            for (key, at) in decls {
                b.push((
                    format!(".d/{hex}/{key}"),
                    store.put(k3r1_decl(*at)).unwrap(),
                ));
            }
            b.extend(extra.iter().cloned());
            b
        };
        let refs = |b: &[(String, Hash)]| -> Vec<(String, Hash)> { b.to_vec() };
        let version = |b: Vec<(String, Hash)>, parents: &[Hash]| {
            let b: Vec<(&str, Hash)> = b.iter().map(|(p, h)| (p.as_str(), *h)).collect();
            r3_version(store, &b, parents)
        };
        let base: Vec<(String, Hash)> = [
            vec![("r".to_string(), store.put(h8_rec("c0", None)).unwrap())],
            extra.clone(),
        ]
        .concat();
        let o = version(base, &[]);
        let xv = version(refs(&side(x.0, x.1)), &[o]);
        let yv = version(refs(&side(y.0, y.1)), &[o]);
        (xv, yv)
    }

    /// `X`/`Y` entries carrying NO `modified_at` (A14-1: the time is beside
    /// the entry), salted until `X`'s floor-format CONTENT hash is the greater
    /// and its VERSION hash the smaller in this exact world, so an arm where
    /// `X` keeps the path was decided by the beside read and nothing else, and
    /// a fallback ranking versions keeps `X` where `low` keeps `Y`.
    fn k3r1_x_second(
        x_decls: &[(&str, i64)],
        y_decls: &[(&str, i64)],
        base_extra: &[(&str, Entity)],
        x_format: u8,
    ) -> (Entity, Entity) {
        for salt in 0.. {
            let data = |c: &str| {
                entity_ecf::to_ecf(&entity_ecf::map_from_iter([(
                    "content".to_string(),
                    entity_ecf::text(c),
                )]))
            };
            let xr =
                Entity::new_with_format("test/file", data(&format!("cx{salt}")), x_format).unwrap();
            let yr = Entity::new("test/file", data("cy")).unwrap();
            let (x, y) = k3r1_world(
                &MemoryContentStore::new(),
                (&xr, x_decls),
                (&yr, y_decls),
                base_extra,
            );
            let x_floor = Hash::compute_format(
                &xr.entity_type,
                &xr.data,
                entity_hash::HASH_ALGORITHM_SHA256,
            )
            .unwrap();
            if x_floor.to_bytes() > yr.content_hash.to_bytes() && x.to_bytes() < y.to_bytes() {
                return (xr, yr);
            }
        }
        unreachable!()
    }

    /// A fresh peer at `X` (or `Y`, `at_y`) merging the other under `members`:
    /// the answer, the merged version and its bindings.
    async fn k3r1_merge(
        x: K3r1Side<'_>,
        y: K3r1Side<'_>,
        base_extra: &[(&str, Entity)],
        at_y: bool,
        members: &[(&str, entity_ecf::Value)],
    ) -> (
        HandlerResult,
        Hash,
        std::collections::BTreeMap<String, Hash>,
    ) {
        let (store, li) = make_stores();
        let handler = make_handler(store.clone(), li.clone());
        let (xv, yv) = k3r1_world(&store, x, y, base_extra);
        let (head, other) = if at_y { (yv, xv) } else { (xv, yv) };
        r2_anchor(&li, head, &[other]);
        let r = handler.handle(&h8_merge_ctx(other, members)).await.unwrap();
        let merged = h7_head(&li).unwrap();
        let bound = handler.get_version_bindings(merged).await.unwrap();
        (r, merged, bound)
    }

    /// The `.merge-rule` record FILES A17-1 writes, with `beside` as given.
    fn k3r1_record(order: Option<&str>, beside: Option<&str>) -> Entity {
        let rules = vec![entity_ecf::map_from_iter([
            ("pattern".to_string(), entity_ecf::text("*")),
            ("strategy".to_string(), entity_ecf::text("keep-both")),
        ])];
        let mut members = vec![
            ("rules", entity_ecf::Value::Array(rules)),
            (
                "keep_both_fields",
                entity_ecf::Value::Array(vec![entity_ecf::text("content")]),
            ),
        ];
        if let Some(o) = order {
            members.push(("keep_both_order", entity_ecf::text(o)));
        }
        if let Some(b) = beside {
            members.push(("keep_both_order_beside", entity_ecf::text(b)));
        }
        r3_map("system/revision/merge-rule", members)
    }

    /// ⛔ `REV-KEEP-BOTH-ORDER-BESIDE` (KEPT §3r.1 `[MUST]`): two entries with
    /// no time of their own collide on `content`; each side's head declares its
    /// own entry's `modified_at` under `.d/{entry_hex}/`, the later one on the
    /// side `low` ranks SECOND (`X`, FOLLOWING Am. 11 §22.3), whose version
    /// ranks first. Arms:
    /// - per call, order and beside → `X` at the path;
    /// - from the merge base's record alone (FOLLOWING Am. 5) → `X`;
    /// - the order with no beside → `low` (`Y`): the entries carry no
    ///   field, which is the defect A-11d-1 measured;
    /// - `beside: "../x/"` (and `"/d/"`, `".d"`) → read as absent → `Y`;
    /// - two declarations under `X`'s entry: the SMALLEST key decides (`a`
    ///   holds 5 < 10 → `Y`, where `z`'s 30 would give `X`);
    /// - `X` homed at SHA-384: its declaration is keyed by its FLOOR hex
    ///   (derive-to-meet) → `X`.
    ///
    /// Falsified: `side_rank` reading the entry's own `data` under a beside →
    /// RED (arms 1, 2, 6); dropping the record's two fields in
    /// `BaseRule::from_entity` → RED (arm 2); `beside_path_of` admitting `..`
    /// → still `Y` here, so its own row is `beside_path_of`'s unit test;
    /// taking the last key → RED (arm 5); keying by the home hex → RED (arm 6);
    /// the fallback ranking VERSION hashes → RED (arms 3–7, go's redraw of the
    /// row, which passed by luck while the two orders agreed).
    #[tokio::test]
    async fn k3r1_keep_both_order_is_read_beside_the_entry_from_each_sides_head() {
        let order_beside = |b: &str| {
            let mut m = h8_keep_both(Some("modified_at"));
            m.push(("keep_both_order_beside", entity_ecf::text(b)));
            m
        };
        let sha256 = entity_hash::HASH_ALGORITHM_SHA256;
        let sha384 = entity_hash::HASH_ALGORITHM_SHA384;
        let later: &[(&str, i64)] = &[("k", 20)];
        let earlier: &[(&str, i64)] = &[("k", 10)];
        let two: &[(&str, i64)] = &[("a", 5), ("z", 30)];
        let record = [(".merge-rule", k3r1_record(Some("modified_at"), Some(".d/")))];
        /// `(arm, X's declarations, record, members, X's format, X keeps)`.
        type Arm<'a> = (
            &'a str,
            &'a [(&'a str, i64)],
            &'a [(&'a str, Entity)],
            Vec<(&'static str, entity_ecf::Value)>,
            u8,
            bool,
        );
        let arms: Vec<Arm<'_>> = vec![
            ("per call", later, &[], order_beside(".d/"), sha256, true),
            ("from the record", later, &record, vec![], sha256, true),
            (
                "no beside",
                later,
                &[],
                h8_keep_both(Some("modified_at")),
                sha256,
                false,
            ),
            ("dot-dot", later, &[], order_beside("../x/"), sha256, false),
            (
                "leading slash",
                later,
                &[],
                order_beside("/d/"),
                sha256,
                false,
            ),
            (
                "no trailing slash",
                later,
                &[],
                order_beside(".d"),
                sha256,
                false,
            ),
            ("smallest key", two, &[], order_beside(".d/"), sha256, false),
            ("floor key", later, &[], order_beside(".d/"), sha384, true),
        ];
        for (arm, x_decls, extra, members, x_format, x_keeps) in arms {
            let (xr, yr) = k3r1_x_second(x_decls, earlier, extra, x_format);
            let (r, _, bound) =
                k3r1_merge((&xr, x_decls), (&yr, earlier), extra, false, &members).await;
            assert_eq!(r.status, STATUS_OK, "{arm}: {:?}", status_and_code(&r));
            let (kept, beside) = if x_keeps { (&xr, &yr) } else { (&yr, &xr) };
            assert_eq!(
                bound.get("r"),
                Some(&kept.content_hash),
                "{arm}: at the path"
            );
            let copies: Vec<_> = bound
                .iter()
                .filter(|(k, _)| k.starts_with("r.keep-both-"))
                .map(|(_, h)| *h)
                .collect();
            assert_eq!(copies, vec![beside.content_hash], "{arm}: beside it");
        }
    }

    /// ⛔ `REV-RULE-ORDER-FROM-BASE` (FOLLOWING Am. 5 `[MUST]`) and
    /// `REV-KEEP-BOTH-CONVERGES`' beside arm: two peers whose merge base binds
    /// a `.merge-rule` carrying `keep-both`, the order and its beside path,
    /// with NO per-call fields, each merging the other's pre-merge head → one
    /// version, the later declared change at the path. Control: a record with
    /// no order converges too, on the hash order's side.
    #[tokio::test]
    async fn k3r1_two_peers_take_the_order_from_the_bases_record_and_make_one_version() {
        let later: &[(&str, i64)] = &[("k", 20)];
        let earlier: &[(&str, i64)] = &[("k", 10)];
        for (arm, record, x_keeps) in [
            (
                "ordered",
                k3r1_record(Some("modified_at"), Some(".d/")),
                true,
            ),
            ("no order", k3r1_record(None, None), false),
        ] {
            let extra = [(".merge-rule", record)];
            let (xr, yr) =
                k3r1_x_second(later, earlier, &extra, entity_hash::HASH_ALGORITHM_SHA256);
            let (rx, at_x, bx) = k3r1_merge((&xr, later), (&yr, earlier), &extra, false, &[]).await;
            let (ry, at_y, by) = k3r1_merge((&xr, later), (&yr, earlier), &extra, true, &[]).await;
            assert_eq!((rx.status, ry.status), (STATUS_OK, STATUS_OK), "{arm}");
            assert_eq!(bx, by, "{arm}: one set of bindings");
            assert_eq!(at_x, at_y, "{arm}: one version");
            let kept = if x_keeps { &xr } else { &yr };
            assert_eq!(bx.get("r"), Some(&kept.content_hash), "{arm}: at the path");
        }
    }

    /// ⛔ **`pull` forwards `keep_both_order_beside` to its `merge`** (KEPT
    /// §3r.1 item 1, H-7's rule for every per-call member), through a real
    /// remote: the entries carry no time; each side declares its own beside
    /// it, the remote's later and its entry `high` (FOLLOWING Am. 11 §22.3). Control:
    /// the order without the beside path → the local change keeps the path.
    ///
    /// Falsified: `PerCallMembers::push_fields` dropping the beside member → RED.
    #[tokio::test]
    async fn k3r1_pull_forwards_the_beside_path_to_its_merge() {
        let me = test_peer_id();
        let at = |rel: &str| format!("/{me}/data/{rel}");
        let declare = |entry: &Entity| format!(".d/{}/k", entry.content_hash.to_hex());
        for with_beside in [true, false] {
            for salt in 0.. {
                let (rs, rl) = make_stores();
                let remote = Arc::new(make_handler(rs.clone(), rl.clone()));
                let (ls, ll) = make_stores();
                let local = make_handler(ls.clone(), ll.clone());
                for (s, l, h) in [(&rs, &rl, remote.as_ref()), (&ls, &ll, &local)] {
                    l.set(&at("r"), s.put(h8_rec("c0", None)).unwrap());
                    h7_commit(h).await;
                }
                let later = h8_rec(&format!("remote{salt}"), None);
                let earlier = h8_rec("local", None);
                rl.set(&at(&declare(&later)), rs.put(k3r1_decl(20)).unwrap());
                rl.set(&at("r"), rs.put(later.clone()).unwrap());
                h7_commit(&remote).await;
                ll.set(&at(&declare(&earlier)), ls.put(k3r1_decl(10)).unwrap());
                ll.set(&at("r"), ls.put(earlier.clone()).unwrap());
                h7_commit(&local).await;
                if later.content_hash.to_bytes() < earlier.content_hash.to_bytes() {
                    continue;
                }
                let mut members = vec![("remote", entity_ecf::text(remote_peer_id()))];
                members.extend(h8_keep_both(Some("modified_at")));
                if with_beside {
                    members.push(("keep_both_order_beside", entity_ecf::text(".d/")));
                }
                let mut ctx = owner_ctx("pull", make_params("data/", members));
                ctx.execute_fn = Some(h7_route_to(remote));
                let r = local.handle(&ctx).await.unwrap();
                assert_eq!(r.status, STATUS_OK, "{:?}", status_and_code(&r));
                let bound = local
                    .get_version_bindings(h7_head(&ll).unwrap())
                    .await
                    .unwrap();
                let want = if with_beside { &later } else { &earlier };
                assert_eq!(
                    bound.get("r"),
                    Some(&want.content_hash),
                    "with_beside={with_beside}"
                );
                break;
            }
        }
    }

    /// `beside_path_of` (KEPT §3r.1 item 1; FOLLOWING Am. 5): the one reader of
    /// the path, for the call and the record. Only a clean relative directory
    /// survives.
    #[test]
    fn k3r1_a_beside_path_is_a_clean_relative_directory_or_absent() {
        for ok in [".d/", ".folder/declared/", "a/b/"] {
            assert_eq!(merge::beside_path_of(ok), Some(ok), "{ok}");
        }
        for bad in [
            "", "/", ".d", "/d/", "../x/", "a/../b/", "./a/", "a//b/", "a/./",
        ] {
            assert_eq!(merge::beside_path_of(bad), None, "{bad:?}");
        }
    }

    /// ⛔ **A per-call `keep_both_fields` outranks the base's record's** (H-8
    /// item 2; FOLLOWING §4.3 item 3's precedence). `X` and `Y` agree on
    /// `content` and differ on `modified_at`; the base's record keeps both on
    /// every field. Under the record alone both are kept; with the call's
    /// `["content"]` nothing named conflicts, so ONE record is bound and no
    /// copy is made.
    ///
    /// Falsified: `merge_snapshots_with_rule` reading only the record's list →
    /// RED (a copy under the call).
    #[tokio::test]
    async fn h8_a_per_call_keep_both_fields_outranks_the_records() {
        let n = |v: i64| Some(entity_ecf::integer(v));
        let (xr, yr) = (h8_rec("c1", n(20)), h8_rec("c1", n(10)));
        let record = r3_rule(&[&[("pattern", "*"), ("strategy", "keep-both")]], None);
        let rule = [(".merge-rule", record)];
        let fields = |names: &[&str]| {
            (
                "keep_both_fields",
                entity_ecf::Value::Array(names.iter().map(|n| entity_ecf::text(*n)).collect()),
            )
        };
        let copies = |b: &std::collections::BTreeMap<String, Hash>| {
            b.keys().filter(|k| k.starts_with("r.keep-both-")).count()
        };
        let (r, _, bound) = h8_merge(&xr, &yr, &rule, false, &[]).await;
        assert_eq!(r.status, STATUS_OK);
        assert_eq!(copies(&bound), 1, "control: the record alone keeps both");
        let (r, _, bound) = h8_merge(&xr, &yr, &rule, false, &[fields(&["content"])]).await;
        assert_eq!(r.status, STATUS_OK);
        assert_eq!(
            copies(&bound),
            0,
            "the call's list decides: nothing named conflicts"
        );
        // An empty list is absent (§3p.1): the record's every-field reading stands.
        let (r, _, bound) = h8_merge(&xr, &yr, &rule, false, &[fields(&[])]).await;
        assert_eq!(r.status, STATUS_OK);
        assert_eq!(copies(&bound), 1, "an empty call list is absent");
    }

    /// A per-call H-8 member of the wrong CBOR type is a malformed request —
    /// `HandlerError::InvalidParams`, which the dispatcher answers `400
    /// invalid_params` — never absent (H-7's reading of its own members): on
    /// `merge`, and on `pull` before anything is dialled.
    #[tokio::test]
    async fn h8_a_malformed_per_call_member_is_invalid_params() {
        for (label, member) in [
            (
                "fields as text",
                ("keep_both_fields", entity_ecf::text("content")),
            ),
            (
                "order as a number",
                ("keep_both_order", entity_ecf::integer(1)),
            ),
        ] {
            let (store, li) = make_stores();
            let handler = make_handler(store, li);
            let r = handler
                .handle(&h8_merge_ctx(
                    Hash::compute("test", b"h8"),
                    std::slice::from_ref(&member),
                ))
                .await;
            assert!(
                matches!(r, Err(HandlerError::InvalidParams(_))),
                "merge, {label}: {:?}",
                r.as_ref().map(status_and_code)
            );
            let (ls, ll) = make_stores();
            let local = make_handler(ls, ll);
            let dialled = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let d = dialled.clone();
            let mut ctx = owner_ctx(
                "pull",
                make_params(
                    "data/",
                    vec![("remote", entity_ecf::text(remote_peer_id())), member],
                ),
            );
            ctx.execute_fn = Some(Arc::new(move |_h, _op, _p, _o| {
                d.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Box::pin(async { Err(HandlerError::Internal("dialled".into())) })
            }));
            let r = local.handle(&ctx).await;
            assert!(
                matches!(r, Err(HandlerError::InvalidParams(_))),
                "pull, {label}: {:?}",
                r.as_ref().map(status_and_code)
            );
            assert_eq!(
                dialled.load(std::sync::atomic::Ordering::SeqCst),
                0,
                "pull, {label}: dialled"
            );
        }
    }

    /// ⛔ **`pull` forwards H-8's members to its `merge` unchanged** (H-7 §3c.3
    /// item 1's rule for every per-call member), through a real remote: the
    /// remote's change is the later one and `high` (FOLLOWING Am. 11 §22.3), so
    /// only the forwarded `keep_both_order` keeps it at the path. Control:
    /// without it, `low` — the local change — keeps the path.
    ///
    /// Falsified: `PerCallMembers::push_fields` dropping `keep_both_order` → RED.
    #[tokio::test]
    async fn h8_pull_forwards_keep_both_fields_and_order_to_its_merge() {
        let n = |v: i64| Some(entity_ecf::integer(v));
        let at = format!("/{}/data/r", test_peer_id());
        for with_order in [true, false] {
            for salt in 0.. {
                let (rs, rl) = make_stores();
                let remote = Arc::new(make_handler(rs.clone(), rl.clone()));
                let (ls, ll) = make_stores();
                let local = make_handler(ls.clone(), ll.clone());
                for (s, l, h) in [(&rs, &rl, remote.as_ref()), (&ls, &ll, &local)] {
                    l.set(&at, s.put(h8_rec("c0", n(0))).unwrap());
                    h7_commit(h).await;
                }
                let later = h8_rec(&format!("remote{salt}"), n(20));
                let earlier = h8_rec("local", n(10));
                rl.set(&at, rs.put(later.clone()).unwrap());
                h7_commit(&remote).await;
                ll.set(&at, ls.put(earlier.clone()).unwrap());
                h7_commit(&local).await;
                if later.content_hash.to_bytes() < earlier.content_hash.to_bytes() {
                    continue;
                }
                let mut members = vec![
                    ("remote", entity_ecf::text(remote_peer_id())),
                    ("strategy", entity_ecf::text("keep-both")),
                    (
                        "keep_both_fields",
                        entity_ecf::Value::Array(vec![entity_ecf::text("content")]),
                    ),
                ];
                if with_order {
                    members.push(("keep_both_order", entity_ecf::text("modified_at")));
                }
                let mut ctx = owner_ctx("pull", make_params("data/", members));
                ctx.execute_fn = Some(h7_route_to(remote));
                let r = local.handle(&ctx).await.unwrap();
                assert_eq!(r.status, STATUS_OK, "{:?}", status_and_code(&r));
                let bound = local
                    .get_version_bindings(h7_head(&ll).unwrap())
                    .await
                    .unwrap();
                let want = if with_order { &later } else { &earlier };
                assert_eq!(
                    bound.get("r"),
                    Some(&want.content_hash),
                    "with_order={with_order}"
                );
                break;
            }
        }
    }

    /// ⛔ `REV-KEEP-BOTH-NAME` (H-8 item 4 `[MUST]`), through `merge`: the kept
    /// copy keeps its extension — `notes.txt` → `notes.keep-both-{hex8}.txt`,
    /// `.profile` → `.profile.keep-both-{hex8}`, `Makefile` →
    /// `Makefile.keep-both-{hex8}`; only the LAST `.` of the LAST segment splits
    /// (`a.tar.gz` → `a.tar.keep-both-{hex8}.gz`, `d.x/Makefile` →
    /// `d.x/Makefile.keep-both-{hex8}`). `hex8` names the entity beside the path.
    ///
    /// Falsified: the arm writing `{path}.keep-both-{hex8}` → RED on every
    /// extension.
    #[tokio::test]
    async fn h8_the_kept_copy_keeps_its_extension() {
        for (path, stem, ext) in [
            ("notes.txt", "notes", ".txt"),
            (".profile", ".profile", ""),
            ("Makefile", "Makefile", ""),
            ("a.tar.gz", "a.tar", ".gz"),
            ("d.x/Makefile", "d.x/Makefile", ""),
        ] {
            let (store, li) = make_stores();
            let handler = make_handler(store.clone(), li.clone());
            let t = |s: &str| r3_text(&store, s);
            let o = r3_version(&store, &[(path, t("o"))], &[]);
            let x = r3_version(&store, &[(path, t("x"))], &[o]);
            let y = r3_version(&store, &[(path, t("y"))], &[o]);
            r2_anchor(&li, x, &[y]);
            let r = handler
                .handle(&h8_merge_ctx(
                    y,
                    &[("strategy", entity_ecf::text("keep-both"))],
                ))
                .await
                .unwrap();
            assert_eq!(r.status, STATUS_OK, "{path}");
            let bound = handler
                .get_version_bindings(h7_head(&li).unwrap())
                .await
                .unwrap();
            let at = bound[path];
            let beside = if at == t("x") { t("y") } else { t("x") };
            let hex8: String = beside.digest()[0..4]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            let want = format!("{stem}.keep-both-{hex8}{ext}");
            assert_eq!(
                bound.get(&want),
                Some(&beside),
                "{path} → {want}: {bound:?}"
            );
            assert_eq!(bound.len(), 2, "{path}: the path and one copy");
        }
    }

    // -----------------------------------------------------------------------
    // PLAN-2026-11-18-a step 3 (K-41): a version, config or branch pointer this
    // peer holds and cannot READ is `(500, storage_error)`, never the answer
    // its absence gave. Every row drives `handler.handle`.
    // -----------------------------------------------------------------------

    fn cold_handler(
        store: Arc<entity_store::testing::ColdBodiesStore>,
        li: Arc<MemoryLocationIndex>,
    ) -> RevisionHandler {
        RevisionHandler::new(store, entity_store::Unhooked::over(li), test_peer_id())
    }

    fn storage_pair(r: &HandlerResult) -> (u32, Option<String>) {
        (
            r.status,
            entity_handler::decode_error_entity(&r.result).and_then(|(c, _)| c),
        )
    }

    /// `v0 ← v1 ← v2`, head at `v0`, merge `v2`: a fast-forward (the control).
    /// With `v1` unreadable, the ancestor walk skipped it: `v0` read as no
    /// ancestor of `v2`, the heads as diverged, the merge base as none — a
    /// three-way merge of a fast-forward (`200`). Now `(500, storage_error)`.
    #[tokio::test]
    async fn an_unreadable_version_in_the_ancestry_is_a_storage_error_not_a_divergence() {
        for unreadable in [false, true] {
            let store = Arc::new(entity_store::testing::ColdBodiesStore::new());
            let li = Arc::new(MemoryLocationIndex::new());
            let handler = cold_handler(store.clone(), li.clone());
            put_entity(store.as_ref(), li.as_ref(), "data/f", "0");
            let v0 = h7_commit(&handler).await;
            put_entity(store.as_ref(), li.as_ref(), "data/f", "1");
            let v1 = h7_commit(&handler).await;
            put_entity(store.as_ref(), li.as_ref(), "data/f", "2");
            let v2 = h7_commit(&handler).await;
            li.set(&rev_head_path(&test_peer_id(), &test_ph("data/")), v0);
            if unreadable {
                store.make_unreadable(v1);
            }
            let r = handler.handle(&h7_merge_ctx(v2, &[])).await.unwrap();
            if unreadable {
                assert_eq!(
                    storage_pair(&r),
                    (500, Some("storage_error".into())),
                    "an unreadable ancestor was skipped: status {:?}",
                    h7_status(&r)
                );
            } else {
                // Status and result literal asserted apart: a `(STATUS_X, "…")`
                // tuple reads as an emitted code to `status_code_vocabulary.rs`.
                assert_eq!(r.status, STATUS_OK);
                assert_eq!(h7_status(&r), "fast_forward", "control");
            }
        }
    }

    /// `log` over `v0 ← v1 ← v2` with `v1` unreadable: the walk ended at it
    /// and served `[v2]` as the whole history (`200`). Now `(500,
    /// storage_error)`.
    #[tokio::test]
    async fn an_unreadable_version_in_the_log_is_a_storage_error_not_a_shorter_history() {
        let store = Arc::new(entity_store::testing::ColdBodiesStore::new());
        let li = Arc::new(MemoryLocationIndex::new());
        let handler = cold_handler(store.clone(), li.clone());
        put_entity(store.as_ref(), li.as_ref(), "data/f", "0");
        h7_commit(&handler).await;
        put_entity(store.as_ref(), li.as_ref(), "data/f", "1");
        let v1 = h7_commit(&handler).await;
        put_entity(store.as_ref(), li.as_ref(), "data/f", "2");
        h7_commit(&handler).await;
        store.make_unreadable(v1);
        let r = handler
            .handle(&owner_ctx("log", make_params("data/", vec![])))
            .await
            .unwrap();
        assert_eq!(storage_pair(&r), (500, Some("storage_error".into())));
    }

    /// `commit` after unbinding `f`, with the parent version unreadable: the
    /// parent's bindings read as none, so `f` got no deletion marker and the
    /// new version recorded its deletion as mere absence (`200`) — which a
    /// merge preserves from the other side. Now `(500, storage_error)`, and
    /// the head does not move.
    #[tokio::test]
    async fn an_unreadable_parent_at_commit_is_a_storage_error_not_a_lost_deletion() {
        let store = Arc::new(entity_store::testing::ColdBodiesStore::new());
        let li = Arc::new(MemoryLocationIndex::new());
        let handler = cold_handler(store.clone(), li.clone());
        put_entity(store.as_ref(), li.as_ref(), "data/f", "0");
        put_entity(store.as_ref(), li.as_ref(), "data/s", "s");
        let v0 = h7_commit(&handler).await;
        li.remove(&format!("/{}/data/f", test_peer_id()));
        store.make_unreadable(v0);
        let r = handler
            .handle(&owner_ctx("commit", make_params("data/", vec![])))
            .await
            .unwrap();
        assert_eq!(
            storage_pair(&r),
            (500, Some("storage_error".into())),
            "an unreadable parent dropped the deletion marker"
        );
        assert_eq!(h7_head(&li), Some(v0), "the head does not move");
    }

    /// A `*.md` path config says `source-wins`, so a merge where both sides
    /// edited `a.md` resolves it cleanly (the control). With the config
    /// unreadable, the cascade skipped it and the merge fell to three-way, a
    /// conflict — by a rule nobody set. Now `(500, storage_error)`.
    #[tokio::test]
    async fn an_unreadable_merge_config_is_a_storage_error_not_a_different_strategy() {
        for unreadable in [false, true] {
            let store = Arc::new(entity_store::testing::ColdBodiesStore::new());
            let li = Arc::new(MemoryLocationIndex::new());
            let handler = cold_handler(store.clone(), li.clone());
            h7_merge_config(&handler, "*.md", Some("source-wins"), None).await;
            put_entity(store.as_ref(), li.as_ref(), "data/a.md", "base");
            put_entity(store.as_ref(), li.as_ref(), "data/b", "b0");
            let v0 = h7_commit(&handler).await;
            put_entity(store.as_ref(), li.as_ref(), "data/a.md", "remote-edit");
            let vr = h7_commit(&handler).await;
            li.set(&rev_head_path(&test_peer_id(), &test_ph("data/")), v0);
            put_entity(store.as_ref(), li.as_ref(), "data/a.md", "local-edit");
            put_entity(store.as_ref(), li.as_ref(), "data/b", "b-local");
            h7_commit(&handler).await;
            if unreadable {
                let cfg = li
                    .get(&format!(
                        "/{}/system/revision/config/merge/path/h7",
                        test_peer_id()
                    ))
                    .expect("the merge config is bound");
                store.make_unreadable(cfg);
            }
            let r = handler.handle(&h7_merge_ctx(vr, &[])).await.unwrap();
            if unreadable {
                assert_eq!(
                    storage_pair(&r),
                    (500, Some("storage_error".into())),
                    "an unreadable merge config was skipped: status {:?}",
                    h7_status(&r)
                );
            } else {
                // Status and result literal asserted apart: a `(STATUS_X, "…")`
                // tuple reads as an emitted code to `status_code_vocabulary.rs`.
                assert_eq!(r.status, STATUS_OK);
                assert_eq!(h7_status(&r), "merged", "control");
            }
        }
    }

    /// ⛔ **A config delete whose unbind the pipeline refuses answers that
    /// refusal's pair, never `200`** (step 4). Before: the synchronous remove
    /// on the peer's pipeline was refused in silence and the delete answered
    /// as done with the config still bound. A local peer id that is not a
    /// peer id (§5.4) is refused by every pipeline write, so the config is
    /// seeded under the pipeline, in the index it wraps.
    #[tokio::test]
    async fn a_config_delete_whose_unbind_is_refused_answers_the_refusal() {
        let peer = "peerx";
        let store = Arc::new(MemoryContentStore::new());
        let inner = Arc::new(MemoryLocationIndex::new());
        let pipeline = Arc::new(entity_store::NotifyingLocationIndex::new(
            inner.clone(),
            Arc::new(|_| {}),
        ));
        let handler = RevisionHandler::new(store.clone(), pipeline, peer.to_string());
        let abs = resolve_prefix("project/", peer);
        let data = entity_ecf::to_ecf(&entity_ecf::cbor_map! {
            "auto_version" => entity_ecf::bool_val(false),
            "prefix" => entity_ecf::text(&abs)
        });
        let cfg = store
            .put(Entity::new("system/revision/config", data).unwrap())
            .unwrap();
        let cfg_path = rev_config_path(peer, &prefix_hash(&abs));
        inner.set(&cfg_path, cfg);
        let r = handler
            .handle(&owner_ctx(
                "config",
                config_params_at("my-project", "delete", None, Some("project/")),
            ))
            .await
            .unwrap();
        assert_eq!(
            (r.status, error_code(&r).as_deref()),
            (400, Some("invalid_path")),
            "a refused unbind was answered as deleted"
        );
        assert_eq!(inner.get(&cfg_path), Some(cfg), "it stays bound");
    }

    // -----------------------------------------------------------------------
    // ⛔ core -L at REVISION (A-67 DRAFT 3 §1–§3, Amendment 2 §14.1; go
    // `-20-c` §3 item 5, `-21-b` §1.3). Every row drives `handler.handle` and
    // compares an inadmissible hash's answer, BYTE FOR BYTE, with the same
    // request at a second peer that never held it (the TREE half's instrument:
    // `TESTING-AND-EVIDENCE.md`, *a refusal row passes vacuously …*).
    // -----------------------------------------------------------------------

    mod l_admission {
        use super::*;

        /// One operation's params, built over the peer it runs at.
        type ParamsFor = Box<dyn Fn(&Peer) -> Entity>;

        /// The answer as bytes: status and the result entity's address.
        fn answer(r: &HandlerResult) -> (u32, Hash) {
            (r.status, r.result.content_hash)
        }

        /// A caller reaching `system/revision` and `system/tree` everywhere.
        fn full() -> entity_capability::CapabilityToken {
            row1_cap(&["/*/*"])
        }

        /// A caller that may read and write everything except `data/private/`.
        fn partial() -> entity_capability::CapabilityToken {
            let mut cap = full();
            cap.grants[0].resources = entity_capability::PathScope::with_exclude(
                vec!["/*/*".into()],
                vec![format!("/{}/data/private/*", test_peer_id())],
            );
            cap
        }

        fn as_caller(
            op: &str,
            params: Entity,
            cap: entity_capability::CapabilityToken,
        ) -> HandlerContext {
            let mut ctx = owner_ctx(op, params);
            arm_row1(&mut ctx, cap);
            ctx
        }

        fn hash_bytes(h: Hash) -> entity_ecf::Value {
            entity_ecf::Value::Bytes(h.to_bytes().to_vec())
        }

        fn params(ty: &str, fields: Vec<(&str, entity_ecf::Value)>) -> Entity {
            let fields = fields
                .into_iter()
                .map(|(k, v)| (entity_ecf::text(k), v))
                .collect();
            Entity::new(ty, entity_ecf::to_ecf(&entity_ecf::Value::Map(fields))).unwrap()
        }

        async fn commit_at(handler: &RevisionHandler, prefix: &str) -> Hash {
            let r = handler
                .handle(&owner_ctx("commit", make_params(prefix, vec![])))
                .await
                .unwrap();
            assert_eq!(r.status, STATUS_OK, "setup commit at {prefix}");
            extract_version_hash(&r.result)
        }

        async fn index_of(li: &MemoryLocationIndex) -> Vec<(String, Hash)> {
            entity_store::scan_all(li, "/")
                .await
                .unwrap()
                .into_iter()
                .map(|e| (e.path, e.hash))
                .collect()
        }

        /// One peer: `data/` committed twice (`v1 ← v2`, head `v2`) and, when
        /// `other`, a version of `other/` — held here for another history.
        struct Peer {
            handler: RevisionHandler,
            store: Arc<MemoryContentStore>,
            li: Arc<MemoryLocationIndex>,
            v1: Hash,
            v2: Hash,
            v_other: Option<Hash>,
        }

        async fn peer(other: bool) -> Peer {
            let (store, li) = make_stores();
            let handler = make_handler(store.clone(), li.clone());
            put_entity(store.as_ref(), li.as_ref(), "data/foo", "v1");
            let v1 = commit_at(&handler, "data/").await;
            put_entity(store.as_ref(), li.as_ref(), "data/foo", "v2");
            let v2 = commit_at(&handler, "data/").await;
            let v_other = if other {
                put_entity(store.as_ref(), li.as_ref(), "other/x", "secret");
                Some(commit_at(&handler, "other/").await)
            } else {
                None
            };
            Peer {
                handler,
                store,
                li,
                v1,
                v2,
                v_other,
            }
        }

        /// Each version row (go `-20-c` §3 item 5), naming `v` — and, where
        /// the row needs a second version, an admitted one beside it.
        fn version_rows(v: Hash, admitted: Hash) -> Vec<(&'static str, Entity)> {
            let pfx = || ("prefix", entity_ecf::text("data/"));
            vec![
                (
                    "checkout",
                    params(
                        "system/revision/checkout-params",
                        vec![pfx(), ("version", hash_bytes(v))],
                    ),
                ),
                (
                    "merge",
                    params(
                        "system/revision/merge-params",
                        vec![pfx(), ("remote_version", hash_bytes(v))],
                    ),
                ),
                (
                    "cherry-pick",
                    params(
                        "system/revision/cherry-pick-params",
                        vec![pfx(), ("version", hash_bytes(v))],
                    ),
                ),
                (
                    "revert",
                    params(
                        "system/revision/revert-params",
                        vec![pfx(), ("version", hash_bytes(v))],
                    ),
                ),
                (
                    "branch",
                    params(
                        "system/revision/branch-params",
                        vec![
                            pfx(),
                            ("action", entity_ecf::text("create")),
                            ("name", entity_ecf::text("b")),
                            ("from", hash_bytes(v)),
                        ],
                    ),
                ),
                (
                    "tag",
                    params(
                        "system/revision/tag-params",
                        vec![
                            pfx(),
                            ("action", entity_ecf::text("create")),
                            ("name", entity_ecf::text("t")),
                            ("version", hash_bytes(v)),
                        ],
                    ),
                ),
                (
                    "diff",
                    params(
                        "system/revision/diff-params",
                        vec![
                            pfx(),
                            ("base", hash_bytes(v)),
                            ("target", hash_bytes(admitted)),
                        ],
                    ),
                ),
                (
                    "diff",
                    params(
                        "system/revision/diff-params",
                        vec![
                            pfx(),
                            ("base", hash_bytes(admitted)),
                            ("target", hash_bytes(v)),
                        ],
                    ),
                ),
                (
                    "log",
                    params(
                        "system/revision/log-params",
                        vec![pfx(), ("start_at", hash_bytes(v))],
                    ),
                ),
                (
                    "find-ancestor",
                    params(
                        "system/revision/ancestor-params",
                        vec![
                            pfx(),
                            ("version_a", hash_bytes(v)),
                            ("version_b", hash_bytes(admitted)),
                        ],
                    ),
                ),
            ]
        }

        /// ⛔ **A version the caller names is admitted only from the named
        /// prefix's history** (A-67 §1/§2/§3; -L L1–L3). At every one of the
        /// nine version rows, a caller allowed EVERYTHING on the paths names
        /// `v_other` — a version this peer holds for `other/`'s history. It is
        /// answered `404 version_not_found`, byte-identically to a peer that
        /// never held it, and NOTHING is written (no head, branch or tag). Before
        /// the fix checkout bound `other/x`'s bytes under `data/`, branch and
        /// tag pointed at it, diff listed its bindings, log walked it,
        /// find-ancestor answered `200`.
        ///
        /// Mutation run (2026-11-21): `admit_version`'s principal arm read as
        /// the owner's (*held = admitted*) → RED at every row.
        #[tokio::test]
        async fn a_version_of_another_history_answers_as_one_not_held_at_every_version_row() {
            let probe = peer(true).await;
            let v_other = probe.v_other.unwrap();
            let rows = version_rows(v_other, probe.v2).len();
            // Every row is driven and every failure named, so a mutation run
            // shows WHICH rows a change reaches, not only the first.
            let mut failed = Vec::new();
            for i in 0..rows {
                let a = peer(true).await;
                let b = peer(false).await;
                assert_eq!((a.v1, a.v2), (b.v1, b.v2), "setup: one history at both");
                let (op, p) = version_rows(v_other, a.v2).swap_remove(i);
                let before = index_of(&a.li).await;
                let at_a = a
                    .handler
                    .handle(&as_caller(op, p.clone(), full()))
                    .await
                    .unwrap();
                let at_b = b.handler.handle(&as_caller(op, p, full())).await.unwrap();
                let pair = status_and_code(&at_a);
                if pair != (STATUS_NOT_FOUND, Some("version_not_found".to_string())) {
                    failed.push(format!("{op} (row {i}): answered {pair:?}"));
                }
                if answer(&at_a) != answer(&at_b) {
                    failed.push(format!(
                        "{op} (row {i}): held-not-admitted and not-held differ (L2)"
                    ));
                }
                if index_of(&a.li).await != before {
                    failed.push(format!("{op} (row {i}): wrote"));
                }
            }
            assert!(failed.is_empty(), "{failed:#?}");
        }

        /// The control for the row above: the same nine rows naming a version
        /// OF the history are not refused as not held. Without it the row above
        /// would pass under a handler that refused everything.
        #[tokio::test]
        async fn a_version_of_the_named_history_is_admitted_at_every_version_row() {
            let probe = peer(true).await;
            let rows = version_rows(probe.v2, probe.v1).len();
            for i in 0..rows {
                let a = peer(true).await;
                let (op, p) = version_rows(a.v2, a.v1).swap_remove(i);
                let r = a.handler.handle(&as_caller(op, p, full())).await.unwrap();
                assert_ne!(
                    status_and_code(&r),
                    (STATUS_NOT_FOUND, Some("version_not_found".to_string())),
                    "control: {op} (row {i}) naming a version of data/'s history"
                );
                assert!(
                    r.status < 400,
                    "control: {op} (row {i}) answered {:?}",
                    status_and_code(&r)
                );
            }
        }

        /// ⛔ **-L Amendment 5 item 2: a history is readable only under `get`
        /// of the prefix ITSELF.** A caller whose `get` reaches only
        /// `data/sub/*` is refused `403 capability_denied` at the three
        /// operations that read a history from its head (`fetch`, `fetch-diff`
        /// with and without a base, `log`; go `-21-b` §1.3 item 4), and cannot
        /// name one of its versions (`404 version_not_found`). A caller with
        /// `get` over `data/*` is the control.
        ///
        /// Mutation run: `history_readable` answering `true` → RED (fetch,
        /// fetch-diff and log `200`; checkout bound).
        #[tokio::test]
        async fn a_history_is_read_only_under_get_of_the_prefix_itself() {
            let pid = test_peer_id();
            for (label, cap, readable) in [
                (
                    "get under data/sub/ only",
                    row1_cap(&[&format!("/{pid}/data/sub/*")]),
                    false,
                ),
                (
                    "get over data/*",
                    row1_cap(&[&format!("/{pid}/data/*")]),
                    true,
                ),
            ] {
                let a = peer(false).await;
                let reads = [
                    ("fetch", make_params("data/", vec![])),
                    ("fetch-diff", make_params("data/", vec![])),
                    (
                        "fetch-diff",
                        make_params("data/", vec![("base", hash_bytes(a.v1))]),
                    ),
                    ("log", make_params("data/", vec![])),
                ];
                for (op, p) in reads {
                    let r = a
                        .handler
                        .handle(&as_caller(op, p, cap.clone()))
                        .await
                        .unwrap();
                    if readable {
                        assert_eq!(r.status, STATUS_OK, "control ({label}): {op}");
                    } else {
                        assert_eq!(
                            status_and_code(&r),
                            (STATUS_FORBIDDEN, Some("capability_denied".to_string())),
                            "{label}: {op}"
                        );
                    }
                }
                let r = a
                    .handler
                    .handle(&as_caller(
                        "diff",
                        params(
                            "system/revision/diff-params",
                            vec![
                                ("prefix", entity_ecf::text("data/")),
                                ("base", hash_bytes(a.v1)),
                                ("target", hash_bytes(a.v2)),
                            ],
                        ),
                        cap.clone(),
                    ))
                    .await
                    .unwrap();
                if readable {
                    assert_eq!(r.status, STATUS_OK, "control ({label}): diff");
                } else {
                    // A-67 §15.3 (arch `-22-a` G-21b-9): `diff` takes the
                    // history gate, so this is the capability's `403`, decided
                    // before either version is admitted. It was `404
                    // version_not_found` from admission.
                    assert_eq!(
                        status_and_code(&r),
                        (STATUS_FORBIDDEN, Some("capability_denied".to_string())),
                        "{label}: diff of the history's own versions"
                    );
                }
            }
        }

        /// The keys of a result map field (`added`/`removed`/`changed`).
        fn map_keys(result: &Entity, field: &str) -> Vec<String> {
            let mut keys: Vec<String> = decode_result_field(result, field)
                .and_then(|v| v.as_map().cloned())
                .unwrap_or_default()
                .into_iter()
                .filter_map(|(k, _)| k.as_text().map(str::to_string))
                .collect();
            keys.sort();
            keys
        }

        fn uint_field(result: &Entity, field: &str) -> u64 {
            decode_result_field(result, field)
                .and_then(|v| v.as_integer())
                .map(|i| u64::try_from(i).unwrap())
                .unwrap_or_else(|| panic!("no {field}"))
        }

        /// `data/` committed as `v1` and then `v2`, each with a readable and a
        /// `private/` instance of every diff class: changed (`foo`,
        /// `private/s`), added (`bar`, `private/new`), removed (`gone`,
        /// `private/gone`), unchanged (`keep`, `private/same`).
        async fn per_path_peer() -> (Peer, Hash, Hash) {
            let a = peer(false).await;
            let (store, li) = (a.store.as_ref(), a.li.as_ref());
            let pid = test_peer_id();
            for (p, c) in [
                ("data/keep", "k"),
                ("data/gone", "g"),
                ("data/private/s", "s1"),
                ("data/private/same", "same"),
                ("data/private/gone", "pg"),
            ] {
                put_entity(store, li, p, c);
            }
            let v1 = commit_at(&a.handler, "data/").await;
            put_entity(store, li, "data/foo", "v3");
            put_entity(store, li, "data/bar", "b");
            put_entity(store, li, "data/private/s", "s2");
            put_entity(store, li, "data/private/new", "n");
            li.remove(&format!("/{pid}/data/gone"));
            li.remove(&format!("/{pid}/data/private/gone"));
            let v2 = commit_at(&a.handler, "data/").await;
            (a, v1, v2)
        }

        /// ⛔ **A-67 §15.3: within an admitted history, `diff` answers per
        /// path** (arch `-22-a` G-21b-9; go `-22-a` §1 item 1). A caller whose
        /// one grant includes `/*/*` and excludes `data/private/*` — a real
        /// exclude, not `*` on `*`, which reads through any exclude — sees no
        /// `private/` path in `added`, `removed` or `changed`, and `unchanged`
        /// counts only what it may read. The readable change of every class is
        /// still shown. The same diff under `full()` is the control that the
        /// fixture HAS a `private/` entry of every class, so the filtered row
        /// cannot pass on an empty fixture.
        ///
        /// Mutations run (2026-11-22): `handle_diff`'s `retain` answering
        /// `true` → RED at both excluding rows, both `full()` rows GREEN, no
        /// other row in the crate red; `PathReader::may_read` answering `true`
        /// → RED here, at the status row and at two `fetch`/`fetch-entities`
        /// rows (the one predicate, every consumer).
        #[tokio::test]
        async fn diff_answers_per_path_under_an_exclude() {
            let (a, v1, v2) = per_path_peer().await;
            let diff = |cap, base: Hash, target: Hash| {
                as_caller(
                    "diff",
                    params(
                        "system/revision/diff-params",
                        vec![
                            ("prefix", entity_ecf::text("data/")),
                            ("base", hash_bytes(base)),
                            ("target", hash_bytes(target)),
                        ],
                    ),
                    cap,
                )
            };
            // A path unbound between two commits is carried in the later one
            // as §6.1's deletion marker, so forward it is `changed`; `removed`
            // is driven by the reverse diff.
            let mut failed = Vec::new();
            for (label, cap, (base, target), added, removed, changed, unchanged) in [
                (
                    "control, full, v1 → v2",
                    full(),
                    (v1, v2),
                    vec!["bar", "private/new"],
                    vec![],
                    vec!["foo", "gone", "private/gone", "private/s"],
                    2u64,
                ),
                (
                    "excluding data/private/, v1 → v2",
                    partial(),
                    (v1, v2),
                    vec!["bar"],
                    vec![],
                    vec!["foo", "gone"],
                    1u64,
                ),
                (
                    "control, full, v2 → v1",
                    full(),
                    (v2, v1),
                    vec![],
                    vec!["bar", "private/new"],
                    vec!["foo", "gone", "private/gone", "private/s"],
                    2u64,
                ),
                (
                    "excluding data/private/, v2 → v1",
                    partial(),
                    (v2, v1),
                    vec![],
                    vec!["bar"],
                    vec!["foo", "gone"],
                    1u64,
                ),
            ] {
                let r = a.handler.handle(&diff(cap, base, target)).await.unwrap();
                assert_eq!(r.status, STATUS_OK, "{label}: {:?}", status_and_code(&r));
                let got = (
                    map_keys(&r.result, "added"),
                    map_keys(&r.result, "removed"),
                    map_keys(&r.result, "changed"),
                    uint_field(&r.result, "unchanged"),
                );
                let want = (
                    added.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
                    removed.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
                    changed.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
                    unchanged,
                );
                if got != want {
                    failed.push(format!("{label}: got {got:?}, want {want:?}"));
                }
            }
            assert!(failed.is_empty(), "{failed:#?}");
        }

        /// ⛔ **A-67 §15.3: `status` answers per path** (go G-22a-1). Under the
        /// same exclude, `pending` counts only readable changes and
        /// `conflicts` only conflicts recorded at a readable path; `head` is a
        /// version hash behind the history gate and is answered. `full()` is
        /// the control that the fixture holds a `private/` change and conflict.
        ///
        /// Mutations run (2026-11-22), each RED here alone with the `full()`
        /// row GREEN: the conflict filter answering `true` → `conflicts` 2;
        /// the pending filter dropped → `pending` 5.
        #[tokio::test]
        async fn status_answers_per_path_under_an_exclude() {
            let (a, _v1, v2) = per_path_peer().await;
            let (store, li) = (a.store.as_ref(), a.li.as_ref());
            let pid = test_peer_id();
            let ph = test_ph("data/");
            // Pending since v2: a readable change and two private ones, plus
            // v2's two deletion markers (`gone`, `private/gone`), which the
            // tree does not bind: 2 readable, 5 in all.
            put_entity(store, li, "data/foo", "v4");
            put_entity(store, li, "data/private/s", "s3");
            li.remove(&format!("/{pid}/data/private/same"));
            // A conflict at a readable path and one at a private path.
            for p in ["keep", "private/new"] {
                let h = put_entity(store, li, &format!("data/.c/{p}"), "conflict");
                li.remove(&format!("/{pid}/data/.c/{p}"));
                li.set(&rev_conflict_path(&pid, &ph, p), h);
            }
            let mut failed = Vec::new();
            for (label, cap, pending, conflicts) in [
                ("control, full", full(), 5u64, 2u64),
                ("excluding data/private/", partial(), 2u64, 1u64),
            ] {
                let r = a
                    .handler
                    .handle(&as_caller("status", make_params("data/", vec![]), cap))
                    .await
                    .unwrap();
                assert_eq!(r.status, STATUS_OK, "{label}: {:?}", status_and_code(&r));
                let got = (
                    uint_field(&r.result, "pending"),
                    uint_field(&r.result, "conflicts"),
                );
                if got != (pending, conflicts) {
                    failed.push(format!(
                        "{label}: (pending, conflicts) = {got:?}, want {:?}",
                        (pending, conflicts)
                    ));
                }
                let head =
                    decode_result_field(&r.result, "head").and_then(|v| v.as_bytes().cloned());
                if head.as_deref() != Some(v2.to_bytes().as_slice()) {
                    failed.push(format!("{label}: head {head:?}"));
                }
            }
            assert!(failed.is_empty(), "{failed:#?}");
        }

        /// ⛔ **A-67 §15.3: every operation that reads a history's references
        /// or walks from them takes the history gate** — `status`, `diff`,
        /// `find-ancestor`, and `branch`/`tag` `list` (arch `-22-a` G-21b-9;
        /// go G-22a-2) — **`403 capability_denied` on the capability alone**,
        /// through `handle`. A caller whose `get` reaches only `data/sub/*`
        /// has no `get` on the prefix itself. The refusal is asserted as the
        /// PAIR and by the gate's own message, which no other site writes (the
        /// admission step below it answers `404 version_not_found`, and before
        /// the gate `status`/`list` answered `200`). The control is the same
        /// request under `get` over `data/*`: `200` at every row, so nothing
        /// earlier refuses it.
        ///
        /// Mutations run (2026-11-22): each of the five gate calls removed in
        /// turn → RED at exactly that operation's row (`status`, `branch`,
        /// `tag` answered `200`; `diff`, `find-ancestor` admission's `404
        /// version_not_found`), every other row and the control GREEN.
        /// Removing `diff`'s also reddens
        /// `a_history_is_read_only_under_get_of_the_prefix_itself`.
        #[tokio::test]
        async fn every_reference_reader_needs_get_on_the_prefix_itself() {
            let pid = test_peer_id();
            let a = peer(false).await;
            let pfx = || ("prefix", entity_ecf::text("data/"));
            let rows = |a: &Peer| {
                vec![
                    ("status", make_params("data/", vec![])),
                    (
                        "diff",
                        params(
                            "system/revision/diff-params",
                            vec![
                                pfx(),
                                ("base", hash_bytes(a.v1)),
                                ("target", hash_bytes(a.v2)),
                            ],
                        ),
                    ),
                    (
                        "find-ancestor",
                        params(
                            "system/revision/ancestor-params",
                            vec![
                                pfx(),
                                ("version_a", hash_bytes(a.v1)),
                                ("version_b", hash_bytes(a.v2)),
                            ],
                        ),
                    ),
                    (
                        "branch",
                        params(
                            "system/revision/branch-params",
                            vec![pfx(), ("action", entity_ecf::text("list"))],
                        ),
                    ),
                    (
                        "tag",
                        params(
                            "system/revision/tag-params",
                            vec![pfx(), ("action", entity_ecf::text("list"))],
                        ),
                    ),
                ]
            };
            let mut failed = Vec::new();
            for (label, cap, readable) in [
                (
                    "get under data/sub/ only",
                    row1_cap(&[&format!("/{pid}/data/sub/*")]),
                    false,
                ),
                (
                    "control, get over data/*",
                    row1_cap(&[&format!("/{pid}/data/*")]),
                    true,
                ),
            ] {
                for (op, p) in rows(&a) {
                    let r = a
                        .handler
                        .handle(&as_caller(op, p, cap.clone()))
                        .await
                        .unwrap();
                    if readable {
                        if r.status != STATUS_OK {
                            failed.push(format!("{label}: {op} {:?}", status_and_code(&r)));
                        }
                        continue;
                    }
                    let msg = entity_handler::decode_error_entity(&r.result)
                        .and_then(|(_, m)| m)
                        .unwrap_or_default();
                    if status_and_code(&r)
                        != (STATUS_FORBIDDEN, Some("capability_denied".to_string()))
                        || !msg.contains("needs system/tree get on the prefix itself")
                    {
                        failed.push(format!("{label}: {op} {:?} {msg:?}", status_and_code(&r)));
                    }
                }
            }
            assert!(failed.is_empty(), "{failed:#?}");
        }

        /// G-22a-2: **`branch`/`tag` `create` is not read-gated.** A caller
        /// with no `get` on the prefix creates a branch and a tag at the head
        /// (`200`, the pointers bound). ⛔ But the head it pointed at is a
        /// version hash of a history it may not read, so the result carries no
        /// `version` for it (A-67 §15.3: a reference is disclosed only behind
        /// the history gate). The control reader gets `version`. go's
        /// G-22a-2 premise is *"create returns no hash"*; ours and go's both
        /// returned the head here, so the omission is what makes it true.
        ///
        /// Mutations run (2026-11-22): `branch`'s and then `tag`'s
        /// readability test answering `true` → RED at exactly that row.
        #[tokio::test]
        async fn create_is_not_read_gated_and_discloses_no_head_to_a_non_reader() {
            let pid = test_peer_id();
            let ph = test_ph("data/");
            let mut failed = Vec::new();
            for (label, cap, readable) in [
                (
                    "get under data/sub/ only",
                    row1_cap(&[&format!("/{pid}/data/sub/*")]),
                    false,
                ),
                (
                    "control, get over data/*",
                    row1_cap(&[&format!("/{pid}/data/*")]),
                    true,
                ),
            ] {
                let a = peer(false).await;
                for (op, ty, path) in [
                    (
                        "branch",
                        "system/revision/branch-params",
                        rev_branch_path(&pid, &ph, "b"),
                    ),
                    (
                        "tag",
                        "system/revision/tag-params",
                        rev_tag_path(&pid, &ph, "b"),
                    ),
                ] {
                    let p = params(
                        ty,
                        vec![
                            ("prefix", entity_ecf::text("data/")),
                            ("action", entity_ecf::text("create")),
                            ("name", entity_ecf::text("b")),
                        ],
                    );
                    let r = a
                        .handler
                        .handle(&as_caller(op, p, cap.clone()))
                        .await
                        .unwrap();
                    if r.status != STATUS_OK {
                        failed.push(format!("{label}: {op} {:?}", status_and_code(&r)));
                        continue;
                    }
                    if a.li.get(&path) != Some(a.v2) {
                        failed.push(format!("{label}: {op} bound nothing at the head"));
                    }
                    let version = decode_result_field(&r.result, "version");
                    if version.is_some() != readable {
                        failed.push(format!("{label}: {op} version {version:?}"));
                    }
                }
            }
            assert!(failed.is_empty(), "{failed:#?}");
        }

        /// ⛔ A-67 §14.1: **`find-ancestor` answers `null` only for two
        /// ADMITTED versions**; an inadmissible one is `404 version_not_found`,
        /// never *no ancestor* (go `-21-b` §1.3 item 2). Two admitted versions
        /// with no common ancestor — `v1` and an unrelated root kept under a
        /// tag — are the `200`-and-absent control. A version this history wrote
        /// and no reference keeps is outside it (-L Amendment 3 item 4). And
        /// `prefix` is required.
        #[tokio::test]
        async fn find_ancestor_answers_null_only_for_two_admitted_versions() {
            let a = peer(false).await;
            let ph = test_ph("data/");
            let lone = build_revision_entry(&RevisionEntryData {
                // A root no version of data/ names: a lone, unrelated version.
                root: Hash::compute("test/type", b"an-unrelated-root"),
                parents: vec![],
            })
            .unwrap();
            let lone = a.store.put(lone).unwrap();
            let ask = |x: Hash, y: Hash| {
                params(
                    "system/revision/ancestor-params",
                    vec![
                        ("prefix", entity_ecf::text("data/")),
                        ("version_a", hash_bytes(x)),
                        ("version_b", hash_bytes(y)),
                    ],
                )
            };
            // Held, written by nobody's reference: outside the history.
            let r = a
                .handler
                .handle(&as_caller("find-ancestor", ask(a.v1, lone), full()))
                .await
                .unwrap();
            assert_eq!(
                status_and_code(&r),
                (STATUS_NOT_FOUND, Some("version_not_found".to_string())),
                "a version no reference keeps"
            );
            // Kept under a tag: admitted, and unrelated — `200`, no ancestor.
            a.li.set(&rev_tag_path(&test_peer_id(), &ph, "lone"), lone);
            let r = a
                .handler
                .handle(&as_caller("find-ancestor", ask(a.v1, lone), full()))
                .await
                .unwrap();
            assert_eq!(r.status, STATUS_OK, "two admitted, unrelated versions");
            assert!(decode_result_field(&r.result, "ancestor").is_none());
            // Related: the ancestor.
            let r = a
                .handler
                .handle(&as_caller("find-ancestor", ask(a.v1, a.v2), full()))
                .await
                .unwrap();
            assert_eq!(r.status, STATUS_OK);
            assert!(decode_result_field(&r.result, "ancestor").is_some());
            // No prefix: a missing required member.
            let no_prefix = params(
                "system/revision/ancestor-params",
                vec![
                    ("version_a", hash_bytes(a.v1)),
                    ("version_b", hash_bytes(a.v2)),
                ],
            );
            assert!(matches!(
                a.handler
                    .handle(&as_caller("find-ancestor", no_prefix, full()))
                    .await,
                Err(HandlerError::InvalidParams(_))
            ));
        }

        async fn commit_root_of(p: &Peer, v: Hash) -> Hash {
            decode_revision_entry(&p.store.load(&v).await.unwrap().unwrap())
                .unwrap()
                .root
        }

        /// ⛔ A-67 §12.3/§14.1 (`fetch-entities`): the snapshot is admitted as
        /// the root of a version of this prefix's history, or the answer is a
        /// snapshot not held's — `404 snapshot_not_found` (it was `400` for a
        /// root outside the history, `404 no_head` for a prefix with none, and
        /// `200` all-missing at go). Byte-identical across the two peers.
        ///
        /// Mutation run: `admit_snapshot_root` answering `true` → RED (A serves
        /// `other/x`'s bytes; B `200` all-missing).
        #[tokio::test]
        async fn a_fetch_entities_snapshot_outside_the_history_answers_as_not_held() {
            let a = peer(true).await;
            let b = peer(false).await;
            let other_root = commit_root_of(&a, a.v_other.unwrap()).await;
            let secret = a.li.get(&format!("/{}/other/x", test_peer_id())).unwrap();
            let p = build_fetch_entities_params_entity("data/", other_root, &[other_root, secret])
                .unwrap();
            let at_a = a
                .handler
                .handle(&as_caller("fetch-entities", p.clone(), full()))
                .await
                .unwrap();
            let at_b = b
                .handler
                .handle(&as_caller("fetch-entities", p, full()))
                .await
                .unwrap();
            assert_eq!(
                status_and_code(&at_a),
                (STATUS_NOT_FOUND, Some("snapshot_not_found".to_string()))
            );
            assert_eq!(
                answer(&at_a),
                answer(&at_b),
                "L2: held-not-admitted = not held"
            );
            // Control: the root of a version of the history is served.
            let own_root = commit_root_of(&a, a.v1).await;
            let p = build_fetch_entities_params_entity("data/", own_root, &[own_root]).unwrap();
            let r = a
                .handler
                .handle(&as_caller("fetch-entities", p, full()))
                .await
                .unwrap();
            assert_eq!(r.status, STATUS_OK, "control: an admitted snapshot");
        }

        /// `data/` holding `pub/a` and `private/k`, committed: the peer, the
        /// two leaf hashes and the trie root (one bucket node: MIXED for a
        /// caller excluded from `data/private/`).
        async fn mixed_peer(hold_private: bool) -> (Peer, Hash, Hash, Hash) {
            let (store, li) = make_stores();
            let handler = make_handler(store.clone(), li.clone());
            let public = put_entity(store.as_ref(), li.as_ref(), "data/pub/a", "public");
            let private = put_entity(store.as_ref(), li.as_ref(), "data/private/k", "private");
            let v1 = commit_at(&handler, "data/").await;
            if !hold_private {
                assert!(store.remove(&private), "setup: B does not hold private/k");
            }
            let p = Peer {
                handler,
                store,
                li,
                v1,
                v2: v1,
                v_other: None,
            };
            let root = commit_root_of(&p, v1).await;
            (p, public, private, root)
        }

        fn found_and_missing(r: &HandlerResult) -> (Vec<Hash>, Vec<Hash>) {
            let list = |f: &str| match decode_result_field(&r.result, f) {
                Some(ciborium::Value::Array(a)) => a
                    .iter()
                    .map(|v| Hash::from_bytes(v.as_bytes().unwrap()).unwrap())
                    .collect(),
                _ => Vec::new(),
            };
            (list("found"), list("missing"))
        }

        /// ⛔ **A mixed node is withheld** (A-67 §14.1, G-20d-4): at
        /// `fetch-entities` a trie node is served only to a caller who may read
        /// EVERY binding beneath it, a leaf only at a path it may `get`; the
        /// rest is `missing`. A caller excluded from `data/private/` gets
        /// `pub/a` and neither the root nor `private/k`, and `private/k`'s
        /// answer is byte-identical at a peer that does not hold it. At `fetch`
        /// the mixed root is left out of `included`. The full caller is the
        /// control at both.
        ///
        /// Mutation run: `servable` answering `Servable::everything()` for a
        /// principal → RED (`private/k` and the root `found`; the root in
        /// `fetch`'s `included`).
        #[tokio::test]
        async fn a_mixed_node_is_withheld_at_fetch_entities_and_fetch() {
            let (a, public, private, root) = mixed_peer(true).await;
            let (b, _, _, root_b) = mixed_peer(false).await;
            assert_eq!(root, root_b, "setup: one trie at both");
            let ask = |hs: &[Hash]| build_fetch_entities_params_entity("data/", root, hs).unwrap();

            let r = a
                .handler
                .handle(&as_caller(
                    "fetch-entities",
                    ask(&[root, public, private]),
                    partial(),
                ))
                .await
                .unwrap();
            assert_eq!(r.status, STATUS_OK);
            let (found, missing) = found_and_missing(&r);
            assert_eq!(found, vec![public], "only the readable leaf is served");
            assert_eq!(
                missing,
                vec![root, private],
                "the mixed root and the excluded leaf"
            );

            let at_a = a
                .handler
                .handle(&as_caller("fetch-entities", ask(&[private]), partial()))
                .await
                .unwrap();
            let at_b = b
                .handler
                .handle(&as_caller("fetch-entities", ask(&[private]), partial()))
                .await
                .unwrap();
            assert_eq!(answer(&at_a), answer(&at_b), "withheld = not held (L2)");

            let r = a
                .handler
                .handle(&as_caller(
                    "fetch-entities",
                    ask(&[root, public, private]),
                    full(),
                ))
                .await
                .unwrap();
            assert_eq!(found_and_missing(&r).0.len(), 3, "control: the full caller");

            for (label, cap, carried) in [("partial", partial(), false), ("full", full(), true)] {
                let r = a
                    .handler
                    .handle(&as_caller("fetch", make_params("data/", vec![]), cap))
                    .await
                    .unwrap();
                assert_eq!(r.status, STATUS_OK, "{label}: fetch");
                let included = envelope_included(&r.result);
                assert_eq!(
                    included.contains(&root),
                    carried,
                    "{label}: the root in fetch's included"
                );
                assert!(included.contains(&a.v1), "{label}: the version itself");
            }
        }

        fn envelope_included(env: &Entity) -> Vec<Hash> {
            let v: ciborium::Value = ciborium::from_reader(env.data.as_slice()).unwrap();
            v.as_map()
                .unwrap()
                .iter()
                .find(|(k, _)| k.as_text() == Some("included"))
                .and_then(|(_, v)| v.as_map())
                .map(|m| {
                    m.iter()
                        .map(|(k, _)| Hash::from_bytes(k.as_bytes().unwrap()).unwrap())
                        .collect()
                })
                .unwrap_or_default()
        }

        /// ⛔ **G-20d-8 at `fetch-diff`: a leaf the closure must carry and this
        /// peer does not hold is `502 incomplete_walk`**, declared by its bucket
        /// node — never a shorter envelope (A-67 §14.1; go `-21-b` §1.3 item 5).
        /// And it is judged AFTER the readable filter: for a caller excluded
        /// from `data/private/`, a `private/k` held and one not held answer
        /// byte-identically, and the held one's bytes are not carried.
        ///
        /// Mutation runs: the omitting `collect_trie_entities_except_async` put
        /// back → RED (`200`); the withheld set not joined to `skip` → RED (A
        /// carries `private/k`, B is `502`).
        #[tokio::test]
        async fn a_fetch_diff_leaf_not_held_is_incomplete_walk_and_a_withheld_one_answers_alike() {
            // Full caller, `pub/a` not held: 502, declared by the root node.
            let (a, public, _, root) = mixed_peer(true).await;
            assert!(a.store.remove(&public), "setup: pub/a not held");
            let r = a
                .handler
                .handle(&as_caller(
                    "fetch-diff",
                    make_params("data/", vec![]),
                    full(),
                ))
                .await
                .unwrap();
            assert_eq!(
                status_and_code(&r),
                (STATUS_BAD_GATEWAY, Some("incomplete_walk".to_string()))
            );
            let field = |f: &str| {
                decode_result_field(&r.result, f)
                    .and_then(|v| v.as_bytes().map(|b| Hash::from_bytes(b).unwrap()))
            };
            assert_eq!(field("missing_hash"), Some(public));
            assert_eq!(field("declared_by"), Some(root));

            // Partial caller: `private/k` held at A, not held at B.
            let (a, _, private, _) = mixed_peer(true).await;
            let (b, _, _, _) = mixed_peer(false).await;
            let ask = || as_caller("fetch-diff", make_params("data/", vec![]), partial());
            let at_a = a.handler.handle(&ask()).await.unwrap();
            let at_b = b.handler.handle(&ask()).await.unwrap();
            assert_eq!(at_a.status, STATUS_OK);
            assert_eq!(answer(&at_a), answer(&at_b), "withheld = not held (L2)");
            assert!(
                !envelope_included(&at_a.result).contains(&private),
                "the excluded leaf's bytes were carried"
            );
        }

        /// ⛔ **H-13** (KEPT §3f.5; go `-21-b` §1.3 item 8): every REVISION
        /// operation that writes, dispatched with no principal and not as the
        /// peer's own act, refuses `403 capability_denied` before its first
        /// write and binds nothing. `config` and `merge-config` had no check of
        /// their own and answered `200`; checkout bound its head first; `pull`
        /// would dial. The index is compared whole, before and after, and the
        /// pull's stub counts zero calls.
        ///
        /// Mutation run: `refuse_no_principal` answering `None` → RED (`config`
        /// and `merge-config` `200` and written, `commit` written, `pull`
        /// dialled).
        #[tokio::test]
        async fn an_operation_that_serves_nobody_binds_nothing() {
            let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let ops: Vec<(&str, ParamsFor)> = vec![
                ("commit", Box::new(|_| make_params("data/", vec![]))),
                (
                    "config",
                    Box::new(|_| config_params("p", "set", Some("data/"))),
                ),
                (
                    "merge-config",
                    Box::new(|_| {
                        make_merge_config_params(
                            "path",
                            "test",
                            "set",
                            Some("*"),
                            Some("three-way"),
                            Some("deletion-wins"),
                        )
                    }),
                ),
                (
                    "merge",
                    Box::new(|p| {
                        params(
                            "system/revision/merge-params",
                            vec![
                                ("prefix", entity_ecf::text("data/")),
                                ("remote_version", hash_bytes(p.v1)),
                            ],
                        )
                    }),
                ),
                (
                    "cherry-pick",
                    Box::new(|p| make_params("data/", vec![("version", hash_bytes(p.v2))])),
                ),
                (
                    "revert",
                    Box::new(|p| make_params("data/", vec![("version", hash_bytes(p.v2))])),
                ),
                (
                    "checkout",
                    Box::new(|p| make_params("data/", vec![("version", hash_bytes(p.v1))])),
                ),
                (
                    "branch",
                    Box::new(|_| {
                        make_params(
                            "data/",
                            vec![
                                ("action", entity_ecf::text("create")),
                                ("name", entity_ecf::text("b")),
                            ],
                        )
                    }),
                ),
                (
                    "tag",
                    Box::new(|_| {
                        make_params(
                            "data/",
                            vec![
                                ("action", entity_ecf::text("create")),
                                ("name", entity_ecf::text("t")),
                            ],
                        )
                    }),
                ),
                (
                    "resolve",
                    Box::new(|_| make_params("data/", vec![("path", entity_ecf::text("foo"))])),
                ),
                // `push` is not here: it writes nothing for anyone and answers `501`
                // (R-8), rowed by `r8_push_answers_501_and_writes_no_pointer`.
                (
                    "pull",
                    Box::new(|_| {
                        make_params(
                            "data/",
                            vec![("remote", entity_ecf::text(remote_peer_id()))],
                        )
                    }),
                ),
            ];
            let mut failed = Vec::new();
            for (op, p) in &ops {
                let a = peer(false).await;
                // A conflict to resolve, and a change to commit.
                a.li.set(
                    &rev_conflict_path(&test_peer_id(), &test_ph("data/"), "foo"),
                    a.v1,
                );
                put_entity(a.store.as_ref(), a.li.as_ref(), "data/foo", "v3");
                let before = index_of(&a.li).await;
                let mut ctx = owner_ctx(op, p(&a));
                ctx.peer_root = false;
                ctx.execute_fn = Some(h7_counting_execute_fn(calls.clone()));
                let r = a.handler.handle(&ctx).await.unwrap();
                let pair = status_and_code(&r);
                if pair != (STATUS_FORBIDDEN, Some("capability_denied".to_string())) {
                    failed.push(format!("{op}: answered {pair:?}"));
                }
                if index_of(&a.li).await != before {
                    failed.push(format!("{op}: wrote"));
                }
            }
            assert!(failed.is_empty(), "{failed:#?}");
            assert_eq!(
                calls.load(std::sync::atomic::Ordering::SeqCst),
                0,
                "a revision operation with no principal dispatched outbound"
            );
        }

        /// ⛔ A-67 §1 (`resolve`): `resolved` is admitted only if bound at the
        /// conflict's original path (or its conflict path) and the caller may
        /// `get` it. A hash held for `other/x` answers `404
        /// resolved_not_found`, byte-identically to a peer that never held it,
        /// and binds nothing; resolving to what `data/foo` already holds is the
        /// `200` control.
        ///
        /// Mutation run: `admit_resolved` reduced to `has` → RED (A binds
        /// `other/x`'s bytes at `data/foo`, `200`).
        #[tokio::test]
        async fn a_resolve_to_a_hash_held_elsewhere_answers_as_not_held() {
            let a = peer(true).await;
            let b = peer(false).await;
            let conflict = |p: &Peer| {
                p.li.set(
                    &rev_conflict_path(&test_peer_id(), &test_ph("data/"), "foo"),
                    p.v1,
                )
            };
            conflict(&a);
            conflict(&b);
            let secret = a.li.get(&format!("/{}/other/x", test_peer_id())).unwrap();
            let ask = |h: Hash| {
                as_caller(
                    "resolve",
                    make_params(
                        "data/",
                        vec![
                            ("path", entity_ecf::text("foo")),
                            ("resolved", hash_bytes(h)),
                        ],
                    ),
                    full(),
                )
            };
            let before = index_of(&a.li).await;
            let at_a = a.handler.handle(&ask(secret)).await.unwrap();
            let at_b = b.handler.handle(&ask(secret)).await.unwrap();
            assert_eq!(
                status_and_code(&at_a),
                (STATUS_NOT_FOUND, Some("resolved_not_found".to_string()))
            );
            assert_eq!(answer(&at_a), answer(&at_b), "L2");
            assert_eq!(index_of(&a.li).await, before, "resolve wrote");
            // Control: the value already at the original path.
            let current = bound_at(&a.li, "data/foo").unwrap();
            let r = a.handler.handle(&ask(current)).await.unwrap();
            assert_eq!(r.status, STATUS_OK, "control: resolve to the bound value");
        }

        /// ⛔ **`pull` fetches a node or leaf held here for someone else**
        /// (-L Amendment 3 item 2; A-67 §13.1's `pull` row): the remote's
        /// version names `data/a.md` = bytes this peer holds only at
        /// `other/x`. Held is not admitted (L3), so the pull asks the remote
        /// for them in `fetch-entities` rather than skipping them, and the
        /// merge completes over what it received.
        ///
        /// Mutation run: `handle_pull`'s admitted predicate answering `true`
        /// (the old *held → skip*) → RED: the hash is never requested.
        #[tokio::test]
        async fn a_pull_fetches_what_it_holds_only_for_another_history() {
            let (local, ll, remote) = h7_two_peers(false).await;
            // The remote's edit of a.md is `remote-edit`; this peer holds the
            // same bytes, bound outside data/.
            let x = put_entity(
                local.content_store.as_ref(),
                ll.as_ref(),
                "other/x",
                "remote-edit",
            );
            let asked: Arc<std::sync::Mutex<Vec<Hash>>> = Arc::default();
            let route = h7_route_to(remote);
            let seen = asked.clone();
            let recording: entity_handler::ExecuteFn = Arc::new(move |h, op, p, o| {
                if op == "fetch-entities" {
                    let v: ciborium::Value = ciborium::from_reader(p.data.as_slice()).unwrap();
                    if let Some(ciborium::Value::Array(hs)) = v
                        .as_map()
                        .unwrap()
                        .iter()
                        .find(|(k, _)| k.as_text() == Some("hashes"))
                        .map(|(_, v)| v.clone())
                    {
                        seen.lock().unwrap().extend(
                            hs.iter()
                                .map(|b| Hash::from_bytes(b.as_bytes().unwrap()).unwrap()),
                        );
                    }
                }
                route(h, op, p, o)
            });
            let mut ctx = h7_pull_ctx(&[]);
            arm_row1(&mut ctx, full());
            ctx.execute_fn = Some(recording);
            let r = local.handle(&ctx).await.unwrap();
            assert_eq!(r.status, STATUS_OK, "{:?}", status_and_code(&r));
            assert!(
                asked.lock().unwrap().contains(&x),
                "the pull skipped a hash it holds only for other/x"
            );
        }
    }

    // -----------------------------------------------------------------------
    // ⛔ R4 (`DESIGN-2026-12-10-b`): following is `fetch`, going in is `merge`
    // (REVISION DRAFT 2 R-1, Am. 1 §11.3, Am. 2 §12.2), and `pull` reads every
    // page, starts from its pointer and deepens at a shallow boundary (KEPT
    // H-12, H-14, H-15, §3o.1; A-67 §14.1, §15.1, §15.3). Two real handlers
    // over their own stores; the wire between them is `execute_fn`.
    // -----------------------------------------------------------------------

    mod r4 {
        use super::*;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;

        type Log = Arc<std::sync::Mutex<Vec<(String, Entity)>>>;

        fn hb(h: Hash) -> entity_ecf::Value {
            entity_ecf::Value::Bytes(h.to_bytes().to_vec())
        }

        /// A hash no version of any fixture has.
        fn filler(tag: &str) -> Hash {
            Entity::new("test/type", entity_ecf::to_ecf(&entity_ecf::text(tag)))
                .unwrap()
                .content_hash
        }

        fn pointer(li: &MemoryLocationIndex) -> Option<Hash> {
            li.get(&rev_remote_path(
                &test_peer_id(),
                &test_ph("data/"),
                &remote_peer_id(),
            ))
        }

        fn head(li: &MemoryLocationIndex) -> Option<Hash> {
            li.get(&rev_head_path(&test_peer_id(), &test_ph("data/")))
        }

        async fn commit(handler: &RevisionHandler) -> Hash {
            let r = handler
                .handle(&owner_ctx("commit", make_params("data/", vec![])))
                .await
                .unwrap();
            assert_eq!(r.status, STATUS_OK, "setup commit");
            extract_version_hash(&r.result)
        }

        /// The live tree under `data/`.
        async fn live(li: &MemoryLocationIndex) -> Vec<(String, Hash)> {
            entity_store::scan_all(li, &format!("/{}/data/", test_peer_id()))
                .await
                .unwrap()
                .into_iter()
                .map(|e| (e.path, e.hash))
                .collect()
        }

        fn follow(extra: Vec<(&str, entity_ecf::Value)>) -> Entity {
            let mut fields = vec![("remote", entity_ecf::text(remote_peer_id()))];
            fields.extend(extra);
            make_params("data/", fields)
        }

        /// ⛔ **REV-MUTUAL-FOLLOW-SETTLES** (FOLLOWING Am. 10 §21.7; go's
        /// B-568 posture). Two handlers over their own stores, each pulling
        /// the other without pause over a wire with latency, and a burst
        /// committed on both sides every round, ending in one edit both make
        /// (two content versions of one root). Each round the heads meet; after
        /// the last write both heads stop changing on one hash, the versions
        /// minted after it are bounded by the content versions written, and
        /// every version either side committed is under the head.
        ///
        /// ⚠ **Measured, not assumed** (2026-12-15): a run reaches §21.3's
        /// branch ~34 times. Without the shared edit and the spread writes it
        /// reached it **zero** times, and no mutation of the branch could move
        /// it. Red 10/10 under `max(local, remote)`. ⚠ **Green 10/10 under the
        /// storm's mint (a cross-link of the two heads)**: for two content heads
        /// that mint *is* `X`, and the storm needs a stale cross-link head,
        /// which is chance here as at go. The deterministic teeth for it are
        /// `a_stale_cross_link_is_replaced_by_the_content_versions_under_it`.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn two_mutual_follows_settle_after_a_burst_on_both_sides() {
            use std::sync::atomic::AtomicBool;
            const ROUNDS: usize = 30;
            const PER_ROUND: usize = 5;
            let (sa, la) = make_stores();
            let (sb, lb) = make_stores();
            let a = Arc::new(make_handler(sa.clone(), la.clone()));
            let b = Arc::new(make_handler(sb.clone(), lb.clone()));
            let stop = Arc::new(AtomicBool::new(false));
            let pulls = Arc::new(AtomicUsize::new(0));

            let follow_loop = |me: Arc<RevisionHandler>, other: Arc<RevisionHandler>| {
                let (stop, pulls) = (stop.clone(), pulls.clone());
                tokio::spawn(async move {
                    let wire: entity_handler::ExecuteFn = Arc::new(move |_h, op, params, _o| {
                        let other = other.clone();
                        Box::pin(async move {
                            // A wire's latency: what lets a pull read the other's head stale.
                            tokio::time::sleep(Duration::from_millis(1)).await;
                            other.handle(&owner_ctx(&op, params)).await
                        })
                    });
                    while !stop.load(Ordering::Relaxed) {
                        let mut ctx = owner_ctx("pull", follow(vec![]));
                        ctx.execute_fn = Some(wire.clone());
                        let r = me.handle(&ctx).await.unwrap();
                        assert_eq!(r.status, STATUS_OK, "{:?}", status_and_code(&r));
                        pulls.fetch_add(1, Ordering::Relaxed);
                        tokio::task::yield_now().await;
                    }
                })
            };
            let followers = [
                follow_loop(a.clone(), b.clone()),
                follow_loop(b.clone(), a.clone()),
            ];

            let met = |budget: Duration| {
                let (la, lb) = (la.clone(), lb.clone());
                async move {
                    let end = tokio::time::Instant::now() + budget;
                    while tokio::time::Instant::now() < end {
                        if head(&la).is_some() && head(&la) == head(&lb) {
                            return true;
                        }
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                    false
                }
            };

            let mut committed = Vec::new();
            for round in 0..ROUNDS {
                let write = |h: Arc<RevisionHandler>,
                             s: Arc<MemoryContentStore>,
                             l: Arc<MemoryLocationIndex>,
                             side: &'static str| {
                    tokio::spawn(async move {
                        let mut out = Vec::new();
                        for i in 0..PER_ROUND {
                            let path = format!("/{}/data/{side}/f{i}", test_peer_id());
                            put_entity(
                                s.as_ref(),
                                l.as_ref(),
                                &path,
                                &format!("r{round} i{i} {side}"),
                            );
                            out.push(commit(&h).await);
                            // Edits arrive over time, so a follow reads an intermediate head.
                            tokio::time::sleep(Duration::from_millis(1)).await;
                        }
                        // ⛔ And one edit both make: two content versions of one
                        // root (§21.1's case), the one `max` drops a lineage on.
                        let both = format!("/{}/data/both", test_peer_id());
                        put_entity(s.as_ref(), l.as_ref(), &both, &format!("r{round}"));
                        out.push(commit(&h).await);
                        out
                    })
                };
                let (wa, wb) = tokio::join!(
                    write(a.clone(), sa.clone(), la.clone(), "a"),
                    write(b.clone(), sb.clone(), lb.clone(), "b")
                );
                committed.extend(wa.unwrap());
                committed.extend(wb.unwrap());
                assert!(
                    met(Duration::from_secs(5)).await,
                    "round {round}: the heads did not meet in 5 s ({} pulls so far)",
                    pulls.load(Ordering::Relaxed)
                );
            }

            let versions = |s: &MemoryContentStore| {
                s.entries()
                    .iter()
                    .filter(|(_, e)| e.entity_type == dag::TYPE_REVISION_ENTRY)
                    .count()
            };
            let at_last_write = versions(&sa) + versions(&sb);

            // Quiet after the last write: both heads unchanged for 500 ms, one hash.
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            let (mut last, mut since) = ((head(&la), head(&lb)), tokio::time::Instant::now());
            while since.elapsed() < Duration::from_millis(500) {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "no quiet in 10 s after the last write: heads {last:?}"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
                let now = (head(&la), head(&lb));
                if now != last {
                    (last, since) = (now, tokio::time::Instant::now());
                }
            }
            stop.store(true, Ordering::Relaxed);
            for f in followers {
                f.await.unwrap();
            }
            let (ha, hb_) = (head(&la).unwrap(), head(&lb).unwrap());
            assert_eq!(ha, hb_, "quiet, but two heads");
            assert_eq!(
                live(&la).await,
                live(&lb).await,
                "one head, one set of files"
            );
            let minted_after = versions(&sa) + versions(&sb) - at_last_write;
            assert!(
                minted_after <= committed.len(),
                "{minted_after} versions minted after the last write, for {} content versions written",
                committed.len()
            );
            for v in committed {
                let s: &dyn ContentStore = sa.as_ref();
                assert!(
                    dag::is_ancestor(s, v, ha).await.unwrap(),
                    "every lineage kept"
                );
            }
        }

        /// The wire to `remote`: every call recorded, then served by it as owner.
        fn route(remote: Arc<RevisionHandler>, log: Log) -> entity_handler::ExecuteFn {
            Arc::new(move |_h, op, params, _o| {
                log.lock().unwrap().push((op.clone(), params.clone()));
                let remote = remote.clone();
                Box::pin(async move { remote.handle(&owner_ctx(&op, params)).await })
            })
        }

        fn calls(log: &Log, op: &str) -> Vec<Entity> {
            log.lock()
                .unwrap()
                .iter()
                .filter(|(o, _)| o == op)
                .map(|(_, p)| p.clone())
                .collect()
        }

        /// `(head, versions, has_more)` of a `fetch-result` answer.
        fn fetched(r: &HandlerResult) -> (Option<Hash>, Vec<Hash>, bool) {
            assert_eq!(r.status, STATUS_OK, "{:?}", status_and_code(r));
            let root = unwrap_envelope(&r.result);
            assert_eq!(root.entity_type, entity_types::TYPE_REVISION_FETCH_RESULT);
            let head = match decode_result_field(&root, "head") {
                Some(ciborium::Value::Bytes(b)) => Some(Hash::from_bytes(&b).unwrap()),
                None => None,
                other => panic!("head: {other:?}"),
            };
            let versions = match decode_result_field(&root, "versions") {
                Some(ciborium::Value::Array(a)) => {
                    assert!(!a.is_empty(), "`versions: []` — absent, never empty");
                    a.iter()
                        .map(|v| Hash::from_bytes(v.as_bytes().unwrap()).unwrap())
                        .collect()
                }
                None => Vec::new(),
                other => panic!("versions: {other:?}"),
            };
            let more = matches!(
                decode_result_field(&root, "has_more"),
                Some(ciborium::Value::Bool(true))
            );
            (head, versions, more)
        }

        fn field_bytes(r: &HandlerResult, key: &str) -> Option<Hash> {
            match decode_result_field(&r.result, key) {
                Some(ciborium::Value::Bytes(b)) => Hash::from_bytes(&b).ok(),
                _ => None,
            }
        }

        /// A remote with `n` linear versions of `data/a`: the handler, its index, the versions
        /// oldest first.
        async fn remote_with(
            n: usize,
        ) -> (Arc<RevisionHandler>, Arc<MemoryLocationIndex>, Vec<Hash>) {
            let (rs, rl) = make_stores();
            let remote = Arc::new(make_handler(rs.clone(), rl.clone()));
            let mut vs = Vec::new();
            for i in 0..n {
                put_entity(rs.as_ref(), rl.as_ref(), "data/a", &format!("a{i}"));
                vs.push(commit(&remote).await);
            }
            (remote, rl, vs)
        }

        /// ⛔ `REV-DELETE-TRAVELS` (`EXTENSION-REVISION` 3.18 §11.2a, §4.4.4 invariant (1)): A
        /// deletes a path and commits; B follows and goes in (`pull`): the path is unbound at B.
        /// The deletion travels as the marker A's version binds, which B's transcription turns
        /// into an unbind. (The row's control, `fetch-diff` + `tree:merge`, is TREE's and is not
        /// driven here.)
        ///
        /// Mutation: `transcribe::steps` keeping a target marker as a value → RED (B binds the
        /// marker at the path).
        #[tokio::test]
        async fn rev_delete_travels_a_followed_deletion_unbinds_the_path() {
            let (remote, rl, _vs) = remote_with(1).await;
            let (ls, ll) = make_stores();
            let local = make_handler(ls.clone(), ll.clone());
            let pull = || {
                let mut ctx = owner_ctx("pull", follow(vec![]));
                ctx.execute_fn = Some(route(remote.clone(), Log::default()));
                ctx
            };
            let a = format!("/{}/data/a", test_peer_id());
            assert_eq!(local.handle(&pull()).await.unwrap().status, STATUS_OK);
            assert!(
                ll.get(&a).is_some(),
                "control: B went in and binds the path"
            );

            rl.remove(&a);
            commit(&remote).await;
            let r = local.handle(&pull()).await.unwrap();
            assert_eq!(r.status, STATUS_OK);
            assert_eq!(ll.get(&a), None, "the deletion travelled");
            assert_eq!(head(&ll), pointer(&ll), "B went in to A's head");
        }

        /// ⛔ `REV-FOLLOW-BINDS-NOTHING` (R-1 §1.3 item 1 `[MUST]`): client-mode `fetch` writes
        /// the pointer to the remote's head and the content store, and NOTHING in the live tree;
        /// `head` does not move. Going in is a later `merge` of the pointer's version.
        ///
        /// Mutation: `handle_fetch` ignoring `remote` (the responder) → RED: no pointer.
        #[tokio::test]
        async fn r4_a_follow_binds_nothing_and_writes_the_pointer() {
            let (remote, rl, vs) = remote_with(1).await;
            let (ls, ll) = make_stores();
            let local = make_handler(ls.clone(), ll.clone());
            put_entity(ls.as_ref(), ll.as_ref(), "data/b", "local-b");
            let h0 = commit(&local).await;
            let live_before = live(&ll).await;

            let log: Log = Default::default();
            let mut ctx = owner_ctx("fetch", follow(vec![]));
            ctx.execute_fn = Some(route(remote.clone(), log.clone()));
            let r = local.handle(&ctx).await.unwrap();
            let (got_head, versions, more) = fetched(&r);
            assert_eq!(
                (got_head, versions, more),
                (Some(vs[0]), vec![vs[0]], false)
            );
            assert_eq!(
                pointer(&ll),
                Some(vs[0]),
                "the pointer names the remote's head"
            );
            assert_eq!(head(&ll), Some(h0), "following does not move head");
            assert_eq!(live(&ll).await, live_before, "following binds nothing live");

            let m = local
                .handle(&owner_ctx(
                    "merge",
                    make_params("data/", vec![("remote_version", hb(vs[0]))]),
                ))
                .await
                .unwrap();
            assert_eq!(m.status, STATUS_OK, "{:?}", status_and_code(&m));
            let a = format!("/{}/data/a", test_peer_id());
            assert_eq!(ll.get(&a), rl.get(&a), "going in binds the followed path");
        }

        /// ⛔ **A remote pointer is an anchor at every consumer** (A-67 §15.3 `[MUST]`):
        /// `admit_version` (a principal's `merge`), `admit_snapshot_root` (`fetch-entities`),
        /// `in_history` (a `frontier`), and `history` + `locally_readable` (a second follow
        /// asks for no trie it already took). Each arm is taken with the pointer unbound first,
        /// where each answers as not held — so the row sees the anchor, not the store.
        ///
        /// Mutation: `remotes/*` dropped from `version_anchors` → RED on every arm.
        #[tokio::test]
        async fn r4_a_remote_pointer_is_an_anchor_at_every_consumer() {
            let (remote, _rl, vs) = remote_with(1).await;
            let v = vs[0];
            let (ls, ll) = make_stores();
            let local = make_handler(ls.clone(), ll.clone());
            let log: Log = Default::default();
            let mut ctx = owner_ctx("fetch", follow(vec![]));
            ctx.execute_fn = Some(route(remote.clone(), log.clone()));
            assert_eq!(local.handle(&ctx).await.unwrap().status, STATUS_OK);
            let root = decode_revision_entry(&ls.load(&v).await.unwrap().unwrap())
                .unwrap()
                .root;
            let principal = || {
                let mut cap = row1_cap(&["/*/*"]);
                cap.grants[0].operations = entity_capability::IdScope::all();
                cap
            };
            let as_principal = |op: &str, params: Entity| {
                let mut ctx = owner_ctx(op, params);
                arm_row1(&mut ctx, principal());
                ctx
            };
            let pointer_path =
                rev_remote_path(&test_peer_id(), &test_ph("data/"), &remote_peer_id());

            for anchored in [false, true] {
                if anchored {
                    ll.set(&pointer_path, v);
                } else {
                    ll.remove(&pointer_path);
                }
                let fe = local
                    .handle(&as_principal(
                        "fetch-entities",
                        build_fetch_entities_params_entity("data/", root, &[root]).unwrap(),
                    ))
                    .await
                    .unwrap();
                let fr = local
                    .handle(&as_principal(
                        "fetch",
                        make_params(
                            "data/",
                            vec![("frontier", entity_ecf::Value::Array(vec![hb(v)]))],
                        ),
                    ))
                    .await
                    .unwrap();
                log.lock().unwrap().clear();
                let mut again = as_principal("fetch", follow(vec![]));
                again.execute_fn = Some(route(remote.clone(), log.clone()));
                let again = local.handle(&again).await.unwrap();
                let tries_asked = calls(&log, "fetch-entities").len();
                if anchored {
                    assert_eq!(
                        fe.status, STATUS_OK,
                        "admit_snapshot_root reads the pointer"
                    );
                    assert_eq!(
                        fetched(&fr).1,
                        vec![v],
                        "in_history: the frontier is admitted"
                    );
                    assert_eq!(again.status, STATUS_OK);
                    assert_eq!(
                        tries_asked, 0,
                        "history / locally_readable: nothing re-fetched"
                    );
                } else {
                    assert_eq!(
                        status_and_code(&fe),
                        (STATUS_NOT_FOUND, Some("snapshot_not_found".into())),
                        "control: no pointer, no anchor"
                    );
                    assert_eq!(
                        status_and_code(&fr),
                        (STATUS_NOT_FOUND, Some("version_not_found".into())),
                        "control: a frontier outside the history"
                    );
                    assert!(
                        tries_asked > 0,
                        "control: an unanchored trie is fetched again"
                    );
                }
            }
            // `admit_version`, last: it binds.
            let m = local
                .handle(&as_principal(
                    "merge",
                    make_params("data/", vec![("remote_version", hb(v))]),
                ))
                .await
                .unwrap();
            assert_eq!(m.status, STATUS_OK, "{:?}", status_and_code(&m));
            ll.remove(&pointer_path);
            let (ls2, ll2) = make_stores();
            let other = make_handler(ls2.clone(), ll2.clone());
            ls2.put(ls.load(&v).await.unwrap().unwrap()).unwrap();
            let m2 = other
                .handle(&as_principal(
                    "merge",
                    make_params("data/", vec![("remote_version", hb(v))]),
                ))
                .await
                .unwrap();
            assert_eq!(
                status_and_code(&m2),
                (STATUS_NOT_FOUND, Some("version_not_found".into())),
                "control: held and unanchored is not admitted"
            );
        }

        /// ⭐ **A pull one version behind reads a handful of its own versions, not its whole
        /// history** (go `-17-m` §2, A5). Local holds `N` versions, pulled; the remote commits one
        /// more and local pulls again. Every body local reads in that second pull is counted. The
        /// history is asked about the old head and the new one, and answers both without walking.
        /// The control is the same pull on the same store with the history walked whole first.
        ///
        /// Under `perfile` the same pull also orders the version it checks by generation (§13.1),
        /// which walked every ancestor again on each walk; a generation computed over a history
        /// held to its roots is now kept ([`perfile::PfKept`]). The name carries `perfile` so the
        /// per-file lane runs it too.
        ///
        /// Mutations (2026-12-19): `History::contains` walking the whole queue before it answers
        /// (the eager set) → RED in both lanes (211, 212 reads); the kept generation not read →
        /// RED under `perfile` only (212).
        #[tokio::test]
        async fn a5_a_pull_one_version_behind_reads_its_history_lazily_perfile_too() {
            const N: usize = 200;
            let (rs, rl) = make_stores();
            let remote = Arc::new(make_handler(rs.clone(), rl.clone()));
            let mut vs = Vec::new();
            for i in 0..N {
                put_entity(rs.as_ref(), rl.as_ref(), "data/a", &format!("a{i}"));
                vs.push(commit(&remote).await);
            }
            let store = Arc::new(entity_store::testing::ColdBodiesStore::new());
            let ll = Arc::new(MemoryLocationIndex::new());
            let local = cold_handler(store.clone(), ll.clone());
            let pull = || {
                let mut ctx = owner_ctx("pull", follow(vec![]));
                ctx.execute_fn = Some(route(remote.clone(), Log::default()));
                ctx
            };
            assert_eq!(local.handle(&pull()).await.unwrap().status, STATUS_OK);
            store.make_all_cold();

            put_entity(rs.as_ref(), rl.as_ref(), "data/a", "one more");
            let newest = commit(&remote).await;
            let before = store.loads();
            assert_eq!(local.handle(&pull()).await.unwrap().status, STATUS_OK);
            let read = store.loads() - before;
            assert_eq!(head(&ll), Some(newest), "control: the pull went in");

            // The control: asking about the oldest version walks the whole history, one read a
            // version at least, which is what every pull paid before.
            let mut whole = local.history("data/").await.unwrap();
            let before = store.loads();
            assert!(whole.contains(&vs[0]).await.unwrap(), "the oldest is in it");
            let walked = store.loads() - before;
            assert!(
                walked >= N,
                "control: the whole walk read {walked} on {N} versions"
            );
            assert!(
                read < N / 4,
                "a pull one version behind read {read} of its own bodies on {N} versions \
                 (the whole walk reads {walked})"
            );
            eprintln!("A5: a pull one behind read {read}; the whole walk {walked}");
        }

        /// ⭐ **A fetch one version behind reads a handful of the responder's versions** (go
        /// `-17-k`, A5's responder half). The remote holds `N` versions and local has pulled them;
        /// the remote commits one more and local pulls again. Every body the REMOTE reads in that
        /// second pull is counted. `since` is placed by generation, kept from the first pull. The
        /// control is a second handler over the same store with nothing kept, which is what a
        /// restart costs: it reads the whole history once.
        ///
        /// Mutation (2026-12-19): `fetch` calling `fetch_walk` (a fresh `Generations` per call)
        /// → RED.
        #[tokio::test]
        async fn a5_a_fetch_one_version_behind_reads_a_handful_of_the_responders_versions() {
            const N: usize = 200;
            let rs = Arc::new(entity_store::testing::ColdBodiesStore::new());
            let rl = Arc::new(MemoryLocationIndex::new());
            let remote = Arc::new(cold_handler(rs.clone(), rl.clone()));
            for i in 0..N {
                put_entity(rs.as_ref(), rl.as_ref(), "data/a", &format!("a{i}"));
                commit(&remote).await;
            }
            let (ls, ll) = make_stores();
            let local = make_handler(ls.clone(), ll.clone());
            let pull = |remote: &Arc<RevisionHandler>| {
                let mut ctx = owner_ctx("pull", follow(vec![]));
                ctx.execute_fn = Some(route(remote.clone(), Log::default()));
                ctx
            };
            assert_eq!(
                local.handle(&pull(&remote)).await.unwrap().status,
                STATUS_OK
            );
            rs.make_all_cold();

            put_entity(rs.as_ref(), rl.as_ref(), "data/a", "one more");
            let newest = commit(&remote).await;
            let before = rs.loads();
            assert_eq!(
                local.handle(&pull(&remote)).await.unwrap().status,
                STATUS_OK
            );
            let read = rs.loads() - before;
            assert_eq!(head(&ll), Some(newest), "control: the pull went in");

            put_entity(rs.as_ref(), rl.as_ref(), "data/a", "and one more");
            let restarted = Arc::new(cold_handler(rs.clone(), rl.clone()));
            let newest = commit(&restarted).await;
            let before = rs.loads();
            assert_eq!(
                local.handle(&pull(&restarted)).await.unwrap().status,
                STATUS_OK
            );
            let cold = rs.loads() - before;
            assert_eq!(head(&ll), Some(newest));
            assert!(
                cold >= N,
                "control: with nothing kept the responder read {cold} on {N}"
            );
            assert!(
                read < N / 4,
                "the responder read {read} of its bodies for a fetch one behind on {N} versions \
                 (with nothing kept, {cold})"
            );
            eprintln!("A5 responder: one behind read {read}; with nothing kept {cold}");
        }

        /// ⛔ **Client-mode `fetch` is authorized as `pull`, before any outbound act** (A-67
        /// §14.1): a caller holding `fetch` and not `pull` is `403 capability_denied`, the remote
        /// is never dialled and no pointer is written. Control: with `pull`, it follows.
        ///
        /// Mutation: `pull_refusal` answering `None` → RED (dialled, pointer written).
        #[tokio::test]
        async fn r4_a_fetch_grant_alone_never_dials() {
            let (remote, _rl, vs) = remote_with(1).await;
            for with_pull in [false, true] {
                let (ls, ll) = make_stores();
                let local = make_handler(ls, ll.clone());
                let mut cap = row1_cap(&["/*/*"]);
                let mut ops = vec!["fetch".to_string(), "get".to_string(), "put".to_string()];
                if with_pull {
                    ops.push("pull".into());
                }
                cap.grants[0].operations = entity_capability::IdScope::new(ops);
                let log: Log = Default::default();
                let mut ctx = owner_ctx("fetch", follow(vec![]));
                arm_row1(&mut ctx, cap);
                ctx.execute_fn = Some(route(remote.clone(), log.clone()));
                let r = local.handle(&ctx).await.unwrap();
                if with_pull {
                    assert_eq!(r.status, STATUS_OK, "{:?}", status_and_code(&r));
                    assert_eq!(pointer(&ll), Some(vs[0]));
                } else {
                    assert_eq!(
                        status_and_code(&r),
                        (STATUS_FORBIDDEN, Some("capability_denied".into()))
                    );
                    assert!(log.lock().unwrap().is_empty(), "a fetch grant dialled");
                    assert_eq!(pointer(&ll), None);
                }
            }
        }

        /// ⛔ **An incomplete transfer keeps nothing it received** (A-67 §15.1 `[MUST]`) and
        /// writes no pointer: the remote serves its `fetch` (version entries and root node) and
        /// answers every `fetch-entities` with nothing found. `502 incomplete_walk` naming what is
        /// missing and the node that declared it, and the store is exactly as it was — the
        /// staged entries and root were never stored. On `pull` and on client-mode `fetch`.
        ///
        /// Mutation: `stage` also `put`ting → RED (the store grew).
        #[tokio::test]
        async fn r4_an_incomplete_follow_writes_no_pointer_and_persists_nothing() {
            let (remote, _rl, _vs) = remote_with(1).await;
            for op in ["pull", "fetch"] {
                let (ls, ll) = make_stores();
                let local = make_handler(ls.clone(), ll.clone());
                let remote = remote.clone();
                let withholding: entity_handler::ExecuteFn = Arc::new(move |_h, op, params, _o| {
                    let remote = remote.clone();
                    Box::pin(async move {
                        if op != "fetch-entities" {
                            return remote.handle(&owner_ctx(&op, params)).await;
                        }
                        let asked = decode_result_field(&params, "hashes").unwrap();
                        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                            (entity_ecf::text("found"), entity_ecf::Value::Array(vec![])),
                            (entity_ecf::text("missing"), asked),
                        ]));
                        let result =
                            Entity::new("system/revision/fetch-entities-result", data).unwrap();
                        Ok(HandlerResult::ok(build_envelope_result(
                            result,
                            std::collections::HashMap::new(),
                        )))
                    })
                });
                let before = ls.len();
                let mut ctx = owner_ctx(op, follow(vec![]));
                ctx.execute_fn = Some(withholding);
                let r = local.handle(&ctx).await.unwrap();
                assert_eq!(
                    status_and_code(&r),
                    (STATUS_BAD_GATEWAY, Some("incomplete_walk".into())),
                    "{op}"
                );
                assert!(
                    field_bytes(&r, "missing_hash").is_some(),
                    "{op}: missing_hash"
                );
                assert!(
                    field_bytes(&r, "declared_by").is_some(),
                    "{op}: declared_by"
                );
                assert_eq!(
                    ls.len(),
                    before,
                    "{op}: an incomplete transfer kept what it received"
                );
                assert_eq!(pointer(&ll), None, "{op}: no pointer");
                assert_eq!(head(&ll), None, "{op}: nothing merged");
            }
        }

        /// ⛔ **H-14 / §3o.1: a failed remote leg answers which party failed**, with no pointer
        /// and nothing kept. Each case is one answer the wire can give, on `pull`:
        /// no session → `503 service_unavailable`; the transport's own codes as themselves; the
        /// remote's error → `502 remote_refused` with `remote_status` and `remote_code`; an error
        /// with no code, or not the declared envelope → `502 protocol_error`. One case fails the
        /// `fetch-entities` leg, the rest the `fetch` leg.
        ///
        /// Mutation: `remote_leg_failure`'s transport arm removed → RED (`connection_broken`
        /// reads as `remote_refused`).
        #[tokio::test]
        async fn r4_a_failed_remote_leg_names_which_party_failed() {
            let (remote, _rl, _vs) = remote_with(1).await;
            type Answer = Arc<dyn Fn() -> Result<HandlerResult, HandlerError> + Send + Sync>;
            let no_code = || {
                let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
                    entity_ecf::text("message"),
                    entity_ecf::text("no code"),
                )]));
                Entity::new(entity_types::TYPE_ERROR, data).unwrap()
            };
            let cases: Vec<(&str, &str, Answer, (u32, &str))> = vec![
                (
                    "fetch",
                    "no session",
                    Arc::new(|| Err(HandlerError::Internal("connect refused".into()))),
                    (entity_handler::STATUS_UNAVAILABLE, "service_unavailable"),
                ),
                (
                    "fetch",
                    "transport",
                    Arc::new(|| Ok(entity_handler::send_failed_result(false, "x"))),
                    (entity_handler::STATUS_UNAVAILABLE, "connection_broken"),
                ),
                (
                    "fetch",
                    "timeout",
                    Arc::new(|| Ok(entity_handler::send_failed_result(true, "x"))),
                    (entity_handler::STATUS_UNAVAILABLE, "recv_timeout"),
                ),
                (
                    "fetch",
                    "not attempted",
                    Arc::new(|| Ok(entity_handler::no_open_connection_result("x"))),
                    (entity_handler::STATUS_UNAVAILABLE, "no_open_connection"),
                ),
                (
                    "fetch",
                    "refused",
                    Arc::new(|| Ok(error_result(STATUS_FORBIDDEN, "capability_denied", "no"))),
                    (STATUS_BAD_GATEWAY, "remote_refused"),
                ),
                (
                    "fetch",
                    "no code",
                    Arc::new(move || Ok(HandlerResult::error(STATUS_INTERNAL_ERROR, no_code()))),
                    (STATUS_BAD_GATEWAY, "protocol_error"),
                ),
                (
                    "fetch",
                    "not an envelope",
                    Arc::new(|| Ok(merge_status_result("merged", None, &[], 0, 0, &[]))),
                    (STATUS_BAD_GATEWAY, "protocol_error"),
                ),
                (
                    "fetch-entities",
                    "refused",
                    Arc::new(|| Ok(error_result(STATUS_NOT_FOUND, "snapshot_not_found", "no"))),
                    (STATUS_BAD_GATEWAY, "remote_refused"),
                ),
            ];
            for (leg, label, answer, want) in cases {
                let (ls, ll) = make_stores();
                let local = make_handler(ls.clone(), ll.clone());
                let remote = remote.clone();
                let leg_owned = leg.to_string();
                let wire: entity_handler::ExecuteFn = Arc::new(move |_h, op, params, _o| {
                    let remote = remote.clone();
                    let answer = answer.clone();
                    let leg = leg_owned.clone();
                    Box::pin(async move {
                        if op == leg {
                            answer()
                        } else {
                            remote.handle(&owner_ctx(&op, params)).await
                        }
                    })
                });
                let before = ls.len();
                let mut ctx = owner_ctx("pull", follow(vec![]));
                ctx.execute_fn = Some(wire);
                let r = local.handle(&ctx).await.unwrap();
                assert_eq!(
                    status_and_code(&r),
                    (want.0, Some(want.1.to_string())),
                    "{leg} {label}"
                );
                if want.1 == "remote_refused" {
                    let status = match decode_result_field(&r.result, "remote_status") {
                        Some(ciborium::Value::Integer(i)) => i128::from(i) as u32,
                        other => panic!("{label}: remote_status {other:?}"),
                    };
                    let code = decode_result_field(&r.result, "remote_code")
                        .and_then(|v| v.as_text().map(str::to_string));
                    let (expected_status, expected_code) = if leg == "fetch" {
                        (STATUS_FORBIDDEN, "capability_denied")
                    } else {
                        (STATUS_NOT_FOUND, "snapshot_not_found")
                    };
                    assert_eq!(
                        (status, code.as_deref()),
                        (expected_status, Some(expected_code)),
                        "{label}"
                    );
                }
                assert_eq!(pointer(&ll), None, "{leg} {label}: no pointer");
                assert_eq!(ls.len(), before, "{leg} {label}: nothing kept");
            }
        }

        /// ⛔ **H-12 at the responder** (KEPT §3f.4): the walk begins AT each `frontier`
        /// version, inclusive; `has_more` is true exactly when a version was not returned; a
        /// frontier outside the history is `404 version_not_found`. And the frame budget cuts a
        /// page (one version at least) with `has_more`, where no `depth` answered everything.
        #[tokio::test]
        async fn r4_fetch_walks_from_its_frontier_and_says_has_more_exactly() {
            let (remote, _rl, v) = remote_with(5).await;
            let ask = |extra: Vec<(&str, entity_ecf::Value)>| {
                owner_ctx("fetch", make_params("data/", extra))
            };
            let depth = |d: i64| ("depth", entity_ecf::integer(d));
            let frontier = |h: Hash| ("frontier", entity_ecf::Value::Array(vec![hb(h)]));
            let r = remote.handle(&ask(vec![depth(2)])).await.unwrap();
            assert_eq!(fetched(&r), (Some(v[4]), vec![v[4], v[3]], true));
            let r = remote
                .handle(&ask(vec![depth(2), frontier(v[2])]))
                .await
                .unwrap();
            assert_eq!(fetched(&r), (Some(v[4]), vec![v[2], v[1]], true));
            let r = remote.handle(&ask(vec![frontier(v[0])])).await.unwrap();
            assert_eq!(
                fetched(&r),
                (Some(v[4]), vec![v[0]], false),
                "the root: nothing more"
            );
            let r = remote.handle(&ask(vec![])).await.unwrap();
            assert_eq!(fetched(&r).1.len(), 5);
            assert!(!fetched(&r).2);
            let r = remote
                .handle(&ask(vec![frontier(filler("elsewhere"))]))
                .await
                .unwrap();
            assert_eq!(
                status_and_code(&r),
                (STATUS_NOT_FOUND, Some("version_not_found".into()))
            );

            // The budget: one version per page at a budget nothing fits, and the frontier
            // continues where the cut was.
            let (rs, rl) = make_stores();
            let tight = make_handler(rs.clone(), rl.clone()).with_frame_budget(1);
            let mut ours = Vec::new();
            for i in 0..3 {
                put_entity(rs.as_ref(), rl.as_ref(), "data/a", &format!("a{i}"));
                ours.push(commit(&tight).await);
            }
            let r = tight.handle(&ask(vec![])).await.unwrap();
            assert_eq!(
                fetched(&r),
                (Some(ours[2]), vec![ours[2]], true),
                "cut at the budget"
            );
            let r = tight.handle(&ask(vec![frontier(ours[1])])).await.unwrap();
            assert_eq!(fetched(&r), (Some(ours[2]), vec![ours[1]], true));
            let r = tight.handle(&ask(vec![frontier(ours[0])])).await.unwrap();
            assert_eq!(fetched(&r), (Some(ours[2]), vec![ours[0]], false));
        }

        /// ⛔ `REV-FETCH-SINCE-MERGE` (KEPT §3g.1 `[MUST]`): *behind `since`* is every ancestor
        /// of `since`, by any parent. `v0 ← s`, `v0 ← x`, `m = {s, x}`, `n ← m`: `fetch(since: s)`
        /// returns `n`, `m`, `x` — `x` too, which the old walk lost by ending the WHOLE walk at
        /// `s` — and never `s` or `v0`. And H-15: a `since` not held walks as if absent.
        #[tokio::test]
        async fn r4_since_excludes_what_is_behind_it_by_any_parent() {
            let (store, li) = make_stores();
            let handler = make_handler(store.clone(), li.clone());
            put_entity(store.as_ref(), li.as_ref(), "data/a", "a");
            let v0 = commit(&handler).await;
            let root = decode_revision_entry(&store.load(&v0).await.unwrap().unwrap())
                .unwrap()
                .root;
            let version = |parents: Vec<Hash>| {
                let mut parents = parents;
                parents.sort();
                store
                    .put(build_revision_entry(&RevisionEntryData { root, parents }).unwrap())
                    .unwrap()
            };
            let s = version(vec![v0]);
            // `x` differs from `s` only by a second, unheld parent, so its hash does.
            let x = version(vec![v0, filler("x-side")]);
            let m = version(vec![s, x]);
            let n = version(vec![m]);
            li.set(&rev_head_path(&test_peer_id(), &test_ph("data/")), n);
            let ask = |since: Hash| {
                owner_ctx(
                    "fetch",
                    make_params(
                        "data/",
                        vec![("since", ciborium::Value::Array(vec![hb(since)]))],
                    ),
                )
            };
            let (_, got, more) = fetched(&handler.handle(&ask(s)).await.unwrap());
            let got: std::collections::HashSet<Hash> = got.into_iter().collect();
            assert_eq!(got, [n, m, x].into_iter().collect(), "§3g.1");
            assert!(!more);
            let (_, all, _) = fetched(&handler.handle(&ask(filler("unheld"))).await.unwrap());
            assert_eq!(all.len(), 5, "H-15: an unheld since walks as absent");
        }

        /// ⛔ `REV-FETCH-BUDGET-1` over a history WITH MERGES (FOLLOWING Am. 8 R18-1 `[MUST]`):
        /// every version comes after each walked version naming it as a parent, so a follower
        /// continuing from the unreturned parents gets nothing twice. arch's history: `H → {A,
        /// B}`, `A → C`, `B → D → C`, `C → v0`, cut at four. Breadth-first returned `H A B C`,
        /// left `D` in the frontier, and `D`'s page returned `C` again; a chain never shows it.
        ///
        /// Mutation: `fetch_walk` back to breadth-first order → RED (`C` twice).
        #[tokio::test]
        async fn r18_1_a_frontier_page_never_repeats_a_version_over_merges() {
            // ⛔ Breadth-first goes wrong here only when `A` precedes `B` in `H`'s parents,
            // which is hash order: both orders are built, or the row passes on luck.
            let mut orders = std::collections::HashSet::new();
            for salt in 0..16 {
                orders.insert(frontier_pages_over_merges(&format!("{salt}")).await);
                if orders.len() == 2 {
                    break;
                }
            }
            assert_eq!(orders.len(), 2, "both parent orders of `H` were built");
        }

        /// One run of [`r18_1_a_frontier_page_never_repeats_a_version_over_merges`]; `true`
        /// when `A` sorts before `B` among `H`'s parents.
        async fn frontier_pages_over_merges(salt: &str) -> bool {
            let (store, li) = make_stores();
            let handler = make_handler(store.clone(), li.clone());
            put_entity(store.as_ref(), li.as_ref(), "data/a", "a");
            let v0 = commit(&handler).await;
            let root = decode_revision_entry(&store.load(&v0).await.unwrap().unwrap())
                .unwrap()
                .root;
            // An unheld salt parent keeps two versions with one held parent apart.
            let version = |parents: Vec<Hash>, tag: &str| {
                let mut parents = parents;
                parents.push(filler(&format!("{tag}{salt}")));
                parents.sort();
                store
                    .put(build_revision_entry(&RevisionEntryData { root, parents }).unwrap())
                    .unwrap()
            };
            let c = version(vec![v0], "C");
            let a = version(vec![c], "A");
            let d = version(vec![c], "D");
            let b = version(vec![d], "B");
            let h = version(vec![a, b], "H");
            li.set(&rev_head_path(&test_peer_id(), &test_ph("data/")), h);

            let mut returned: Vec<Hash> = Vec::new();
            let mut frontier: Vec<Hash> = Vec::new();
            for page in 0.. {
                assert!(page < 6, "the follower never finished: {returned:?}");
                let mut extra = vec![("depth", entity_ecf::integer(4))];
                if !frontier.is_empty() {
                    extra.push((
                        "frontier",
                        entity_ecf::Value::Array(frontier.iter().map(|f| hb(*f)).collect()),
                    ));
                }
                let r = handler
                    .handle(&owner_ctx("fetch", make_params("data/", extra)))
                    .await
                    .unwrap();
                let (_, got, more) = fetched(&r);
                for v in &got {
                    let name = [("H", h), ("A", a), ("B", b), ("D", d), ("C", c), ("v0", v0)]
                        .iter()
                        .find(|(_, x)| x == v)
                        .map(|(n, _)| *n);
                    assert!(
                        !returned.contains(v),
                        "⛔ R18-1 (salt {salt}): page {page} returned {name:?} again"
                    );
                }
                returned.extend(got);
                if !more {
                    break;
                }
                // A follower continues from every parent it was told of and was not sent.
                let mut next = Vec::new();
                for v in &returned {
                    let e = decode_revision_entry(&store.load(v).await.unwrap().unwrap()).unwrap();
                    for p in e.parents {
                        if store.has(&p) && !returned.contains(&p) && !next.contains(&p) {
                            next.push(p);
                        }
                    }
                }
                frontier = next;
            }
            // `A` and `B` are ready together, in `H`'s parent order: only the order R18-1
            // states is asserted.
            let at = |v: Hash| returned.iter().position(|x| *x == v).unwrap();
            assert_eq!(
                returned[..4]
                    .iter()
                    .copied()
                    .collect::<std::collections::HashSet<_>>(),
                [h, a, b, d].into_iter().collect(),
                "the first page: `C` waits for `D`, which names it"
            );
            assert!(at(h) < at(a) && at(h) < at(b) && at(b) < at(d) && at(d) < at(c));
            let all: std::collections::HashSet<Hash> = returned.iter().copied().collect();
            assert_eq!(
                all,
                [h, a, b, d, c, v0].into_iter().collect(),
                "every version, once"
            );
            a < b
        }

        /// ⛔ `REV-PULL-PAGES` (H-12 `[MUST]`): a history longer than a page pulls to the same
        /// head as a short one. Every page here is one version (`depth: 1`), so the pull reads
        /// five, each after the first carrying the frontier.
        #[tokio::test]
        async fn r4_a_pull_reads_every_page() {
            let (remote, rl, v) = remote_with(5).await;
            let (ls, ll) = make_stores();
            let local = make_handler(ls.clone(), ll.clone());
            let log: Log = Default::default();
            let mut ctx = owner_ctx("pull", follow(vec![("depth", entity_ecf::integer(1))]));
            ctx.execute_fn = Some(route(remote.clone(), log.clone()));
            let r = local.handle(&ctx).await.unwrap();
            assert_eq!(r.status, STATUS_OK, "{:?}", status_and_code(&r));
            assert_eq!(head(&ll), Some(v[4]));
            assert_eq!(pointer(&ll), Some(v[4]));
            for h in &v {
                assert!(ls.has(h), "every page's version is kept");
            }
            let pages = calls(&log, "fetch");
            assert_eq!(pages.len(), 5, "one page per version");
            assert!(decode_result_field(&pages[0], "frontier").is_none());
            assert!(decode_result_field(&pages[1], "frontier").is_some());
            let a = format!("/{}/data/a", test_peer_id());
            assert_eq!(ll.get(&a), rl.get(&a));
        }

        /// ⛔ `REV-PULL-SINCE-POINTER` (H-15 `[MUST]`): a `pull` with no `since` sends its
        /// pointer for that remote as `fetch`'s `since`; a caller's `since` is the caller's.
        #[tokio::test]
        async fn r4_a_pull_starts_from_its_pointer() {
            let (remote, rl, _v) = remote_with(1).await;
            let (ls, ll) = make_stores();
            let local = make_handler(ls.clone(), ll.clone());
            let log: Log = Default::default();
            let pull = |extra| {
                let mut ctx = owner_ctx("pull", follow(extra));
                ctx.execute_fn = Some(route(remote.clone(), log.clone()));
                ctx
            };
            assert_eq!(local.handle(&pull(vec![])).await.unwrap().status, STATUS_OK);
            let first = pointer(&ll).unwrap();
            assert!(decode_result_field(&calls(&log, "fetch")[0], "since").is_none());
            put_entity(remote.content_store.as_ref(), rl.as_ref(), "data/a", "next");
            let next = commit(&remote).await;
            log.lock().unwrap().clear();
            assert_eq!(local.handle(&pull(vec![])).await.unwrap().status, STATUS_OK);
            let sent = calls(&log, "fetch");
            assert_eq!(
                decode_result_field(&sent[0], "since"),
                Some(ciborium::Value::Array(vec![hb(first)])),
                "H-15, 3.21 §4.4.8: since = the content versions under the pointer, a content \
                 version's being itself"
            );
            assert_eq!(pointer(&ll), Some(next));
            log.lock().unwrap().clear();
            let mine = filler("caller's own");
            local
                .handle(&pull(vec![(
                    "since",
                    ciborium::Value::Array(vec![hb(mine)]),
                )]))
                .await
                .unwrap();
            assert_eq!(
                decode_result_field(&calls(&log, "fetch")[0], "since"),
                Some(ciborium::Value::Array(vec![hb(mine)])),
                "a caller's since is the caller's"
            );
        }

        /// ⛔ **`REV-PULL-SINCE-POINTER` as landed** (3.21 §11.2a; §4.4.8 `[MUST]`): A and B both edit
        /// and each pulls the other once; A edits again; B pulls A with no `since`. B's `since` is the
        /// content versions under the head it last took from A (`[A1]`), and A serves only what is not
        /// behind it: A2, B's merge and B1. Control: a `since` A cannot place (B's own fresh edit) is
        /// dropped, and the walk returns the whole history. The row above is the one-writer shape.
        #[tokio::test]
        async fn rev_pull_since_pointer_after_each_pulls_the_other() {
            let (sa, la) = make_stores();
            let a = Arc::new(make_handler(sa.clone(), la.clone()));
            let (sb, lb) = make_stores();
            let b = Arc::new(make_handler(sb.clone(), lb.clone()));
            put_entity(sa.as_ref(), la.as_ref(), "data/x", "a1");
            let a1 = commit(&a).await;
            put_entity(sb.as_ref(), lb.as_ref(), "data/y", "b1");
            let b1 = commit(&b).await;
            let log: Log = Default::default();
            async fn pull_from(
                me: &RevisionHandler,
                other: &Arc<RevisionHandler>,
                log: &Log,
            ) -> HandlerResult {
                let mut ctx = owner_ctx("pull", follow(vec![]));
                ctx.execute_fn = Some(route(other.clone(), log.clone()));
                me.handle(&ctx).await.unwrap()
            }
            let pull = |me: &Arc<RevisionHandler>, other: &Arc<RevisionHandler>| {
                let (me, other, log) = (me.clone(), other.clone(), log.clone());
                async move { pull_from(&me, &other, &log).await }
            };
            let r = pull(&b, &a).await;
            assert_eq!(r.status, STATUS_OK, "{:?}", status_and_code(&r));
            let b_merge = head(&lb).unwrap();
            assert_eq!(pointer(&lb), Some(a1), "control: B took A1 from A");
            let r = pull(&a, &b).await;
            assert_eq!(r.status, STATUS_OK, "{:?}", status_and_code(&r));
            assert_eq!(
                head(&la),
                Some(b_merge),
                "control: A fast-forwards to B's merge"
            );
            put_entity(sa.as_ref(), la.as_ref(), "data/x", "a2");
            let a2 = commit(&a).await;

            log.lock().unwrap().clear();
            let r = pull(&b, &a).await;
            assert_eq!(r.status, STATUS_OK, "{:?}", status_and_code(&r));
            let sent = calls(&log, "fetch");
            assert_eq!(
                decode_result_field(&sent[0], "since"),
                Some(ciborium::Value::Array(vec![hb(a1)])),
                "since = the content versions under the pointer"
            );
            let served = |params: Entity| {
                let a = a.clone();
                async move {
                    let (_, v, more) =
                        fetched(&a.handle(&owner_ctx("fetch", params)).await.unwrap());
                    assert!(!more);
                    v.into_iter().collect::<std::collections::BTreeSet<Hash>>()
                }
            };
            assert_eq!(
                served(sent[0].clone()).await,
                [a2, b_merge, b1].into_iter().collect(),
                "A serves only what is not behind A1"
            );
            assert_eq!(head(&lb), Some(a2));

            // Control: B's own fresh edit is a `since` A cannot place, dropped: the whole history.
            put_entity(sb.as_ref(), lb.as_ref(), "data/y", "b2");
            let b2 = commit(&b).await;
            let own = make_params(
                "data/",
                vec![("since", entity_ecf::Value::Array(vec![hb(b2)]))],
            );
            assert_eq!(
                served(own).await,
                [a2, b_merge, b1, a1].into_iter().collect(),
                "control: an unplaceable since walks the whole history"
            );
        }

        /// One root, four content versions of it and two set nodes over them, on `remote`'s
        /// store: `base` (f=0), `a` (f=1 on `base`), `b` (f=1 on f=7 on `base`), `c` (f=1 on f=8
        /// on `base`), `x1 = {a, b}`, `x2 = {a, b, c}`. Returns `[a, b, c, x1, x2, c_side]`,
        /// `c_side` being `c`'s own parent (f=8), which only `c` brings.
        async fn set_nodes(remote: &RevisionHandler, rl: &MemoryLocationIndex) -> [Hash; 6] {
            let s = remote.content_store.clone();
            let on = |parent: Option<Hash>, value: &'static str| {
                let s = s.clone();
                async move {
                    if let Some(p) = parent {
                        rl.set(&rev_head_path(&test_peer_id(), &test_ph("data/")), p);
                    }
                    put_entity(
                        s.as_ref(),
                        rl,
                        &format!("/{}/data/f", test_peer_id()),
                        value,
                    );
                    commit(remote).await
                }
            };
            let base = on(None, "0").await;
            let a = on(Some(base), "1").await;
            let b7 = on(Some(base), "7").await;
            let b = on(Some(b7), "1").await;
            let c8 = on(Some(base), "8").await;
            let c = on(Some(c8), "1").await;
            let root = decode_revision_entry(&s.load(&a).await.unwrap().unwrap())
                .unwrap()
                .root;
            let link = |members: &[Hash]| {
                let mut parents = members.to_vec();
                trie::sorted_parents(&mut parents);
                s.put(build_revision_entry(&RevisionEntryData { root, parents }).unwrap())
                    .unwrap()
            };
            let x1 = link(&[a, b]);
            let x2 = link(&[a, b, c]);
            [a, b, c, x1, x2, c8]
        }

        /// ⛔ **`REV-SINCE-IS-UNDER`** (3.21 §3.4, §4.4.6, §4.4.8 `[MUST]`; FOLLOWING §26). `F`
        /// follows `P`, and `F`'s pointer is the cross-link `X1 = {A, B}`. `P` learns `C`, moves
        /// to `X2 = {A, B, C}`, then commits once. `F`'s next pull sends `since = [A, B]` and is
        /// served no version under `X1`: only `C`'s history, `X2` and the commit. **Red under
        /// `since` as the pointer alone**, which `P` can no longer place: the whole history.
        #[tokio::test]
        async fn rev_since_is_under() {
            let (rs, rl) = make_stores();
            let remote = Arc::new(make_handler(rs.clone(), rl.clone()));
            let [a, b, c, x1, x2, c8] = set_nodes(&remote, &rl).await;
            rl.set(&rev_head_path(&test_peer_id(), &test_ph("data/")), x1);

            let (ls, ll) = make_stores();
            let local = make_handler(ls.clone(), ll.clone());
            let log: Log = Default::default();
            let pull = || {
                let mut ctx = owner_ctx("pull", follow(vec![]));
                ctx.execute_fn = Some(route(remote.clone(), log.clone()));
                ctx
            };
            let r = local.handle(&pull()).await.unwrap();
            assert_eq!(r.status, STATUS_OK, "{:?}", status_and_code(&r));
            assert_eq!(pointer(&ll), Some(x1), "control: F's pointer is X1");

            rl.set(&rev_head_path(&test_peer_id(), &test_ph("data/")), x2);
            put_entity(
                rs.as_ref(),
                rl.as_ref(),
                &format!("/{}/data/f", test_peer_id()),
                "2",
            );
            let k = commit(&remote).await;
            assert_eq!(
                decode_revision_entry(&rs.load(&k).await.unwrap().unwrap())
                    .unwrap()
                    .parents,
                vec![x2],
                "control: the commit sits on X2, and X1 is reached by nothing at P"
            );

            log.lock().unwrap().clear();
            let r = local.handle(&pull()).await.unwrap();
            assert_eq!(r.status, STATUS_OK, "{:?}", status_and_code(&r));
            let sent = calls(&log, "fetch");
            let mut under = vec![a, b];
            trie::sorted_parents(&mut under);
            assert_eq!(
                decode_result_field(&sent[0], "since"),
                Some(ciborium::Value::Array(
                    under.iter().map(|h| hb(*h)).collect()
                )),
                "§4.4.8: since is the content versions under the pointer, never the pointer"
            );
            // What P served for exactly those params: the same entity, asked again.
            let (_, served, more) = fetched(
                &remote
                    .handle(&owner_ctx("fetch", sent[0].clone()))
                    .await
                    .unwrap(),
            );
            assert!(!more);
            let served: std::collections::BTreeSet<Hash> = served.into_iter().collect();
            assert_eq!(
                served,
                [k, x2, c, c8].into_iter().collect(),
                "§4.4.6: nothing under X1 is served"
            );
            assert_eq!(pointer(&ll), Some(k));
            assert_eq!(
                head(&ll),
                Some(k),
                "F at X1 fast-forwards to the commit on X2"
            );
        }

        /// ⛔ **`REV-RELATIONSHIP-IS-UNDER`** (3.21 §3.4 `[MUST]`; FOLLOWING §26). Local at `X2 =
        /// {A, B, C}`, remote at `X1 = {A, B}`: `ahead`, and the other way `behind`; a follower at
        /// `X1` going in to `X2` fast-forwards. **Red under the relationship by ancestry**
        /// (`diverged`, and the follower merges). `push` is `501` here, so its half is not run.
        #[tokio::test]
        async fn rev_relationship_is_under() {
            let (rs, rl) = make_stores();
            let peer = make_handler(rs.clone(), rl.clone());
            let [a, _b, c, x1, x2, _] = set_nodes(&peer, &rl).await;
            let st = rs.as_ref();
            assert_eq!(
                check_relationship(st, x2, x1).await.unwrap(),
                RelationshipAnswer::Found(Relationship::Ahead)
            );
            assert_eq!(
                check_relationship(st, x1, x2).await.unwrap(),
                RelationshipAnswer::Found(Relationship::Behind)
            );
            // A content version and a set node: placed the same way.
            assert_eq!(
                check_relationship(st, a, x2).await.unwrap(),
                RelationshipAnswer::Found(Relationship::Behind)
            );
            assert_eq!(
                check_relationship(st, x1, c).await.unwrap(),
                RelationshipAnswer::Found(Relationship::Diverged),
                "control: C does not cover B"
            );
            let (status, version, head) = merge_from(&peer, &rl, x1, x2, false).await;
            assert_eq!(
                (status.as_str(), version, head),
                ("fast_forward", Some(x2), x2),
                "a follower at X1 fast-forwards to X2"
            );
        }

        /// ⛔ **A `since` member covers what it descends from, never a set node it does not**
        /// (3.21 §4.4.6 read by ancestry; SPEC-AMBIGUITIES `REV-SINCE-BEHIND`). `P`'s head `W` is a
        /// commit on `X = {A, B}`; the caller's `since` is `M`, a commit on `X2 = {A, B, C}`, so
        /// every content version under `X` is behind `M` and `X` itself is not. `X` is served with
        /// `W`. **Red under §3.4's *at or behind* read literally** (a set node whose content
        /// versions are behind a member is withheld): `W` arrives with a parent the caller never
        /// received, and the frontier page that asks AT `X` is behind `since` too.
        #[tokio::test]
        async fn rev_since_serves_a_set_node_the_caller_lacks() {
            let (rs, rl) = make_stores();
            let peer = make_handler(rs.clone(), rl.clone());
            let [_a, _b, _c, x1, x2, _] = set_nodes(&peer, &rl).await;
            let at = |v: Hash| rl.set(&rev_head_path(&test_peer_id(), &test_ph("data/")), v);
            let f = format!("/{}/data/f", test_peer_id());
            at(x2);
            put_entity(rs.as_ref(), rl.as_ref(), &f, "m");
            let m = commit(&peer).await;
            at(x1);
            put_entity(rs.as_ref(), rl.as_ref(), &f, "w");
            let w = commit(&peer).await;
            assert_eq!(head(&rl), Some(w));
            let ask = owner_ctx(
                "fetch",
                make_params(
                    "data/",
                    vec![("since", entity_ecf::Value::Array(vec![hb(m)]))],
                ),
            );
            let (_, served, _) = fetched(&peer.handle(&ask).await.unwrap());
            let served: std::collections::BTreeSet<Hash> = served.into_iter().collect();
            assert_eq!(
                served,
                [w, x1].into_iter().collect(),
                "the set node under W is served: M's ancestry does not hold it"
            );
        }

        /// ⛔ **`REV-FRONTIER-BEHIND-SINCE`** (FOLLOWING Am. 16 §28.2, `[MUST]`): a version the
        /// caller lists in `frontier` is returned even when it is behind `since`, and the walk
        /// from it still stops there. `Q` is a strict ancestor of `M`; `since = [M]`,
        /// `frontier = [Q]` returns exactly `{Q}` and `has_more` false. Control: the same `since`
        /// with no `frontier` does not return `Q`. **Red when a listed start behind `since` is
        /// skipped** (the walk answers `[]`).
        #[tokio::test]
        async fn rev_frontier_behind_since_is_served() {
            let (rs, rl) = make_stores();
            let peer = make_handler(rs.clone(), rl.clone());
            let f = format!("/{}/data/f", test_peer_id());
            let mut v = Vec::new();
            for i in 0..4 {
                put_entity(rs.as_ref(), rl.as_ref(), &f, &format!("v{i}"));
                v.push(commit(&peer).await);
            }
            let (q, m) = (v[1], v[3]);
            let ask = |frontier: Vec<Hash>| {
                let mut members = vec![("since", entity_ecf::Value::Array(vec![hb(m)]))];
                if !frontier.is_empty() {
                    members.push((
                        "frontier",
                        entity_ecf::Value::Array(frontier.into_iter().map(hb).collect()),
                    ));
                }
                owner_ctx("fetch", make_params("data/", members))
            };
            let (_, served, more) = fetched(&peer.handle(&ask(vec![q])).await.unwrap());
            assert_eq!(
                (served, more),
                (vec![q], false),
                "the listed version is served, and nothing behind it"
            );
            let (_, plain, _) = fetched(&peer.handle(&ask(vec![])).await.unwrap());
            assert!(
                !plain.contains(&q),
                "control: Q is behind `since`, so a walk from the head does not return it"
            );
        }

        /// 3.21 §4.4.6: an unheld member is dropped ALONE. `since = [unheld, A]` serves what
        /// `since = [A]` serves, never the whole history.
        #[tokio::test]
        async fn a_since_member_the_responder_cannot_place_is_dropped_alone() {
            let (rs, rl) = make_stores();
            let peer = make_handler(rs.clone(), rl.clone());
            let [a, ..] = set_nodes(&peer, &rl).await;
            let ask = |since: Vec<Hash>| {
                owner_ctx(
                    "fetch",
                    make_params(
                        "data/",
                        vec![(
                            "since",
                            entity_ecf::Value::Array(since.into_iter().map(hb).collect()),
                        )],
                    ),
                )
            };
            let (_, alone, _) = fetched(&peer.handle(&ask(vec![a])).await.unwrap());
            let (_, with, _) = fetched(
                &peer
                    .handle(&ask(vec![filler("not held"), a]))
                    .await
                    .unwrap(),
            );
            assert_eq!(with, alone);
            let (_, all, _) = fetched(&peer.handle(&ask(vec![])).await.unwrap());
            assert!(alone.len() < all.len(), "control: A excludes something");
        }

        /// Two peers sharing `v0`; the remote then commits three versions of `data/a`, the local
        /// one of `data/b`. A third peer, `unbounded`, is set up as the local is.
        async fn diverged() -> (
            Arc<RevisionHandler>,
            Vec<Hash>,
            (
                RevisionHandler,
                Arc<MemoryContentStore>,
                Arc<MemoryLocationIndex>,
            ),
            (
                RevisionHandler,
                Arc<MemoryContentStore>,
                Arc<MemoryLocationIndex>,
            ),
        ) {
            let (rs, rl) = make_stores();
            let remote = Arc::new(make_handler(rs.clone(), rl.clone()));
            let mut peers = Vec::new();
            for _ in 0..2 {
                let (ls, ll) = make_stores();
                let h = make_handler(ls.clone(), ll.clone());
                peers.push((h, ls, ll));
            }
            for (s, l, h) in [(&rs, &rl, remote.as_ref())]
                .into_iter()
                .chain(peers.iter().map(|(h, s, l)| (s, l, h)))
            {
                put_entity(s.as_ref(), l.as_ref(), "data/a", "base");
                put_entity(s.as_ref(), l.as_ref(), "data/b", "base");
                commit(h).await;
            }
            let mut rv = Vec::new();
            for i in 0..3 {
                put_entity(rs.as_ref(), rl.as_ref(), "data/a", &format!("remote-{i}"));
                rv.push(commit(&remote).await);
            }
            for (h, s, l) in &peers {
                put_entity(s.as_ref(), l.as_ref(), "data/b", "local");
                commit(h).await;
            }
            let b = peers.pop().unwrap();
            let a = peers.pop().unwrap();
            (remote, rv, a, b)
        }

        /// ⛔ `REV-SHALLOW-REFUSES` (R-3 §3.3 item 1, Am. 1 §11.3 `[MUST]`): a follower that
        /// fetched to depth 1 holds the remote's head and not its parent. A bare `merge` is
        /// `409 shallow_history` naming that head; `pull` fetches the missing ancestors from the
        /// same remote (its `frontier`) and merges — to the version a peer that never followed
        /// shallow computes.
        ///
        /// Mutation: `handle_pull`'s deepen arm returning the `409` → RED.
        #[tokio::test]
        async fn r4_a_pull_deepens_where_a_merge_refuses() {
            let (remote, rv, (local, ls, ll), (unbounded, _us, ul)) = diverged().await;
            let log: Log = Default::default();
            let mut ctx = owner_ctx("fetch", follow(vec![("depth", entity_ecf::integer(1))]));
            ctx.execute_fn = Some(route(remote.clone(), log.clone()));
            assert_eq!(local.handle(&ctx).await.unwrap().status, STATUS_OK);
            assert_eq!(pointer(&ll), Some(rv[2]));
            assert!(!ls.has(&rv[1]), "control: depth 1 left the parent behind");

            let m = local
                .handle(&owner_ctx(
                    "merge",
                    make_params("data/", vec![("remote_version", hb(rv[2]))]),
                ))
                .await
                .unwrap();
            assert_eq!(
                status_and_code(&m),
                (STATUS_CONFLICT, Some("shallow_history".into()))
            );
            assert_eq!(field_bytes(&m, "version"), Some(rv[2]));

            let mut ctx = owner_ctx("pull", follow(vec![]));
            ctx.execute_fn = Some(route(remote.clone(), log.clone()));
            let r = local.handle(&ctx).await.unwrap();
            assert_eq!(r.status, STATUS_OK, "{:?}", status_and_code(&r));
            assert!(ls.has(&rv[1]) && ls.has(&rv[0]), "the pull deepened");
            assert!(
                calls(&log, "fetch")
                    .iter()
                    .any(|p| decode_result_field(p, "frontier").is_some()),
                "deepened through the frontier"
            );

            let mut ctx = owner_ctx("pull", follow(vec![]));
            ctx.execute_fn = Some(route(remote.clone(), Default::default()));
            assert_eq!(unbounded.handle(&ctx).await.unwrap().status, STATUS_OK);
            assert_eq!(
                head(&ll),
                head(&ul),
                "the version an unbounded peer computes"
            );
        }

        /// ⛔ **A deepen the remote does not serve is `502 incomplete_walk`** (Am. 1 §11.3):
        /// the remote answers a `frontier` page with no versions, so the boundary's parent never
        /// arrives — `missing_hash` that parent, `declared_by` the boundary, the pointer as the
        /// fetch half left it.
        #[tokio::test]
        async fn r4_a_deepen_the_remote_does_not_serve_is_incomplete_walk() {
            let (remote, rv, (local, _ls, ll), _) = diverged().await;
            let wire = |frontier_served: bool| -> entity_handler::ExecuteFn {
                let remote = remote.clone();
                Arc::new(move |_h, op, params, _o| {
                    let remote = remote.clone();
                    Box::pin(async move {
                        let frontier = decode_result_field(&params, "frontier").is_some();
                        if op == "fetch" && frontier && !frontier_served {
                            let head =
                                transfer::fetch_result_entity(Some(Hash::zero()), &[], false)?;
                            return Ok(HandlerResult::ok(build_envelope_result(
                                head,
                                std::collections::HashMap::new(),
                            )));
                        }
                        remote.handle(&owner_ctx(&op, params)).await
                    })
                })
            };
            let mut ctx = owner_ctx("fetch", follow(vec![("depth", entity_ecf::integer(1))]));
            ctx.execute_fn = Some(wire(true));
            assert_eq!(local.handle(&ctx).await.unwrap().status, STATUS_OK);
            let mut ctx = owner_ctx("pull", follow(vec![]));
            ctx.execute_fn = Some(wire(false));
            let r = local.handle(&ctx).await.unwrap();
            assert_eq!(
                status_and_code(&r),
                (STATUS_BAD_GATEWAY, Some("incomplete_walk".into()))
            );
            assert_eq!(field_bytes(&r, "missing_hash"), Some(rv[1]));
            assert_eq!(field_bytes(&r, "declared_by"), Some(rv[2]));
            assert_eq!(pointer(&ll), Some(rv[2]), "the fetch half's pointer stands");
        }

        /// ⛔ `REV-PULL-DEEPEN-404` (KEPT §3p.2 `[MUST]`, our `R-11a-4`): a remote that answers
        /// `404 version_not_found` to a `frontier` its own history declared did not serve what it
        /// declared — `502 incomplete_walk`, `missing_hash` the version refused and `declared_by`
        /// the version that declared it, never `remote_refused`. On a deepen (the boundary's
        /// parent) and on a later page of one transfer (the page's parent). Control: a
        /// client-mode caller's OWN `frontier`, which the remote never declared, answered `404`
        /// is the remote's refusal.
        ///
        /// Mutation: `fetch_page`'s `declared` arm removed → RED (`remote_refused` on both).
        #[tokio::test]
        async fn r4_a_declared_frontier_answered_404_is_an_incomplete_walk() {
            fn refusing(remote: Arc<RevisionHandler>) -> entity_handler::ExecuteFn {
                Arc::new(move |_h, op, params, _o| {
                    let remote = remote.clone();
                    Box::pin(async move {
                        if op == "fetch" && decode_result_field(&params, "frontier").is_some() {
                            return Ok(admit::version_not_found("frontier version"));
                        }
                        remote.handle(&owner_ctx(&op, params)).await
                    })
                })
            }
            let walk = |r: &HandlerResult| {
                (
                    status_and_code(r),
                    field_bytes(r, "missing_hash"),
                    field_bytes(r, "declared_by"),
                )
            };
            let incomplete = Some("incomplete_walk".to_string());

            // A deepen: the boundary's parent.
            let (remote, rv, (local, _ls, ll), _) = diverged().await;
            let mut ctx = owner_ctx("fetch", follow(vec![("depth", entity_ecf::integer(1))]));
            ctx.execute_fn = Some(route(remote.clone(), Default::default()));
            assert_eq!(local.handle(&ctx).await.unwrap().status, STATUS_OK);
            let mut ctx = owner_ctx("pull", follow(vec![]));
            ctx.execute_fn = Some(refusing(remote));
            let r = local.handle(&ctx).await.unwrap();
            assert_eq!(
                walk(&r),
                (
                    (STATUS_BAD_GATEWAY, incomplete.clone()),
                    Some(rv[1]),
                    Some(rv[2])
                ),
                "deepen"
            );
            assert_eq!(pointer(&ll), Some(rv[2]), "the fetch half's pointer stands");

            // A later page: the first page's version declared its parent.
            let (remote, _rl, v) = remote_with(3).await;
            let (ls, ll) = make_stores();
            let local = make_handler(ls.clone(), ll.clone());
            let mut ctx = owner_ctx("pull", follow(vec![("depth", entity_ecf::integer(1))]));
            ctx.execute_fn = Some(refusing(remote.clone()));
            let r = local.handle(&ctx).await.unwrap();
            assert_eq!(
                walk(&r),
                ((STATUS_BAD_GATEWAY, incomplete), Some(v[1]), Some(v[2])),
                "page"
            );
            assert_eq!(pointer(&ll), None, "page: no pointer");
            assert!(!ls.has(&v[2]), "page: nothing kept");

            // Control: the caller's own cursor.
            let (ls, ll) = make_stores();
            let local = make_handler(ls, ll.clone());
            let mut ctx = owner_ctx(
                "fetch",
                follow(vec![(
                    "frontier",
                    entity_ecf::Value::Array(vec![hb(filler("unheld"))]),
                )]),
            );
            ctx.execute_fn = Some(route(remote, Default::default()));
            let r = local.handle(&ctx).await.unwrap();
            assert_eq!(
                status_and_code(&r),
                (STATUS_BAD_GATEWAY, Some("remote_refused".into())),
                "control"
            );
            assert_eq!(
                decode_result_field(&r.result, "remote_code")
                    .and_then(|v| v.as_text().map(str::to_string)),
                Some("version_not_found".into())
            );
            assert_eq!(pointer(&ll), None);
        }

        /// ⛔ `REV-PUSH-POINTER-1` (R-8, Am. 2 §12.2 `[MUST]`): `push` cannot send, so it answers
        /// `501 unsupported_operation` to every caller, dials nothing and writes no pointer —
        /// where it bound `remotes/*` to the local head and answered `pushed`.
        #[tokio::test]
        async fn r8_push_answers_501_and_writes_no_pointer() {
            let (store, li) = make_stores();
            let handler = make_handler(store.clone(), li.clone());
            put_entity(store.as_ref(), li.as_ref(), "data/a", "a");
            commit(&handler).await;
            let before = entity_store::scan_all(li.as_ref(), "/")
                .await
                .unwrap()
                .len();
            let dialled = Arc::new(AtomicUsize::new(0));
            for peer_root in [true, false] {
                let mut ctx = owner_ctx("push", follow(vec![]));
                if !peer_root {
                    arm_row1(&mut ctx, row1_cap(&["/*/*"]));
                }
                let d = dialled.clone();
                ctx.execute_fn = Some(Arc::new(move |_h, _op, _p, _o| {
                    d.fetch_add(1, Ordering::SeqCst);
                    Box::pin(async { Err(HandlerError::Internal("dialled".into())) })
                }));
                let r = handler.handle(&ctx).await.unwrap();
                assert_eq!(
                    status_and_code(&r),
                    (STATUS_NOT_SUPPORTED, Some("unsupported_operation".into())),
                    "peer_root {peer_root}"
                );
            }
            assert_eq!(dialled.load(Ordering::SeqCst), 0);
            assert_eq!(pointer(&li), None);
            assert_eq!(
                entity_store::scan_all(li.as_ref(), "/")
                    .await
                    .unwrap()
                    .len(),
                before
            );
        }
    }

    // -----------------------------------------------------------------------
    // KEPT §3f.2 with §3g.3 — what a fast-forward records and settles (B-370).
    // Two real peers over their own stores; every merge is a `pull` through
    // `handle`, so a row stays red if the fast-forward arm stops calling the
    // step. The `*.md` path config is `manual` on both, so a two-sided edit
    // is a conflict and not a field merge.
    // -----------------------------------------------------------------------

    type Ff3f2Peer = (
        Arc<RevisionHandler>,
        Arc<MemoryContentStore>,
        Arc<MemoryLocationIndex>,
    );

    fn ff3f2_peer() -> Ff3f2Peer {
        let (s, l) = make_stores();
        (Arc::new(make_handler(s.clone(), l.clone())), s, l)
    }

    /// `who` pulls `from`; returns the merge's `status`.
    async fn ff3f2_pull(who: &Ff3f2Peer, from: &Ff3f2Peer) -> String {
        let mut ctx = h7_pull_ctx(&[]);
        ctx.execute_fn = Some(h7_route_to(from.0.clone()));
        let r = who.0.handle(&ctx).await.unwrap();
        assert_eq!((r.status, h7_code(&r)), (STATUS_OK, None), "pull");
        h7_status(&r)
    }

    fn ff3f2_conflict(peer: &Ff3f2Peer) -> Option<Entity> {
        let at = rev_conflict_path(&test_peer_id(), &test_ph("data/"), "a.md");
        peer.2
            .get(&at)
            .map(|h| peer.1.get_now(&h).expect("conflict entity held"))
    }

    fn ff3f2_field(conflict: &Entity, key: &str) -> Option<Hash> {
        let val: ciborium::Value = ciborium::from_reader(conflict.data.as_slice()).unwrap();
        val.as_map()?
            .iter()
            .find(|(k, _)| k.as_text() == Some(key))
            .and_then(|(_, v)| v.as_bytes())
            .and_then(|b| Hash::from_bytes(b).ok())
    }

    /// Both peers at one `v0 = {a.md: base, other}`, `*.md` manual, then each
    /// edits `a.md`. Returns `(a, b, a's edit, b's edit)`.
    async fn ff3f2_two_edits() -> (Ff3f2Peer, Ff3f2Peer, Hash, Hash) {
        let (a, b) = (ff3f2_peer(), ff3f2_peer());
        for p in [&a, &b] {
            h7_merge_config(&p.0, "*.md", Some("manual"), None).await;
            put_entity(p.1.as_ref(), p.2.as_ref(), "data/a.md", "base");
            put_entity(p.1.as_ref(), p.2.as_ref(), "data/other", "other");
            h7_commit(&p.0).await;
        }
        assert_eq!(h7_head(&a.2), h7_head(&b.2), "setup: one v0");
        let ea = put_entity(a.1.as_ref(), a.2.as_ref(), "data/a.md", "edit-A");
        h7_commit(&a.0).await;
        let eb = put_entity(b.1.as_ref(), b.2.as_ref(), "data/a.md", "edit-B");
        h7_commit(&b.0).await;
        (a, b, ea, eb)
    }

    /// B-370's race: both peers pull the other's edit before either settles,
    /// so both merge the same pair, reach one version and record a conflict.
    async fn ff3f2_both_conflicted() -> (Ff3f2Peer, Ff3f2Peer) {
        let (a, b, _, _) = ff3f2_two_edits().await;
        let (ha, hb) = (h7_head(&a.2), h7_head(&b.2));
        // Both merge from their own pre-merge head: B's pull reads A's edit
        // head, not A's merge, so A's head is set back for B's fetch only.
        assert_eq!(ff3f2_pull(&a, &b).await, "merged_with_conflicts");
        let merged = h7_head(&a.2);
        a.2.set(
            &rev_head_path(&test_peer_id(), &test_ph("data/")),
            ha.unwrap(),
        );
        assert_eq!(ff3f2_pull(&b, &a).await, "merged_with_conflicts");
        a.2.set(
            &rev_head_path(&test_peer_id(), &test_ph("data/")),
            merged.unwrap(),
        );
        assert_ne!(ha, hb);
        assert_eq!(
            h7_head(&a.2),
            h7_head(&b.2),
            "setup: §7.2, one merge version"
        );
        assert!(
            ff3f2_conflict(&a).is_some() && ff3f2_conflict(&b).is_some(),
            "setup: both recorded"
        );
        (a, b)
    }

    /// `who` resolves `a.md` to `hash` (bound there first) and commits.
    async fn ff3f2_settle(who: &Ff3f2Peer, hash: Hash) {
        let at = format!("/{}/data/a.md", test_peer_id());
        who.2.set(&at, hash);
        let params = make_params(
            "data/",
            vec![
                ("path", entity_ecf::text("a.md")),
                (
                    "resolved",
                    entity_ecf::Value::Bytes(hash.to_bytes().to_vec()),
                ),
            ],
        );
        let r = who.0.handle(&owner_ctx("resolve", params)).await.unwrap();
        assert_eq!(r.status, STATUS_OK, "setup: the settlement resolves");
        assert!(
            ff3f2_conflict(who).is_none(),
            "resolve removed the settler's own"
        );
    }

    /// ⛔ **B-370, KEPT §3f.2 second sentence with §3g.3**: both peers record
    /// the conflict from their own merge of one pair; B settles it with a
    /// value that rebinds `a.md`; A's pull fast-forwards onto B's settlement
    /// and its own conflict is removed — *any* conflict at the path, whoever
    /// recorded it.
    ///
    /// Falsified: `apply_fast_forward_conflicts` not called → RED (A keeps its
    /// conflict, the measured stall).
    #[tokio::test]
    async fn b370_a_fast_forward_onto_a_settlement_removes_the_followers_own_merge_conflict() {
        let (a, b) = ff3f2_both_conflicted().await;
        let settled =
            b.1.put(
                Entity::new(
                    "test/type",
                    entity_ecf::to_ecf(&entity_ecf::text("settled")),
                )
                .unwrap(),
            )
            .unwrap();
        ff3f2_settle(&b, settled).await;
        let v2 = h7_commit(&b.0).await;
        assert_eq!(ff3f2_pull(&a, &b).await, "fast_forward");
        assert_eq!(h7_head(&a.2), Some(v2));
        assert!(
            ff3f2_conflict(&a).is_none(),
            "A's conflict at a path B's settlement rebinds must be removed (§3f.2, §3g.3)"
        );
    }

    /// ⚠ **The text's trigger is a REBINDING** (§3f.2: *"rebinds a path"*): B
    /// settles by keeping the side the merge already bound at `a.md`, so its
    /// version binds `a.md` exactly as the merge did and nothing at the path
    /// tells A it was settled (§3f.1: a version claims nothing about
    /// settledness). A's conflict stays. This is B-370's residual, routed with
    /// a recommendation (`-11-j`); the row pins the built reading so a change
    /// to it is a decision, not drift.
    ///
    /// Falsified: the rebinding test (`from_bindings.get(path) !=
    /// tip_bindings.get(path)`) dropped → RED.
    #[tokio::test]
    async fn b370_a_settlement_that_keeps_the_bound_side_rebinds_nothing_and_settles_nothing() {
        let (a, b) = ff3f2_both_conflicted().await;
        let bound = b.2.get(&format!("/{}/data/a.md", test_peer_id())).unwrap();
        ff3f2_settle(&b, bound).await;
        put_entity(
            b.1.as_ref(),
            b.2.as_ref(),
            "data/a (copy).md",
            "the other side",
        );
        h7_commit(&b.0).await;
        assert_eq!(ff3f2_pull(&a, &b).await, "fast_forward");
        assert!(
            ff3f2_conflict(&a).is_some(),
            "a fast-forward that does not rebind the path does not settle its conflict"
        );
    }

    /// `REV-FF-RECORDS-OWN-CONFLICT` (KEPT §3f.2 first sentence): B merges A's
    /// edit and conflicts; A's pull fast-forwards onto B's merge, which names
    /// A's head as a parent, and A records its own conflict — `caller_side`
    /// naming its previous head's side (3.18 §4.4.4), whose entity is A's own
    /// edit — and mints nothing: A's head is B's merge. Driven in both roles.
    ///
    /// Falsified: `plan.record` never filled → RED (no conflict at A); the
    /// fast-forward's conflicts stored under the wrong order → RED.
    #[tokio::test]
    async fn rev_ff_records_own_conflict_the_follower_is_told_its_edit_lost() {
        // Both roles, so one of the two follower heads is the higher version
        // and its side is ordered second (`caller_side: "remote"`).
        let mut named = Vec::new();
        for a_follows in [true, false] {
            let (a, b, ea, eb) = ff3f2_two_edits().await;
            let (f, m, ef, em) = if a_follows {
                (a, b, ea, eb)
            } else {
                (b, a, eb, ea)
            };
            let f_head = h7_head(&f.2).unwrap();
            assert_eq!(ff3f2_pull(&m, &f).await, "merged_with_conflicts");
            let merge = h7_head(&m.2);
            assert_eq!(ff3f2_pull(&f, &m).await, "fast_forward");
            assert_eq!(
                h7_head(&f.2),
                merge,
                "no version minted: the follower's head is the merge"
            );
            let c = ff3f2_conflict(&f).expect("the follower records its own conflict");
            let side = decode_result_field(&c, "caller_side")
                .and_then(|v| v.as_text().map(str::to_string))
                .expect("caller_side is required");
            assert_eq!(
                ff3f2_field(&c, &format!("version_{side}")),
                Some(f_head),
                "caller_side names the follower's previous head"
            );
            assert_eq!(ff3f2_field(&c, &side), Some(ef), "and its own edit");
            let sides = [ff3f2_field(&c, "local"), ff3f2_field(&c, "remote")];
            assert!(
                sides.contains(&Some(ef)) && sides.contains(&Some(em)),
                "both edits reachable"
            );
            named.push(side);
        }
        named.sort();
        assert_eq!(named, ["local", "remote"], "control: both arms ran");
    }

    /// KEPT §3f.2's exception: *"by a version that is not a merge leaving that
    /// path conflicted"*. Both peers hold the conflict; B, still unsettled,
    /// merges two branches of its own that conflict at `a.md` again. A's pull
    /// fast-forwards onto that merge, which rebinds `a.md` but leaves it
    /// conflicted, and does not name A's head — so nothing re-records. A's
    /// conflict must stay.
    ///
    /// Falsified: the `conflicted_at_tip` exclusion dropped → RED.
    #[tokio::test]
    async fn a_fast_forward_onto_a_merge_leaving_the_path_conflicted_settles_nothing() {
        let (a, b) = ff3f2_both_conflicted().await;
        let v = h7_head(&b.2).unwrap();
        put_entity(b.1.as_ref(), b.2.as_ref(), "data/a.md", "y");
        let y = h7_commit(&b.0).await;
        b.2.set(&rev_head_path(&test_peer_id(), &test_ph("data/")), v);
        put_entity(b.1.as_ref(), b.2.as_ref(), "data/a.md", "z");
        h7_commit(&b.0).await;
        let r = b.0.handle(&h7_merge_ctx(y, &[])).await.unwrap();
        assert_eq!(
            h7_status(&r),
            "merged_with_conflicts",
            "setup: B's own merge conflicts"
        );
        assert_eq!(ff3f2_pull(&a, &b).await, "fast_forward");
        assert_ne!(
            a.0.get_version_bindings(v).await.unwrap().get("a.md"),
            b.0.get_version_bindings(h7_head(&b.2).unwrap())
                .await
                .unwrap()
                .get("a.md"),
            "setup: the fast-forward rebinds a.md"
        );
        assert!(
            ff3f2_conflict(&a).is_some(),
            "a merge leaving the path conflicted settles nothing"
        );
    }

    /// The many-peer harness (per-file §8, §14.6): `src/tests/many_peer.rs`,
    /// built in both kernels so 3.21 runs as its control.
    mod many_peer;

    /// ⛔ **Per-file DRAFT 7 through the handler** (feature `perfile`): going in
    /// by `pull` and `merge`, `commit`'s records, the live tree's displays and
    /// the receiver, driven through the real entry points. Read from the draft's
    /// rows (§8, §11.8, §12.5, §13.5); each names the mutation it was shown red
    /// under.
    #[cfg(feature = "perfile")]
    mod perfile_rows {
        use super::*;
        use crate::perfile::{decode_entry, CONFLICTS_DIR};

        type Log = Arc<std::sync::Mutex<Vec<(String, Entity)>>>;

        struct Side {
            h: Arc<RevisionHandler>,
            s: Arc<MemoryContentStore>,
            l: Arc<MemoryLocationIndex>,
        }

        fn side() -> Side {
            let (s, l) = make_stores();
            Side {
                h: Arc::new(make_handler(s.clone(), l.clone())),
                s,
                l,
            }
        }

        fn live_path(rel: &str) -> String {
            format!("/{}/data/{rel}", test_peer_id())
        }

        impl Side {
            fn head(&self) -> Option<Hash> {
                self.l
                    .get(&rev_head_path(&test_peer_id(), &test_ph("data/")))
            }
            fn live(&self, rel: &str) -> Option<Hash> {
                self.l.get(&live_path(rel))
            }
            fn put(&self, rel: &str, body: &str) -> Hash {
                put_entity(
                    self.s.as_ref(),
                    self.l.as_ref(),
                    &format!("data/{rel}"),
                    body,
                )
            }
            fn remove(&self, rel: &str) {
                self.l.remove(&live_path(rel));
            }
            fn put_e(&self, rel: &str, e: Entity) -> Hash {
                let h = self.s.put(e).unwrap();
                self.l.set(&live_path(rel), h);
                h
            }
            async fn commit(&self) -> Hash {
                let r = self
                    .h
                    .handle(&owner_ctx("commit", make_params("data/", vec![])))
                    .await
                    .unwrap();
                assert_eq!(r.status, STATUS_OK, "{:?}", status_and_code(&r));
                extract_version_hash(&r.result)
            }
            /// `pull` from `from` over an in-process wire, every call the
            /// remote serves recorded in `log`.
            async fn pull(&self, from: &Side, log: &Log) -> HandlerResult {
                self.pull_with(from, log, vec![]).await
            }
            /// `pull` with per-call members (§5: a merge a person asks for).
            async fn pull_asking(&self, from: &Side, strategy: &str) -> HandlerResult {
                let asked = vec![("strategy", entity_ecf::text(strategy))];
                self.pull_with(from, &Log::default(), asked).await
            }
            async fn pull_with(
                &self,
                from: &Side,
                log: &Log,
                asked: Vec<(&str, entity_ecf::Value)>,
            ) -> HandlerResult {
                let other = from.h.clone();
                let log = log.clone();
                let wire: entity_handler::ExecuteFn = Arc::new(move |_h, op, params, _o| {
                    let other = other.clone();
                    let log = log.clone();
                    Box::pin(async move {
                        log.lock().unwrap().push((op.clone(), params.clone()));
                        other.handle(&owner_ctx(&op, params)).await
                    })
                });
                let mut members = vec![("remote", entity_ecf::text(remote_peer_id()))];
                members.extend(asked);
                let mut ctx = owner_ctx("pull", make_params("data/", members));
                ctx.execute_fn = Some(wire);
                self.h.handle(&ctx).await.unwrap()
            }
            /// Client-mode `fetch` from `from` (following, no going in),
            /// `depth` versions when set.
            async fn fetch_from(&self, from: &Side, depth: Option<i64>) -> HandlerResult {
                let other = from.h.clone();
                let wire: entity_handler::ExecuteFn = Arc::new(move |_h, op, params, _o| {
                    let other = other.clone();
                    Box::pin(async move { other.handle(&owner_ctx(&op, params)).await })
                });
                let mut members = vec![("remote", entity_ecf::text(remote_peer_id()))];
                members.extend(depth.map(|d| ("depth", entity_ecf::integer(d))));
                let mut ctx = owner_ctx("fetch", make_params("data/", members));
                ctx.execute_fn = Some(wire);
                self.h.handle(&ctx).await.unwrap()
            }
            /// `merge` of `remote` into this side's head.
            async fn merge_in(&self, remote: Hash) -> HandlerResult {
                let params = make_params(
                    "data/",
                    vec![(
                        "remote_version",
                        entity_ecf::Value::Bytes(remote.to_bytes().to_vec()),
                    )],
                );
                self.h.handle(&owner_ctx("merge", params)).await.unwrap()
            }
            async fn pull_ok(&self, from: &Side) {
                let r = self.pull(from, &Log::default()).await;
                assert_eq!(r.status, STATUS_OK, "pull: {:?}", status_and_code(&r));
            }
            fn get(&self, h: &Hash) -> Option<Entity> {
                self.s.load_now(h).and_then(|r| r.ok()).flatten()
            }
            fn entry(&self, v: Hash) -> crate::perfile::PfEntry {
                decode_entry(&self.get(&v).unwrap()).unwrap()
            }
        }

        /// Two peers that wrote from one base, each committed.
        async fn two_sides_from_one_base(rel: &str) -> (Side, Side) {
            let (a, b) = (side(), side());
            a.put(rel, "o");
            a.commit().await;
            b.pull_ok(&a).await;
            (a, b)
        }

        /// ⛔ **`REV-DERIVED-SHALLOW-UNCHECKED`** (per-file §10.3, §8): A's head
        /// is a derived version `D`. C fetches A at depth 1, holding `D` and
        /// not its parents, and goes in: the fast-forward proceeds, and `D`
        /// is **unchecked**, neither refused nor recorded as checked. The
        /// deepen that brings `D`'s parents (a full `fetch`, then going in)
        /// checks it. **Mutations:** a check that meets the boundary refusing
        /// (`409 shallow_history` on the fast-forward) → RED; one recording the
        /// version as checked → RED.
        #[tokio::test]
        async fn perfile_rev_derived_shallow_unchecked() {
            let (a, b) = two_sides_from_one_base("shared").await;
            a.put("a", "from a");
            a.commit().await;
            b.put("b", "from b");
            b.commit().await;
            a.pull_ok(&b).await;
            let d = a.head().unwrap();
            assert!(a.entry(d).is_derived(), "setup: A's head is derived");

            let c = side();
            let r = c.fetch_from(&a, Some(1)).await;
            assert_eq!(r.status, STATUS_OK, "{:?}", status_and_code(&r));
            for p in a.entry(d).parents {
                assert!(c.get(&p).is_none(), "setup: depth 1 holds no parent of D");
            }
            let r = c.merge_in(d).await;
            assert_eq!(r.status, STATUS_OK, "{:?}", status_and_code(&r));
            assert_eq!(h7_status(&r), "fast_forward");
            assert_eq!(c.head(), Some(d), "the fast-forward proceeds");
            assert!(c.live("a").is_some() && c.live("b").is_some());
            assert!(
                !c.h.pf_kept.is_checked(&d),
                "unchecked, not recorded as checked"
            );

            let r = c.fetch_from(&a, None).await;
            assert_eq!(r.status, STATUS_OK, "{:?}", status_and_code(&r));
            let r = c.merge_in(d).await;
            assert_eq!(r.status, STATUS_OK, "{:?}", status_and_code(&r));
            assert!(c.h.pf_kept.is_checked(&d), "the deepen checks it (§10.3)");
        }

        /// ⛔ **`REV-SHALLOW-REREAD`** (per-file §12.4's one retry, §8): C fetches
        /// A at depth 1, so it holds A's derived head and none of its parents,
        /// cannot compute the tree and fetches it. A goes in again after
        /// answering `fetch`, so the tree it named is reached by nothing and
        /// `fetch-entities` is refused `404 snapshot_not_found`. **Once:** the
        /// transfer re-reads, completes, and the pointer is the head the
        /// re-read named. **Four times running:** `502 remote_refused` after
        /// three re-reads (four `fetch`es). **Mutation:** no re-read (the first
        /// refusal is the answer) → RED on the first case.
        #[tokio::test]
        async fn perfile_rev_shallow_reread() {
            for (moves, ok) in [(1usize, true), (4, false)] {
                let (a, b) = two_sides_from_one_base("shared").await;
                a.put("a", "from a");
                a.commit().await;
                b.put("b", "from b");
                b.commit().await;
                a.pull_ok(&b).await;
                assert!(a.entry(a.head().unwrap()).is_derived(), "setup");

                let fetches = Arc::new(std::sync::Mutex::new(Vec::<Hash>::new()));
                let (ah, al, a_s) = (a.h.clone(), a.l.clone(), a.s.clone());
                let (bh, bl, b_s) = (b.h.clone(), b.l.clone(), b.s.clone());
                let seen = fetches.clone();
                let wire: entity_handler::ExecuteFn = Arc::new(move |_h, op, params, _o| {
                    let (a, b) = (
                        Side {
                            h: ah.clone(),
                            s: a_s.clone(),
                            l: al.clone(),
                        },
                        Side {
                            h: bh.clone(),
                            s: b_s.clone(),
                            l: bl.clone(),
                        },
                    );
                    let seen = seen.clone();
                    Box::pin(async move {
                        let r = a.h.handle(&owner_ctx(&op, params)).await?;
                        if op == "fetch" {
                            let n = {
                                let mut s = seen.lock().unwrap();
                                s.push(a.head().unwrap());
                                s.len()
                            };
                            // A goes in again: the head it just named is
                            // reached by nothing.
                            if n <= moves {
                                b.put(&format!("c{n}"), "more");
                                b.commit().await;
                                a.pull_ok(&b).await;
                            }
                        }
                        Ok(r)
                    })
                });
                let c = side();
                let params = make_params(
                    "data/",
                    vec![
                        ("remote", entity_ecf::text(remote_peer_id())),
                        ("depth", entity_ecf::integer(1)),
                    ],
                );
                let mut ctx = owner_ctx("fetch", params);
                ctx.execute_fn = Some(wire);
                let r = c.h.handle(&ctx).await.unwrap();
                let named = fetches.lock().unwrap().clone();
                if ok {
                    assert_eq!(r.status, STATUS_OK, "once: {:?}", status_and_code(&r));
                    assert_eq!(named.len(), 2, "one re-read");
                    let pointer = c.l.get(&rev_remote_path(
                        &test_peer_id(),
                        &test_ph("data/"),
                        &remote_peer_id(),
                    ));
                    assert_eq!(pointer, Some(named[1]), "the head the re-read named");
                } else {
                    assert_eq!(
                        status_and_code(&r),
                        (STATUS_BAD_GATEWAY, Some("remote_refused".to_string())),
                        "four times running"
                    );
                    assert_eq!(named.len(), 1 + transfer::SHALLOW_REREADS, "three re-reads");
                }
            }
        }

        /// ⛔ **`REV-DERIVED-IN-ORDER`** (per-file §13.1, §8): `D1` is the
        /// derived version over two edits of `p`, its record open; A commits
        /// `W` on it, B commits `X` on it, and A goes in to `D2` over `W` and
        /// `X`. A fresh peer C pulls A: **one transfer carries `W` above `D1`
        /// and the derived `D2` above both**. C admits all of it, its head is
        /// `D2` with `p`'s record carried, and a fourth peer pulling C
        /// recomputes the same; no derived tree is fetched. C's responder
        /// serves no derived root node (§12.4 site 1). **Mutation:** the
        /// receiver computing its derived versions newest first (`D2` before
        /// `D1`) → RED, `502 incomplete_walk`: `W`'s base state is `D1`'s tree,
        /// not yet computed (§13.1). ⚠ Against our own responder, which serves
        /// every version's root node (3.21 §4.4.6), the same mutation PASSES:
        /// `D2` reads `D1`'s carried root, and `D1`'s own check verifies it
        /// after. Safe, but it hides the order, so the row strips the roots.
        #[tokio::test]
        async fn perfile_rev_derived_in_order() {
            let (a, b) = two_sides_from_one_base("p").await;
            a.put("p", "x");
            a.commit().await;
            b.put("p", "y");
            b.commit().await;
            a.pull_ok(&b).await;
            b.pull_ok(&a).await;
            let d1 = a.head().unwrap();
            assert!(a.entry(d1).is_derived(), "setup: D1 is derived");
            let record = format!("{CONFLICTS_DIR}p");
            assert!(a.live(&record).is_some(), "setup: D1 holds p open");
            a.put("q", "from a");
            let w = a.commit().await;
            b.put("r", "from b");
            b.commit().await;
            a.pull_ok(&b).await;
            let d2 = a.head().unwrap();
            assert!(a.entry(d2).is_derived(), "setup: D2 is derived");
            assert!(a.entry(w).parents.contains(&d1), "setup: W is above D1");

            // A responder that serves no derived tree (§12.4 site 1): `fetch`'s
            // `included` without a derived version's root node. Ours serves
            // every version's root (3.21 §4.4.6), and a receiver that reads
            // `D1`'s carried root before computing `D1` is then masked.
            let c = side();
            let log = Log::default();
            let other = a.h.clone();
            let seen = log.clone();
            let wire: entity_handler::ExecuteFn = Arc::new(move |_h, op, params, _o| {
                let other = other.clone();
                let seen = seen.clone();
                Box::pin(async move {
                    seen.lock().unwrap().push((op.clone(), params.clone()));
                    let mut r = other.handle(&owner_ctx(&op, params)).await?;
                    if op == "fetch" && r.status == STATUS_OK {
                        let (root, included) = decode_envelope(&r.result.data).unwrap();
                        let derived_roots: Vec<Hash> = included
                            .iter()
                            .filter_map(|(_, e)| decode_entry(e))
                            .filter(|e| e.is_derived())
                            .map(|e| e.root)
                            .collect();
                        let kept = included
                            .into_iter()
                            .filter(|(h, _)| !derived_roots.contains(h))
                            .collect();
                        r.result = build_envelope_result(root, kept);
                    }
                    Ok(r)
                })
            });
            let mut ctx = owner_ctx(
                "pull",
                make_params(
                    "data/",
                    vec![("remote", entity_ecf::text(remote_peer_id()))],
                ),
            );
            ctx.execute_fn = Some(wire);
            let r = c.h.handle(&ctx).await.unwrap();
            assert_eq!(r.status, STATUS_OK, "{:?}", status_and_code(&r));
            assert_eq!(c.head(), Some(d2), "one cover, one version");
            // Neither derived tree is fetched (§12.4 site 1).
            let snapshots: Vec<Hash> = log
                .lock()
                .unwrap()
                .iter()
                .filter(|(op, _)| op == "fetch-entities")
                .filter_map(|(_, p)| decode_result_field(p, "snapshot"))
                .filter_map(|v| v.as_bytes().and_then(|b| Hash::from_bytes(b).ok()))
                .collect();
            assert!(
                snapshots.contains(&a.entry(w).root),
                "control: W's tree is fetched"
            );
            for d in [d1, d2] {
                assert!(
                    !snapshots.contains(&a.entry(d).root),
                    "a derived tree is computed in order, never fetched (§13.1)"
                );
            }
            assert!(c.live(&record).is_some(), "p's record travels");
            assert!(c.live("q").is_some() && c.live("r").is_some());
            let e = side();
            let r = e.pull(&c, &Log::default()).await;
            assert_eq!(r.status, STATUS_OK, "{:?}", status_and_code(&r));
            assert_eq!(e.head(), Some(d2), "and every peer recomputes it");
        }

        /// ⛔ **`REV-DIR-ENTRY-BELOW`** (per-file §9.4, §8): A empties `d` (its
        /// last file deleted, its directory entry bound at `d`); B adds `d/y`.
        /// Going in records no conflict and keeps both writes, the entry at `d`
        /// and the file at `d/y`; a third peer that pulls materializes `d/y`.
        /// No mutation: nothing here decides it. The extension knows no
        /// directory type, and `d` and `d/y` are two paths (§9.4, *"a binding
        /// at `d` beside bindings below it is a well-formed tree"*). The row
        /// holds that against any rule that would relate them.
        #[tokio::test]
        async fn perfile_rev_dir_entry_below() {
            let (a, b) = two_sides_from_one_base("d/x").await;
            a.remove("d/x");
            let entry = a.put("d", "app/file-bundle/directory");
            a.commit().await;
            let y = b.put("d/y", "from b");
            b.commit().await;
            let r = a.pull(&b, &Log::default()).await;
            assert_eq!(r.status, STATUS_OK, "{:?}", status_and_code(&r));
            assert_eq!(h7_status(&r), "merged", "nothing to tell a person");
            let read = |h: &Hash| a.get(h);
            let tree = trie::collect_all_bindings_with(&read, a.entry(a.head().unwrap()).root);
            assert_eq!(tree.get("d"), Some(&entry), "the entry A wrote");
            assert_eq!(tree.get("d/y"), Some(&y), "the file B wrote");
            // In a version a delete is the marker (§10.2, §10.6).
            assert_eq!(
                tree.get("d/x"),
                Some(&entity_entity::canonical_deletion_marker_hash()),
                "A's delete stands"
            );
            assert_eq!(a.live("d/x"), None);
            assert!(
                !tree.keys().any(|k| k.starts_with(CONFLICTS_DIR)),
                "no record: {tree:?}"
            );
            let c = side();
            c.pull_ok(&a).await;
            assert_eq!(c.live("d/y"), Some(y), "a third peer materializes d/y");
            assert_eq!(c.live("d"), Some(entry));
            assert_eq!(c.live("d/x"), None);
        }

        /// ⛔ **`REV-DERIVED-MARKED`, `REV-SYNC-ONE-ROOT` through `pull`**: two
        /// peers each write a file; each pulls the other, and both heads are one
        /// derived version, marked, its parents the two writes; each live tree
        /// holds both files. **Mutation:** `merge_supplied` not taking per-file's
        /// road (3.21's pairwise merge mints an unmarked version) → RED.
        #[tokio::test]
        async fn perfile_two_followers_meet_on_one_derived_version() {
            let (a, b) = two_sides_from_one_base("shared").await;
            a.put("a", "from a");
            let wa = a.commit().await;
            b.put("b", "from b");
            let wb = b.commit().await;
            a.pull_ok(&b).await;
            b.pull_ok(&a).await;
            let d = a.head().unwrap();
            assert_eq!(b.head(), Some(d), "one cover, one version (§3)");
            let e = a.entry(d);
            assert!(
                e.is_derived(),
                "a sync merge with two parents is marked (§9.2)"
            );
            let mut want = vec![wa, wb];
            trie::sorted_parents(&mut want);
            assert_eq!(e.parents, want);
            for side in [&a, &b] {
                assert!(side.live("a").is_some() && side.live("b").is_some());
            }
        }

        /// ⛔ **`REV-CONFLICT-TRAVELS`, `REV-ACCEPT-IS-AN-ABSENCE`,
        /// `REV-COMMIT-KEEPS-RECORDS-IN-STEP`'s transcription half**: two edits
        /// of `p` are one open conflict whose record both live trees hold; one
        /// person removes the record and commits, which writes `p` at the entity
        /// shown, and the conflict closes at the other peer when it pulls: its
        /// live record is unbound. **Mutation:** `merge_supplied` not taking
        /// per-file's road (no record travels) → RED. (Named first as the
        /// ended-record step: it SURVIVED, because a fast-forward to the accept
        /// unbinds by the accept's marker, 3.21's own step. The ended record is
        /// the next row's.)
        #[tokio::test]
        async fn perfile_a_conflict_travels_and_an_accept_closes_it_at_the_other_peer() {
            let (a, b) = two_sides_from_one_base("p").await;
            a.put("p", "x");
            a.commit().await;
            b.put("p", "y");
            b.commit().await;
            a.pull_ok(&b).await;
            b.pull_ok(&a).await;
            assert_eq!(a.head(), b.head());
            let record = format!("{CONFLICTS_DIR}p");
            assert!(a.live(&record).is_some(), "the record is in A's live tree");
            assert!(b.live(&record).is_some(), "and in B's (§4: it travels)");
            let shown = a.live("p").unwrap();
            assert_eq!(b.live("p"), Some(shown), "one entity shown at both (§2.3)");

            // A's person accepts what is shown.
            a.remove(&record);
            let accept = a.commit().await;
            assert_eq!(
                a.get(&accept).map(|e| decode_entry(&e).unwrap().parents),
                Some(vec![a.entry(accept).parents[0]])
            );
            b.pull_ok(&a).await;
            assert_eq!(b.head(), Some(accept), "B fast-forwards to the accept");
            assert_eq!(b.live(&record), None, "the conflict closed at B");
            assert_eq!(b.live("p"), Some(shown));
        }

        /// ⛔ **An open `.merge-rule` travels as a record, through `pull`, and the
        /// default rule decides the rest** (4.0 §2.3a, §3.6 step 2; arch
        /// A-19h-3). The rule says `deletion-wins`; A and B change its
        /// `keep_both_fields` two ways, and concurrently A deletes `doc` while B
        /// edits it. After both pull: one head, `.conflicts/.merge-rule` in both
        /// live trees, and `doc` shows B's edit with no record, which is
        /// `preserve-on-conflict`, the default (the rule would have deleted it).
        /// **Mutation:** the record of `.merge-rule` skipped → RED.
        #[tokio::test]
        async fn perfile_an_open_merge_rule_travels_as_a_record_and_the_default_decides() {
            let rule = |field: &str| {
                r3_rule(
                    &[&[
                        ("pattern", "*"),
                        ("strategy", "three-way"),
                        ("deletion_resolution", "deletion-wins"),
                    ]],
                    Some(&[field]),
                )
            };
            let (a, b) = (side(), side());
            a.put_e(crate::merge::MERGE_RULE_PATH, rule("f0"));
            a.put("doc", "o");
            a.commit().await;
            b.pull_ok(&a).await;
            a.put_e(crate::merge::MERGE_RULE_PATH, rule("f1"));
            a.remove("doc");
            a.commit().await;
            b.put_e(crate::merge::MERGE_RULE_PATH, rule("f2"));
            let edit = b.put("doc", "y");
            b.commit().await;
            a.pull_ok(&b).await;
            b.pull_ok(&a).await;
            assert_eq!(a.head(), b.head());
            let record = format!("{CONFLICTS_DIR}{}", crate::merge::MERGE_RULE_PATH);
            assert!(a.live(&record).is_some(), "the record is in A's live tree");
            assert!(b.live(&record).is_some(), "and in B's: it travels");
            for s in [&a, &b] {
                assert_eq!(s.live("doc"), Some(edit), "the default shows the edit");
                assert_eq!(s.live(&format!("{CONFLICTS_DIR}doc")), None);
            }
        }

        /// ⛔ **`REV-DISPLAY-ENDED-UNBOUND`, the record's half (§11.3)**: B holds
        /// the open record and commits elsewhere (carrying it, §12.3); A's
        /// person accepts. B's pull is a sync merge whose root binds no record
        /// for `p`, since the accept descends from the whole frontier: the
        /// display ended, and B's live record is unbound with no marker to say
        /// so. **Mutation:** `transcription_steps` pushing no step for a record
        /// `target` no longer binds → RED.
        #[tokio::test]
        async fn perfile_a_record_that_ended_leaves_the_live_tree() {
            let (a, b) = two_sides_from_one_base("p").await;
            a.put("p", "x");
            a.commit().await;
            b.put("p", "y");
            b.commit().await;
            a.pull_ok(&b).await;
            b.pull_ok(&a).await;
            let record = format!("{CONFLICTS_DIR}p");
            assert!(b.live(&record).is_some());
            let shown = a.live("p").unwrap();
            a.remove(&record);
            a.commit().await;
            b.put("q", "q");
            b.commit().await;
            b.pull_ok(&a).await;
            let head = b.head().unwrap();
            assert!(b.entry(head).is_derived(), "B went in by a sync merge");
            assert_eq!(b.live(&record), None, "the record's display ended at B");
            assert_eq!(b.live("p"), Some(shown));
            assert!(b.live("q").is_some());
        }

        /// ⛔ **`REV-WRITER-RECORDS`' writer half (§12.3)**: with a record open,
        /// a commit of another path whose live tree holds the record with other
        /// bytes binds the BASE's record (the writer's trap), and a commit that
        /// writes `p` binds the marker there; both pass §12.3's check.
        /// **Mutation:** `commit` not reading `perfile_writer_records` → RED.
        #[tokio::test]
        async fn perfile_a_commit_binds_its_base_records_less_its_units() {
            let (a, b) = two_sides_from_one_base("p").await;
            a.put("p", "x");
            a.commit().await;
            b.put("p", "y");
            b.commit().await;
            a.pull_ok(&b).await;
            let d = a.head().unwrap();
            let record = format!("{CONFLICTS_DIR}p");
            let base_record = a.live(&record).unwrap();

            // Other bytes at the record, and a write elsewhere.
            a.put(&record, "not the record");
            a.put("q", "q");
            let other = a.commit().await;
            let bound = |v: Hash, rel: &str| {
                let root = a.entry(v).root;
                let read = |h: &Hash| a.get(h);
                trie::collect_all_bindings_with(&read, root)
                    .get(rel)
                    .copied()
            };
            assert_eq!(
                bound(other, &record),
                Some(base_record),
                "the writer binds the base state's record, never the live tree's bytes"
            );
            // A write of p: its record leaves as the marker (§13.2).
            a.put("p", "z");
            let writes_p = a.commit().await;
            assert_eq!(
                bound(writes_p, &record),
                Some(entity_entity::canonical_deletion_marker_hash())
            );
            let read = |h: &Hash| a.get(h);
            let mut w = crate::perfile::PfWalk::new(&read, None);
            assert_eq!(w.check_records(other).unwrap(), None);
            assert_eq!(w.check_records(writes_p).unwrap(), None);
            assert!(a.entry(d).is_derived());
        }

        /// A side holding an open record at `p` from a sync merge, and the
        /// record's path.
        async fn open_at_p() -> (Side, Side, String) {
            let (a, b) = two_sides_from_one_base("p").await;
            a.put("p", "x");
            a.commit().await;
            b.put("p", "y");
            b.commit().await;
            a.pull_ok(&b).await;
            let record = format!("{CONFLICTS_DIR}p");
            assert!(a.live(&record).is_some(), "setup: p is open at A");
            (a, b, record)
        }

        /// ⛔ **`commit (records)`** (§11.2; landed §9.5's row): *"An operation
        /// that moves the head binds the head's records under `.conflicts/` and
        /// unbinds any other there"*, `commit` among them. Each arm leaves the
        /// live tree's `.conflicts/` as the new head binds it:
        /// - a commit that writes `p` binds the marker there, so the live record
        ///   is unbound;
        /// - a live record with other bytes, in a commit elsewhere, is the
        ///   base's again in the version (§12.3), and in the live tree;
        /// - a record the base never bound is in no version, nor left live;
        /// - under `keep-both`, an edit of the kept copy writes the unit
        ///   (§15.2): the record leaves and the edited copy stands (go
        ///   `-19-a` §2's case; go and rust left the record live).
        ///
        /// **Mutation:** `handle_commit` not binding `Committed::records` → RED
        /// at every arm; `commit_record_steps` keeping a record with other
        /// bytes → RED at the second.
        #[tokio::test]
        async fn perfile_a_commit_moves_the_live_records_with_its_head() {
            let (a, _b, record) = open_at_p().await;
            a.put("p", "z");
            let v = a.commit().await;
            assert_eq!(a.head(), Some(v));
            assert_eq!(
                a.live(&record),
                None,
                "the written unit's record left the live tree"
            );

            let (a, _b, record) = open_at_p().await;
            let base_record = a.live(&record).unwrap();
            a.put(&record, "not the record");
            a.put("q", "q");
            a.commit().await;
            assert_eq!(
                a.live(&record),
                Some(base_record),
                "the live tree binds the head's record, not the bytes it held"
            );

            let (a, _b, _) = open_at_p().await;
            let stray = format!("{CONFLICTS_DIR}q");
            a.put(&stray, "a record nobody computed");
            a.commit().await;
            assert_eq!(
                a.live(&stray),
                None,
                "a record in no version is not left live"
            );

            let (a, b) = (side(), side());
            a.put_rule("keep-both", None);
            a.put("doc", "o");
            a.commit().await;
            b.pull_ok(&a).await;
            let x = a.put("doc", "x");
            a.commit().await;
            let y = b.put("doc", "y");
            b.commit().await;
            a.pull_ok(&b).await;
            let shown = a.live("doc").unwrap();
            let other = if shown == x { y } else { x };
            let copy = crate::perfile::keep_both_copy("doc", &other);
            let record = format!("{CONFLICTS_DIR}doc");
            assert!(a.live(&record).is_some(), "setup: doc is open");
            assert_eq!(a.live(&copy), Some(other), "setup: the kept copy");
            let edited = a.put(&copy, "the person's edit of the copy");
            let v = a.commit().await;
            let read = |h: &Hash| a.get(h);
            let tree = trie::collect_all_bindings_with(&read, a.entry(v).root);
            assert_eq!(
                tree.get(&record),
                Some(&entity_entity::canonical_deletion_marker_hash()),
                "setup: the version writes the unit (§15.2)"
            );
            assert_eq!(a.live(&record), None, "the record left with the head");
            assert_eq!(a.live(&copy), Some(edited), "the edited copy stands");
        }

        /// ⛔ **`commit (records)` is the caller's write** (§11.2; landed §9.5:
        /// *"If any path is denied, the entire operation MUST fail — no partial
        /// writes"*). A caller who may `put` only under `other/` commits a
        /// write of `p` with its record open: `403 capability_denied`, and
        /// nothing moves: not the head, not the live record. Controls: the
        /// same caller commits where no record moves; a caller covering the
        /// record commits, and the record leaves.
        /// **Mutation:** `may_put` admitting every path → RED.
        #[tokio::test]
        async fn perfile_a_commit_whose_caller_may_not_put_the_record_writes_nothing() {
            let commit_as = |side: &Side, cap: entity_capability::CapabilityToken| {
                let h = side.h.clone();
                async move {
                    let mut ctx = owner_ctx("commit", make_params("data/", vec![]));
                    arm_row1(&mut ctx, cap);
                    h.handle(&ctx).await.unwrap()
                }
            };
            let (a, _b) = two_sides_from_one_base("p").await;
            a.put("p", "x");
            let r = commit_as(&a, put_denied_cap()).await;
            assert_eq!(
                r.status,
                STATUS_OK,
                "control: no record to move: {:?}",
                status_and_code(&r)
            );

            let (a, _b, record) = open_at_p().await;
            let head = a.head();
            let held = a.live(&record);
            a.put("p", "z");
            let r = commit_as(&a, put_denied_cap()).await;
            assert_capability_denied(&r, "a commit moving a record its caller may not put");
            assert_eq!(a.head(), head, "the head moved");
            assert_eq!(a.live(&record), held, "the live record moved");

            let (a, _b, record) = open_at_p().await;
            a.put("p", "z");
            let r = commit_as(&a, row1_cap(&["/*/*"])).await;
            assert_eq!(r.status, STATUS_OK, "control: {:?}", status_and_code(&r));
            assert_eq!(a.live(&record), None, "control: the record left");
        }

        impl Side {
            fn put_rule(&self, strategy: &str, deletion: Option<&str>) {
                let mut m = vec![
                    (entity_ecf::text("pattern"), entity_ecf::text("*")),
                    (entity_ecf::text("strategy"), entity_ecf::text(strategy)),
                ];
                if let Some(d) = deletion {
                    m.push((entity_ecf::text("deletion_resolution"), entity_ecf::text(d)));
                }
                let rule = Entity::new(
                    entity_types::TYPE_REVISION_MERGE_RULE,
                    entity_ecf::to_ecf(&ciborium::Value::Map(vec![(
                        entity_ecf::text("rules"),
                        ciborium::Value::Array(vec![ciborium::Value::Map(m)]),
                    )])),
                )
                .unwrap();
                let h = self.s.put(rule).unwrap();
                self.l.set(&live_path(crate::merge::MERGE_RULE_PATH), h);
            }
            /// The versions the record at `p` in the head names (§4).
            fn record_names(&self, p: &str) -> Option<Vec<Hash>> {
                let read = |h: &Hash| self.get(h);
                let tree = trie::collect_all_bindings_with(&read, self.entry(self.head()?).root);
                let rec = self.get(tree.get(&format!("{CONFLICTS_DIR}{p}"))?)?;
                crate::perfile::decide::Record::from_entity(&rec)
                    .ok()
                    .map(|r| r.frontier.into_iter().map(|(v, _)| v).collect())
            }
        }

        /// ⛔ **`REV-PRESERVE-ON-CONFLICT`** (§8, §2.3): an edit against a
        /// delete under `preserve-on-conflict` shows the edit and records
        /// nothing; under `manual` it shows the edit and a record names both.
        /// *"Under `manual`"* read as go reads it: `manual` with
        /// `three-way-fallthrough`, since `preserve-on-conflict` is the
        /// deletion rule whatever the strategy. Both peers, through `pull`.
        /// **Mutation:** `decide` not dropping the delete under
        /// `preserve-on-conflict` (it falls through to `open`) → RED (a
        /// record in the first arm).
        #[tokio::test]
        async fn perfile_rev_preserve_on_conflict_shows_the_edit_and_records_by_the_rule() {
            for (deletion, recorded) in [
                ("preserve-on-conflict", false),
                ("three-way-fallthrough", true),
            ] {
                let (a, b) = (side(), side());
                a.put_rule("manual", Some(deletion));
                a.put("p", "o");
                a.commit().await;
                b.pull_ok(&a).await;
                a.put("p", "edit");
                let edit = a.commit().await;
                b.remove("p");
                let delete = b.commit().await;
                a.pull_ok(&b).await;
                b.pull_ok(&a).await;
                assert_eq!(a.head(), b.head(), "{deletion}: one version");
                let shown = a.live("p");
                assert!(shown.is_some(), "{deletion}: the edit is shown");
                assert_eq!(b.live("p"), shown, "{deletion}: at both");
                let mut both = vec![edit, delete];
                both.sort();
                let names = a.record_names("p").map(|mut v| {
                    v.sort();
                    v
                });
                assert_eq!(
                    names,
                    recorded.then_some(both),
                    "{deletion}: the record is the rule's"
                );
            }
        }

        /// ⛔ **`REV-RESOLVE-TWICE`** (§4): two peers resolve one open
        /// conflict differently; each takes the other's in, and both heads
        /// are one version whose record names the two resolutions, open
        /// again. **Mutation:** `decide` binding the first of several
        /// distinct writes (`distinct.len() == 1` read as `>= 1`) → RED.
        #[tokio::test]
        async fn perfile_rev_resolve_twice_is_a_new_open_conflict() {
            let (a, b) = two_sides_from_one_base("p").await;
            a.put("p", "x");
            a.commit().await;
            b.put("p", "y");
            b.commit().await;
            a.pull_ok(&b).await;
            b.pull_ok(&a).await;
            assert!(a.record_names("p").is_some(), "setup: one open conflict");
            a.put("p", "resolved by a");
            let ra = a.commit().await;
            b.put("p", "resolved by b");
            let rb = b.commit().await;
            assert_eq!(
                a.record_names("p"),
                None,
                "a resolution closes it at its writer"
            );
            a.pull_ok(&b).await;
            b.pull_ok(&a).await;
            assert_eq!(a.head(), b.head());
            let mut want = vec![ra, rb];
            want.sort();
            let mut got = a.record_names("p").expect("open again");
            got.sort();
            assert_eq!(got, want, "the record names the two resolutions");
        }

        /// ⛔ **`REV-UNRELATED-HISTORIES-SYNC`** (§11.8): two peers each write
        /// `p` and `q` before either has the other's history. Going in by §3
        /// (each base state is nothing), `p` and `q` are each decided by the
        /// rule record both wrote (`keep-both`: one shown, the other beside,
        /// a record), with one version hash at both. **Mutation:** a version
        /// with no parent read as writing nothing (`base_root`'s `[]` arm as
        /// its own root, against §2.1's *"nothing, when V has no parent"*) →
        /// RED.
        #[tokio::test]
        async fn perfile_rev_unrelated_histories_sync_to_one_version() {
            let (a, b) = (side(), side());
            for (s, tag) in [(&a, "a"), (&b, "b")] {
                s.put_rule("keep-both", None);
                s.put("p", &format!("p from {tag}"));
                s.put("q", &format!("q from {tag}"));
                s.commit().await;
            }
            a.pull_ok(&b).await;
            b.pull_ok(&a).await;
            assert_eq!(a.head(), b.head(), "one version at both");
            assert!(a.entry(a.head().unwrap()).is_derived());
            for p in ["p", "q"] {
                assert_eq!(a.record_names(p).map(|v| v.len()), Some(2), "{p}: open");
                let read = |h: &Hash| a.get(h);
                let tree = trie::collect_all_bindings_with(&read, a.entry(a.head().unwrap()).root);
                let copies = tree
                    .keys()
                    .filter(|k| k.starts_with(&format!("{p}.keep-both-")))
                    .count();
                assert_eq!(copies, 1, "{p}: the other write beside it");
            }
        }

        /// ⛔ **`REV-LEFTOVER-RECORD-IS-NOT-A-WRITE`** (§11.8, §10.7): the live
        /// tree holds a record at `.conflicts/p` its head does not bind; a
        /// commit of another path binds no record there and writes nothing
        /// at `p`, so B's concurrent write to `p`, arriving later, is shown
        /// alone (its frontier), with no record. **Mutation:**
        /// `writer_records` keeping a record the base never bound (a present
        /// record read as a write) → RED.
        #[tokio::test]
        async fn perfile_rev_leftover_record_is_not_a_write() {
            let (a, b) = two_sides_from_one_base("p").await;
            let record = format!("{CONFLICTS_DIR}p");
            a.put(&record, "a leftover from somewhere");
            a.put("q", "q");
            let c = a.commit().await;
            let read = |h: &Hash| a.get(h);
            let tree = trie::collect_all_bindings_with(&read, a.entry(c).root);
            assert_eq!(tree.get(&record), None, "no record in the version");
            b.put("p", "b's write");
            b.commit().await;
            let theirs = b.live("p");
            a.pull_ok(&b).await;
            assert_eq!(a.live("p"), theirs, "B's write is p's frontier alone");
            assert_eq!(a.record_names("p"), None, "and opens nothing");
        }

        /// ⛔ **`REV-RECORD-IS-COMPUTED`** (§10.11, §10.7): B closes an open
        /// conflict; A takes the close in, and a road that copies the stale
        /// record back into A's live tree commits it with a write elsewhere.
        /// No peer receiving that version shows a conflict at `p`: not B,
        /// not a fresh C. **Mutation:** `writer_records` keeping other bytes
        /// than its base binds at a record (the copy read as the version's
        /// content, the draft's *"`.conflicts/` read as a frontier path"*) →
        /// RED. (Named first as `REV-LEFTOVER-RECORD-IS-NOT-A-WRITE`'s
        /// mutation, it SURVIVED: A's base is B's accept, which binds the
        /// marker at the record (§13.2), so the copy meets the *other bytes*
        /// arm, never the *base never bound it* one.)
        #[tokio::test]
        async fn perfile_rev_record_is_computed_a_stale_copy_opens_nothing() {
            let (a, b) = two_sides_from_one_base("p").await;
            a.put("p", "x");
            a.commit().await;
            b.put("p", "y");
            b.commit().await;
            a.pull_ok(&b).await;
            b.pull_ok(&a).await;
            let record = format!("{CONFLICTS_DIR}p");
            let stale = b.live(&record).expect("setup: open at B");
            b.remove(&record);
            b.commit().await;
            a.pull_ok(&b).await;
            assert_eq!(a.live(&record), None, "setup: closed at A");
            // The road that copies it back.
            a.l.set(&live_path(&record), stale);
            a.put("q", "q");
            a.commit().await;
            let c = side();
            c.pull_ok(&a).await;
            b.pull_ok(&a).await;
            for (s, who) in [(&a, "A"), (&b, "B"), (&c, "C")] {
                assert_eq!(s.record_names("p"), None, "no conflict at {who}");
            }
        }

        /// ⛔ **A merge a person asks for, with nothing coming in, decides
        /// nothing** (per-file §5 read with 3.21 §4.4.4; go G-18a-3, our
        /// recommendation in `-18-c`): A is at `D`, two edits of `p` open. Asked
        /// `target-wins` of B's write, which `D` covers, the answer is
        /// `already_ahead`; of `D` itself, `already_in_sync`. A's head does not
        /// move and `p` stays open. **Mutation:** the asked merge not placed
        /// first → RED (`target-wins` mints a version taking A's own edit, and
        /// answers `merged`).
        #[tokio::test]
        async fn perfile_an_asked_merge_with_nothing_coming_in_decides_nothing() {
            let (a, b) = two_sides_from_one_base("p").await;
            a.put("p", "x");
            a.commit().await;
            b.put("p", "y");
            let wb = b.commit().await;
            a.pull_ok(&b).await;
            let d = a.head().unwrap();
            let record = format!("{CONFLICTS_DIR}p");
            assert!(a.live(&record).is_some(), "setup: open");
            for (remote, word) in [(wb, "already_ahead"), (d, "already_in_sync")] {
                let params = make_params(
                    "data/",
                    vec![
                        (
                            "remote_version",
                            entity_ecf::Value::Bytes(remote.to_bytes().to_vec()),
                        ),
                        ("strategy", entity_ecf::text("target-wins")),
                    ],
                );
                let r = a.h.handle(&owner_ctx("merge", params)).await.unwrap();
                assert_eq!(r.status, STATUS_OK, "{word}: {:?}", status_and_code(&r));
                assert_eq!(h7_status(&r), word);
                assert_eq!(a.head(), Some(d), "{word}: nothing minted");
                assert!(a.live(&record).is_some(), "{word}: p stays open");
            }
        }

        /// ⛔ **`resolve` and `status` read the record in the live tree** (per-file
        /// §4, §6.1, §11.2, §11.3, §13.2; go `-18-a` G-18a-1, py SA-PY-187). Under
        /// `keep-both` two edits of `doc` leave its record and the other side at
        /// its copy. `status` counts 1. A principal's `resolved` bound outside
        /// the unit is `404 resolved_not_found`; taking the other is admitted
        /// because it is bound at the copy (the copies are the unit's). It binds
        /// `doc` to it and unbinds the record and the copy in one act,
        /// `remaining_conflicts` 0, `status` 0; the next commit binds the choice,
        /// the marker at the record and at the copy (a delete, §10.2); a second
        /// `resolve` is `404 no_conflict`.
        /// Then, by deletion, **a copy a person edited stands** (§11.3).
        /// **Mutations:** `open_conflicts` reading the retired store under
        /// per-file → RED (`status` 0 at the open conflict); the copies left
        /// out of what `resolved` is admitted at → RED (`404` on taking the
        /// other); the copies left bound → RED.
        #[tokio::test]
        async fn perfile_resolve_reads_the_record_and_writes_the_unit_in_one_act() {
            let status = |s: &Side| {
                let h = s.h.clone();
                async move {
                    let r = h
                        .handle(&owner_ctx("status", make_params("data/", vec![])))
                        .await
                        .unwrap();
                    assert_eq!(r.status, STATUS_OK, "{:?}", status_and_code(&r));
                    decode_result_field(&r.result, "conflicts")
                        .and_then(|v| v.as_integer())
                        .map(i128::from)
                }
            };
            let resolve = |s: &Side, resolved: Option<Hash>| {
                let h = s.h.clone();
                async move {
                    let mut m = vec![("path", entity_ecf::text("doc"))];
                    m.extend(
                        resolved
                            .map(|h| ("resolved", entity_ecf::Value::Bytes(h.to_bytes().to_vec()))),
                    );
                    // A principal reaching everything: A-67 judges it, where
                    // the owner's resolve is not judged (-L row 3).
                    let mut ctx = owner_ctx("resolve", make_params("data/", m));
                    arm_row1(&mut ctx, row1_cap(&["/*/*"]));
                    h.handle(&ctx).await.unwrap()
                }
            };
            let open = || async {
                let (a, b) = (side(), side());
                a.put_rule("keep-both", None);
                a.put("doc", "o");
                a.commit().await;
                b.pull_ok(&a).await;
                let x = a.put("doc", "x");
                a.commit().await;
                let y = b.put("doc", "y");
                b.commit().await;
                a.pull_ok(&b).await;
                let shown = a.live("doc").unwrap();
                let other = if shown == x { y } else { x };
                (a, other)
            };
            let record = format!("{CONFLICTS_DIR}doc");

            let (a, other) = open().await;
            let copy = crate::perfile::keep_both_copy("doc", &other);
            assert!(a.live(&record).is_some(), "setup: open");
            assert_eq!(a.live(&copy), Some(other), "setup: the other side beside");
            assert_eq!(status(&a).await, Some(1), "status counts the record");
            let stray = a.put("elsewhere", "stray");
            let r = resolve(&a, Some(stray)).await;
            assert_eq!(
                status_and_code(&r),
                (STATUS_NOT_FOUND, Some("resolved_not_found".to_string()))
            );
            let r = resolve(&a, Some(other)).await;
            assert_eq!(r.status, STATUS_OK, "{:?}", status_and_code(&r));
            assert_eq!(
                decode_result_field(&r.result, "remaining_conflicts")
                    .and_then(|v| v.as_integer())
                    .map(i128::from),
                Some(0)
            );
            assert_eq!(a.live("doc"), Some(other), "the choice is bound");
            assert_eq!(a.live(&record), None, "the record is unbound");
            assert_eq!(a.live(&copy), None, "and the copy, in one act");
            assert_eq!(status(&a).await, Some(0));
            let v = a.commit().await;
            let read = |h: &Hash| a.get(h);
            let tree = trie::collect_all_bindings_with(&read, a.entry(v).root);
            assert_eq!(tree.get("doc"), Some(&other));
            assert_eq!(
                tree.get(&record),
                Some(&entity_entity::canonical_deletion_marker_hash()),
                "the next version closes it (§13.2)"
            );
            // In a version a delete is the marker (§10.2): no copy.
            assert_eq!(
                tree.get(&copy),
                Some(&entity_entity::canonical_deletion_marker_hash()),
                "{tree:?}"
            );
            let r = resolve(&a, None).await;
            assert_eq!(
                status_and_code(&r),
                (STATUS_NOT_FOUND, Some("no_conflict".to_string()))
            );

            // By deletion, with the copy edited: the person's write stands.
            let (a, other) = open().await;
            let copy = crate::perfile::keep_both_copy("doc", &other);
            let edited = a.put(&copy, "the person's own edit");
            let r = resolve(&a, None).await;
            assert_eq!(r.status, STATUS_OK, "{:?}", status_and_code(&r));
            assert_eq!(a.live("doc"), None, "unbound");
            assert_eq!(a.live(&record), None);
            assert_eq!(a.live(&copy), Some(edited), "an edited copy stands (§11.3)");
        }

        /// ⛔ **`REV-RESOLVE-UNIT-ONLY`, the owner's arm** (DRAFT 10 §18.1; arch
        /// A-18i-2): the binding half of `resolved`'s admission holds for every
        /// caller. The peer's own `resolve` (no principal) naming a held entity
        /// bound neither at `doc` nor at a kept copy is `404
        /// resolved_not_found`: nothing bound, the record and copy still bound.
        /// Taking the other, which the copy binds, is admitted. The principal's
        /// arm is in the row above; no wire row reaches an owner's `resolve`.
        /// **Mutation:** the owner admitted on `has` alone (3.21's
        /// `admit_resolved`) → RED.
        #[tokio::test]
        async fn perfile_rev_resolve_unit_only_holds_for_the_owner() {
            let (a, b) = (side(), side());
            a.put_rule("keep-both", None);
            a.put("doc", "o");
            a.commit().await;
            b.pull_ok(&a).await;
            let x = a.put("doc", "x");
            a.commit().await;
            let y = b.put("doc", "y");
            b.commit().await;
            a.pull_ok(&b).await;
            let shown = a.live("doc").unwrap();
            let other = if shown == x { y } else { x };
            let record = format!("{CONFLICTS_DIR}doc");
            let copy = crate::perfile::keep_both_copy("doc", &other);
            let rec = a.live(&record).expect("setup: open");
            assert_eq!(a.live(&copy), Some(other), "setup: the other side beside");
            let resolve = |resolved: Hash| {
                let h = a.h.clone();
                async move {
                    let m = vec![
                        ("path", entity_ecf::text("doc")),
                        (
                            "resolved",
                            entity_ecf::Value::Bytes(resolved.to_bytes().to_vec()),
                        ),
                    ];
                    h.handle(&owner_ctx("resolve", make_params("data/", m)))
                        .await
                        .unwrap()
                }
            };

            let stray = a.put("elsewhere", "held, readable, bound in the prefix");
            let r = resolve(stray).await;
            assert_eq!(
                status_and_code(&r),
                (STATUS_NOT_FOUND, Some("resolved_not_found".to_string()))
            );
            assert_eq!(a.live("doc"), Some(shown), "nothing bound");
            assert_eq!(a.live(&record), Some(rec), "the record still bound");
            assert_eq!(a.live(&copy), Some(other), "and the copy");

            let r = resolve(other).await;
            assert_eq!(r.status, STATUS_OK, "{:?}", status_and_code(&r));
            assert_eq!(a.live("doc"), Some(other));
            assert_eq!(a.live(&record), None);
        }

        /// A pick of `version` on this side, with `strategy` when given.
        async fn pick(s: &Side, op: &str, version: Hash, strategy: Option<&str>) -> HandlerResult {
            let mut m = vec![(
                "version",
                entity_ecf::Value::Bytes(version.to_bytes().to_vec()),
            )];
            m.extend(strategy.map(|st| ("strategy", entity_ecf::text(st))));
            s.h.handle(&owner_ctx(op, make_params("data/", m)))
                .await
                .unwrap()
        }

        /// The `conflicts` a pick answered: the paths.
        fn pick_conflicts(r: &HandlerResult) -> Option<Vec<String>> {
            match decode_result_field(&r.result, "conflicts")? {
                ciborium::Value::Array(a) => Some(
                    a.iter()
                        .map(|v| v.as_text().expect("a path").to_string())
                        .collect(),
                ),
                other => panic!("conflicts is the paths, not {other:?}"),
            }
        }

        /// No record anywhere: none in the live tree's `.conflicts/`, none in
        /// the head's trie, nothing in the retired store.
        fn no_record_anywhere(s: &Side, why: &str) {
            assert!(
                s.l.list(&live_path(CONFLICTS_DIR)).is_empty(),
                "{why}: a record in the live tree"
            );
            let read = |h: &Hash| s.get(h);
            let tree = trie::collect_all_bindings_with(&read, s.entry(s.head().unwrap()).root);
            let marker = entity_entity::canonical_deletion_marker_hash();
            assert!(
                !tree
                    .iter()
                    .any(|(k, h)| k.starts_with(CONFLICTS_DIR) && *h != marker),
                "{why}: a record in the version"
            );
            assert!(
                s.l.list(&rev_conflicts_prefix(&test_peer_id(), &test_ph("data/")))
                    .is_empty(),
                "{why}: a conflict in the retired store"
            );
        }

        /// ⛔ **`REV-PICK-DECIDES-OR-WRITES-NOTHING`** (DRAFT 10 §18.3, §18.4;
        /// arch A-18i-3). `v0` binds `p`, `q`; `V` writes `p` → x, `q` → q1 and
        /// adds `s`; the head since wrote `p` → y and put `q` back. Picking
        /// `V` (or reverting it) must write `p`, which the head wrote since
        /// the ancestor, so `p` needs the caller's decision; `q` (cherry-pick)
        /// and `s` (revert) do not.
        /// - **No `strategy`:** `200 undecided`, `conflicts: ["p"]`, no
        ///   `version`, head unmoved, nothing written, no record anywhere.
        /// - **`source-wins`:** `p` binds what the pick applies; the clean path
        ///   is applied; one version on the head; no record.
        /// - **`target-wins`:** `p` unchanged; the clean path applied; no record.
        /// - **`keep-both`:** `400 invalid_strategy` (no other value is
        ///   admitted for a pick).
        ///
        /// **Mutation:** an absent strategy read as `source-wins` → RED.
        #[tokio::test]
        async fn perfile_rev_pick_decides_or_writes_nothing() {
            struct Case {
                a: Side,
                v: Hash,
                head: Hash,
                o: Hash,
                x: Hash,
                y: Hash,
                q0: Hash,
                q1: Hash,
            }
            let setup = || async {
                let a = side();
                let o = a.put("p", "o");
                let q0 = a.put("q", "o");
                a.commit().await;
                let x = a.put("p", "x");
                let q1 = a.put("q", "q1");
                a.put("s", "s1");
                let v = a.commit().await;
                let y = a.put("p", "y");
                a.l.set(&live_path("q"), q0);
                let head = a.commit().await;
                Case {
                    a,
                    v,
                    head,
                    o,
                    x,
                    y,
                    q0,
                    q1,
                }
            };
            for op in ["cherry-pick", "revert"] {
                let applied = if op == "cherry-pick" {
                    "cherry_picked"
                } else {
                    "reverted"
                };
                // What `p` binds when the pick's side is taken.
                let picked_p = |c: &Case| if op == "cherry-pick" { c.x } else { c.o };
                // The clean path, applied whatever the strategy.
                let clean = |c: &Case| {
                    if op == "cherry-pick" {
                        assert_eq!(c.a.live("q"), Some(c.q1), "{op}: q applied");
                    } else {
                        assert_eq!(c.a.live("s"), None, "{op}: s unbound");
                    }
                };

                let c = setup().await;
                let r = pick(&c.a, op, c.v, None).await;
                assert_eq!(r.status, STATUS_OK, "{op}: {:?}", status_and_code(&r));
                assert_eq!(h7_status(&r), "undecided", "{op}");
                assert_eq!(pick_conflicts(&r), Some(vec!["p".to_string()]), "{op}");
                assert!(decode_result_field(&r.result, "version").is_none(), "{op}");
                assert_eq!(c.a.head(), Some(c.head), "{op}: head unmoved");
                assert_eq!(c.a.live("p"), Some(c.y), "{op}: nothing written");
                assert_eq!(c.a.live("q"), Some(c.q0), "{op}: not even the clean path");
                assert!(c.a.live("s").is_some(), "{op}: s untouched");
                no_record_anywhere(&c.a, op);

                for (st, want_p) in [("source-wins", None), ("target-wins", Some(()))] {
                    let c = setup().await;
                    let r = pick(&c.a, op, c.v, Some(st)).await;
                    assert_eq!(r.status, STATUS_OK, "{op} {st}: {:?}", status_and_code(&r));
                    assert_eq!(h7_status(&r), applied, "{op} {st}");
                    assert_eq!(pick_conflicts(&r), None, "{op} {st}");
                    let v = extract_version_hash(&r.result);
                    assert_eq!(c.a.head(), Some(v), "{op} {st}");
                    assert_eq!(c.a.entry(v).parents, vec![c.head], "{op} {st}: one parent");
                    let p = want_p.map_or_else(|| picked_p(&c), |_| c.y);
                    assert_eq!(c.a.live("p"), Some(p), "{op} {st}: p");
                    clean(&c);
                    no_record_anywhere(&c.a, &format!("{op} {st}"));
                }

                let c = setup().await;
                let r = pick(&c.a, op, c.v, Some("keep-both")).await;
                assert_eq!(
                    status_and_code(&r),
                    (STATUS_BAD_REQUEST, Some("invalid_strategy".to_string())),
                    "{op}"
                );
                assert_eq!(c.a.head(), Some(c.head), "{op}: nothing minted");
            }
        }

        /// ⛔ **`REV-PICK-OVER-AN-OPEN-CONFLICT`** (DRAFT 10 §18.3, §18.4): A's
        /// head `D` holds `p` open. B takes `D` in and writes `p` → z on it
        /// (`V`, whose parent is `D`); A fetches B. **The picked change is
        /// made off the open version itself**, so its ancestor binds what A's
        /// head shows and only the open conflict makes `p` need a decision
        /// (go's design point; off the fork's base the first clause alone
        /// would). Cherry-picking `V`:
        /// - **no `strategy`:** `undecided`, `conflicts: ["p"]`, `p` still open;
        /// - **`source-wins`:** `p` → z, the unit written: the record closes
        ///   (the marker in the version), and a fresh reader sees no conflict;
        /// - **`target-wins`:** `p` stays as shown, and stays open.
        ///
        /// `V` carries B's close (the marker at `p`'s record); a pick does not
        /// apply it. **Mutation:** the open conflict not read (`open` ignored)
        /// → RED at *no strategy*.
        #[tokio::test]
        async fn perfile_rev_pick_over_an_open_conflict() {
            let setup = || async {
                let (a, b) = two_sides_from_one_base("p").await;
                a.put("p", "x");
                a.commit().await;
                b.put("p", "y");
                b.commit().await;
                a.pull_ok(&b).await;
                let d = a.head().unwrap();
                assert!(a.record_names("p").is_some(), "setup: open at A");
                b.pull_ok(&a).await;
                assert_eq!(b.head(), Some(d), "setup: B at D");
                let z = b.put("p", "z");
                let v = b.commit().await;
                let f = a.fetch_from(&b, None).await;
                assert_eq!(f.status, STATUS_OK, "setup: {:?}", status_and_code(&f));
                assert_eq!(a.head(), Some(d), "setup: A still at D");
                (a, d, v, z)
            };
            let record = format!("{CONFLICTS_DIR}p");

            let (a, d, v, _) = setup().await;
            let shown = a.live("p");
            let r = pick(&a, "cherry-pick", v, None).await;
            assert_eq!(r.status, STATUS_OK, "{:?}", status_and_code(&r));
            assert_eq!(h7_status(&r), "undecided");
            assert_eq!(pick_conflicts(&r), Some(vec!["p".to_string()]));
            assert_eq!(a.head(), Some(d));
            assert_eq!(a.live("p"), shown);
            assert!(a.live(&record).is_some(), "p stays open");

            let (a, d, v, z) = setup().await;
            let r = pick(&a, "cherry-pick", v, Some("source-wins")).await;
            assert_eq!(r.status, STATUS_OK, "{:?}", status_and_code(&r));
            assert_eq!(h7_status(&r), "cherry_picked");
            let w = extract_version_hash(&r.result);
            assert_eq!(a.entry(w).parents, vec![d]);
            assert_eq!(a.live("p"), Some(z));
            assert_eq!(a.live(&record), None, "the record leaves the live tree");
            assert_eq!(a.record_names("p"), None, "the version closes it");
            let c = side();
            c.pull_ok(&a).await;
            assert_eq!(c.record_names("p"), None, "a fresh reader sees no conflict");
            assert_eq!(c.live(&record), None);

            let (a, _, v, _) = setup().await;
            let shown = a.live("p");
            let r = pick(&a, "cherry-pick", v, Some("target-wins")).await;
            assert_eq!(r.status, STATUS_OK, "{:?}", status_and_code(&r));
            assert_eq!(a.live("p"), shown);
            assert!(a.record_names("p").is_some(), "p stays open in the version");
            assert!(a.live(&record).is_some(), "and in the live tree");
        }

        /// ⛔ **§9.5 on per-file's pick road** (G-20c-1 item 3; DRAFT 10 §18.3):
        /// a caller who may put nothing under `data/` picks `V`, which needs a
        /// decision at `p` and has a clean path besides (`q` for cherry-pick,
        /// `s` for revert). Either `strategy` writes, so each is `403
        /// capability_denied` before the first write: head and live tree
        /// unmoved. With none the pick writes nothing (`undecided`), so nothing
        /// is refused. 3.21's row (`a_cherry_pick_or_revert_into_a_path_the_…`)
        /// does not reach this road: under per-file it meets `undecided`.
        /// **Mutation:** `perfile_pick` without `authorize_snapshot_diff` → RED.
        #[tokio::test]
        async fn perfile_a_pick_into_a_path_the_caller_may_not_put_writes_nothing() {
            for op in ["cherry-pick", "revert"] {
                for st in [Some("source-wins"), Some("target-wins"), None] {
                    let a = side();
                    a.put("p", "o");
                    let q0 = a.put("q", "o");
                    a.commit().await;
                    a.put("p", "x");
                    a.put("q", "q1");
                    a.put("s", "s1");
                    let v = a.commit().await;
                    a.put("p", "y");
                    a.l.set(&live_path("q"), q0);
                    let head = a.commit().await;
                    let live = |a: &Side| ["p", "q", "s"].map(|k| a.live(k));
                    let before = live(&a);
                    let mut m = vec![("version", entity_ecf::Value::Bytes(v.to_bytes().to_vec()))];
                    m.extend(st.map(|s| ("strategy", entity_ecf::text(s))));
                    let mut ctx = owner_ctx(op, make_params("data/", m));
                    arm_row1(&mut ctx, put_denied_cap());
                    let r = a.h.handle(&ctx).await.unwrap();
                    let why = format!("{op} {st:?}");
                    if st.is_some() {
                        assert_capability_denied(&r, &why);
                    } else {
                        assert_eq!(r.status, STATUS_OK, "{why}: {:?}", status_and_code(&r));
                        assert_eq!(h7_status(&r), "undecided", "{why}");
                    }
                    assert_eq!(live(&a), before, "{why}: nothing written");
                    assert_eq!(a.head(), Some(head), "{why}: head unmoved");
                }
            }
        }

        /// ⛔ **A file shaped like a kept copy is a write unless it is its
        /// unit's** (§18.1, §18.3; py SA-PY-190, `PF-PICK-COPY-SHAPE`). An
        /// ordinary file named `doc.keep-both-0a0b0c0d` (no conflict anywhere)
        /// is changed by `V`; reverting `V` restores it (`cherry-pick` reads
        /// the same guard). **Mutation:** a pick
        /// skipping every copy-shaped path (`copy_owner(q).is_some()`, go's
        /// `keptCopyOwner` guard) → RED: the change is dropped and the answer
        /// is still `reverted`.
        #[tokio::test]
        async fn perfile_a_pick_applies_a_file_only_shaped_like_a_kept_copy() {
            let f = "doc.keep-both-0a0b0c0d";
            assert_eq!(
                crate::perfile::copy_owner(f).as_deref(),
                Some("doc"),
                "setup: the name has a copy's shape"
            );
            let a = side();
            let one = a.put(f, "one");
            a.commit().await;
            a.put(f, "two");
            let v = a.commit().await;
            let r = pick(&a, "revert", v, None).await;
            assert_eq!(r.status, STATUS_OK, "{:?}", status_and_code(&r));
            assert_eq!(h7_status(&r), "reverted");
            assert_eq!(a.live(f), Some(one), "the person's file is restored");
        }

        /// ⛔ **A pick binds no record and writes no kept copy** (§18.3), and
        /// a unit it closes ends its copies (§11.3; `PF-PICK-COPIES`). Under
        /// `keep-both`, A's head holds `doc` open with the other side at its
        /// copy; B's change off that head writes `doc` and carries its own
        /// close and copy removal. `source-wins` binds B's `doc`, the record
        /// closes, the copy ends, and nothing B's version carried under
        /// `.conflicts/` or as a copy is applied. **Mutation:** the closed
        /// unit's copies left bound → RED.
        #[tokio::test]
        async fn perfile_a_pick_carries_no_record_or_copy_and_ends_a_closed_units_copies() {
            let (a, b) = (side(), side());
            a.put_rule("keep-both", None);
            a.put("doc", "o");
            a.commit().await;
            b.pull_ok(&a).await;
            let x = a.put("doc", "x");
            a.commit().await;
            let y = b.put("doc", "y");
            b.commit().await;
            a.pull_ok(&b).await;
            let d = a.head().unwrap();
            let shown = a.live("doc").unwrap();
            let other = if shown == x { y } else { x };
            let copy = crate::perfile::keep_both_copy("doc", &other);
            assert_eq!(a.live(&copy), Some(other), "setup: the copy");
            b.pull_ok(&a).await;
            assert_eq!(b.head(), Some(d), "setup");
            let z = b.put("doc", "z");
            // B's own close by deletion, carried in V: not A's to apply.
            b.remove(&format!("{CONFLICTS_DIR}doc"));
            b.remove(&copy);
            let v = b.commit().await;
            a.fetch_from(&b, None).await;

            let r = pick(&a, "cherry-pick", v, Some("source-wins")).await;
            assert_eq!(r.status, STATUS_OK, "{:?}", status_and_code(&r));
            let w = extract_version_hash(&r.result);
            assert_eq!(a.live("doc"), Some(z));
            assert_eq!(a.live(&copy), None, "the closed unit's copy ends");
            assert_eq!(a.record_names("doc"), None);
            let read = |h: &Hash| a.get(h);
            let tree = trie::collect_all_bindings_with(&read, a.entry(w).root);
            assert_eq!(tree.get(&copy), None, "no copy in the version");
            assert_eq!(
                tree.get(&format!("{CONFLICTS_DIR}doc")),
                Some(&entity_entity::canonical_deletion_marker_hash()),
                "the record closes by the writer rule, not by V's carried close"
            );
        }

        /// ⛔ **`REV-PICK-JUDGED-BY-VALUE`** (DRAFT 11 §19.1, §19.7): the head
        /// wrote `p` and then wrote back the ancestor's entity; a cherry-pick
        /// of a change to `p`, with no `strategy`, applies it: `cherry_picked`,
        /// `p` binds the picked entity. **Mutation:** a history walk (the head
        /// wrote `p` since the ancestor → `undecided`) → RED.
        #[tokio::test]
        async fn perfile_a_pick_is_judged_by_what_the_head_binds() {
            let a = side();
            let o = a.put("p", "o");
            a.commit().await;
            let x = a.put("p", "x");
            let v = a.commit().await;
            a.put("p", "y");
            a.commit().await;
            a.l.set(&live_path("p"), o);
            let head = a.commit().await;
            let r = pick(&a, "cherry-pick", v, None).await;
            assert_eq!(r.status, STATUS_OK, "{:?}", status_and_code(&r));
            assert_eq!(h7_status(&r), "cherry_picked");
            assert_eq!(pick_conflicts(&r), None);
            let w = extract_version_hash(&r.result);
            assert_eq!(a.entry(w).parents, vec![head]);
            assert_eq!(a.live("p"), Some(x));
        }

        /// ⛔ **`REV-PICK-WRITES-NOTHING`** (DRAFT 11 §19.5, §19.7): a pick
        /// that writes no path mints no version and leaves the head where it
        /// is, answering its applied word. Two roads to it: `target-wins` on
        /// the only changed path, which needs a decision; and a change the
        /// head already binds (no `strategy` needed). Both ops.
        /// **Mutation:** the §19.5 guard removed (a version minted) → RED.
        #[tokio::test]
        async fn perfile_a_pick_that_writes_nothing_mints_nothing() {
            for op in ["cherry-pick", "revert"] {
                let applied = if op == "cherry-pick" {
                    "cherry_picked"
                } else {
                    "reverted"
                };
                // `target-wins` where `p` needs a decision.
                let a = side();
                a.put("p", "o");
                a.commit().await;
                a.put("p", "x");
                let v = a.commit().await;
                let y = a.put("p", "y");
                let head = a.commit().await;
                let r = pick(&a, op, v, Some("target-wins")).await;
                assert_eq!(r.status, STATUS_OK, "{op}: {:?}", status_and_code(&r));
                assert_eq!(h7_status(&r), applied, "{op}");
                assert!(
                    decode_result_field(&r.result, "version").is_none(),
                    "{op}: no version"
                );
                assert_eq!(pick_conflicts(&r), None, "{op}");
                assert_eq!(a.head(), Some(head), "{op}: head unmoved");
                assert_eq!(a.live("p"), Some(y), "{op}");

                // The head already binds what the pick would.
                let a = side();
                let o = a.put("p", "o");
                a.commit().await;
                let x = a.put("p", "x");
                let v = a.commit().await;
                let want = if op == "cherry-pick" { x } else { o };
                a.l.set(&live_path("p"), want);
                let head = a.commit().await;
                let r = pick(&a, op, v, None).await;
                assert_eq!(r.status, STATUS_OK, "{op} bound: {:?}", status_and_code(&r));
                assert_eq!(h7_status(&r), applied, "{op} bound");
                assert!(
                    decode_result_field(&r.result, "version").is_none(),
                    "{op} bound: no version"
                );
                assert_eq!(a.head(), Some(head), "{op} bound: head unmoved");
            }
        }

        /// ⛔ **`undecided` names only what its caller may read** (DRAFT 11
        /// §19.4). `p` and `r` both need a decision. The peer's own act names
        /// both; a caller reading the history and `p` only names `p`; a caller
        /// reading the history and neither path is still `undecided`, with
        /// `conflicts` absent. Nothing is written in any arm.
        /// **Mutation:** every path named, unfiltered → RED at the two callers.
        #[tokio::test]
        async fn perfile_undecided_names_only_what_the_caller_may_read() {
            let pid = test_peer_id();
            let prefix_itself = format!("/{pid}/data/");
            for (label, cap, want) in [
                ("the peer's own act", None, Some(vec!["p", "r"])),
                (
                    "a reader of p",
                    Some(row1_cap(&[&prefix_itself, &format!("/{pid}/data/p")])),
                    Some(vec!["p"]),
                ),
                (
                    "a reader of neither",
                    Some(row1_cap(&[&prefix_itself])),
                    None,
                ),
            ] {
                let a = side();
                a.put("p", "o");
                a.put("r", "o");
                a.commit().await;
                a.put("p", "x");
                a.put("r", "x");
                let v = a.commit().await;
                a.put("p", "y");
                a.put("r", "y");
                let head = a.commit().await;
                let m = vec![("version", entity_ecf::Value::Bytes(v.to_bytes().to_vec()))];
                let mut ctx = owner_ctx("cherry-pick", make_params("data/", m));
                if let Some(cap) = cap {
                    arm_row1(&mut ctx, cap);
                }
                let r = a.h.handle(&ctx).await.unwrap();
                assert_eq!(r.status, STATUS_OK, "{label}: {:?}", status_and_code(&r));
                assert_eq!(h7_status(&r), "undecided", "{label}");
                let want = want.map(|w| w.into_iter().map(String::from).collect::<Vec<_>>());
                assert_eq!(pick_conflicts(&r), want, "{label}");
                assert_eq!(a.head(), Some(head), "{label}: head unmoved");
            }
        }

        /// ⛔ **`REV-NO-SPURIOUS-CONFLICT`** (§8; FOLLOWING G-16a-1's
        /// criss-cross): A and B open a conflict at `doc`, and both settle it
        /// on one entity, each as its own write; each takes the other's in.
        /// A then edits `doc` (`x'`) while B writes elsewhere. B going in
        /// shows `x'` with no record and no copy, under `keep-both`: `x'`
        /// descends from both settles, so it is `doc`'s frontier alone, and
        /// no merge base is read. **Mutation:** `frontier_of` covering nothing
        /// below a write (the settles stay in `doc`'s frontier beside `x'`) →
        /// RED at *no conflict*. (`maximal` kept every member: SURVIVED, as
        /// it should: it reduces covers, and `frontier_of` does its own
        /// supersession.)
        #[tokio::test]
        async fn perfile_rev_no_spurious_conflict_after_a_criss_cross() {
            let (a, b) = (side(), side());
            a.put_rule("keep-both", None);
            a.put("doc", "o");
            a.commit().await;
            b.pull_ok(&a).await;
            a.put("doc", "x");
            a.commit().await;
            b.put("doc", "y");
            b.commit().await;
            a.pull_ok(&b).await;
            b.pull_ok(&a).await;
            assert!(a.record_names("doc").is_some(), "setup: open");
            for s in [&a, &b] {
                // Settle: the entity, and neither the record nor the copy left
                // (a copy left is an ordinary file the person kept, §4).
                let read = |h: &Hash| s.get(h);
                let tree = trie::collect_all_bindings_with(&read, s.entry(s.head().unwrap()).root);
                for k in tree.keys().filter(|k| k.starts_with("doc.keep-both-")) {
                    s.remove(k);
                }
                s.put("doc", "settled");
                s.remove(&format!("{CONFLICTS_DIR}doc"));
                if std::ptr::eq(s, &b) {
                    // Two settles, two versions: identical edits on one base
                    // would be one version, and no criss-cross.
                    s.put("note", "b settled too");
                }
                s.commit().await;
            }
            a.pull_ok(&b).await;
            b.pull_ok(&a).await;
            assert_eq!(a.head(), b.head(), "setup: one version over both settles");
            assert!(
                a.entry(a.head().unwrap()).is_derived(),
                "setup: the settles are two versions, met by a sync merge"
            );
            a.put("doc", "x'");
            a.commit().await;
            b.put("z", "z");
            b.commit().await;
            b.pull_ok(&a).await;
            assert_eq!(b.live("doc"), a.live("doc"), "x' bound");
            assert_eq!(b.record_names("doc"), None, "no conflict");
            let read = |h: &Hash| b.get(h);
            let tree = trie::collect_all_bindings_with(&read, b.entry(b.head().unwrap()).root);
            // A copy the settle deleted is bound to the marker (§10.5): that is
            // no copy.
            let marker = entity_entity::canonical_deletion_marker_hash();
            let copies: Vec<_> = tree
                .iter()
                .filter(|(k, h)| k.starts_with("doc.keep-both-") && **h != marker)
                .collect();
            assert!(copies.is_empty(), "no copy: {copies:?}");
        }

        /// ⛔ **`REV-SINCE-IS-A-COVER`** (§12.5): F's pointer for P is the
        /// derived `D1`; P goes in to `D2` (C's write joins the cover) and
        /// commits once. F's next pull is served exactly `D2`, the commit
        /// and C's write: no version under `D1`'s cover. **Mutation:** pull
        /// sending no `since` (the whole history served) → RED. The draft's
        /// own mutation, `since` as the pointer alone, is EQUIVALENT here
        /// (traced): our `fetch_walk` excludes every ancestor of a `since`
        /// member the remote holds, and the remote holds the pointer it
        /// served.
        #[tokio::test]
        async fn perfile_rev_since_is_a_cover() {
            let (p, q) = two_sides_from_one_base("shared").await;
            let c = side();
            c.pull_ok(&p).await;
            p.put("a", "a");
            p.commit().await;
            q.put("b", "b");
            q.commit().await;
            p.pull_ok(&q).await;
            let d1 = p.head().unwrap();
            let f = side();
            f.pull_ok(&p).await;
            assert_eq!(f.head(), Some(d1), "setup: F's pointer is D1");
            c.put("c", "c");
            let cw = c.commit().await;
            p.pull_ok(&c).await;
            let d2 = p.head().unwrap();
            assert!(p.entry(d2).is_derived() && p.entry(d2).parents.contains(&cw));
            p.put("w", "w");
            let w = p.commit().await;
            let log = Log::default();
            let r = f.pull(&p, &log).await;
            assert_eq!(r.status, STATUS_OK, "{:?}", status_and_code(&r));
            let fetches: Vec<Entity> = log
                .lock()
                .unwrap()
                .iter()
                .filter(|(op, _)| op == "fetch")
                .map(|(_, params)| params.clone())
                .collect();
            assert!(!fetches.is_empty(), "control: F fetched");
            let mut served: Vec<Hash> = Vec::new();
            for params in fetches {
                let r = p.h.handle(&owner_ctx("fetch", params)).await.unwrap();
                if let Some(ciborium::Value::Array(vs)) = decode_result_field(&r.result, "versions")
                {
                    served.extend(
                        vs.iter()
                            .filter_map(|v| v.as_bytes().and_then(|b| Hash::from_bytes(b).ok())),
                    );
                }
            }
            served.sort();
            let mut want = vec![d2, w, cw];
            want.sort();
            assert_eq!(served, want, "only D2, the commit and C's write");
            assert_eq!(f.head(), Some(w));
        }

        /// ⛔ **A version's trie binds only what its peer holds** (EXTENSION-TREE
        /// §3.8): a commit that writes `p` while `p`'s record is open binds the
        /// marker at the record (§13.2), and a third peer pulling it is served
        /// the marker, so its pull completes. Found by our many-peer harness's
        /// first run (S5/3: every pull after round 0 `502 incomplete_walk`
        /// naming the marker). **Mutation:** `perfile_writer_records` not
        /// storing the marker it binds → RED (`502 incomplete_walk`).
        #[tokio::test]
        async fn perfile_a_peer_serves_the_marker_its_commit_binds_at_a_record() {
            let (a, b) = two_sides_from_one_base("p").await;
            a.put("p", "x");
            a.commit().await;
            b.put("p", "y");
            b.commit().await;
            a.pull_ok(&b).await;
            let record = format!("{CONFLICTS_DIR}p");
            assert!(a.live(&record).is_some(), "setup: the record is open at A");
            let marker = entity_entity::canonical_deletion_marker_hash();
            assert!(
                a.get(&marker).is_none(),
                "setup: A has never stored the marker"
            );
            a.put("p", "z");
            let writes_p = a.commit().await;
            let read = |h: &Hash| a.get(h);
            let tree = trie::collect_all_bindings_with(&read, a.entry(writes_p).root);
            assert_eq!(tree.get(&record), Some(&marker), "setup: §13.2's accept");
            let c = side();
            let r = c.pull(&a, &Log::default()).await;
            assert_eq!(r.status, STATUS_OK, "{:?}", status_and_code(&r));
            assert_eq!(c.head(), Some(writes_p));
        }

        /// ⛔ **`REV-ASKED-MERGE-DECIDES`** (per-file §5, §8): two edits of `p`;
        /// A pulls B asking `source-wins`. The answer is a **writing** version
        /// (unmarked, its parents the two writes) that binds B's edit at `p`
        /// and the marker at `p`'s record (§15.2), and **a third peer receiving
        /// it shows no conflict**; B fast-forwards to it. `target-wins` takes
        /// A's own edit. Control, *no side*: asked after A already went in
        /// (both writes reachable from A's head), the conflict stays open and
        /// nothing is minted. **Mutations:** a per-call value going in by the
        /// sync merge alone (the decision dropped: A's head is the derived
        /// version) → RED; the decided unit's record kept, not the marker
        /// (§15.2's assertion) → RED.
        #[tokio::test]
        async fn perfile_a_merge_a_person_asks_for_decides_and_the_decision_travels() {
            let record = format!("{CONFLICTS_DIR}p");
            let marker = entity_entity::canonical_deletion_marker_hash();
            for (strategy, takes_b) in [("source-wins", true), ("target-wins", false)] {
                let (a, b) = two_sides_from_one_base("p").await;
                let x = a.put("p", "x");
                let wa = a.commit().await;
                let y = b.put("p", "y");
                let wb = b.commit().await;
                let r = a.pull_asking(&b, strategy).await;
                assert_eq!(r.status, STATUS_OK, "{strategy}: {:?}", status_and_code(&r));
                let v = a.head().unwrap();
                let e = a.entry(v);
                assert!(!e.is_derived(), "{strategy}: a decision is a write (§5)");
                let mut want = vec![wa, wb];
                trie::sorted_parents(&mut want);
                assert_eq!(e.parents, want, "{strategy}: its parents are the cover");
                let read = |h: &Hash| a.get(h);
                let tree = trie::collect_all_bindings_with(&read, e.root);
                let took = if takes_b { y } else { x };
                assert_eq!(tree.get("p"), Some(&took), "{strategy}: the side taken");
                assert_eq!(tree.get(&record), Some(&marker), "{strategy}: §15.2");
                assert_eq!(a.live("p"), Some(took));
                assert_eq!(a.live(&record), None, "{strategy}: no record at A");
                let c = side();
                let r = c.pull(&a, &Log::default()).await;
                assert_eq!(r.status, STATUS_OK, "{strategy}: {:?}", status_and_code(&r));
                assert_eq!(c.head(), Some(v));
                assert_eq!(c.live("p"), Some(took), "{strategy}: C shows the decision");
                assert_eq!(c.live(&record), None, "{strategy}: and no conflict");
                b.pull_ok(&a).await;
                assert_eq!(b.head(), Some(v), "{strategy}: B fast-forwards to it");
                assert_eq!(b.live(&record), None);
            }

            // No side: A already holds both writes.
            let (a, b) = two_sides_from_one_base("p").await;
            a.put("p", "x");
            a.commit().await;
            b.put("p", "y");
            b.commit().await;
            a.pull_ok(&b).await;
            let d = a.head().unwrap();
            assert!(a.live(&record).is_some(), "control: open at A");
            let r = a.pull_asking(&b, "source-wins").await;
            assert_eq!(r.status, STATUS_OK, "{:?}", status_and_code(&r));
            assert_eq!(
                a.head(),
                Some(d),
                "nothing reachable only from B: no version"
            );
            assert!(a.live(&record).is_some(), "the conflict stays open");
        }

        /// ⛔ **The word a per-file merge answers** (3.21 §4.4.4, which per-file
        /// §3 step 4 does not replace; go G-17h-1): a sync merge that leaves
        /// `p` open answers `merged_with_conflicts` naming it, and its dry run
        /// `would_conflict`; one that leaves nothing open answers `merged`; a
        /// decision a person asks for closes `p` and answers `merged`; a merge
        /// of two writes over one conflict both already carry answers `merged`
        /// naming nothing, dry run `would_merge`, the record still in the
        /// version (DRAFT 9 §16.1, go G-17m-1).
        /// **Mutations:** `merge_word` answering `merged` for a written merge
        /// with a conflict open (what go's wire row
        /// `merge_config_cascade_control_no_config_conflicts` read at
        /// `d2e3673e`) → RED; `PfMerge::said` naming every open path (the
        /// inherited conflict counted) → RED.
        #[tokio::test]
        async fn perfile_a_merge_that_leaves_a_conflict_open_says_so() {
            let said = |r: &HandlerResult| {
                let open: Vec<String> = decode_result_field(&r.result, "conflicts")
                    .and_then(|v| v.as_array().cloned())
                    .unwrap_or_default()
                    .iter()
                    .filter_map(|v| v.as_text().map(str::to_string))
                    .collect();
                // The status apart from the word: a `("<word>")` tuple
                // reads as an emitted code to `status_code_vocabulary.rs`.
                assert_eq!(r.status, STATUS_OK, "{:?}", status_and_code(r));
                (h7_status(r), open)
            };
            let p = || vec!["p".to_string()];

            // Edit against edit: the written merge and its dry run.
            let (a, b) = two_sides_from_one_base("p").await;
            a.put("p", "x");
            let wa = a.commit().await;
            b.put("p", "y");
            let wb = b.commit().await;
            let r = a.pull(&b, &Log::default()).await;
            assert_eq!(said(&r), ("merged_with_conflicts".into(), p()));
            // A now holds B's write; its head set back, a dry run answers
            // by the same test (`merge_word`, one function for both).
            a.l.set(&rev_head_path(&test_peer_id(), &test_ph("data/")), wa);
            let dry = make_params(
                "data/",
                vec![
                    (
                        "remote_version",
                        entity_ecf::Value::Bytes(wb.to_bytes().to_vec()),
                    ),
                    ("dry_run", entity_ecf::Value::Bool(true)),
                ],
            );
            let r = a.h.handle(&owner_ctx("merge", dry)).await.unwrap();
            assert_eq!(said(&r), ("would_conflict".into(), p()));

            // Two files, no conflict: `merged`, nothing listed.
            let (a, b) = two_sides_from_one_base("shared").await;
            a.put("a", "from a");
            a.commit().await;
            b.put("b", "from b");
            b.commit().await;
            let r = a.pull(&b, &Log::default()).await;
            assert_eq!(said(&r), ("merged".into(), vec![]));

            // Inherited (DRAFT 9 §16.1, go's `rev_pf_merge_word_inherited`):
            // both members carry the one open record at `p`, and each writes
            // another path. The merge computes no conflict, so it names none,
            // and `.conflicts/p` still shows it.
            let (a, b) = two_sides_from_one_base("p").await;
            a.put("p", "x");
            a.commit().await;
            b.put("p", "y");
            b.commit().await;
            a.pull_ok(&b).await;
            b.pull_ok(&a).await;
            let record = format!("{CONFLICTS_DIR}p");
            assert!(a.live(&record).is_some() && b.live(&record).is_some());
            a.put("q", "from a");
            let wq = a.commit().await;
            b.put("r", "from b");
            let wr = b.commit().await;
            let r = a.pull(&b, &Log::default()).await;
            assert_eq!(said(&r), ("merged".into(), vec![]), "inherited (§16.1)");
            let read = |h: &Hash| a.get(h);
            let tree = trie::collect_all_bindings_with(&read, a.entry(a.head().unwrap()).root);
            assert!(tree.contains_key(&record), "the version still shows it");
            assert!(a.live(&record).is_some(), "and so does the live tree");
            // A now holds B's write; its head set back, the dry run.
            a.l.set(&rev_head_path(&test_peer_id(), &test_ph("data/")), wq);
            let dry = make_params(
                "data/",
                vec![
                    (
                        "remote_version",
                        entity_ecf::Value::Bytes(wr.to_bytes().to_vec()),
                    ),
                    ("dry_run", entity_ecf::Value::Bool(true)),
                ],
            );
            let r = a.h.handle(&owner_ctx("merge", dry)).await.unwrap();
            assert_eq!(
                said(&r),
                ("would_merge".into(), vec![]),
                "inherited, dry run"
            );

            // A decision closes `p`: `merged`, nothing left open.
            let (a, b) = two_sides_from_one_base("p").await;
            a.put("p", "x");
            a.commit().await;
            b.put("p", "y");
            b.commit().await;
            let r = a.pull_asking(&b, "source-wins").await;
            assert_eq!(said(&r), ("merged".into(), vec![]));
        }

        /// ⛔ **§12.4 site 1, `REV-PULL-RACES-GOING-IN`'s fetch half**: a
        /// follower that pulls a derived head computes its tree from its
        /// parents and asks for it from no one: no `fetch-entities` request
        /// names the derived root, and the follower's head and live tree are
        /// the derived version's. **Mutation:** the receiver treating a derived
        /// version as writing (its tree fetched) → RED.
        #[tokio::test]
        async fn perfile_a_follower_computes_a_derived_tree_and_never_fetches_it() {
            let (a, b) = two_sides_from_one_base("shared").await;
            a.put("a", "from a");
            a.commit().await;
            b.put("b", "from b");
            b.commit().await;
            a.pull_ok(&b).await;
            let d = a.head().unwrap();
            let droot = a.entry(d).root;
            let c = side();
            let log = Log::default();
            let r = c.pull(&a, &log).await;
            assert_eq!(r.status, STATUS_OK, "{:?}", status_and_code(&r));
            assert_eq!(c.head(), Some(d));
            assert!(c.live("a").is_some() && c.live("b").is_some());
            let snapshots: Vec<Hash> = log
                .lock()
                .unwrap()
                .iter()
                .filter(|(op, _)| op == "fetch-entities")
                .filter_map(|(_, p)| decode_result_field(p, "snapshot"))
                .filter_map(|v| v.as_bytes().and_then(|b| Hash::from_bytes(b).ok()))
                .collect();
            assert!(
                !snapshots.is_empty(),
                "control: the writing trees were fetched"
            );
            assert!(
                !snapshots.contains(&droot),
                "a derived tree is computed, never fetched (§12.4 site 1)"
            );
        }

        /// ⛔ **`REV-DERIVED-MISMATCH-REFUSED` through `pull`**: a remote whose
        /// head is a derived version that binds the marker at `p` where the
        /// sync merge binds an edit and a record: the pull answers `409
        /// derived_mismatch` naming the version, and the follower's head does
        /// not move. **Mutation:** `check_derived` accepting any root → RED.
        /// (The receiver's own refusal alone is not the mutation: `merge`
        /// re-checks the history it goes in to, a second guard, so a
        /// receiver-only mutation is still refused there.)
        #[tokio::test]
        async fn perfile_a_derived_version_that_does_not_recompute_is_refused() {
            let (a, b) = two_sides_from_one_base("p").await;
            a.put("p", "x");
            let x = a.commit().await;
            b.put("p", "y");
            let y = b.commit().await;
            a.pull_ok(&b).await;
            let honest = a.head().unwrap();
            // A forged derived version over the same parents.
            let read = |h: &Hash| a.get(h);
            let mut tree = trie::collect_all_bindings_with(&read, a.entry(honest).root);
            a.s.put(entity_entity::canonical_deletion_marker_entity())
                .unwrap();
            tree.insert("p".into(), entity_entity::canonical_deletion_marker_hash());
            let root = trie::build_trie(a.s.as_ref(), &tree).unwrap();
            let forged =
                a.s.put(crate::perfile::derived_entry(root, &[x, y]))
                    .unwrap();
            a.l.set(&rev_head_path(&test_peer_id(), &test_ph("data/")), forged);

            let c = side();
            let r = c.pull(&a, &Log::default()).await;
            assert_eq!(
                status_and_code(&r),
                (STATUS_CONFLICT, Some("derived_mismatch".into())),
                "a derived version that does not recompute is refused (§9.2)"
            );
            assert_eq!(c.head(), None, "the head does not move");
        }

        // -------------------------------------------------------------------
        // A peer's own resolution (§9.3, §10.1, §10.2, §11.5, §11.8)
        // -------------------------------------------------------------------

        /// The peer-local merge handler these rows configure.
        const OWN: &str = "app/merge/own";

        /// One request the handler was handed: `(base, local, remote)`.
        type OwnCall = (Option<Hash>, Hash, Hash);

        /// A peer-local handler at [`OWN`]: answers `merge-response` naming
        /// what `pick` returns for the request, and records every request.
        struct Own {
            calls: Arc<std::sync::Mutex<Vec<OwnCall>>>,
            pick: Arc<dyn Fn(Option<Hash>, Hash, Hash) -> Hash + Send + Sync>,
            /// More handlers served here, each always answering its entity.
            table: Arc<std::collections::HashMap<&'static str, Hash>>,
            /// More handlers served here, each answering anything but a resolution.
            says: Arc<std::collections::HashMap<&'static str, Says>>,
            /// The handler each request was dispatched to, in order.
            served: Arc<std::sync::Mutex<Vec<String>>>,
        }

        /// How a handler served at an [`Own::saying`] path answers, when it resolves nothing.
        #[derive(Clone, Copy, Debug)]
        enum Says {
            /// A well-formed `merge-response`, `resolved: false`: the handler's own none.
            None,
            /// A refusal, `status` and no `merge-response`.
            Refuses(u32),
            /// `status` 200 with an entity of another type.
            NotAResponse,
            /// `resolved: true` with no `entity`.
            NoEntity,
            /// `resolved: true` naming an entity this peer does not hold.
            NotHeld,
        }

        impl Own {
            fn new(pick: impl Fn(Option<Hash>, Hash, Hash) -> Hash + Send + Sync + 'static) -> Own {
                Own {
                    calls: Arc::default(),
                    pick: Arc::new(pick),
                    table: Arc::default(),
                    says: Arc::default(),
                    served: Arc::default(),
                }
            }
            /// [`Own::table`], and handlers at each of `says`'s paths answering as named.
            fn saying(table: &[(&'static str, Hash)], says: &[(&'static str, Says)]) -> Own {
                Own {
                    says: Arc::new(says.iter().copied().collect()),
                    ..Own::table(table)
                }
            }
            /// Handlers at each of `table`'s paths, each always answering its entity; any other path,
            /// [`OWN`] included, is not served.
            fn table(table: &[(&'static str, Hash)]) -> Own {
                Own {
                    table: Arc::new(table.iter().copied().collect()),
                    ..Own::new(|_, _, _| unreachable!("OWN is not served by a table"))
                }
            }
            fn served(&self) -> Vec<String> {
                self.served.lock().unwrap().clone()
            }
            /// Always `e`.
            fn always(e: Hash) -> Own {
                Own::new(move |_, _, _| e)
            }
            fn calls(&self) -> Vec<OwnCall> {
                self.calls.lock().unwrap().clone()
            }
            /// The dispatcher: [`OWN`]'s `merge` here, everything else to `rest`.
            fn exec(&self, rest: Option<entity_handler::ExecuteFn>) -> entity_handler::ExecuteFn {
                let (calls, pick) = (self.calls.clone(), self.pick.clone());
                let (table, served) = (self.table.clone(), self.served.clone());
                let says = self.says.clone();
                Arc::new(move |h, op, params, opts| {
                    let at = table.get(h.as_str()).copied();
                    let said = says.get(h.as_str()).copied();
                    if at.is_none() && said.is_none() && (h != OWN || !table.is_empty()) {
                        return match &rest {
                            Some(rest) => rest(h, op, params, opts),
                            None => Box::pin(async move {
                                Err(HandlerError::Internal(format!("no handler at {h}")))
                            }),
                        };
                    }
                    let v: ciborium::Value = ciborium::from_reader(params.data.as_slice()).unwrap();
                    let member = |k: &str| {
                        v.as_map().unwrap().iter().find_map(|(key, val)| {
                            (key.as_text() == Some(k))
                                .then(|| Hash::from_bytes(val.as_bytes().unwrap()).unwrap())
                        })
                    };
                    let (b, l, r) = (
                        member("base"),
                        member("local").unwrap(),
                        member("remote").unwrap(),
                    );
                    calls.lock().unwrap().push((b, l, r));
                    served.lock().unwrap().push(h.to_string());
                    let answer = match (at, said) {
                        (Some(e), _) => e,
                        (None, Some(_)) => body("held nowhere"),
                        (None, None) => pick(b, l, r),
                    };
                    let mut members = vec![(
                        entity_ecf::text("resolved"),
                        entity_ecf::bool_val(!matches!(said, Some(Says::None))),
                    )];
                    if !matches!(said, Some(Says::None | Says::NoEntity)) {
                        members.push((
                            entity_ecf::text("entity"),
                            entity_ecf::Value::Bytes(answer.to_bytes().to_vec()),
                        ));
                    }
                    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(members));
                    let response = match said {
                        Some(Says::NotAResponse) => Entity::new("test/type", data),
                        _ => Entity::new(entity_types::TYPE_REVISION_MERGE_RESPONSE, data),
                    }
                    .unwrap();
                    let response = match said {
                        Some(Says::Refuses(status)) => HandlerResult::error(status, response),
                        _ => HandlerResult::ok(response),
                    };
                    let routed = op == "merge";
                    Box::pin(async move {
                        assert!(routed, "only `merge` is asked of a merge handler");
                        Ok(response)
                    })
                })
            }
        }

        /// The entity `put` binds for `body`.
        fn body(body: &str) -> Hash {
            Entity::new("test/type", entity_ecf::to_ecf(&entity_ecf::text(body)))
                .unwrap()
                .content_hash
        }

        /// A map-`data` entity of one type, for the field merge.
        fn fields_of(m: &[(&str, i64)]) -> Entity {
            let m = m
                .iter()
                .map(|(k, v)| (entity_ecf::text(*k), entity_ecf::integer(*v)))
                .collect();
            Entity::new("test/rec", entity_ecf::to_ecf(&ciborium::Value::Map(m))).unwrap()
        }

        impl Side {
            /// This peer's own configuration (§5.1 step 2): a per-path entry
            /// named `name`, never versioned.
            fn configure(
                &self,
                name: &str,
                pattern: &str,
                strategy: &str,
                handler: Option<&str>,
                deletion: Option<&str>,
            ) {
                let mut m = vec![
                    (entity_ecf::text("pattern"), entity_ecf::text(pattern)),
                    (entity_ecf::text("strategy"), entity_ecf::text(strategy)),
                ];
                if let Some(h) = handler {
                    m.push((entity_ecf::text("handler"), entity_ecf::text(h)));
                }
                if let Some(d) = deletion {
                    m.push((entity_ecf::text("deletion_resolution"), entity_ecf::text(d)));
                }
                let cfg = Entity::new(
                    entity_types::TYPE_REVISION_MERGE_CONFIG,
                    entity_ecf::to_ecf(&ciborium::Value::Map(m)),
                )
                .unwrap();
                let h = self.s.put(cfg).unwrap();
                self.l.set(
                    &format!(
                        "/{}/system/revision/config/merge/path/{name}",
                        test_peer_id()
                    ),
                    h,
                );
            }
            /// This peer's own per-type entry (§5.1 step 1) for `type_name`: keyed by the type, so it
            /// carries no `pattern`.
            fn configure_type(&self, type_name: &str, strategy: &str, handler: Option<&str>) {
                let mut m = vec![(entity_ecf::text("strategy"), entity_ecf::text(strategy))];
                if let Some(h) = handler {
                    m.push((entity_ecf::text("handler"), entity_ecf::text(h)));
                }
                let cfg = Entity::new(
                    entity_types::TYPE_REVISION_MERGE_CONFIG,
                    entity_ecf::to_ecf(&ciborium::Value::Map(m)),
                )
                .unwrap();
                let h = self.s.put(cfg).unwrap();
                self.l.set(
                    &format!(
                        "/{}/system/revision/config/merge/type/{type_name}",
                        test_peer_id()
                    ),
                    h,
                );
            }
            /// An entity held here, not bound: what a handler answers with.
            fn hold(&self, b: &str) -> Hash {
                let e = Entity::new("test/type", entity_ecf::to_ecf(&entity_ecf::text(b))).unwrap();
                self.s.put(e).unwrap()
            }
            fn put_fields(&self, rel: &str, m: &[(&str, i64)]) -> Hash {
                let h = self.s.put(fields_of(m)).unwrap();
                self.l.set(&live_path(rel), h);
                h
            }
            /// `pull` from `from`, with [`OWN`] served here.
            async fn pull_resolving(&self, from: &Side, own: &Own) -> HandlerResult {
                let other = from.h.clone();
                let wire: entity_handler::ExecuteFn = Arc::new(move |_h, op, params, _o| {
                    let other = other.clone();
                    Box::pin(async move { other.handle(&owner_ctx(&op, params)).await })
                });
                let members = vec![("remote", entity_ecf::text(remote_peer_id()))];
                let mut ctx = owner_ctx("pull", make_params("data/", members));
                ctx.execute_fn = Some(own.exec(Some(wire)));
                let r = self.h.handle(&ctx).await.unwrap();
                assert_eq!(r.status, STATUS_OK, "pull: {:?}", status_and_code(&r));
                r
            }
            /// `merge` of `remote` (held), with [`OWN`] served here.
            async fn merge_resolving(&self, remote: Hash, own: &Own) -> HandlerResult {
                let params = make_params(
                    "data/",
                    vec![(
                        "remote_version",
                        entity_ecf::Value::Bytes(remote.to_bytes().to_vec()),
                    )],
                );
                let mut ctx = owner_ctx("merge", params);
                ctx.execute_fn = Some(own.exec(None));
                let r = self.h.handle(&ctx).await.unwrap();
                assert_eq!(r.status, STATUS_OK, "merge: {:?}", status_and_code(&r));
                r
            }
            fn open(&self, rel: &str) -> bool {
                self.record_names(rel).is_some()
            }
        }

        /// ⛔ **`REV-OWN-HANDLER-WRITES`** (§9.7, §9.3): P is configured with a
        /// handler that resolves `doc`, Q is not. Q goes in to P's write and
        /// shows `doc` open. P goes in to Q's head: **its head is a write on top
        /// of the derived version** (one parent, unmarked; the parent marked),
        /// binding the handler's entity, the record closed. Q, still open,
        /// writes elsewhere; when P's version arrives `doc` closes at Q, and
        /// every other path synced throughout. Through `pull`.
        /// **Mutation:** no own resolution (the going-in mints the derived
        /// version only) → RED at P's head.
        #[tokio::test]
        async fn perfile_rev_own_handler_writes() {
            let (p, q) = two_sides_from_one_base("doc").await;
            let m = p.hold("resolved by P");
            let own = Own::always(m);
            p.configure("doc", "doc", "handler", Some(OWN), None);
            p.put("doc", "x");
            p.commit().await;
            q.put("doc", "y");
            q.commit().await;

            q.pull_ok(&p).await;
            assert!(q.open("doc"), "Q, configured with nothing, shows doc open");
            p.put("a", "from P");
            p.commit().await;

            let r = p.pull_resolving(&q, &own).await;
            assert_eq!(h7_status(&r), "merged", "P resolved what it computed");
            let head = p.entry(p.head().unwrap());
            assert!(!head.is_derived(), "P's head is a write, unmarked");
            assert_eq!(head.parents.len(), 1, "on one parent");
            assert!(p.entry(head.parents[0]).is_derived(), "the derived version");
            assert!(
                p.record_names("doc").is_none(),
                "the derived version held doc open; P's write closed it"
            );
            assert_eq!(p.live("doc"), Some(m));
            assert_eq!(p.live(&format!("{CONFLICTS_DIR}doc")), None);
            assert_eq!(own.calls().len(), 1, "handed once");

            q.put("z", "from Q");
            q.commit().await;
            assert!(q.open("doc"), "Q shows doc open until P's version arrives");
            q.pull_ok(&p).await;
            assert!(!q.open("doc"), "then closed");
            assert_eq!(q.live("doc"), Some(m));
            assert_eq!(q.live(&format!("{CONFLICTS_DIR}doc")), None);
            assert!(
                q.live("a").is_some() && q.live("z").is_some(),
                "every other path synced"
            );
        }

        /// ⛔ **`REV-OWN-HANDLER-REQUEST`** (§10.11, §10.2). **One
        /// configuration, two peers:** P and Q both run a handler that answers
        /// its `local`; each goes in to the other's write on its own, by
        /// `merge`. One resolution hash at both, the request
        /// `{base: o, local: the lower floor-format hash, remote: the other}`.
        /// **Three entities:** two unconfigured peers merged a third and a
        /// fourth write; P and Q each go in to that, by `pull`: open at both,
        /// the handler never called. **Mutations:** `local` as the peer's own
        /// side (what its live tree binds) → RED, two hashes; the handler handed
        /// any frontier (its first two edits) → RED, called.
        #[tokio::test]
        async fn perfile_rev_own_handler_request() {
            let (p, q) = two_sides_from_one_base("doc").await;
            for s in [&p, &q] {
                s.configure("doc", "doc", "handler", Some(OWN), None);
            }
            let (own_p, own_q) = (Own::new(|_, l, _| l), Own::new(|_, l, _| l));
            let x = p.put("doc", "x");
            let vp = p.commit().await;
            let y = q.put("doc", "y");
            let vq = q.commit().await;
            assert_eq!(p.fetch_from(&q, None).await.status, STATUS_OK);
            assert_eq!(q.fetch_from(&p, None).await.status, STATUS_OK);
            p.merge_resolving(vq, &own_p).await;
            q.merge_resolving(vp, &own_q).await;
            // ⚠ Without a resolution both heads are still one derived version
            // showing the lower hash: the head must be the write, closed.
            assert_eq!(p.head(), q.head(), "one resolution hash");
            assert!(!p.entry(p.head().unwrap()).is_derived(), "a resolution");
            assert!(!p.open("doc"), "closed");
            let (low, high) = if x.to_bytes() < y.to_bytes() {
                (x, y)
            } else {
                (y, x)
            };
            assert_eq!(p.live("doc"), Some(low), "local is the lower hash");
            for own in [&own_p, &own_q] {
                assert_eq!(own.calls(), vec![(Some(body("o")), low, high)]);
            }

            let (p, q) = two_sides_from_one_base("doc").await;
            let (c, e) = (side(), side());
            for s in [&c, &e] {
                s.pull_ok(&p).await;
            }
            for s in [&p, &q] {
                s.configure("doc", "doc", "handler", Some(OWN), None);
            }
            for (s, b) in [(&p, "x"), (&q, "y"), (&c, "z"), (&e, "w")] {
                s.put("doc", b);
                s.commit().await;
            }
            c.pull_ok(&e).await;
            let own = Own::new(|_, l, _| l);
            for s in [&p, &q] {
                s.pull_resolving(&c, &own).await;
                assert_eq!(s.record_names("doc").map(|v| v.len()), Some(3), "open");
            }
            assert!(own.calls().is_empty(), "the handler never called");
        }

        /// ⛔ **`REV-OWN-HANDLERS-DISAGREE-ENDS`** (§10.11, as §11.6 reads it):
        /// P always resolves `doc` to `e1`, Q always to `e2`. Each goes in to
        /// the other's write on its own (two resolutions on one derived
        /// version); then each goes in after each move of the other's head.
        /// After one round both heads are one version, `doc` open naming the
        /// two resolutions, and further rounds mint nothing. By `merge`, then
        /// `pull`. (§10.1 removed, this row still ends: the two resolutions'
        /// base is `{a, b}`, which no handler is handed. The redrawn row below
        /// carries the mutation.)
        #[tokio::test]
        async fn perfile_rev_own_handlers_disagree_ends() {
            let (p, q) = two_sides_from_one_base("doc").await;
            for s in [&p, &q] {
                s.configure("doc", "doc", "handler", Some(OWN), None);
            }
            let (e1, e2) = (p.hold("e1"), q.hold("e2"));
            let (own_p, own_q) = (Own::always(e1), Own::always(e2));
            p.put("doc", "a");
            let vp = p.commit().await;
            q.put("doc", "b");
            let vq = q.commit().await;
            assert_eq!(p.fetch_from(&q, None).await.status, STATUS_OK);
            assert_eq!(q.fetch_from(&p, None).await.status, STATUS_OK);
            p.merge_resolving(vq, &own_p).await;
            q.merge_resolving(vp, &own_q).await;
            let (rp, rq) = (p.head().unwrap(), q.head().unwrap());
            assert_ne!(rp, rq, "two resolutions");
            assert_eq!(
                p.entry(rp).parents,
                q.entry(rq).parents,
                "on one derived version"
            );

            p.pull_resolving(&q, &own_p).await;
            q.pull_resolving(&p, &own_q).await;
            let settled = p.head();
            assert_eq!(settled, q.head(), "one version");
            let mut both = vec![rp, rq];
            both.sort_by_key(|h| h.to_bytes());
            assert_eq!(p.record_names("doc"), Some(both), "open, naming both");
            for _ in 0..2 {
                p.pull_resolving(&q, &own_p).await;
                q.pull_resolving(&p, &own_q).await;
            }
            assert_eq!(
                (p.head(), q.head()),
                (settled, settled),
                "nothing more minted"
            );
            assert_eq!((own_p.calls().len(), own_q.calls().len()), (1, 1));
        }

        /// ⛔ **`REV-OWN-HANDLERS-DISAGREE-ENDS` (redrawn)** (§11.8, §10.1):
        /// three concurrent edits `a`, `b`, `c` at `doc`. P meets `a` and `b`,
        /// Q meets `a` and `c`, each configured to resolve `doc` differently.
        /// Their resolutions' per-path base is `{a}`, so a handler could be
        /// handed them; §10.1 forbids it. `doc` ends open at both on one head,
        /// naming the two resolutions, neither overridden. Through `pull`.
        /// **Mutation:** §10.1 removed (no write is a resolution) → RED: P
        /// overrides Q's, three resolutions.
        #[tokio::test]
        async fn perfile_rev_own_handlers_disagree_ends_redrawn() {
            let (a, p) = two_sides_from_one_base("doc").await;
            let q = side();
            q.pull_ok(&a).await;
            for s in [&p, &q] {
                s.configure("doc", "doc", "handler", Some(OWN), None);
            }
            let (own_p, own_q) = (Own::always(p.hold("e1")), Own::always(q.hold("e2")));
            for (s, b) in [(&a, "a"), (&p, "b"), (&q, "c")] {
                s.put("doc", b);
                s.commit().await;
            }
            p.pull_resolving(&a, &own_p).await;
            q.pull_resolving(&a, &own_q).await;
            let (rp, rq) = (p.head().unwrap(), q.head().unwrap());
            assert!(!p.open("doc") && !q.open("doc"), "setup: each resolved");

            p.pull_resolving(&q, &own_p).await;
            q.pull_resolving(&p, &own_q).await;
            assert_eq!(p.head(), q.head(), "one head");
            let mut both = vec![rp, rq];
            both.sort_by_key(|h| h.to_bytes());
            assert_eq!(p.record_names("doc"), Some(both), "open, naming the two");
            assert_eq!(
                own_p.calls().len() + own_q.calls().len(),
                2,
                "two resolutions, neither overridden"
            );
        }

        /// ⛔ **`REV-OWN-RESOLUTION-WHICH-CONFIG`** (`EXTENSION-REVISION` 4.1 §5.1 *Which
        /// configuration*; per-file §23.4, 23.5): **the entry that exists first is not the one
        /// that decides.** P is configured, Q is not; each changes `doc` from one base and P goes
        /// in to Q's, by `pull`. Each arm's P write at `doc` is:
        /// - **a per-type handler that resolves, with per-path `*` and `doc` handlers**: the
        ///   per-type handler's, and neither per-path one is called;
        /// - **the per-type handler returns none**: the `doc` entry's, not `*`'s (`pattern_specificity`);
        /// - ⛔ **the per-type handler not served** (§23.7), **or answering anything but a
        ///   resolution or a well-formed none** (refused, not a `merge-response`, no entity, an
        ///   entity not held): **nothing**, P's head the derived version, `doc` open with the sync
        ///   merge's record, and no per-path handler asked;
        /// - **go's wire shape** (the per-type handler not served, `wc/*` `manual`, `wc/doc`
        ///   `three-way`, records changing different keys): open, the field merge not written;
        /// - **two types in the frontier, each with a per-type handler**: the one for the type of the
        ///   entity first in content order;
        /// - **a per-type `three-way` before a `doc` handler**: where the field merge decides, its
        ///   result, and the handler is never dispatched; where both change one key, the handler's.
        ///
        /// - **a per-type `three-way` that decides, then a `doc` `keep-both`**: the field merge stands.
        ///
        /// **Mutations:** the first entry ends the cascade (go's `mut_owntypestops`) → RED at the
        /// second arm; an unserved handler read as one returning none (go's `mut_ownunservednone`)
        /// → RED at the third and fourth; the per-path entry first (`mut_ownpathfirst`) → RED at the first; a handler
        /// dispatched without asking whether the entries before it decided → RED at the last; a later
        /// entry's decision over an earlier one's (`own_resolution`'s first-decides) → RED at the
        /// two built-ins.
        #[tokio::test]
        async fn perfile_rev_own_resolution_which_config() {
            /// P and Q from one base binding `rel` to `base`; then P writes `p`, Q writes `q`.
            async fn rig(
                rel: &str,
                base: &[(&str, i64)],
                p_writes: impl FnOnce(&Side) -> Hash,
                q_writes: impl FnOnce(&Side) -> Hash,
            ) -> (Side, Side, Hash, Hash) {
                let (p, q) = (side(), side());
                // A sync merge decides nothing: open until P's configuration decides.
                p.put_rule("manual", None);
                p.put_fields(rel, base);
                p.commit().await;
                q.pull_ok(&p).await;
                let (a, b) = (p_writes(&p), q_writes(&q));
                p.commit().await;
                q.commit().await;
                (p, q, a, b)
            }
            let ab = |x: &[(&str, i64)]| fields_of(x).content_hash;

            // ── a per-type handler that resolves, and two per-path handlers ──
            let (p, q, _, _) = rig(
                "doc",
                &[("k", 0)],
                |p| p.put_fields("doc", &[("k", 1)]),
                |q| q.put_fields("doc", &[("k", 2)]),
            )
            .await;
            let (e_type, e_p, e_star) = (p.hold("by type"), p.hold("by doc"), p.hold("by *"));
            p.configure_type("test/rec", "handler", Some("h-type"));
            p.configure("star", "*", "handler", Some("h-star"), None);
            p.configure("exact", "doc", "handler", Some("h-p"), None);
            let own = Own::table(&[("h-type", e_type), ("h-p", e_p), ("h-star", e_star)]);
            p.pull_resolving(&q, &own).await;
            assert_eq!(p.live("doc"), Some(e_type), "the per-type handler's write");
            assert_eq!(
                own.served(),
                vec!["h-type"],
                "neither per-path entry is asked"
            );

            // ── the per-type handler returns none: the most specific per-path entry ──
            let (p, q, _, _) = rig(
                "doc",
                &[("k", 0)],
                |p| p.put_fields("doc", &[("k", 1)]),
                |q| q.put_fields("doc", &[("k", 2)]),
            )
            .await;
            let (e_p, e_star) = (p.hold("by doc"), p.hold("by *"));
            p.configure_type("test/rec", "handler", Some("h-none"));
            p.configure("star", "*", "handler", Some("h-star"), None);
            p.configure("exact", "doc", "handler", Some("h-p"), None);
            let own = Own::saying(
                &[("h-p", e_p), ("h-star", e_star)],
                &[("h-none", Says::None)],
            );
            p.pull_resolving(&q, &own).await;
            assert_eq!(
                p.live("doc"),
                Some(e_p),
                "a per-type entry that returns none decides nothing; `doc`'s, not `*`'s"
            );
            assert!(!p.open("doc"));
            assert_eq!(own.served(), vec!["h-none", "h-p"]);

            // ── §23.7: a per-type handler that gives no answer ends the cascade ──
            let not_served = ("app/merge/not-served", None);
            for (handler, says) in [
                not_served,
                ("h-refuses", Some(Says::Refuses(500))),
                ("h-forbidden", Some(Says::Refuses(403))),
                ("h-other-type", Some(Says::NotAResponse)),
                ("h-no-entity", Some(Says::NoEntity)),
                ("h-not-held", Some(Says::NotHeld)),
            ] {
                let (p, q, _, _) = rig(
                    "doc",
                    &[("k", 0)],
                    |p| p.put_fields("doc", &[("k", 1)]),
                    |q| q.put_fields("doc", &[("k", 2)]),
                )
                .await;
                let (vp, vq) = (p.head().unwrap(), q.head().unwrap());
                let (e_p, e_star) = (p.hold("by doc"), p.hold("by *"));
                p.configure_type("test/rec", "handler", Some(handler));
                p.configure("star", "*", "handler", Some("h-star"), None);
                p.configure("exact", "doc", "handler", Some("h-p"), None);
                let said: Vec<_> = says.map(|s| (handler, s)).into_iter().collect();
                let own = Own::saying(&[("h-p", e_p), ("h-star", e_star)], &said);
                p.pull_resolving(&q, &own).await;
                let head = p.entry(p.head().unwrap());
                assert!(
                    head.is_derived(),
                    "{handler}: P's head is the derived version, no write on top of it"
                );
                let mut both = vec![vp, vq];
                both.sort_by_key(|h| h.to_bytes());
                assert_eq!(
                    p.record_names("doc"),
                    Some(both),
                    "{handler}: `doc` open, the sync merge's record naming both writes"
                );
                assert_ne!(p.live("doc"), Some(e_p), "{handler}: not `doc`'s entry");
                let asked: Vec<_> = own.served().into_iter().filter(|h| h != handler).collect();
                assert!(
                    asked.is_empty(),
                    "{handler}: no later entry is asked: {asked:?}"
                );
            }

            // ── go's wire shape: built-ins after an unserved per-type handler ──
            let (p, q, _, _) = rig(
                "wc/doc",
                &[("x", 0), ("y", 0)],
                |p| p.put_fields("wc/doc", &[("x", 1), ("y", 0)]),
                |q| q.put_fields("wc/doc", &[("x", 0), ("y", 1)]),
            )
            .await;
            p.configure_type("test/rec", "handler", Some("app/merge/not-served"));
            p.configure("sub", "wc/*", "manual", None, None);
            p.configure("exact", "wc/doc", "three-way", None, None);
            p.pull_resolving(&q, &Own::table(&[])).await;
            assert!(
                p.entry(p.head().unwrap()).is_derived(),
                "no write on top of the derived version"
            );
            assert!(
                p.open("wc/doc"),
                "`wc/doc` open with the sync merge's record"
            );
            assert_ne!(
                p.live("wc/doc"),
                Some(ab(&[("x", 1), ("y", 1)])),
                "the field merge, `wc/doc`'s (three-way), is not written"
            );

            // ── two types: the entry for the type first in content order ──
            let (p, q) = two_sides_from_one_base("doc").await;
            p.put_rule("manual", None);
            p.commit().await;
            q.pull_ok(&p).await;
            let x = p.put("doc", "x"); // `test/type`
            p.commit().await;
            let r = q.put_fields("doc", &[("k", 1)]); // `test/rec`
            q.commit().await;
            let (e_text, e_rec) = (p.hold("by text"), p.hold("by rec"));
            p.configure_type("test/type", "handler", Some("h-text"));
            p.configure_type("test/rec", "handler", Some("h-rec"));
            p.pull_resolving(&q, &Own::table(&[("h-text", e_text), ("h-rec", e_rec)]))
                .await;
            let first_is_text = x.to_bytes() < r.to_bytes();
            assert_eq!(
                p.live("doc"),
                Some(if first_is_text { e_text } else { e_rec }),
                "the type of the entity first in content order (text first: {first_is_text})"
            );

            // ── two built-ins: the first that decides stands ──
            let (p, q, _, _) = rig(
                "doc",
                &[("k1", 0), ("k2", 0)],
                |p| p.put_fields("doc", &[("k1", 1), ("k2", 0)]),
                |q| q.put_fields("doc", &[("k1", 0), ("k2", 2)]),
            )
            .await;
            p.configure_type("test/rec", "three-way", None);
            p.configure("exact", "doc", "keep-both", None, None);
            p.pull_resolving(&q, &Own::table(&[])).await;
            assert_eq!(
                p.live("doc"),
                Some(ab(&[("k1", 1), ("k2", 2)])),
                "the per-type field merge decided; the per-path entry after it is not read"
            );

            // ── a per-type built-in before a per-path handler ──
            for (label, q_k1, want_handler) in [("disjoint keys", 0, false), ("one key", 2, true)] {
                let (p, q, _, _) = rig(
                    "doc",
                    &[("k1", 0), ("k2", 0)],
                    |p| p.put_fields("doc", &[("k1", 1), ("k2", 0)]),
                    |q| q.put_fields("doc", &[("k1", q_k1), ("k2", 2)]),
                )
                .await;
                let e_p = p.hold("by doc");
                p.configure_type("test/rec", "three-way", None);
                p.configure("exact", "doc", "handler", Some("h-p"), None);
                let own = Own::table(&[("h-p", e_p)]);
                p.pull_resolving(&q, &own).await;
                if want_handler {
                    assert_eq!(p.live("doc"), Some(e_p), "{label}: the handler's");
                    assert_eq!(own.served(), vec!["h-p"], "{label}");
                } else {
                    assert_eq!(
                        p.live("doc"),
                        Some(ab(&[("k1", 1), ("k2", 2)])),
                        "{label}: the per-type field merge"
                    );
                    assert!(
                        own.served().is_empty(),
                        "{label}: the handler after an entry that decided is never dispatched"
                    );
                }
            }
        }

        /// ⛔ **A peer's own built-in entry decides as the rule would with it
        /// in** (§9.3, §10.2's last bullet, §11.5). Under a rule record of
        /// `manual` (with `three-way-fallthrough`), each arm's P has one
        /// configuration at `doc` and goes in to Q's concurrent change, by `pull`:
        /// - **`three-way`**, two records changing different keys: P's write
        ///   binds the field merge, record closed;
        /// - **`source-wins`**: nothing to decide by, open;
        /// - **`deletion_resolution: deletion-wins`**, P edits and Q deletes:
        ///   the delete decides (the marker at `doc`), record closed;
        /// - **`handler`, P and Q edit and C deletes** (C went in to Q's, so
        ///   two edits and a delete): a delete is never a handler's (§11.5),
        ///   open, the handler never called, though two edits and one base
        ///   would pass §10.2's gate.
        ///
        /// **Mutations:** the built-in arm dropped (only a handler resolves) →
        /// RED at the first arm; a frontier holding a delete handed to the
        /// handler (`!self.delete` dropped) → RED at the fourth.
        #[tokio::test]
        async fn perfile_own_builtin_entry_decides_as_the_rule_would() {
            #[derive(Clone, Copy, PartialEq, Debug)]
            enum Does {
                Keys,
                Delete,
                /// Q changes keys and C deletes.
                Both,
            }
            for (label, strategy, deletion, q_does, resolves) in [
                ("three-way", "three-way", None, Does::Keys, true),
                ("source-wins", "source-wins", None, Does::Keys, false),
                (
                    "deletion-wins",
                    "manual",
                    Some("deletion-wins"),
                    Does::Delete,
                    true,
                ),
                ("handler on a delete", "handler", None, Does::Both, false),
            ] {
                let (p, q, c) = (side(), side(), side());
                p.put_rule("manual", Some("three-way-fallthrough"));
                p.put_fields("doc", &[("k1", 0), ("k2", 0)]);
                p.commit().await;
                q.pull_ok(&p).await;
                c.pull_ok(&p).await;
                let handler = (strategy == "handler").then_some(OWN);
                p.configure("doc", "doc", strategy, handler, deletion);
                let own = Own::new(|_, l, _| l);
                p.put_fields("doc", &[("k1", 1), ("k2", 0)]);
                p.commit().await;
                match q_does {
                    Does::Keys | Does::Both => {
                        q.put_fields("doc", &[("k1", 0), ("k2", 2)]);
                    }
                    Does::Delete => q.remove("doc"),
                }
                q.commit().await;
                let from = if q_does == Does::Both {
                    c.remove("doc");
                    c.commit().await;
                    c.pull_ok(&q).await;
                    &c
                } else {
                    &q
                };
                p.pull_resolving(from, &own).await;
                assert_eq!(!p.open("doc"), resolves, "{label}");
                let head = p.entry(p.head().unwrap());
                assert_eq!(
                    head.is_derived(),
                    !resolves,
                    "{label}: a write only where resolved"
                );
                if resolves {
                    let want = match q_does {
                        Does::Keys | Does::Both => {
                            Some(fields_of(&[("k1", 1), ("k2", 2)]).content_hash)
                        }
                        Does::Delete => None,
                    };
                    assert_eq!(p.live("doc"), want, "{label}");
                }
                assert!(own.calls().is_empty(), "{label}: no handler handed");
            }
        }
    }
}
