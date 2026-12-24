//! ⛔ **A WRITE A HANDLER'S OWN CODE MAKES IS THE HANDLER'S** (core `-C`
//! Amendment 8 §14, row 64 arm (d); arch `-10-c` ①, G-10c-R1).
//!
//! > *"Only the peer's own code is peer-level. Code a handler runs — a hook, a
//! > sweep, a timer, a recovery, at startup or later — is that handler's,
//! > whether or not it dispatches, and its writes are *Autonomous writes* under
//! > its grant `[MUST]`."*
//!
//! Every Phase-1 consumer ([`entity_store::SyncTreeHook`]), keeper
//! ([`entity_store::PreBindHook`]) and arrival pass
//! ([`entity_store::PostMergeHook`]) an extension registers writes through the
//! [`WritePipeline`] it was handed, and that pipeline is L0: it checks a path
//! and a cascade depth, never an authority. Before this module every one of
//! them was handed the peer's own pipeline, so an extension wrote what it
//! liked by not dispatching — and the trigger is often data another party
//! sent (an attestation's arrival, an exclusion, a revocation).
//!
//! [`HandlerGrantPipeline`] is that pipeline bound to ONE handler's own grant:
//! each write is judged, **now**, against the grant the dispatcher would load
//! for that handler (`load_local_handler_grant`, §6.8's whole ladder: bound,
//! decodable, granted by this peer, signed, in its interval, its `minted_under`
//! chain live), with the tree's path check
//! (`check_path_permission("put", path, grant, "system/tree", ..)`, the row-2
//! form `HandlerContext::check_own_behalf_path` runs). A path the grant does not
//! cover is refused `403 permission_denied` — §6.6 item 2's code for *the
//! handler's own grant failed* — and nothing is written. A covered write is
//! attributed to the grant (EXTENSION-HISTORY §6: *"for autonomous writes …
//! the execution context carries the handler grant as the authorizing
//! capability"*).
//!
//! ⚠ **A grant that does not cover what a hook writes is a finding about the
//! grant, never a reason to mark the write as the peer's** (§14.2). Widen the
//! handler's declared `internal_scope` where its extension says it owns the
//! path, and say so; never route the write around this pipeline.
//!
//! ⚠ **The handler's REQUEST road keeps the peer's pipeline.** A write serving
//! a live caller is judged by that caller's row-1 check at the handler; bounding
//! it by the handler's own grant as well would be a second authority §6.8 does
//! not name. So a handler that is also a hook is registered twice: the request
//! instance over the peer's pipeline, the hook instance over this one.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use entity_entity::Entity;
use entity_hash::Hash;
use entity_store::{
    CasError, CascadeHalt, CascadeResult, ContentStore, EmitContext, IndexFuture, LocationEntry,
    LocationIndex, PipelineFuture, PreBindRelease, ScanPage, WritePipeline,
};

/// The frame a hook's tree write is judged in: the tree handler's, as the
/// row-2 path check is (`check_own_behalf_path(.., "system/tree", ..)`).
const TREE_FRAME: &str = "system/tree";

/// The operation a tree write is judged as: a bind and an unbind are both a
/// `put` (`entity: null` removes the binding, TREE G-09p-1).
const WRITE_OPERATION: &str = "put";

/// A [`WritePipeline`] whose every write is judged against one handler's own
/// grant. See the module documentation.
pub(crate) struct HandlerGrantPipeline {
    inner: Arc<dyn WritePipeline>,
    content_store: Arc<dyn ContentStore>,
    /// The handler's bare pattern (`system/identity`): its grant is at
    /// `/{pid}/system/capability/grants/{bare_pattern}`.
    bare_pattern: String,
    local_pid: String,
    identity_hash: Hash,
    key_type: entity_crypto::KeyType,
    public_key: Vec<u8>,
}

impl HandlerGrantPipeline {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        inner: Arc<dyn WritePipeline>,
        content_store: Arc<dyn ContentStore>,
        bare_pattern: &str,
        local_pid: &str,
        identity_hash: Hash,
        key_type: entity_crypto::KeyType,
        public_key: Vec<u8>,
    ) -> Arc<Self> {
        Arc::new(Self {
            inner,
            content_store,
            bare_pattern: entity_entity::EntityUri::strip_peer_prefix(bare_pattern).to_string(),
            local_pid: local_pid.to_string(),
            identity_hash,
            key_type,
            public_key,
        })
    }

    /// The handler's grant, judged now, and whether it covers a write at
    /// `path`. `Ok(hash)` is the grant's content hash, for attribution;
    /// `Err` is the refusal to answer with, nothing written.
    async fn admit(&self, path: &str) -> Result<Hash, CascadeResult> {
        let loaded = crate::connection::load_local_handler_grant(
            &self.bare_pattern,
            self.inner.as_ref(),
            self.content_store.as_ref(),
            &self.local_pid,
            self.identity_hash,
            self.key_type,
            &self.public_key,
        )
        .await;
        let (grant, grant_hash) = match loaded {
            Ok((grant, grant_hash, _)) => (grant, grant_hash),
            // ⛔ A grant this peer could not READ is a store failure, never an
            // absence (§6.7.6) — and never a write.
            Err(e) => {
                let (status, code) = entity_handler::store_refusal(&e);
                return Err(self.refusal(status, code, format!("the handler grant: {e}")));
            }
        };
        match (grant, grant_hash) {
            (Some(grant), Some(hash))
                if entity_capability::check_path_permission(
                    WRITE_OPERATION,
                    path,
                    &grant,
                    TREE_FRAME,
                    &self.local_pid,
                    // A handler grant is self-issued and judged `granter ==
                    // local` by the ladder above, so its frame is local.
                    &self.local_pid,
                ) =>
            {
                Ok(hash)
            }
            (Some(_), Some(_)) => Err(self.refusal(
                entity_handler::STATUS_FORBIDDEN,
                "permission_denied",
                format!(
                    "{path}: not within the {} handler's own grant (an autonomous write, §6.8)",
                    self.bare_pattern
                ),
            )),
            _ => Err(self.refusal(
                entity_handler::STATUS_FORBIDDEN,
                "permission_denied",
                format!(
                    "{path}: the {} handler holds no valid grant (an autonomous write, §6.8)",
                    self.bare_pattern
                ),
            )),
        }
    }

    /// The handler's grant as the dispatcher would load it, now.
    #[cfg(all(feature = "local-files", not(target_arch = "wasm32")))]
    async fn grant(&self) -> Result<Option<entity_capability::CapabilityToken>, String> {
        crate::connection::load_local_handler_grant(
            &self.bare_pattern,
            self.inner.as_ref(),
            self.content_store.as_ref(),
            &self.local_pid,
            self.identity_hash,
            self.key_type,
            &self.public_key,
        )
        .await
        .map(|(grant, _, _)| grant)
        .map_err(|e| format!("the {} handler grant: {e}", self.bare_pattern))
    }

    fn refusal(&self, status: u32, code: &str, message: String) -> CascadeResult {
        tracing::warn!(
            handler = %self.bare_pattern,
            code,
            %message,
            "autonomous write refused"
        );
        CascadeResult::rejected(
            CascadeHalt {
                consumer_name: self.bare_pattern.clone(),
                error_code: status,
                wire_code: code.to_string(),
                error_message: message,
                is_error: false,
            },
            0,
        )
    }

    /// The write's context, attributed to the handler's grant: it is the
    /// grant of the handler producing the write, and — where nothing else
    /// authorized it — the authorizing capability (EXTENSION-HISTORY §6).
    fn attributed(&self, mut ctx: EmitContext, grant: Hash) -> EmitContext {
        ctx.handler_grant = Some(grant);
        if ctx.capability.is_none() {
            ctx.capability = Some(grant);
        }
        if ctx.handler_pattern.is_none() {
            ctx.handler_pattern = Some(self.bare_pattern.clone());
        }
        ctx
    }

    /// The synchronous forms cannot wait for the grant, so they refuse.
    fn refuse_synchronous(&self, path: &str) {
        tracing::error!(
            handler = %self.bare_pattern,
            %path,
            "a synchronous write through a handler's own pipeline is refused: \
             it cannot be judged against the grant"
        );
    }
}

// The pipeline: forwards every read, judges every write.
#[allow(clippy::disallowed_methods)]
impl LocationIndex for HandlerGrantPipeline {
    fn set(&self, path: &str, _hash: Hash) {
        self.refuse_synchronous(path);
    }
    fn get(&self, path: &str) -> Option<Hash> {
        self.inner.get(path)
    }
    fn has(&self, path: &str) -> bool {
        self.inner.has(path)
    }
    fn remove(&self, path: &str) -> Option<Hash> {
        self.refuse_synchronous(path);
        None
    }
    fn list(&self, prefix: &str) -> Vec<LocationEntry> {
        self.inner.list(prefix)
    }
    fn len_prefix(&self, prefix: &str) -> usize {
        self.inner.len_prefix(prefix)
    }
    fn compare_and_swap(&self, path: &str, _expected: Hash, _new: Hash) -> Result<(), CasError> {
        self.refuse_synchronous(path);
        Err(CasError::Refused(Box::new(self.refusal(
            entity_handler::STATUS_FORBIDDEN,
            "permission_denied",
            format!("{path}: a synchronous autonomous write cannot be judged"),
        ))))
    }
    fn compare_and_remove(&self, path: &str, _expected: Hash) -> Result<Hash, CasError> {
        self.refuse_synchronous(path);
        Err(CasError::Refused(Box::new(self.refusal(
            entity_handler::STATUS_FORBIDDEN,
            "permission_denied",
            format!("{path}: a synchronous autonomous write cannot be judged"),
        ))))
    }
    fn compare_and_create(&self, path: &str, _new: Hash) -> Result<(), CasError> {
        self.refuse_synchronous(path);
        Err(CasError::Refused(Box::new(self.refusal(
            entity_handler::STATUS_FORBIDDEN,
            "permission_denied",
            format!("{path}: a synchronous autonomous write cannot be judged"),
        ))))
    }
    fn lookup<'a>(&'a self, path: &'a str) -> IndexFuture<'a, Option<Hash>> {
        self.inner.lookup(path)
    }
    fn probe<'a>(&'a self, path: &'a str) -> IndexFuture<'a, bool> {
        self.inner.probe(path)
    }
    fn scan<'a>(
        &'a self,
        prefix: &'a str,
        after: Option<&'a str>,
        limit: usize,
    ) -> IndexFuture<'a, ScanPage> {
        self.inner.scan(prefix, after, limit)
    }
}

impl WritePipeline for HandlerGrantPipeline {
    fn set_async<'a>(
        &'a self,
        path: &'a str,
        hash: Hash,
        ctx: EmitContext,
    ) -> PipelineFuture<'a, CascadeResult> {
        Box::pin(async move {
            match self.admit(path).await {
                Ok(grant) => {
                    self.inner
                        .set_async(path, hash, self.attributed(ctx, grant))
                        .await
                }
                Err(refused) => refused,
            }
        })
    }

    fn set_carrying_async<'a>(
        &'a self,
        path: &'a str,
        hash: Hash,
        ctx: EmitContext,
        carried: &'a HashMap<Hash, Entity>,
        binds: &'a HashSet<Hash>,
    ) -> PipelineFuture<'a, CascadeResult> {
        Box::pin(async move {
            match self.admit(path).await {
                Ok(grant) => {
                    self.inner
                        .set_carrying_async(path, hash, self.attributed(ctx, grant), carried, binds)
                        .await
                }
                Err(refused) => refused,
            }
        })
    }

    /// Runs the keepers; binds nothing itself (each keeper's own writes go
    /// through its own pipeline).
    fn keep_before_bind_async<'a>(
        &'a self,
        path: &'a str,
        hash: Hash,
        carried: &'a HashMap<Hash, Entity>,
        binds: &'a HashSet<Hash>,
    ) -> PipelineFuture<'a, Vec<PreBindRelease>> {
        self.inner
            .keep_before_bind_async(path, hash, carried, binds)
    }

    /// Runs the arrival passes over bindings already committed; writes nothing
    /// itself.
    fn merge_committed_async<'a>(
        &'a self,
        applied: &'a [(String, Hash)],
    ) -> PipelineFuture<'a, ()> {
        self.inner.merge_committed_async(applied)
    }

    fn remove_async<'a>(
        &'a self,
        path: &'a str,
        ctx: EmitContext,
    ) -> PipelineFuture<'a, (Option<Hash>, CascadeResult)> {
        Box::pin(async move {
            match self.admit(path).await {
                Ok(grant) => {
                    self.inner
                        .remove_async(path, self.attributed(ctx, grant))
                        .await
                }
                Err(refused) => (None, refused),
            }
        })
    }

    fn compare_and_swap_async<'a>(
        &'a self,
        path: &'a str,
        expected: Hash,
        new_hash: Hash,
        ctx: EmitContext,
    ) -> PipelineFuture<'a, Result<CascadeResult, CasError>> {
        Box::pin(async move {
            match self.admit(path).await {
                Ok(grant) => {
                    self.inner
                        .compare_and_swap_async(
                            path,
                            expected,
                            new_hash,
                            self.attributed(ctx, grant),
                        )
                        .await
                }
                Err(refused) => Err(CasError::Refused(Box::new(refused))),
            }
        })
    }

    fn compare_and_remove_async<'a>(
        &'a self,
        path: &'a str,
        expected: Hash,
        ctx: EmitContext,
    ) -> PipelineFuture<'a, Result<(Hash, CascadeResult), CasError>> {
        Box::pin(async move {
            match self.admit(path).await {
                Ok(grant) => {
                    self.inner
                        .compare_and_remove_async(path, expected, self.attributed(ctx, grant))
                        .await
                }
                Err(refused) => Err(CasError::Refused(Box::new(refused))),
            }
        })
    }

    fn compare_and_create_async<'a>(
        &'a self,
        path: &'a str,
        new_hash: Hash,
        ctx: EmitContext,
    ) -> PipelineFuture<'a, Result<CascadeResult, CasError>> {
        Box::pin(async move {
            match self.admit(path).await {
                Ok(grant) => {
                    self.inner
                        .compare_and_create_async(path, new_hash, self.attributed(ctx, grant))
                        .await
                }
                Err(refused) => Err(CasError::Refused(Box::new(refused))),
            }
        })
    }
}

/// ⛔ **LOCAL-FILES LF-2: a root is mounted only where this grant covers it**,
/// judged by the grant this pipeline judges each write by, so a root is
/// mounted exactly when its writes would land. Covered means CONTAINED: the
/// entries LF-2 requires, read as a token of this grant's shape, attenuate
/// from it (`is_attenuated`, the containment every chain link is judged by),
/// so an `exclude` inside the prefix leaves the root uncovered rather than
/// half-mounted. No valid grant covers nothing.
#[cfg(all(feature = "local-files", not(target_arch = "wasm32")))]
#[async_trait::async_trait]
impl entity_local_files::RootCover for HandlerGrantPipeline {
    async fn covers(&self, entries: Vec<entity_capability::GrantEntry>) -> Result<bool, String> {
        let Some(grant) = self.grant().await? else {
            return Ok(false);
        };
        let mut wanted = grant.clone();
        wanted.grants = entries;
        Ok(entity_capability::is_attenuated(
            &wanted,
            &grant,
            &self.local_pid,
        ))
    }
}
