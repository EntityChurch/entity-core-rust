//! `DispatchHandle` — a cloneable, arm-agnostic **dispatch** handle for
//! app-tier flows that make several L1 calls in a row from a spawned task.
//!
//! The app library's `WriterHandle` is the write-side twin and the reason
//! this shape is already blessed here: an app-tier writer that must survive
//! being moved into a future cannot hold `&Peers`, so it owns the transport
//! instead (`Arc<PeerShared>` on Direct, `Rc<WorkerProxy>` on Worker). That
//! handle is deliberately **fire-and-forget and write-only**, which is enough
//! for an event-log append and not enough for a *conversation*: a flow that
//! reads a result and then dispatches again — list, then read each row; fetch a
//! blob, then fetch the chunks it names — has to await, and it has to still be
//! dispatching after the first `.await` point.
//!
//! Every `Peers` L1 method already returns an **owning** future; what none of
//! them gives you is a way to make the *second* call, because that needs
//! `&Peers` again and the borrow is long gone. Existing multi-step flows work
//! around it by being pumped from the frame loop with a fresh `&Peers` each
//! frame (`MeetSession`, `ChatDelivery`) — a state machine per flow, and the
//! shape AP21 names as a footgun (a pump cannot detect its own changes by
//! diffing around itself). This handle is the alternative for flows that are
//! genuinely sequential rather than reactive: hold it, `.await` in a straight
//! line, and let the arm difference stay in one file.
//!
//! Construct via the app's `Peers::dispatch_handle`, or — on a host with no
//! façade — straight from the peer: `DispatchHandle::Direct(ctx)`. That second
//! road is the point of this crate being a package (`DESIGN-2026-11-27-a` §1).
//!
//! ⭐ **The one transport switch** (core-rust `-09-h` step 1): the forms a write
//! engine and an awaited read need — [`DispatchHandle::put_over`],
//! [`DispatchHandle::remove_over`], [`DispatchHandle::load_at`], the content
//! forms — are here, on both arms, so no host keeps a second arm enum for them.
//! ⛔ Every write here returns a future. A **detached** write (fire-and-forget)
//! needs a spawner, which this crate does not have (§lib): that form belongs
//! to the host, beside its spawner, and is to be named `*_detached` so a
//! dropped future here is never mistaken for one.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use entity_entity::Entity;
use entity_handler::{ExecuteOptions, HandlerResult};
use entity_hash::Hash;

#[cfg(target_arch = "wasm32")]
use entity_wasm_worker_proxy::{WebTransport, WorkerProxy};
#[cfg(target_arch = "wasm32")]
use std::rc::Rc;

/// A future this handle returns. Non-`Send` on wasm (the Worker arm holds
/// `Rc`s and everything runs on the main thread), `Send` on native so a
/// `tokio::spawn` can take it.
#[cfg(not(target_arch = "wasm32"))]
pub type DispatchFuture<T> = Pin<Box<dyn Future<Output = Result<T, String>> + Send>>;
#[cfg(target_arch = "wasm32")]
pub type DispatchFuture<T> = Pin<Box<dyn Future<Output = Result<T, String>>>>;

/// Sleep, on whichever runtime this is. Exists for **caller-owned retry**
/// (§7.2.1): the §6.5 establisher runs exactly one negotiation and never
/// retries it, so a caller whose first cross-peer dispatch loses the
/// establishment race must try again — and a retry with no gap just loses it
/// faster. `ChatDelivery` gets this for free from its 5 Hz poll; a one-shot
/// flow has to ask for it.
///
/// Wasm: `setTimeout` via the window. With no window (a worker context — where
/// today's `DispatchHandle::Worker` does not run, since the proxy lives on the
/// main thread) this returns immediately rather than hanging, which degrades a
/// retry loop to a tight one instead of a deadlock.
#[cfg(not(target_arch = "wasm32"))]
pub async fn delay_ms(ms: u32) {
    tokio::time::sleep(std::time::Duration::from_millis(ms as u64)).await;
}

#[cfg(target_arch = "wasm32")]
pub async fn delay_ms(ms: u32) {
    let Some(window) = web_sys::window() else {
        return;
    };
    let promise = js_sys::Promise::new(&mut |resolve, _reject| {
        let _ = window.set_timeout_with_callback_and_timeout_and_arguments_0(&resolve, ms as i32);
    });
    // A dropped rejecting promise reloads the whole app (`index.html`'s
    // `unhandledrejection` guard), so this is consumed, never `let _ = promise`.
    let _ = wasm_bindgen_futures::JsFuture::from(promise).await;
}

#[derive(Clone)]
pub enum DispatchHandle {
    /// Direct arm: the peer's own `PeerContext`, whose L1 methods already
    /// return owning futures. A write it answers `Ok` is kept: the store
    /// commits a dispatch's writes before the dispatch answers.
    Direct(Arc<entity_sdk::PeerContext>),
    /// Worker arm: the proxy plus the peer whose tree/dispatcher the calls
    /// address. Mirrors `WorkerPeerStore`'s own wire conversion — same
    /// `WireEntity`/`WireExecuteOptions` round-trip, so `included` survives
    /// (the worker protocol carries it in both directions, which is what makes
    /// a content pull possible on this arm at all).
    #[cfg(target_arch = "wasm32")]
    Worker {
        proxy: Rc<WorkerProxy<WebTransport>>,
        peer_id: String,
    },
    /// ⭐ **The same peer, and no dispatch through it may open a connection** (DX §19-4, `B-343`).
    /// Every [`execute`](Self::execute) carries the kernel's `open_connection_only` mark (core `-I`,
    /// `EXTENSION-NETWORK` §10.4, `K-82`), which every sub-dispatch inherits: a local
    /// `revision:pull` made through it fetches from the remote only over a session already open. A
    /// marked dispatch that finds none answers `503 no_open_connection` and sends nothing
    /// ([`crate::remote_read::RemoteReadError::NoOpenLink`]). What a run that must not dial holds,
    /// so the rule is the handle's and not a check each call site has to remember. Made by
    /// [`open_only`](Self::open_only); local writes through it are the inner arm's.
    OpenOnly(Box<DispatchHandle>),
}

impl DispatchHandle {
    /// This handle, with every dispatch through it marked `open_connection_only` (see
    /// [`DispatchHandle::OpenOnly`]). Idempotent.
    pub fn open_only(&self) -> DispatchHandle {
        match self {
            DispatchHandle::OpenOnly(_) => self.clone(),
            other => DispatchHandle::OpenOnly(Box::new(other.clone())),
        }
    }

    /// The local peer these calls act as — the id a counterpart sees, and the
    /// peer whose pool, grants and routes the dispatch rides.
    pub fn local_peer_id(&self) -> String {
        match self {
            DispatchHandle::Direct(ctx) => ctx.peer_id().to_string(),
            #[cfg(target_arch = "wasm32")]
            DispatchHandle::Worker { peer_id, .. } => peer_id.clone(),
            DispatchHandle::OpenOnly(inner) => inner.local_peer_id(),
        }
    }

    /// One L1 `execute`. A local target is a bare handler URI
    /// (`system/content`); a remote one is `entity://{peer}/system/content`
    /// and resolves through the connection pool — over whatever transport
    /// reaches it.
    pub fn execute(
        &self,
        handler_uri: String,
        operation: String,
        params: Entity,
        opts: ExecuteOptions,
    ) -> DispatchFuture<HandlerResult> {
        match self {
            DispatchHandle::Direct(ctx) => {
                let fut = ctx.execute(handler_uri, operation, params, opts);
                Box::pin(async move { fut.await.map_err(|e| e.to_string()) })
            }
            #[cfg(target_arch = "wasm32")]
            DispatchHandle::Worker { proxy, peer_id } => {
                let (proxy, peer_id) = (proxy.clone(), peer_id.clone());
                Box::pin(async move {
                    let wire_params = entity_wasm_worker_protocol::WireEntity::from(params);
                    let wire_opts = entity_wasm_worker_protocol::WireExecuteOptions::from(&opts);
                    let wire_result = proxy
                        .execute(peer_id, handler_uri, operation, wire_params, wire_opts)
                        .await
                        .map_err(|e| format!("proxy.execute: {e:?}"))?;
                    HandlerResult::try_from(wire_result)
                        .map_err(|e| format!("WireHandlerResult→HandlerResult: {e}"))
                })
            }
            DispatchHandle::OpenOnly(inner) => {
                let mut opts = opts;
                opts.open_connection_only = true;
                inner.execute(handler_uri, operation, params, opts)
            }
        }
    }

    /// Write `entity` at `path` in the **local** peer's tree, awaited. Uses each
    /// arm's own put (not a hand-rolled `system/tree:put` execute) so the
    /// Direct arm's generation bump and the Worker arm's cache-reflection wait
    /// both still happen — the two things a raw dispatch would silently skip.
    pub fn put(&self, path: String, entity: Entity) -> DispatchFuture<()> {
        match self {
            DispatchHandle::Direct(ctx) => {
                let fut = ctx.put(path, entity);
                Box::pin(async move { fut.await.map(|_| ()).map_err(|e| e.to_string()) })
            }
            #[cfg(target_arch = "wasm32")]
            DispatchHandle::Worker { proxy, peer_id } => {
                let (proxy, peer_id) = (proxy.clone(), peer_id.clone());
                Box::pin(async move {
                    let wire = entity_wasm_worker_protocol::WireEntity::from(entity);
                    proxy
                        .put_and_wait_for_cache(peer_id, path, wire, 5_000)
                        .await
                        .map_err(|e| format!("proxy.put_and_wait_for_cache: {e:?}"))?;
                    Ok(())
                })
            }
            DispatchHandle::OpenOnly(inner) => inner.put(path, entity),
        }
    }

    /// [`Self::put`] **answered once the owning store took it**, without the Worker arm's wait for
    /// its mirror. What a detached write and an ordering write want: the mirror wait matches on the
    /// write's own hash, so a second write to the same path that lands first makes it time out and
    /// report a kept write as failed. Direct: the same dispatched put as [`Self::put`]; a halted
    /// consumer is logged, the write kept. Worker: `proxy.put`.
    pub fn put_without_mirror_wait(&self, path: String, entity: Entity) -> DispatchFuture<()> {
        match self {
            DispatchHandle::Direct(ctx) => {
                let fut = ctx.put(path.clone(), entity);
                Box::pin(async move {
                    match fut.await {
                        Ok((_, entity_sdk::WriteOutcome::Committed)) => Ok(()),
                        Ok((_, halted)) => {
                            tracing::warn!(?halted, path = %path, "dispatch: put landed, a consumer halted");
                            Ok(())
                        }
                        Err(e) => Err(format!("direct put {path}: {e}")),
                    }
                })
            }
            #[cfg(target_arch = "wasm32")]
            DispatchHandle::Worker { proxy, peer_id } => {
                let (proxy, pid) = (proxy.clone(), peer_id.clone());
                Box::pin(async move {
                    let wire = entity_wasm_worker_protocol::WireEntity::from(entity);
                    proxy
                        .put(pid, path.clone(), wire)
                        .await
                        .map(|_| ())
                        .map_err(|e| format!("worker put {path}: {e:?}"))
                })
            }
            DispatchHandle::OpenOnly(inner) => inner.put_without_mirror_wait(path, entity),
        }
    }

    /// Wait until every write this peer took **outside** a dispatch is kept: an
    /// L0 `seed_write`, a `WriterHandle` write. A dispatched write needs none of
    /// this, since it answers only once it is committed. What a surface awaits
    /// before telling the person a reload is safe (`B-153` H5): a reload loses
    /// whatever the store still queues. The Worker arm: every write reaches the
    /// worker as a request the host answers only after the SDK's dispatched put
    /// returns `Committed`, and OPFS is write-behind with *"a dispatched write
    /// [saved] before it answers"* (core), so there is nothing left
    /// to wait for here (`B-176`, verified). An in-memory store has
    /// nothing to keep.
    pub async fn keep(&self) -> Result<(), String> {
        #[cfg(any(test, feature = "test-rig"))]
        if let Some(why) = keep_test::failing() {
            return Err(why);
        }
        // A `WriterHandle` write still in flight is invisible to the store's
        // keep until it is answered (`B-178` step 5): wait for those first.
        if !crate::fence::all_kept(crate::fence::in_flight()).await {
            return Err("saving to this device failed: a write was refused".into());
        }
        let mut arm = self;
        while let DispatchHandle::OpenOnly(inner) = arm {
            arm = inner;
        }
        // The Worker arm falls through on wasm.
        if let DispatchHandle::Direct(ctx) = arm {
            return ctx
                .keep()
                .await
                .map_err(|e| format!("saving to this device failed: {e}"));
        }
        Ok(())
    }

    /// Unbind `path` in the **local** peer's tree, awaited — [`Self::put`]'s
    /// twin. On Direct it is the SDK's dispatched remove, which answers once
    /// the remove is committed. It was an L0 store remove that resolved at
    /// once: a "settled" that a reload could undo.
    pub fn remove(&self, path: String) -> DispatchFuture<()> {
        let removing = self.remove_reporting(path);
        Box::pin(async move { removing.await.map(|_| ()) })
    }

    /// [`Self::remove`], keeping what both arms report: `Ok(true)` *removed*,
    /// `Ok(false)` *nothing was there*. What the shell's `rm` says (`B-170`).
    pub fn remove_reporting(&self, path: String) -> DispatchFuture<bool> {
        match self {
            DispatchHandle::Direct(ctx) => {
                let ctx = ctx.clone();
                Box::pin(async move { ctx.remove(&path).await.map_err(|e| e.to_string()) })
            }
            #[cfg(target_arch = "wasm32")]
            DispatchHandle::Worker { proxy, peer_id } => {
                let (proxy, peer_id) = (proxy.clone(), peer_id.clone());
                Box::pin(async move {
                    proxy
                        .remove(peer_id, path)
                        .await
                        .map_err(|e| format!("proxy.remove: {e:?}"))
                })
            }
            DispatchHandle::OpenOnly(inner) => inner.remove_reporting(path),
        }
    }

    /// **A write bound to what was read** (`B-178`): it lands only if `path`
    /// is still bound to `expected`, or is still unbound when `expected` is
    /// `None` (CAS-create). Anything else answers [`Over::Moved`] and writes
    /// nothing. The write engine's step; a caller wants its loop, which
    /// re-reads and re-applies, rather than this.
    ///
    /// Direct: the dispatched `put_cas`, whose `expected_hash` the tree
    /// handler checks under the write (`409` = [`Over::Moved`]). Worker:
    /// `proxy.put_cas`.
    pub fn put_over(
        &self,
        path: String,
        entity: Entity,
        expected: Option<Hash>,
    ) -> DispatchFuture<Over> {
        match self {
            DispatchHandle::Direct(ctx) => {
                let fut = ctx.put_cas(path.clone(), entity, expected);
                Box::pin(async move {
                    match fut.await {
                        Ok((_, entity_sdk::WriteOutcome::Committed)) => Ok(Over::Bound),
                        Ok((_, halted)) => {
                            tracing::warn!(?halted, path = %path, "dispatch: bound put landed, a consumer halted");
                            Ok(Over::Bound)
                        }
                        Err(entity_sdk::SdkError::Conflict { .. }) => Ok(Over::Moved),
                        Err(e) => Err(format!("direct put {path}: {e}")),
                    }
                })
            }
            #[cfg(target_arch = "wasm32")]
            DispatchHandle::Worker { proxy, peer_id } => {
                let (proxy, pid) = (proxy.clone(), peer_id.clone());
                Box::pin(async move {
                    let wire = entity_wasm_worker_protocol::WireEntity::from(entity);
                    let expected = entity_wasm_worker_protocol::WireHash::from(
                        expected.unwrap_or_else(Hash::zero),
                    );
                    match proxy.put_cas(pid, path.clone(), wire, expected).await {
                        Ok(Ok(_)) => Ok(Over::Bound),
                        Ok(Err(_moved)) => Ok(Over::Moved),
                        Err(e) => Err(format!("worker put {path}: {e:?}")),
                    }
                })
            }
            DispatchHandle::OpenOnly(inner) => inner.put_over(path, entity, expected),
        }
    }

    /// **A remove bound to what was read** (`B-184`): it lands only while
    /// `path` is still bound to `expected`; bound to anything else, or to
    /// nothing, it answers [`Over::Moved`] and removes nothing.
    ///
    /// Direct: the dispatched `remove_cas` (`409` = [`Over::Moved`]).
    /// Worker: `proxy.remove_cas`.
    pub fn remove_over(&self, path: String, expected: Hash) -> DispatchFuture<Over> {
        match self {
            DispatchHandle::Direct(ctx) => {
                let fut = ctx.remove_cas(&path, expected);
                Box::pin(async move {
                    match fut.await {
                        Ok(()) => Ok(Over::Bound),
                        Err(entity_sdk::SdkError::Conflict { .. }) => Ok(Over::Moved),
                        Err(e) => Err(format!("direct remove {path}: {e}")),
                    }
                })
            }
            #[cfg(target_arch = "wasm32")]
            DispatchHandle::Worker { proxy, peer_id } => {
                let (proxy, pid) = (proxy.clone(), peer_id.clone());
                Box::pin(async move {
                    let expected = entity_wasm_worker_protocol::WireHash::from(expected);
                    match proxy.remove_cas(pid, path.clone(), expected).await {
                        Ok(None) => Ok(Over::Bound),
                        Ok(Some(_moved)) => Ok(Over::Moved),
                        Err(e) => Err(format!("worker remove {path}: {e:?}")),
                    }
                })
            }
            DispatchHandle::OpenOnly(inner) => inner.remove_over(path, expected),
        }
    }

    /// The entity at `path`, read with an await wherever its body may be on
    /// disk — **the arm-agnostic read for a caller that can await**. Direct:
    /// the binding, then the body (`StoreAccess::load`), so a large body the
    /// store keeps on disk is read rather than answered `None` (`B-153`).
    /// Worker: the worker's own tree `get` (OPFS reads a large body in place).
    /// `Ok(None)` = nothing bound at `path`. ⛔ `Err` = bound, and it could not
    /// be read — say *could not be read*, never *absent*.
    pub async fn load_at(&self, path: &str) -> entity_store::LoadResult {
        match self {
            DispatchHandle::Direct(ctx) => ctx.store().load(path).await,
            #[cfg(target_arch = "wasm32")]
            DispatchHandle::Worker { proxy, peer_id } => {
                match proxy.get(peer_id.clone(), path.to_string()).await {
                    Ok(Some(wire)) => Entity::try_from(wire).map(Some).map_err(|e| {
                        entity_store::StoreError::Internal(format!(
                            "the worker's entity did not decode: {e}"
                        ))
                    }),
                    Ok(None) => Ok(None),
                    Err(e) => Err(entity_store::StoreError::Internal(format!(
                        "the worker did not answer: {e}"
                    ))),
                }
            }
            DispatchHandle::OpenOnly(inner) => Box::pin(inner.load_at(path)).await,
        }
    }

    /// ⭐ **Every binding under `prefix`, at any depth, read awaited** — the deep
    /// listing a flow that must not miss a descendant makes (`B-193` R6). Walked
    /// over the L1 `list` one level at a time: a child with a hash is a binding,
    /// and a child with `has_children` is listed in turn, so a section with no
    /// page of its own is walked through rather than missed.
    ///
    /// `(path, hash)`, sorted by path. `Err` = a level could not be listed, and
    /// the caller says so rather than acting on part of the set.
    pub async fn bound_paths_under(&self, prefix: &str) -> Result<Vec<(String, Hash)>, String> {
        let mut out = Vec::new();
        let mut levels = vec![if prefix.ends_with('/') {
            prefix.to_string()
        } else {
            format!("{prefix}/")
        }];
        while let Some(level) = levels.pop() {
            for (path, hash, has_children) in self.children_at(&level).await? {
                if let Some(h) = hash {
                    out.push((path.clone(), h));
                }
                if has_children {
                    levels.push(format!("{path}/"));
                }
            }
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(out)
    }

    /// One level of [`Self::bound_paths_under`]: the L1 `list`, rooted paths.
    async fn children_at(&self, level: &str) -> Result<Vec<(String, Option<Hash>, bool)>, String> {
        match self {
            DispatchHandle::Direct(ctx) => Ok(ctx
                .list(level)
                .await
                .map_err(|e| format!("list {level}: {e}"))?
                .into_iter()
                .map(|e| (format!("{level}{}", e.name), e.hash, e.has_children))
                .collect()),
            #[cfg(target_arch = "wasm32")]
            DispatchHandle::Worker { proxy, peer_id } => proxy
                .list(peer_id.clone(), level.to_string())
                .await
                .map_err(|e| format!("list {level}: {e:?}"))?
                .into_iter()
                .map(|w| {
                    let hash = match &w.content_hash {
                        Some(h) => Some(Hash::try_from(h).map_err(|e| format!("{}: {e}", w.path))?),
                        None => None,
                    };
                    Ok((w.path, hash, w.has_children))
                })
                .collect(),
            DispatchHandle::OpenOnly(inner) => Box::pin(inner.children_at(level)).await,
        }
    }

    /// Store a **content-addressed entity with no tree binding** — a
    /// `system/content/blob` or `system/content/chunk` behind a pointer. A
    /// pointer names a blob by hash and nothing else, so a tree key would
    /// invent a second address; the content store is content-addressed, so
    /// this is idempotent.
    ///
    /// **Answered**: `Ok` once the store holds it, so nothing can bind a path
    /// to bytes not yet kept (`B-165`). Direct: `put_content_async`, scoped and
    /// kept before it answers. Worker: the proxy's `content_put`, which the
    /// host answers after the put is kept (K-55).
    pub async fn content_put_kept(&self, entity: Entity) -> Result<(), String> {
        match self {
            DispatchHandle::Direct(ctx) => ctx
                .store()
                .put_content_async(entity)
                .await
                .map(|_| ())
                .map_err(|e| e.to_string()),
            #[cfg(target_arch = "wasm32")]
            DispatchHandle::Worker { proxy, peer_id } => {
                let wire = entity_wasm_worker_protocol::WireEntity::from(entity);
                proxy
                    .content_put(peer_id.clone(), wire)
                    .await
                    .map(|_| ())
                    .map_err(|e| format!("the worker did not keep it: {e}"))
            }
            DispatchHandle::OpenOnly(inner) => Box::pin(inner.content_put_kept(entity)).await,
        }
    }

    /// Whether the synchronous content reads ([`Self::content_get`],
    /// [`Self::content_has`]) can see what this arm holds. Direct: yes.
    /// Worker: no, the store is in the worker; ask with an await
    /// ([`Self::content_load`], [`Self::content_held`]) and never read their
    /// `None` / `false` as absent.
    pub fn answers_content_sync(&self) -> bool {
        match self {
            DispatchHandle::Direct(_) => true,
            #[cfg(target_arch = "wasm32")]
            DispatchHandle::Worker { .. } => false,
            DispatchHandle::OpenOnly(inner) => inner.answers_content_sync(),
        }
    }

    /// A content-addressed entity by hash, synchronously. `None` on the Worker
    /// arm ([`Self::answers_content_sync`]), and `None` on Direct when the blob
    /// is not held — **or is held and still being read**. Those are the same
    /// value and different facts; a caller that must tell them apart asks
    /// [`Self::content_has`] or awaits [`Self::content_load`].
    pub fn content_get(&self, hash: &Hash) -> Option<Entity> {
        match self {
            DispatchHandle::Direct(ctx) => ctx.store().get_by_hash(hash),
            #[cfg(target_arch = "wasm32")]
            DispatchHandle::Worker { .. } => None,
            DispatchHandle::OpenOnly(inner) => inner.content_get(hash),
        }
    }

    /// [`Self::content_get`] for a caller that can await: reads a held large
    /// body the store keeps on disk. Worker: the proxy's `content_get` (`B-72`).
    /// ⛔ `Err` is *held and could not be read* — never treat it as absent,
    /// which invites a write over it.
    pub async fn content_load(&self, hash: &Hash) -> entity_store::LoadResult {
        match self {
            DispatchHandle::Direct(ctx) => ctx.store().load_by_hash(hash).await,
            #[cfg(target_arch = "wasm32")]
            DispatchHandle::Worker { proxy, peer_id } => {
                match proxy.content_get(peer_id.clone(), (*hash).into()).await {
                    Ok(Some(wire)) => Entity::try_from(wire).map(Some).map_err(|e| {
                        entity_store::StoreError::Internal(format!(
                            "the worker's entity did not decode: {e}"
                        ))
                    }),
                    Ok(None) => Ok(None),
                    Err(e) => Err(entity_store::StoreError::Internal(format!(
                        "the worker did not answer: {e}"
                    ))),
                }
            }
            DispatchHandle::OpenOnly(inner) => Box::pin(inner.content_load(hash)).await,
        }
    }

    /// [`Self::content_has`] for a caller that can await, and the only form
    /// the Worker arm answers (the proxy's `content_has`). `Err` = no answer:
    /// never read it as *not held*.
    pub async fn content_held(&self, hash: &Hash) -> Result<bool, String> {
        match self {
            DispatchHandle::Direct(_) => Ok(self.content_has(hash)),
            #[cfg(target_arch = "wasm32")]
            DispatchHandle::Worker { proxy, peer_id } => proxy
                .content_has(peer_id.clone(), (*hash).into())
                .await
                .map_err(|e| format!("the worker did not answer: {e}")),
            DispatchHandle::OpenOnly(inner) => Box::pin(inner.content_held(hash)).await,
        }
    }

    /// Whether this peer holds `hash`, without reading the body. Ask this,
    /// never `content_get(..).is_none()`: a held large body need not be in
    /// memory, and *not in memory* read as *not held* is a fetch for bytes we
    /// already have. `false` on the Worker arm, which cannot answer
    /// synchronously: there ask [`Self::content_held`].
    pub fn content_has(&self, hash: &Hash) -> bool {
        match self {
            DispatchHandle::Direct(ctx) => ctx.store().has_content(hash),
            #[cfg(target_arch = "wasm32")]
            DispatchHandle::Worker { .. } => false,
            DispatchHandle::OpenOnly(inner) => inner.content_has(hash),
        }
    }

    /// Binding-safe reclaim, awaited: drop the blob `hash` **iff** no live path
    /// still binds it (`PeerContext::content_remove`; a live set it cannot read
    /// keeps the blob, `K-57`). `None` where this arm does not reclaim: the
    /// Worker arm has no proxy verb for it, and its growth is bounded by kernel
    /// GC. The fire-and-forget form is the host's, since it needs a spawner.
    pub async fn content_remove(&self, hash: Hash) -> Option<entity_sdk::ContentRemoveOutcome> {
        match self {
            DispatchHandle::Direct(ctx) => Some(ctx.content_remove(&hash).await),
            #[cfg(target_arch = "wasm32")]
            DispatchHandle::Worker { .. } => None,
            DispatchHandle::OpenOnly(inner) => Box::pin(inner.content_remove(hash)).await,
        }
    }
}

/// [`DispatchHandle::put_over`]'s and [`DispatchHandle::remove_over`]'s answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Over {
    /// It landed over what was read.
    Bound,
    /// ⛔ The path is no longer what was read. Nothing was written.
    Moved,
}

/// A test's way to make [`DispatchHandle::keep`] fail, as a full disk makes it
/// fail in a browser (natively there is no write queue to keep).
/// Per thread, so it reaches only the test that set it.
#[cfg(any(test, feature = "test-rig"))]
pub mod keep_test {
    use std::cell::RefCell;

    thread_local! {
        static FAILING: RefCell<Option<String>> = const { RefCell::new(None) };
    }

    /// While the guard lives, every keep on this thread is `Err(why)`.
    pub fn fail_with(why: &str) -> Guard {
        FAILING.with(|f| *f.borrow_mut() = Some(why.to_string()));
        Guard
    }

    pub(super) fn failing() -> Option<String> {
        FAILING.with(|f| f.borrow().clone())
    }

    pub struct Guard;

    impl Drop for Guard {
        fn drop(&mut self) {
            FAILING.with(|f| *f.borrow_mut() = None);
        }
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use entity_store::testing::ColdBodiesStore;

    fn record(n: u8) -> Entity {
        Entity::new(
            "app/test/record",
            entity_ecf::to_ecf(&entity_ecf::Value::Integer(n.into())),
        )
        .expect("a record")
    }

    fn peer_over(store: Arc<ColdBodiesStore>) -> (DispatchHandle, String) {
        let ctx = Arc::new(
            entity_sdk::PeerContextBuilder::new()
                .generate_keypair()
                .content_store(store)
                .build()
                .expect("peer"),
        );
        let me = ctx.peer_id().to_string();
        (DispatchHandle::Direct(ctx), me)
    }

    /// ⛔ A write bound on a read that another write has since moved answers
    /// `Moved` and writes nothing; bound on what is there, it lands. Through
    /// `OpenOnly` too: a local write opens no connection.
    #[tokio::test(flavor = "current_thread")]
    async fn put_over_answers_moved_over_a_write_that_landed_since_and_writes_nothing() {
        let (handle, me) = peer_over(Arc::new(ColdBodiesStore::new()));
        let path = format!("/{me}/app/test/record");
        handle.put(path.clone(), record(1)).await.expect("seed");
        let read = record(1).content_hash;
        handle
            .put(path.clone(), record(2))
            .await
            .expect("the second writer");

        let over = handle
            .put_over(path.clone(), record(3), Some(read))
            .await
            .expect("answered");
        assert_eq!(over, Over::Moved);
        assert_eq!(
            handle.load_at(&path).await.unwrap().unwrap().content_hash,
            record(2).content_hash,
            "nothing written"
        );

        let over = handle
            .open_only()
            .put_over(path.clone(), record(3), Some(record(2).content_hash))
            .await;
        assert_eq!(over, Ok(Over::Bound));
        assert_eq!(
            handle.load_at(&path).await.unwrap().unwrap().content_hash,
            record(3).content_hash
        );

        let fresh = format!("/{me}/app/test/fresh");
        assert_eq!(
            handle.put_over(fresh.clone(), record(4), None).await,
            Ok(Over::Bound),
            "CAS-create on nothing"
        );
        assert_eq!(
            handle.put_over(fresh, record(5), None).await,
            Ok(Over::Moved),
            "CAS-create on something"
        );
    }

    /// [`DispatchHandle::remove_over`]: bound to something else, or to nothing,
    /// it removes nothing.
    #[tokio::test(flavor = "current_thread")]
    async fn remove_over_answers_moved_over_a_write_that_landed_since_and_removes_nothing() {
        let (handle, me) = peer_over(Arc::new(ColdBodiesStore::new()));
        let path = format!("/{me}/app/test/record");
        handle.put(path.clone(), record(1)).await.expect("seed");
        handle
            .put(path.clone(), record(2))
            .await
            .expect("the second writer");

        assert_eq!(
            handle
                .remove_over(path.clone(), record(1).content_hash)
                .await,
            Ok(Over::Moved)
        );
        assert!(
            handle.load_at(&path).await.unwrap().is_some(),
            "nothing removed"
        );
        assert_eq!(
            handle
                .remove_over(path.clone(), record(2).content_hash)
                .await,
            Ok(Over::Bound)
        );
        assert!(handle.load_at(&path).await.unwrap().is_none(), "removed");
        assert_eq!(
            handle.remove_over(path, record(2).content_hash).await,
            Ok(Over::Moved),
            "bound to nothing"
        );
    }

    /// `load_at` reads a body the store keeps cold, where the synchronous read
    /// cannot; a bound body that cannot be read is `Err`, never absent.
    #[tokio::test(flavor = "current_thread")]
    async fn load_at_reads_a_cold_body_and_an_unreadable_one_is_an_error_not_absent() {
        let store = Arc::new(ColdBodiesStore::new());
        let (handle, me) = peer_over(store.clone());
        let (cold, bad) = (record(1), record(2));
        store.make_cold(cold.content_hash);
        store.make_unreadable(bad.content_hash);
        let (cold_at, bad_at) = (
            format!("/{me}/app/test/cold"),
            format!("/{me}/app/test/bad"),
        );
        handle
            .put(cold_at.clone(), cold.clone())
            .await
            .expect("seed");
        handle.put(bad_at.clone(), bad).await.expect("seed");

        assert!(handle.content_has(&cold.content_hash), "held");
        let loads = store.loads();
        assert_eq!(
            handle.load_at(&cold_at).await.unwrap().unwrap().data,
            cold.data
        );
        assert!(store.loads() > loads, "read from the cold store");
        assert_eq!(
            handle
                .content_load(&cold.content_hash)
                .await
                .unwrap()
                .unwrap()
                .data,
            cold.data
        );
        assert!(
            handle.load_at(&bad_at).await.is_err(),
            "bound and unreadable is an error"
        );
        assert!(handle
            .load_at(&format!("/{me}/app/test/absent"))
            .await
            .unwrap()
            .is_none());
    }

    /// The deep listing walks through a section with no binding of its own.
    #[tokio::test(flavor = "current_thread")]
    async fn bound_paths_under_walks_through_a_section_with_no_binding_of_its_own() {
        let (handle, me) = peer_over(Arc::new(ColdBodiesStore::new()));
        let root = format!("/{me}/app/test/site");
        for (rel, n) in [("index", 1), ("a/b/deep", 2), ("a/page", 3)] {
            handle
                .put(format!("{root}/{rel}"), record(n))
                .await
                .expect("seed");
        }
        let found: Vec<String> = handle
            .open_only()
            .bound_paths_under(&root)
            .await
            .unwrap()
            .into_iter()
            .map(|(p, _)| p)
            .collect();
        assert_eq!(
            found,
            vec![
                format!("{root}/a/b/deep"),
                format!("{root}/a/page"),
                format!("{root}/index")
            ]
        );
    }

    /// A content write is held once answered, by hash, with no binding.
    #[tokio::test(flavor = "current_thread")]
    async fn content_put_kept_is_held_once_answered() {
        let (handle, _) = peer_over(Arc::new(ColdBodiesStore::new()));
        let e = record(9);
        assert!(!handle.content_has(&e.content_hash));
        handle.content_put_kept(e.clone()).await.expect("kept");
        assert!(handle.content_has(&e.content_hash));
        assert_eq!(handle.content_held(&e.content_hash).await, Ok(true));
        assert_eq!(
            handle.content_get(&e.content_hash).map(|g| g.data),
            Some(e.data)
        );
        assert!(handle.answers_content_sync());
    }
}
