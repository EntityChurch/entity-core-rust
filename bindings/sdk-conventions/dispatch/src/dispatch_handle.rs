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

pub use crate::error::DispatchError;

#[cfg(target_arch = "wasm32")]
use entity_wasm_worker_proxy::{WebTransport, WorkerProxy};
#[cfg(target_arch = "wasm32")]
use std::rc::Rc;

/// A future this handle returns. Non-`Send` on wasm (the Worker arm holds
/// `Rc`s and everything runs on the main thread), `Send` on native so a
/// `tokio::spawn` can take it.
#[cfg(not(target_arch = "wasm32"))]
pub type DispatchFuture<T> = Pin<Box<dyn Future<Output = Result<T, DispatchError>> + Send>>;
#[cfg(target_arch = "wasm32")]
pub type DispatchFuture<T> = Pin<Box<dyn Future<Output = Result<T, DispatchError>>>>;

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

/// `fut`, or `None` if `ms` passes first: a bound on a step that may never answer (a subscribe, a sync).
/// Here, beside [`delay_ms`], because every package that holds a doorbell or a pass needs it.
pub async fn within<F: std::future::Future>(ms: u32, fut: F) -> Option<F::Output> {
    use std::future::Future as _;
    use std::task::Poll;
    let mut fut = std::pin::pin!(fut);
    let mut timer = std::pin::pin!(delay_ms(ms));
    std::future::poll_fn(|cx| {
        if let Poll::Ready(v) = fut.as_mut().poll(cx) {
            return Poll::Ready(Some(v));
        }
        if timer.as_mut().poll(cx).is_ready() {
            return Poll::Ready(None);
        }
        Poll::Pending
    })
    .await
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
    /// in both directions: a result's always (what makes a content pull possible
    /// on this arm at all), a request's since protocol v22 (a workload apply's
    /// supplied description and stack, WORKLOAD §17.1).
    #[cfg(target_arch = "wasm32")]
    Worker {
        proxy: Rc<WorkerProxy<WebTransport>>,
        peer_id: String,
    },
    /// ⭐ **The same peer, and no dispatch through it may open a connection** (DX §19-4, `B-343`).
    /// Every [`execute`](Self::execute) carries the kernel's `open_connection_only` mark (`SDK-OPERATIONS`
    /// §4.1.4, `K-82`), which every sub-dispatch inherits: a local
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
    ///
    /// ⭐ **A remote refusal renews once and asks again** (browser-rust `B-421`). What this peer may do
    /// on `remote` is `remote`'s policy as it stood at the handshake, and a grant given AFTER it is in
    /// no token this peer holds: before this every SDK road (a lobby follow, a folder pull, a feed
    /// read) was refused for as long as the link lived, on both arms, and the next pass asked again
    /// under the same token. So a `403` answer here is followed by `connect:renew` (core §4.4: the
    /// grant `remote` gives NOW) and the same request once more. A refusal the renewal did not cure is
    /// `remote`'s word: that pair is quiet for [`REFUSAL_QUIET_MS`], and a `403` inside it passes
    /// straight through, so a refusal by design (a listing excluded, a member's log not granted) costs
    /// one renewal per window, not one per read. A `403` means nothing ran, so asking again is safe.
    pub fn execute(
        &self,
        handler_uri: String,
        operation: String,
        params: Entity,
        opts: ExecuteOptions,
    ) -> DispatchFuture<HandlerResult> {
        let Some(remote) = remote_of(&handler_uri) else {
            return self.execute_once(handler_uri, operation, params, opts);
        };
        let key = refusals::key(&self.local_peer_id(), &remote);
        if refusals::quiet(&key) {
            return self.execute_once(handler_uri, operation, params, opts);
        }
        let again = (
            handler_uri.clone(),
            operation.clone(),
            params.clone(),
            opts.clone(),
        );
        let first = self.execute_once(handler_uri, operation, params, opts);
        let this = self.clone();
        Box::pin(async move {
            let answer = first.await;
            if !refused(&answer) {
                return answer;
            }
            if let Err(e) = this.renew(remote.clone()).await {
                tracing::debug!(remote = %remote, error = %e, "dispatch: refused, and the renewal failed");
                refusals::note(&key);
                return answer;
            }
            let (handler_uri, operation, params, opts) = again;
            let answer = this
                .execute_once(handler_uri, operation, params, opts)
                .await;
            if refused(&answer) {
                refusals::note(&key);
            }
            answer
        })
    }

    /// One `execute`, as asked: no renewal ([`Self::execute`] is the one that heals).
    fn execute_once(
        &self,
        handler_uri: String,
        operation: String,
        params: Entity,
        opts: ExecuteOptions,
    ) -> DispatchFuture<HandlerResult> {
        match self {
            DispatchHandle::Direct(ctx) => {
                let fut = ctx.execute(handler_uri, operation, params, opts);
                Box::pin(async move {
                    fut.await
                        .map_err(|e| DispatchError::peer(e.to_string(), &e))
                })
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
                        .map_err(|e| DispatchError::worker(format!("proxy.execute: {e:?}")))?;
                    HandlerResult::try_from(wire_result).map_err(|e| {
                        DispatchError::decode(format!("WireHandlerResult→HandlerResult: {e}"))
                    })
                })
            }
            DispatchHandle::OpenOnly(inner) => {
                let mut opts = opts;
                opts.open_connection_only = true;
                inner.execute_once(handler_uri, operation, params, opts)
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
                Box::pin(async move {
                    fut.await
                        .map(|_| ())
                        .map_err(|e| DispatchError::peer(e.to_string(), &e))
                })
            }
            #[cfg(target_arch = "wasm32")]
            DispatchHandle::Worker { .. } => self.put_waiting(path, entity, 5_000),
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
                        Err(e) => Err(DispatchError::peer(format!("direct put {path}: {e}"), &e)),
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
                        .map_err(|e| DispatchError::worker(format!("worker put {path}: {e:?}")))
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
                Box::pin(async move {
                    ctx.remove(&path)
                        .await
                        .map_err(|e| DispatchError::peer(e.to_string(), &e))
                })
            }
            #[cfg(target_arch = "wasm32")]
            DispatchHandle::Worker { proxy, peer_id } => {
                let (proxy, peer_id) = (proxy.clone(), peer_id.clone());
                Box::pin(async move {
                    proxy
                        .remove(peer_id, path)
                        .await
                        .map_err(|e| DispatchError::worker(format!("proxy.remove: {e:?}")))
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
                        Err(e) => Err(DispatchError::peer(format!("direct put {path}: {e}"), &e)),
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
                        Err(e) => Err(DispatchError::worker(format!("worker put {path}: {e:?}"))),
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
                        Err(e) => Err(DispatchError::peer(
                            format!("direct remove {path}: {e}"),
                            &e,
                        )),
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
                        Err(e) => Err(DispatchError::worker(format!(
                            "worker remove {path}: {e:?}"
                        ))),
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

    /// [`Self::put`] with the Worker arm's wait for its mirror bounded by `timeout_ms` (the page's
    /// `put_and_wait`: a surface that shows the write next waits until its mirror holds it, and
    /// says how long it will). Direct: the dispatched put, as [`Self::put`]; `timeout_ms` is
    /// unused, the in-process tree being the mirror.
    pub fn put_waiting(&self, path: String, entity: Entity, timeout_ms: u32) -> DispatchFuture<()> {
        match self {
            DispatchHandle::Direct(_) => {
                let _ = timeout_ms;
                self.put(path, entity)
            }
            #[cfg(target_arch = "wasm32")]
            DispatchHandle::Worker { proxy, peer_id } => {
                let (proxy, peer_id) = (proxy.clone(), peer_id.clone());
                Box::pin(async move {
                    let wire = entity_wasm_worker_protocol::WireEntity::from(entity);
                    proxy
                        .put_and_wait_for_cache(peer_id, path, wire, timeout_ms)
                        .await
                        .map_err(|e| {
                            DispatchError::worker(format!("proxy.put_and_wait_for_cache: {e:?}"))
                        })?;
                    Ok(())
                })
            }
            DispatchHandle::OpenOnly(inner) => inner.put_waiting(path, entity, timeout_ms),
        }
    }

    /// ⭐ **Write `entity` at `path` only if nothing is bound there**, checked by the kernel under the
    /// write (CAS-create, `B-178`): `Ok(true)` seeded, `Ok(false)` already bound, nothing written.
    /// Direct: `put_cas` expecting nothing (`409` = `false`). Worker: `put_cas_and_wait_for_cache`,
    /// so a seed a surface reads on its first frame is in the mirror when this answers (the
    /// Phase-21 race); `timeout_ms` bounds that wait.
    pub fn put_if_absent(
        &self,
        path: String,
        entity: Entity,
        timeout_ms: u32,
    ) -> DispatchFuture<bool> {
        match self {
            DispatchHandle::Direct(ctx) => {
                let _ = timeout_ms;
                let fut = ctx.put_cas(path, entity, None);
                Box::pin(async move {
                    match fut.await {
                        Ok(_) => Ok(true),
                        Err(entity_sdk::SdkError::Conflict { .. }) => Ok(false),
                        Err(e) => Err(DispatchError::peer(format!("put_if_absent: {e}"), &e)),
                    }
                })
            }
            #[cfg(target_arch = "wasm32")]
            DispatchHandle::Worker { proxy, peer_id } => {
                let (proxy, peer_id) = (proxy.clone(), peer_id.clone());
                Box::pin(async move {
                    let wire = entity_wasm_worker_protocol::WireEntity::from(entity);
                    let zero = entity_wasm_worker_protocol::WireHash::from(Hash::zero());
                    match proxy
                        .put_cas_and_wait_for_cache(peer_id, path, wire, zero, timeout_ms)
                        .await
                        .map_err(|e| {
                            DispatchError::worker(format!(
                                "proxy.put_cas_and_wait_for_cache (put_if_absent): {e:?}"
                            ))
                        })? {
                        Ok(_) => Ok(true),
                        Err(_already_bound) => Ok(false),
                    }
                })
            }
            DispatchHandle::OpenOnly(inner) => inner.put_if_absent(path, entity, timeout_ms),
        }
    }

    /// L1 `system/query:find` on this peer. Direct: `PeerContext::query`. Worker: `proxy.query`,
    /// at full fidelity since PROTOCOL_VERSION=4 (`total`, `cursor`, each match's type).
    pub fn query(&self, expression: Entity) -> DispatchFuture<entity_sdk::QueryResults> {
        match self {
            DispatchHandle::Direct(ctx) => {
                let fut = ctx.query(expression);
                Box::pin(async move {
                    fut.await
                        .map_err(|e| DispatchError::peer(e.to_string(), &e))
                })
            }
            #[cfg(target_arch = "wasm32")]
            DispatchHandle::Worker { proxy, peer_id } => {
                let (proxy, peer_id) = (proxy.clone(), peer_id.clone());
                Box::pin(async move {
                    let wire = entity_wasm_worker_protocol::WireEntity::from(expression);
                    let results = proxy
                        .query(peer_id, wire)
                        .await
                        .map_err(|e| DispatchError::worker(format!("proxy.query: {e:?}")))?;
                    wire_query_results(results).map_err(DispatchError::decode)
                })
            }
            DispatchHandle::OpenOnly(inner) => inner.query(expression),
        }
    }

    /// L1 `system/query:count` on this peer. Direct: `PeerContext::count`. Worker: `proxy.count`.
    pub fn count(&self, expression: Entity) -> DispatchFuture<u64> {
        match self {
            DispatchHandle::Direct(ctx) => {
                let fut = ctx.count(expression);
                Box::pin(async move {
                    fut.await
                        .map_err(|e| DispatchError::peer(e.to_string(), &e))
                })
            }
            #[cfg(target_arch = "wasm32")]
            DispatchHandle::Worker { proxy, peer_id } => {
                let (proxy, peer_id) = (proxy.clone(), peer_id.clone());
                Box::pin(async move {
                    let wire = entity_wasm_worker_protocol::WireEntity::from(expression);
                    proxy
                        .count(peer_id, wire)
                        .await
                        .map_err(|e| DispatchError::worker(format!("proxy.count: {e:?}")))
                })
            }
            DispatchHandle::OpenOnly(inner) => inner.count(expression),
        }
    }

    /// Every handler manifest on this peer, sorted by `pattern`. ⚠ `pattern` is advertisement: to ask
    /// *is X installed*, use [`Self::discover_handler_bindings`].
    pub fn discover_handlers(&self) -> DispatchFuture<Vec<entity_sdk::HandlerInfo>> {
        match self {
            DispatchHandle::Direct(ctx) => {
                let fut = ctx.discover_handlers();
                Box::pin(async move {
                    fut.await
                        .map_err(|e| DispatchError::peer(e.to_string(), &e))
                })
            }
            #[cfg(target_arch = "wasm32")]
            DispatchHandle::Worker { .. } => {
                let bindings = self.discover_handler_bindings_from("proxy.discover_handlers");
                Box::pin(
                    async move { Ok(bindings.await?.into_iter().map(|(_, info)| info).collect()) },
                )
            }
            DispatchHandle::OpenOnly(inner) => inner.discover_handlers(),
        }
    }

    /// ⭐ Every handler on this peer keyed by its **binding**, the key a call resolves through (core
    /// §6.6, `K-28`). Direct: `PeerContext::discover_handler_bindings`. Worker: `proxy.discover_handlers`,
    /// whose `binding` the host fills since PROTOCOL_VERSION=14 (`K-29`).
    pub fn discover_handler_bindings(
        &self,
    ) -> DispatchFuture<Vec<(String, entity_sdk::HandlerInfo)>> {
        match self {
            DispatchHandle::Direct(ctx) => {
                let fut = ctx.discover_handler_bindings();
                Box::pin(async move {
                    fut.await
                        .map_err(|e| DispatchError::peer(e.to_string(), &e))
                })
            }
            #[cfg(target_arch = "wasm32")]
            DispatchHandle::Worker { .. } => {
                self.discover_handler_bindings_from("proxy.discover_handlers")
            }
            DispatchHandle::OpenOnly(inner) => inner.discover_handler_bindings(),
        }
    }

    /// The Worker arm's one handler listing, as `(binding, info)`, in the order the host sent.
    #[cfg(target_arch = "wasm32")]
    fn discover_handler_bindings_from(
        &self,
        what: &'static str,
    ) -> DispatchFuture<Vec<(String, entity_sdk::HandlerInfo)>> {
        let DispatchHandle::Worker { proxy, peer_id } = self else {
            unreachable!("called on the Worker arm only");
        };
        let (proxy, peer_id) = (proxy.clone(), peer_id.clone());
        Box::pin(async move {
            let wire = proxy
                .discover_handlers(peer_id)
                .await
                .map_err(|e| DispatchError::worker(format!("{what}: {e:?}")))?;
            Ok(wire
                .into_iter()
                .map(|w| {
                    (
                        w.binding,
                        entity_sdk::HandlerInfo {
                            pattern: w.pattern,
                            name: w.name,
                            operations: w.operations,
                        },
                    )
                })
                .collect())
        })
    }

    /// ⭐ **The immediate children of `prefix`, in `EXTENSION-TREE` §2's shape**: each child's rooted
    /// path, its hash when something is bound there, and whether it has descendants, so a
    /// directory-shaped child (no hash) is named. The L1 `list` on both arms: the same question,
    /// answered by the same handler.
    pub fn children(&self, prefix: String) -> DispatchFuture<Vec<Child>> {
        let handle = self.clone();
        Box::pin(async move {
            let level = if prefix.ends_with('/') {
                prefix
            } else {
                format!("{prefix}/")
            };
            Ok(handle
                .children_at(&level)
                .await
                .map_err(|text| DispatchError::Peer {
                    status: None,
                    code: None,
                    text,
                })?
                .into_iter()
                .map(|(path, hash, has_children)| Child {
                    path,
                    hash,
                    has_children,
                })
                .collect())
        })
    }

    /// Open a connection from this peer to the peer at `address`, pooled so every later dispatch to
    /// it reuses it; the remote peer's id. Direct: `PeerContext::connect_to`. Worker:
    /// `proxy.connect_peer`. ⛔ An [open-only](Self::open_only) handle refuses, having sent nothing:
    /// a connect IS opening a connection.
    pub fn connect_to(&self, address: String) -> DispatchFuture<String> {
        match self {
            DispatchHandle::Direct(ctx) => {
                let fut = ctx.connect_to(&address);
                Box::pin(async move {
                    fut.await
                        .map_err(|e| DispatchError::peer(e.to_string(), &e))
                })
            }
            #[cfg(target_arch = "wasm32")]
            DispatchHandle::Worker { proxy, peer_id } => {
                let (proxy, peer_id) = (proxy.clone(), peer_id.clone());
                Box::pin(async move {
                    let ok = proxy
                        .connect_peer(peer_id, address)
                        .await
                        .map_err(|e| DispatchError::worker(format!("proxy.connect_peer: {e:?}")))?;
                    Ok(ok.remote_peer_id)
                })
            }
            DispatchHandle::OpenOnly(_) => Box::pin(async move {
                Err(DispatchError::Peer {
                    status: Some(entity_handler::STATUS_UNAVAILABLE),
                    code: Some(entity_handler::CODE_NO_OPEN_CONNECTION.to_string()),
                    text: format!("connect_to({address}): an open-only handle opens no connection"),
                })
            }),
        }
    }

    /// Drop this peer's pooled connection to `remote`, so the next dial handshakes fresh (adopting a
    /// grant authored since). Idempotent. ⛔ **The eviction runs when the future is awaited, never when
    /// it is made**: on wasm an evicted connection is never closed, and an eager evict on every tick
    /// leaked a WebSocket per call until the browser refused new ones (199 in five minutes, 11-30).
    /// Direct: `PeerContext::disconnect`. Worker: `proxy.disconnect_peer`.
    pub fn disconnect(&self, remote: String) -> DispatchFuture<()> {
        match self {
            DispatchHandle::Direct(ctx) => {
                let ctx = ctx.clone();
                Box::pin(async move {
                    ctx.disconnect(&remote);
                    Ok(())
                })
            }
            #[cfg(target_arch = "wasm32")]
            DispatchHandle::Worker { proxy, peer_id } => {
                let (proxy, peer_id) = (proxy.clone(), peer_id.clone());
                Box::pin(async move {
                    proxy
                        .disconnect_peer(peer_id, remote)
                        .await
                        .map_err(|e| DispatchError::worker(format!("proxy.disconnect_peer: {e:?}")))
                })
            }
            DispatchHandle::OpenOnly(inner) => inner.disconnect(remote),
        }
    }

    /// ⭐ `connect:renew` (core §4.4): ask the already-connected `remote` for the grant its policy
    /// gives this peer now, and present it from here on; the renewed token's hash, hex. Direct:
    /// `PeerContext::renew`. Worker: `proxy.renew_peer`. Sends over the open session only, so an
    /// open-only handle passes it through.
    pub fn renew(&self, remote: String) -> DispatchFuture<String> {
        match self {
            DispatchHandle::Direct(ctx) => {
                let fut = ctx.renew(&remote);
                Box::pin(async move {
                    fut.await
                        .map(|h| h.to_hex())
                        .map_err(|e| DispatchError::peer(e.to_string(), &e))
                })
            }
            #[cfg(target_arch = "wasm32")]
            DispatchHandle::Worker { proxy, peer_id } => {
                let (proxy, peer_id) = (proxy.clone(), peer_id.clone());
                Box::pin(async move {
                    proxy
                        .renew_peer(peer_id, remote)
                        .await
                        .map_err(|e| DispatchError::worker(format!("proxy.renew_peer: {e:?}")))
                })
            }
            DispatchHandle::OpenOnly(inner) => inner.renew(remote),
        }
    }
}

/// How long a refusal that a renewal did not cure is taken as `remote`'s word ([`DispatchHandle::execute`]).
/// The page's app road waits the same (`ops::execute`'s, in the app).
pub const REFUSAL_QUIET_MS: f64 = 30_000.0;

/// The peer a handler URI addresses: `entity://{peer}/…` ⇒ `peer`; a bare (local) URI ⇒ `None`.
fn remote_of(handler_uri: &str) -> Option<String> {
    let (peer, _) = handler_uri.strip_prefix("entity://")?.split_once('/')?;
    (!peer.is_empty()).then(|| peer.to_string())
}

/// A `403`, answered or carried by the error.
fn refused(answer: &Result<HandlerResult, DispatchError>) -> bool {
    match answer {
        Ok(r) => r.status == entity_handler::STATUS_FORBIDDEN,
        Err(e) => e.status() == Some(entity_handler::STATUS_FORBIDDEN),
    }
}

/// The `(local, remote)` pairs a renewal did not cure, and since when. One map for the process: the
/// handle is cloned freely and holds no state of its own.
mod refusals {
    use std::collections::HashMap;
    use std::sync::{LazyLock, Mutex};

    static SEEN: LazyLock<Mutex<HashMap<String, f64>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));

    pub(super) fn key(local: &str, remote: &str) -> String {
        format!("{local}\u{1f}{remote}")
    }

    pub(super) fn quiet(key: &str) -> bool {
        let seen = SEEN.lock().unwrap_or_else(|p| p.into_inner());
        seen.get(key)
            .is_some_and(|at| now_ms() - at < super::REFUSAL_QUIET_MS)
    }

    pub(super) fn note(key: &str) {
        let now = now_ms();
        let mut seen = SEEN.lock().unwrap_or_else(|p| p.into_inner());
        seen.retain(|_, at| now - *at < super::REFUSAL_QUIET_MS);
        seen.insert(key.to_string(), now);
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn now_ms() -> f64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as f64)
            .unwrap_or(0.0)
    }

    #[cfg(target_arch = "wasm32")]
    fn now_ms() -> f64 {
        js_sys::Date::now()
    }
}

/// One child in [`DispatchHandle::children`]'s answer (`EXTENSION-TREE` §2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Child {
    /// The child's rooted path.
    pub path: String,
    /// What is bound AT `path`; `None` when it is directory-shaped (descendants, no binding).
    pub hash: Option<Hash>,
    /// Whether `path` has descendants. Independent of `hash`: a page can have sub-pages.
    pub has_children: bool,
}

/// The worker's query answer, in the SDK's shape.
#[cfg(target_arch = "wasm32")]
fn wire_query_results(
    wire: entity_wasm_worker_protocol::WireQueryResults,
) -> Result<entity_sdk::QueryResults, String> {
    let mut matches = Vec::with_capacity(wire.matches.len());
    for m in wire.matches {
        let hash = Hash::try_from(&m.content_hash).map_err(|e| format!("WireHash→Hash: {e}"))?;
        let (entity, entity_type) = match m.entity {
            Some(we) => {
                let ent = Entity::try_from(we).map_err(|e| format!("WireEntity→Entity: {e}"))?;
                let ty = ent.entity_type.clone();
                (Some(ent), ty)
            }
            None => (None, m.entity_type),
        };
        matches.push(entity_sdk::QueryMatch {
            path: m.path,
            content_hash: hash,
            entity_type,
            entity,
        });
    }
    Ok(entity_sdk::QueryResults {
        matches,
        has_more: wire.has_more,
        total: wire.total,
        cursor: wire.cursor,
    })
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

    /// [`DispatchHandle::put_if_absent`]: seeds an unbound path, and answers `false` over a bound one
    /// without writing; through `OpenOnly` too (a local write opens no connection).
    #[tokio::test(flavor = "current_thread")]
    async fn put_if_absent_seeds_once_and_never_writes_over_a_binding() {
        let (handle, me) = peer_over(Arc::new(ColdBodiesStore::new()));
        let path = format!("/{me}/app/test/seed");
        assert_eq!(
            handle.put_if_absent(path.clone(), record(1), 0).await,
            Ok(true)
        );
        assert_eq!(
            handle
                .open_only()
                .put_if_absent(path.clone(), record(2), 0)
                .await,
            Ok(false)
        );
        assert_eq!(
            handle.load_at(&path).await.unwrap().unwrap().content_hash,
            record(1).content_hash,
            "the seed stands"
        );
        handle
            .put_waiting(path.clone(), record(3), 0)
            .await
            .expect("an awaited write");
        assert_eq!(
            handle.load_at(&path).await.unwrap().unwrap().content_hash,
            record(3).content_hash
        );
    }

    /// [`DispatchHandle::children`]: one level, a directory-shaped child named with no hash, its
    /// path rooted, with or without the trailing slash.
    #[tokio::test(flavor = "current_thread")]
    async fn children_names_a_directory_shaped_child_and_roots_every_path() {
        let (handle, me) = peer_over(Arc::new(ColdBodiesStore::new()));
        handle
            .put(format!("/{me}/app/t/page"), record(1))
            .await
            .unwrap();
        handle
            .put(format!("/{me}/app/t/section/deep"), record(2))
            .await
            .unwrap();
        for prefix in [format!("/{me}/app/t"), format!("/{me}/app/t/")] {
            let mut kids = handle.children(prefix).await.expect("listed");
            kids.sort_by(|a, b| a.path.cmp(&b.path));
            assert_eq!(
                kids,
                vec![
                    Child {
                        path: format!("/{me}/app/t/page"),
                        hash: Some(record(1).content_hash),
                        has_children: false,
                    },
                    Child {
                        path: format!("/{me}/app/t/section"),
                        hash: None,
                        has_children: true,
                    },
                ]
            );
        }
    }

    /// The composition reads answer on the handle: every binding carries its manifest, and the
    /// pattern listing is the same set.
    #[tokio::test(flavor = "current_thread")]
    async fn the_handler_listings_answer_on_the_handle() {
        let (handle, _) = peer_over(Arc::new(ColdBodiesStore::new()));
        let bindings = handle.discover_handler_bindings().await.expect("bindings");
        assert!(
            bindings.iter().any(|(b, _)| b == "system/tree"),
            "{bindings:?}"
        );
        let handlers = handle.discover_handlers().await.expect("handlers");
        assert_eq!(handlers.len(), bindings.len());
    }

    /// ⛔ An open-only handle refuses a connect, having sent nothing: the refusal is the kernel's
    /// *nothing was attempted* (`503 no_open_connection`), never a failure to reach.
    #[tokio::test(flavor = "current_thread")]
    async fn an_open_only_handle_refuses_a_connect_as_nothing_attempted() {
        let (handle, _) = peer_over(Arc::new(ColdBodiesStore::new()));
        let refused = handle
            .open_only()
            .connect_to("ws://127.0.0.1:9/".into())
            .await
            .expect_err("refused");
        assert_eq!(refused.status(), Some(entity_handler::STATUS_UNAVAILABLE));
        assert_eq!(
            refused.code(),
            Some(entity_handler::CODE_NO_OPEN_CONNECTION)
        );
        assert!(!refused.is_unreachable());
    }
}
