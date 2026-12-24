//! ⭐⭐ **The one write engine** (core-rust `-09-h` step 1, entity-browser-rust `B-345`): a write bound
//! to what was read, its re-reads on a conflict, the detached writes, and [`PortWrite`], what every
//! port writes with. Written over [`DispatchHandle`], so the page and B run the same loop.
//!
//! **Why it is here and not in `entity-sdk-dispatch`.** A bound write that a native store answers in
//! the pass is answered there; one that waits is spawned, and a detached write is spawned always.
//! Spawning needs the host's runtime ([`crate::spawn`]), and the dispatch crate holds no spawner.
//!
//! ⛔ **Every detached form is named `*_detached`.** `DispatchHandle::put` returns a future; a plain
//! `put(p, e);` drops it and writes nothing. The name is how a reader, and a grep, tells the two
//! apart.

use std::future::Future;
use std::pin::Pin;

use entity_entity::Entity;
use entity_hash::Hash;
use entity_sdk_dispatch::dispatch_handle::{DispatchHandle, Over};
use entity_sdk_dispatch::fence;

use crate::port::{HostPeer, WriteBase};
use crate::spawn;

/// How many times a rewrite writes before it refuses. Each retry follows a write that landed between
/// its read and its put. Three in a row is a writer that keeps moving the path, and it is said, not
/// out-raced.
pub const REWRITE_ATTEMPTS: usize = 3;

/// A rewrite's answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rewrite {
    /// Written over what was read and kept: the store answered in the pass (a native store).
    /// Readable now.
    Wrote,
    /// `derive` saw what is there and asked for nothing.
    Left,
    /// ⛔ Held and not read yet: nothing derived, nothing written.
    NotYet,
    /// Sent bound to what was read: Worker, and Direct on IndexedDB, where a write is kept before it
    /// is seen (`B-178` step 5). Its answer, and any re-apply, is in flight, and a refusal is logged
    /// there.
    Sent,
    /// ⛔ Refused (logged): the path kept moving, could not be re-read, or the store refused the
    /// write. Nothing was written over anything.
    Refused,
}

/// What a derive asks of the path it read: write over it, or remove it.
pub enum Change {
    Put(Entity),
    /// Remove what was read. Only ever derived from a read that found something, so it always
    /// carries a hash to bind on.
    Remove,
}

/// ⭐ **A second writer between a read and its write, on demand** — the seam every `B-178` site's
/// red-first row races its PRODUCTION code through. Behind `test-rig` for a host's own rows; never
/// enabled by a shipped build.
#[cfg(any(test, feature = "test-rig"))]
pub mod race {
    use std::cell::RefCell;

    type Between = Option<Box<dyn FnOnce(&str)>>;

    thread_local! {
        static BETWEEN: RefCell<Between> = RefCell::new(None);
    }

    /// Run `f` once, after the next rewrite on this thread has read and derived and before it
    /// writes. `f` gets the path.
    ///
    /// ⛔ **Assert [`Raced::fired`].** A site that writes blind never reaches the seam, and its row
    /// would pass without having raced anything.
    pub fn between_read_and_write(f: impl FnOnce(&str) + 'static) -> Raced {
        let fired = std::rc::Rc::new(std::cell::Cell::new(false));
        let mark = fired.clone();
        BETWEEN.with(|b| {
            *b.borrow_mut() = Some(Box::new(move |path: &str| {
                mark.set(true);
                f(path)
            }))
        });
        Raced(fired)
    }

    /// Whether the race ran. See [`between_read_and_write`].
    pub struct Raced(std::rc::Rc<std::cell::Cell<bool>>);

    impl Raced {
        pub fn fired(&self) -> bool {
            self.0.get()
        }
    }

    /// Where a rewrite has read and derived and not yet written. A host whose own rewrite reaches
    /// that point outside this module calls it there.
    pub fn fire(path: &str) {
        if let Some(f) = BETWEEN.with(|b| b.borrow_mut().take()) {
            f(path);
        }
    }
}

#[cfg(any(test, feature = "test-rig"))]
fn race_point(path: &str) {
    race::fire(path);
}

#[cfg(not(any(test, feature = "test-rig")))]
fn race_point(_path: &str) {}

/// ⛔ **Fire-and-forget write at `path`**: the dispatched put, spawned on the host's runtime
/// ([`spawn::run_local`]) and numbered in [`fence`], so a save mark taken after this call waits for
/// it and reads a refusal as one. Its refusal is logged. Not readable in the pass that wrote it on
/// IndexedDB or Worker: a caller that reads it back awaits [`DispatchHandle::put`].
pub fn put_detached(handle: &DispatchHandle, path: String, entity: Entity) {
    let (fut, id) = (
        handle.put_without_mirror_wait(path.clone(), entity),
        fence::begin(),
    );
    spawn::run_local(async move {
        let kept = match fut.await {
            Ok(()) => true,
            Err(e) => {
                tracing::warn!(error = %e, path = %path, "writer: put refused");
                false
            }
        };
        fence::end(id, kept);
    });
}

/// [`put_detached`]'s twin for a removal. What was there is not consulted.
pub fn remove_detached(handle: &DispatchHandle, path: String) {
    let (fut, id) = (handle.remove(path.clone()), fence::begin());
    spawn::run_local(async move {
        let result = fut.await;
        if let Err(e) = &result {
            tracing::warn!(error = %e, path = %path, "writer: remove refused");
        }
        fence::end(id, result.is_ok());
    });
}

/// [`DispatchHandle::content_remove`], spawned: a binding-safe reclaim nobody waits on. Not numbered
/// in [`fence`]: dropping a blob nothing binds is no write a save mark keeps.
pub fn content_remove_detached(handle: &DispatchHandle, hash: Hash) {
    let handle = handle.clone();
    spawn::run_local(async move {
        let outcome = handle.content_remove(hash).await;
        tracing::trace!(?outcome, hash = %hash.to_hex(), "writer: content_remove");
    });
}

/// Spawn a flow of writes as ONE numbered write: a mark taken after this call waits for the whole
/// flow, and `false` from it is a refusal. For an order the writes need (write the new binding, THEN
/// remove the old one). On native it completes only where the host installed a spawner.
pub fn spawn_tracked(flow: impl Future<Output = bool> + 'static) {
    let id = fence::begin();
    spawn::run_local(async move { fence::end(id, flow.await) });
}

/// A bound write's future, polled once in the pass: a native store answers there. Otherwise it is
/// spawned and answered [`Rewrite::Sent`], numbered before this returns so a save mark taken after
/// the call waits for it. `then` runs only on [`Rewrite::Wrote`].
pub fn poll_or_spawn(
    fut: Pin<Box<dyn Future<Output = Rewrite>>>,
    then: impl FnOnce() + 'static,
) -> Rewrite {
    let mut fut = Box::pin(async move {
        let done = fut.await;
        if done == Rewrite::Wrote {
            then();
        }
        done
    });
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match fut.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(done) => done,
        std::task::Poll::Pending => {
            let id = fence::begin();
            let spawned = spawn::spawn_pending(Box::pin(async move {
                let done = fut.await;
                fence::end(id, done != Rewrite::Refused);
            }));
            if !spawned {
                // Native, and no spawner on this thread: the write was dropped. Answered as REFUSED,
                // so a save mark taken after this cannot report it kept.
                fence::end(id, false);
                tracing::error!("rewrite: a native store pended on a write and no spawner is installed; it was not completed");
            }
            Rewrite::Sent
        }
    }
}

/// ⭐ A rewrite for a spawned flow that holds a handle and no port. The first read is awaited
/// ([`DispatchHandle::load_at`]), so there is no `NotYet`: a read that fails is `Refused`. Everything
/// after is the same loop.
pub async fn rewrite_awaited<F>(handle: DispatchHandle, path: String, derive: F) -> Rewrite
where
    F: Fn(Option<&Entity>) -> Option<Entity>,
{
    let read = match handle.load_at(&path).await {
        Ok(read) => read,
        Err(e) => {
            tracing::warn!(path = %path, error = %e, "rewrite: could not be read; nothing is written");
            return Rewrite::Refused;
        }
    };
    let Some(entity) = derive(read.as_ref()) else {
        return Rewrite::Left;
    };
    race_point(&path);
    rewrite_over(handle, path, derive, entity, read.map(|e| e.content_hash)).await
}

/// A rewrite's write, and its re-reads on a conflict.
pub async fn rewrite_over<F>(
    handle: DispatchHandle,
    path: String,
    derive: F,
    entity: Entity,
    expected: Option<Hash>,
) -> Rewrite
where
    F: Fn(Option<&Entity>) -> Option<Entity>,
{
    let derive = move |now: Option<&Entity>| derive(now).map(Change::Put);
    change_over(handle, path, derive, Change::Put(entity), expected).await
}

/// ⭐ [`rewrite_awaited`] for a flow that has ALREADY read the path, awaited — and refused an errored
/// read itself — and whose derive may put OR remove (`B-193` R3). Bound on `read`'s hash: a write
/// that landed since is re-read and derived again.
pub async fn change_from<F>(
    handle: DispatchHandle,
    path: String,
    read: Option<&Entity>,
    derive: F,
) -> Rewrite
where
    F: Fn(Option<&Entity>) -> Option<Change>,
{
    let Some(change) = derive(read) else {
        return Rewrite::Left;
    };
    race_point(&path);
    change_over(handle, path, derive, change, read.map(|e| e.content_hash)).await
}

/// ⭐ The one bound-write loop, for a put and a remove alike (`B-178`, `B-184`): write bound on
/// `expected`; on [`Over::Moved`] re-read awaited, derive again, retry, at most [`REWRITE_ATTEMPTS`].
pub async fn change_over<F>(
    handle: DispatchHandle,
    path: String,
    derive: F,
    mut change: Change,
    mut expected: Option<Hash>,
) -> Rewrite
where
    F: Fn(Option<&Entity>) -> Option<Change>,
{
    for attempt in 1..=REWRITE_ATTEMPTS {
        let over = match (change, expected) {
            (Change::Put(entity), expected) => {
                handle.put_over(path.clone(), entity, expected).await
            }
            (Change::Remove, Some(read)) => handle.remove_over(path.clone(), read).await,
            // Nothing was read, so there is nothing to remove.
            (Change::Remove, None) => return Rewrite::Left,
        };
        match over {
            Ok(Over::Bound) => return Rewrite::Wrote,
            Ok(Over::Moved) => {}
            Err(e) => {
                tracing::warn!(path = %path, error = %e, "rewrite: the write was refused");
                return Rewrite::Refused;
            }
        }
        if attempt == REWRITE_ATTEMPTS {
            break;
        }
        // Awaited, never the Worker mirror: it lags the write that beat us.
        let now = match handle.load_at(&path).await {
            Ok(now) => now,
            Err(e) => {
                tracing::warn!(path = %path, error = %e, "rewrite: moved, and could not be re-read; nothing is written");
                return Rewrite::Refused;
            }
        };
        expected = now.as_ref().map(|e| e.content_hash);
        change = match derive(now.as_ref()) {
            Some(c) => c,
            None => return Rewrite::Left,
        };
    }
    tracing::warn!(path = %path, attempts = REWRITE_ATTEMPTS, "rewrite: the path kept moving; nothing is written");
    Rewrite::Refused
}

/// A removal's derive: remove what is there while `remove` says so of it.
pub fn remove_when<P>(remove: P) -> impl Fn(Option<&Entity>) -> Option<Change>
where
    P: Fn(&Entity) -> bool,
{
    move |now| now.filter(|e| remove(e)).map(|_| Change::Remove)
}

/// ⭐ **The writes every port has, through its own dispatch handle** (entity-browser-rust `B-345`
/// phase 2). Nothing here widens the port: every write goes through the handle
/// [`HostPeer::dispatch`] already hands out. The one thing a write needs that a read does not is
/// [`HostPeer::read_for_write`]: *nothing held* is never *absent* to a write (`B-161`).
pub trait PortWrite: HostPeer {
    /// ⛔ **Kept before it is seen** (`B-178` step 5): [`put_detached`], fire-and-forget. Not readable
    /// in the pass that wrote it on IndexedDB or Worker; a caller that reads it back awaits the
    /// dispatch handle's `put`.
    fn seed_write(&self, path: impl Into<String>, entity: Entity) {
        match self.dispatch() {
            Some(handle) => put_detached(&handle, path.into(), entity),
            None => {
                tracing::error!(peer_id = %self.peer_id(), "seed write dropped — unrouted peer")
            }
        }
    }

    /// [`seed_write`](Self::seed_write)'s twin for a removal. What was there is not consulted.
    fn seed_remove(&self, path: impl Into<String>) {
        match self.dispatch() {
            Some(handle) => remove_detached(&handle, path.into()),
            None => {
                tracing::error!(peer_id = %self.peer_id(), "seed remove dropped — unrouted peer")
            }
        }
    }

    /// ⭐ **Write what `derive` makes of what is at `path`, bound to what was read** (`B-178`). A
    /// write that lands between the read and this one is never overwritten: the path is re-read
    /// awaited and `derive` runs again, so it must apply a change, never replay a snapshot. Held and
    /// not read is [`Rewrite::NotYet`], and nothing is derived. ⛔ It binds ONE path.
    fn rewrite<F>(&self, path: impl Into<String>, derive: F) -> Rewrite
    where
        F: Fn(Option<&Entity>) -> Option<Entity> + 'static,
    {
        self.rewrite_then(path, derive, || {})
    }

    /// ⭐ **A person's act, over what is there** (`B-193`): [`rewrite`](Self::rewrite), except that a
    /// record held and not read yet is read AWAITED and the act applied to it, never dropped. ⛔ Not
    /// for a claim or a default, which want `rewrite`'s `NotYet`.
    fn rewrite_act<F>(&self, path: impl Into<String>, derive: F) -> Rewrite
    where
        F: Fn(Option<&Entity>) -> Option<Entity> + 'static,
    {
        let path = path.into();
        if !matches!(self.read_for_write(&path), WriteBase::NotYet) {
            return self.rewrite(path, derive);
        }
        let Some(handle) = self.dispatch() else {
            tracing::warn!(peer_id = %self.peer_id(), path, "rewrite act: no handle routes this peer; nothing is written");
            return Rewrite::Refused;
        };
        tracing::debug!(path = %path, "rewrite act: held and not read yet; applied once it is read");
        spawn_tracked(async move {
            !matches!(
                rewrite_awaited(handle, path, derive).await,
                Rewrite::Refused
            )
        });
        Rewrite::Sent
    }

    /// [`rewrite`](Self::rewrite), and `then` once the write is BOUND and kept. `then` never runs for
    /// `Left`, `NotYet` or `Refused`.
    fn rewrite_then<F>(
        &self,
        path: impl Into<String>,
        derive: F,
        then: impl FnOnce() + 'static,
    ) -> Rewrite
    where
        F: Fn(Option<&Entity>) -> Option<Entity> + 'static,
    {
        let path = path.into();
        let read = match self.read_for_write(&path) {
            WriteBase::Here(e) => Some(e),
            WriteBase::Absent => None,
            WriteBase::NotYet => return Rewrite::NotYet,
        };
        let Some(entity) = derive(read.as_ref()) else {
            return Rewrite::Left;
        };
        race_point(&path);
        let Some(handle) = self.dispatch() else {
            tracing::warn!(peer_id = %self.peer_id(), path, "rewrite: no handle routes this peer; nothing is written");
            return Rewrite::Refused;
        };
        let expected = read.map(|e| e.content_hash);
        poll_or_spawn(
            Box::pin(rewrite_over(handle, path, derive, entity, expected)),
            then,
        )
    }

    /// ⭐ **Remove what was read, while `remove` says so of it** (`B-184`): [`rewrite`](Self::rewrite)'s
    /// twin, bound on the hash read. [`Rewrite::Wrote`] = removed; [`Rewrite::Left`] = nothing there,
    /// or `remove` said no.
    fn remove_if<P>(&self, path: impl Into<String>, remove: P) -> Rewrite
    where
        P: Fn(&Entity) -> bool + 'static,
    {
        let path = path.into();
        let read = match self.read_for_write(&path) {
            WriteBase::Here(e) => e,
            WriteBase::Absent => return Rewrite::Left,
            WriteBase::NotYet => return Rewrite::NotYet,
        };
        if !remove(&read) {
            return Rewrite::Left;
        }
        race_point(&path);
        let Some(handle) = self.dispatch() else {
            tracing::warn!(peer_id = %self.peer_id(), path, "remove_if: no handle routes this peer; nothing is removed");
            return Rewrite::Refused;
        };
        let fut = change_over(
            handle,
            path,
            remove_when(remove),
            Change::Remove,
            Some(read.content_hash),
        );
        poll_or_spawn(Box::pin(fut), || {})
    }

    /// A content-addressed entity by hash, synchronously: [`DispatchHandle::content_get`]. `None` is
    /// *not held, or not answerable synchronously on this arm*
    /// ([`DispatchHandle::answers_content_sync`]), never *empty*.
    fn content_by_hash(&self, hash: &Hash) -> Option<Entity> {
        self.dispatch().and_then(|h| h.content_get(hash))
    }
}

impl<T: HostPeer + ?Sized> PortWrite for T {}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use std::sync::Arc;

    use crate::port::DirectPeer;
    use entity_store::MemoryContentStore;

    fn record(n: u64) -> Entity {
        Entity::new(
            "app/test/record",
            entity_ecf::to_ecf(&entity_ecf::Value::Integer(n.into())),
        )
        .expect("a record")
    }

    fn count(e: Option<&Entity>) -> u64 {
        e.map(|e| {
            match ciborium::from_reader::<entity_ecf::Value, _>(&e.data[..]).expect("decodes") {
                entity_ecf::Value::Integer(n) => u64::try_from(n).expect("small"),
                other => panic!("not a count: {other:?}"),
            }
        })
        .unwrap_or(0)
    }

    fn peer() -> (DirectPeer, DispatchHandle, String) {
        let ctx = Arc::new(
            entity_sdk::PeerContextBuilder::new()
                .generate_keypair()
                .content_store(Arc::new(MemoryContentStore::new()))
                .build()
                .expect("peer"),
        );
        let me = ctx.peer_id().to_string();
        (
            DirectPeer::new(ctx.clone()),
            DispatchHandle::Direct(ctx),
            me,
        )
    }

    /// A native memory store answers in the pass, so a future polled once is done.
    fn now<T>(fut: impl Future<Output = T>) -> T {
        let mut fut = std::pin::pin!(fut);
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        match fut.as_mut().poll(&mut cx) {
            std::task::Poll::Ready(v) => v,
            std::task::Poll::Pending => panic!("a native memory store pended"),
        }
    }

    /// ⭐ A write that lands between a rewrite's read and its write is re-read and derived again,
    /// never overwritten: two increments, both kept.
    #[test]
    fn a_write_between_the_read_and_the_write_is_re_derived_never_overwritten() {
        let (port, handle, me) = peer();
        let path = format!("/{me}/app/test/count");
        now(handle.put(path.clone(), record(1))).expect("seed");
        let racer = handle.clone();
        let raced = race::between_read_and_write(move |p| {
            now(racer.put(p.to_string(), record(5))).expect("the second writer")
        });
        let wrote = port.rewrite(path.clone(), |e| Some(record(count(e) + 1)));
        assert!(raced.fired(), "the race ran");
        assert_eq!(wrote, Rewrite::Wrote);
        assert_eq!(
            count(now(handle.load_at(&path)).unwrap().as_ref()),
            6,
            "re-derived over the second write"
        );
    }

    /// ⛔ A path that moves under every attempt ends `Refused` after [`REWRITE_ATTEMPTS`], and the
    /// last write is the mover's.
    #[test]
    fn a_path_that_keeps_moving_ends_refused_and_nothing_is_written_over_it() {
        let (port, handle, me) = peer();
        let path = format!("/{me}/app/test/count");
        now(handle.put(path.clone(), record(100))).expect("seed");
        let (mover, at, moved) = (
            handle.clone(),
            path.clone(),
            std::rc::Rc::new(std::cell::Cell::new(0u64)),
        );
        let m = moved.clone();
        let derive = move |e: Option<&Entity>| {
            m.set(m.get() + 1);
            now(mover.put(at.clone(), record(1000 + m.get()))).expect("the mover");
            Some(record(count(e) + 1))
        };
        assert_eq!(port.rewrite(path.clone(), derive), Rewrite::Refused);
        assert_eq!(
            moved.get() as usize,
            REWRITE_ATTEMPTS,
            "derived once per attempt"
        );
        assert_eq!(
            count(now(handle.load_at(&path)).unwrap().as_ref()),
            1000 + REWRITE_ATTEMPTS as u64,
            "the mover's"
        );
    }

    /// ⛔ A bound write that pends with no spawner installed is dropped, and it is said: `Sent`, and
    /// its fence number answered REFUSED, so a save mark taken after it cannot report it kept.
    #[test]
    fn a_pending_write_with_no_spawner_is_numbered_refused() {
        let from = fence::now();
        let mut yielded = false;
        let pending = std::future::poll_fn(move |cx| {
            if yielded {
                return std::task::Poll::Ready(Rewrite::Wrote);
            }
            yielded = true;
            cx.waker().wake_by_ref();
            std::task::Poll::Pending
        });
        assert_eq!(
            poll_or_spawn(Box::pin(pending), || panic!("never written")),
            Rewrite::Sent
        );
        assert_eq!(
            fence::range(from, fence::now()),
            fence::Range::Refused,
            "refused, not kept"
        );
    }

    /// The detached forms write, and their fence numbers settle kept; a remove bound on what was read
    /// removes it.
    #[test]
    fn a_detached_put_and_remove_land_and_settle_kept() {
        let (port, handle, me) = peer();
        let path = format!("/{me}/app/test/seed");
        let from = fence::now();
        port.seed_write(path.clone(), record(3));
        assert_eq!(count(now(handle.load_at(&path)).unwrap().as_ref()), 3);
        assert_eq!(
            port.remove_if(path.clone(), |e| count(Some(e)) == 3),
            Rewrite::Wrote
        );
        assert!(now(handle.load_at(&path)).unwrap().is_none(), "removed");
        port.seed_write(path.clone(), record(4));
        port.seed_remove(path.clone());
        assert!(now(handle.load_at(&path)).unwrap().is_none());
        assert_eq!(
            fence::range(from, fence::now()),
            fence::Range::Answered,
            "every detached write kept"
        );
    }
}
