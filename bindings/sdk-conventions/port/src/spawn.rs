//! ⭐ **The spawner is the HOST's — seam 4** (`DESIGN-2026-11-27-a` §4, slice 3).
//!
//! Which runtime exists is a fact about the host, not about the code that wants
//! a future run. The page has `wasm_bindgen_futures`. A native host's duty
//! thread, B's included, has a tokio `LocalSet` (`crate::runtime::DutyThread`,
//! which installs `spawn_local` here). A native test has the app's
//! deferred queue. Code in a package must not pick one, so a host **installs**
//! its spawner on the thread that runs the loop, and [`run_local`] /
//! [`write_now`] use it.
//!
//! ⛔⛔ **With nothing installed, native behaves exactly as it always did: the
//! future is polled once with a noop waker and, if it pends, ABANDONED and
//! logged.** That arm was written for one native caller, a synchronous render
//! warming a blob closure against a store that answers at once, and it is right
//! there. On B it would be a silent drop: every flow that touches SQLite pends,
//! and an ordered flow of writes would stop after its first `.await`. **The
//! test `without_a_spawner_a_future_that_pends_is_abandoned` states that
//! arm, so nobody re-discovers it as a bug on B.**
//!
//! On wasm nothing changes either: the page's spawner is
//! `wasm_bindgen_futures::spawn_local`, and installing one there is not needed.

use std::cell::RefCell;
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;

/// A boxed local future: what a spawner is handed.
pub type LocalFuture = Pin<Box<dyn Future<Output = ()>>>;

/// A host's spawner: run this future to completion on this thread.
pub type Spawner = Rc<dyn Fn(LocalFuture)>;

thread_local! {
    static SPAWNER: RefCell<Option<Spawner>> = const { RefCell::new(None) };
}

/// Install `spawner` on THIS thread until the returned guard drops. A second
/// install replaces the first, and the first comes back when the second's
/// guard drops.
#[must_use = "the spawner is uninstalled when the guard drops"]
pub fn install(spawner: Spawner) -> Installed {
    let previous = SPAWNER.with(|s| s.borrow_mut().replace(spawner));
    Installed { previous }
}

/// Uninstalls on drop (and restores whatever was installed before).
pub struct Installed {
    previous: Option<Spawner>,
}

impl Drop for Installed {
    fn drop(&mut self) {
        let previous = self.previous.take();
        SPAWNER.with(|s| *s.borrow_mut() = previous);
    }
}

#[cfg(not(target_arch = "wasm32"))] // wasm spawns on the page's runtime, always
fn installed() -> Option<Spawner> {
    SPAWNER.with(|s| s.borrow().clone())
}

/// Run a local future. Spawned on wasm. On native: handed to the installed
/// spawner if there is one, else polled once and abandoned if it pends (the
/// module doc's ⛔).
pub fn run_local(fut: impl Future<Output = ()> + 'static) {
    #[cfg(target_arch = "wasm32")]
    wasm_bindgen_futures::spawn_local(fut);
    #[cfg(not(target_arch = "wasm32"))]
    {
        if let Some(spawn) = installed() {
            spawn(Box::pin(fut));
            return;
        }
        let mut fut = std::pin::pin!(fut);
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        if fut.as_mut().poll(&mut cx).is_pending() {
            tracing::error!(
                "run_local: a native future pended and no spawner is installed on this thread; it was abandoned"
            );
        }
    }
}

/// Run an awaited **write** now: polled once at the call, so a binding the
/// store makes in memory before it waits on its medium is visible right after
/// the call (K-57). If it is still waiting, the rest is spawned: on wasm, and on
/// native through the installed spawner. With none installed on native it is
/// abandoned and logged, as [`run_local`].
pub fn write_now(fut: impl Future<Output = ()> + 'static) {
    let mut fut: LocalFuture = Box::pin(fut);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    if fut.as_mut().poll(&mut cx).is_ready() {
        return;
    }
    #[cfg(target_arch = "wasm32")]
    wasm_bindgen_futures::spawn_local(fut);
    #[cfg(not(target_arch = "wasm32"))]
    match installed() {
        Some(spawn) => spawn(fut),
        None => tracing::error!(
            "write_now: a native write pended and no spawner is installed on this thread; it was not completed"
        ),
    }
}

/// Hand an already-polled, still-pending future to the host's spawner. For a
/// caller that polls once itself to answer synchronously (`Peers`'
/// `poll_or_spawn`) and must not poll again. `false` on native with no spawner
/// installed: the future was dropped, and the caller must say so.
pub fn spawn_pending(fut: LocalFuture) -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        wasm_bindgen_futures::spawn_local(fut);
        true
    }
    #[cfg(not(target_arch = "wasm32"))]
    match installed() {
        Some(spawn) => {
            spawn(fut);
            true
        }
        None => false,
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use std::cell::Cell;

    /// A future that pends exactly once (the planted pend), then marks done.
    async fn pends_once(done: Rc<Cell<bool>>) {
        tokio::task::yield_now().await;
        done.set(true);
    }

    fn local_set_spawner() -> Spawner {
        Rc::new(|f: LocalFuture| {
            tokio::task::spawn_local(f);
        })
    }

    /// The stub arm, stated: no spawner, so a future that pends is dropped.
    #[test]
    fn without_a_spawner_a_future_that_pends_is_abandoned() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        let done = Rc::new(Cell::new(false));
        let d = done.clone();
        local.block_on(&rt, async move {
            run_local(pends_once(d));
            for _ in 0..10 {
                tokio::task::yield_now().await;
            }
        });
        assert!(
            !done.get(),
            "with no spawner the native arm must still abandon it (the stub)"
        );
        assert!(
            !spawn_pending(Box::pin(async {})),
            "and spawn_pending says it dropped it"
        );
    }

    /// ⭐ **The gate: a flow that pends completes on a `LocalSet`** once the
    /// host has installed its spawner — B's duty thread's case.
    #[test]
    fn with_a_spawner_on_a_local_set_a_pending_flow_completes() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        let done = Rc::new(Cell::new(false));
        let d = done.clone();
        local.block_on(&rt, async move {
            let _installed = install(local_set_spawner());
            run_local(pends_once(d.clone()));
            for _ in 0..10 {
                if d.get() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        });
        assert!(
            done.get(),
            "an installed spawner ran the pending flow to completion"
        );
    }

    /// `write_now` keeps its synchronous half: what the write does before its
    /// first `.await` is visible right after the call, and the rest completes
    /// through the spawner.
    #[test]
    fn write_now_is_synchronous_up_to_its_first_await_and_spawns_the_rest() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        let (bound, kept) = (Rc::new(Cell::new(false)), Rc::new(Cell::new(false)));
        let (b, k) = (bound.clone(), kept.clone());
        local.block_on(&rt, async move {
            let _installed = install(local_set_spawner());
            let (b2, k2) = (b.clone(), k.clone());
            write_now(async move {
                b2.set(true);
                tokio::task::yield_now().await;
                k2.set(true);
            });
            assert!(
                b.get(),
                "the in-memory binding is visible right after the call"
            );
            assert!(!k.get(), "and the kept half has not run yet");
            for _ in 0..10 {
                if k.get() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        });
        assert!(
            kept.get(),
            "the rest of the write completed through the spawner"
        );
    }

    /// The guard restores what it replaced, so a nested install cannot leave
    /// the thread with the wrong spawner (or with none) after it ends.
    #[test]
    fn an_install_guard_restores_what_it_replaced() {
        let calls = Rc::new(Cell::new(0u32));
        let outer_calls = calls.clone();
        let outer = install(Rc::new(move |_f: LocalFuture| {
            outer_calls.set(outer_calls.get() + 10)
        }));
        {
            let inner_calls = calls.clone();
            let _inner = install(Rc::new(move |_f: LocalFuture| {
                inner_calls.set(inner_calls.get() + 1)
            }));
            assert!(spawn_pending(Box::pin(async {})));
            assert_eq!(calls.get(), 1, "the inner spawner is the installed one");
        }
        assert!(spawn_pending(Box::pin(async {})));
        assert_eq!(
            calls.get(),
            11,
            "the outer one is back after the inner guard dropped"
        );
        drop(outer);
        assert!(
            !spawn_pending(Box::pin(async {})),
            "and none once the outer guard dropped"
        );
    }
}
