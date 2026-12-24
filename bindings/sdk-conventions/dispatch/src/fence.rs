//! ⛔ **The writes a `WriterHandle` has spawned and not yet had answered**
//! (`B-178` step 5). A Direct write is dispatched and kept before it is seen,
//! so until its answer a store mark (`save_ack::Written`, `keep`) cannot see
//! it at all: it has not been polled, and nothing is queued. *Saved* taken
//! then would be said about a write that has not happened. Every spawned tree
//! write takes a number here; a mark holds the range taken between its start
//! and its end, and waits on it ([`settled`]).
//!
//! Per thread: writes are spawned on the thread that runs the page.
//!
//! ⛔ **The spawner is NOT here, and that is deliberate** (`DESIGN-2026-11-27-a`
//! §4). `spawn_tracked` — take a number, run a flow, answer the number — needs
//! a runtime, and the three that exist (`wasm_bindgen_futures`, a native
//! `LocalSet`, a test's deferred queue) are the HOST's, not this crate's. It
//! stays with the host, composed out of [`begin`] and [`end`]; what lives here
//! is only the numbering and the barrier, which are the same on every arm.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::task::Waker;

#[derive(Default)]
struct State {
    next: u64,
    outstanding: BTreeSet<u64>,
    /// Failed writes, kept for the marks that may still ask; the oldest
    /// go first (a mark asks about writes it watched being spawned).
    failed: BTreeSet<u64>,
    waiting: Vec<Waker>,
}

const FAILED_KEPT: usize = 1024;

thread_local! {
    static STATE: RefCell<State> = RefCell::new(State::default());
}

/// The number the next spawned write will take: a mark's bound.
pub fn now() -> u64 {
    STATE.with(|s| s.borrow().next)
}

/// A spawned write starts. Answer it with [`end`].
pub fn begin() -> u64 {
    STATE.with(|s| {
        let mut s = s.borrow_mut();
        let id = s.next;
        s.next += 1;
        s.outstanding.insert(id);
        id
    })
}

/// Write `id` was answered: `ok` = kept.
pub fn end(id: u64, ok: bool) {
    let waiting = STATE.with(|s| {
        let mut s = s.borrow_mut();
        s.outstanding.remove(&id);
        if !ok {
            s.failed.insert(id);
            while s.failed.len() > FAILED_KEPT {
                s.failed.pop_first();
            }
        }
        std::mem::take(&mut s.waiting)
    });
    waiting.into_iter().for_each(Waker::wake);
}

/// Where the writes numbered `from..to` are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Range {
    Answered,
    InFlight,
    /// At least one was refused: nothing it carried was kept.
    Refused,
}

pub fn range(from: u64, to: u64) -> Range {
    STATE.with(|s| {
        let s = s.borrow();
        if s.failed.range(from..to).next().is_some() {
            Range::Refused
        } else if s.outstanding.range(from..to).next().is_some() {
            Range::InFlight
        } else {
            Range::Answered
        }
    })
}

/// The writes in flight now: what a barrier with no mark waits on.
pub fn in_flight() -> Vec<u64> {
    STATE.with(|s| s.borrow().outstanding.iter().copied().collect())
}

/// Resolves once every write in `ids` has been answered: `false` if one
/// was refused.
pub async fn all_kept(ids: Vec<u64>) -> bool {
    std::future::poll_fn(|cx| {
        STATE.with(|s| {
            let mut s = s.borrow_mut();
            if ids.iter().any(|id| s.outstanding.contains(id)) {
                s.waiting.push(cx.waker().clone());
                std::task::Poll::Pending
            } else {
                std::task::Poll::Ready(!ids.iter().any(|id| s.failed.contains(id)))
            }
        })
    })
    .await
}

/// Resolves once every write numbered `from..to` has been answered.
pub async fn settled(from: u64, to: u64) -> Range {
    std::future::poll_fn(|cx| match range(from, to) {
        Range::InFlight => {
            STATE.with(|s| s.borrow_mut().waiting.push(cx.waker().clone()));
            std::task::Poll::Pending
        }
        done => std::task::Poll::Ready(done),
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ⭐ The fence: a range is in flight while any write in it is unanswered,
    /// and refused if any was refused, which is what keeps a save mark from
    /// saying *on disk* about a spawned write nobody has polled yet (`B-178`
    /// step 5). Another range's refusal is not this one's.
    #[test]
    fn a_fenced_range_is_in_flight_until_answered_and_refused_if_one_was() {
        use super::Range;
        let from = now();
        let (a, b) = (begin(), begin());
        let to = now();
        assert_eq!(range(from, to), Range::InFlight);
        end(a, true);
        assert_eq!(range(from, to), Range::InFlight, "one is still out");
        let later = begin();
        end(later, false);
        end(b, true);
        assert_eq!(
            range(from, to),
            Range::Answered,
            "a refusal after the range is not its"
        );
        assert_eq!(range(to, now()), Range::Refused);
        let pending = begin();
        let mut waits = Box::pin(all_kept(vec![pending]));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(
            std::future::Future::poll(waits.as_mut(), &mut cx).is_pending(),
            "a barrier waits for a write in flight"
        );
        end(pending, true);
        assert_eq!(
            std::future::Future::poll(waits.as_mut(), &mut cx),
            std::task::Poll::Ready(true)
        );
    }
}
