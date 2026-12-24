//! ⛔ **§4.0 *Close*, for ONE session** (`EXTENSION-NETWORK` revision 4 N-16;
//! NET-CLOSE-1, both arms).
//!
//! > *"(1) A peer that intends to close stops admitting: a later EXECUTE is
//! > refused `503 session_closing` … (2) When it holds no admitted, unanswered
//! > request, it sends `CLOSE`, which closes its direction only; afterwards it
//! > reads and discards every EXECUTE without admitting it, and still delivers
//! > to its caller a response that arrives for a request of its own … A drain
//! > MAY be cut off after a declared deadline (RECOMMENDED 30 s)."*
//!
//! Every established session carries one of these, on whichever end dialed:
//! the accepted session's writer task and the dialed session's closer both
//! wait on [`SessionDrain::until_drained`] before they send `CLOSE`. The
//! dispatcher's one `503 session_closing` check reads
//! [`SessionDrain::is_closing`] beside the peer-wide
//! [`PeerShared::session_closing`](crate::PeerShared).
//!
//! What a session counts is what its reader **handed to dispatch**
//! ([`SessionDrain::admit`]), taken before the dispatch is spawned and released
//! after its answer is queued for the writer. A request read after
//! [`SessionDrain::begin`] is counted too, and is answered `503
//! session_closing` by the dispatcher, so it ends quickly.
//!
//! ⚠ **A wait on a shared point waits on its worst member** (K-49, K-73): one
//! admitted request that never answers would hold `CLOSE` for ever, so the
//! drain is cut off at [`DRAIN_DEADLINE_MS`]. Cut off, the session is
//! **truncated**, never closed: `CLOSE` asserts *"no admitted, unanswered
//! request"*, which would then be false. The same bound ends the wait for the
//! other end's `CLOSE` after ours ([`SessionDrain::linger`]).

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

/// §4.0's RECOMMENDED drain deadline, declared here (30 s).
pub const DRAIN_DEADLINE_MS: u64 = 30_000;

/// One session's §4.0 *Close* state. See the module documentation.
#[derive(Debug, Default)]
pub struct SessionDrain {
    closing: AtomicBool,
    admitted: AtomicUsize,
    /// This end sent its `CLOSE`: nothing more is written in this direction.
    close_sent: AtomicBool,
    /// The drain was cut off at its deadline, or the transport failed under
    /// it: this end ends the session without `CLOSE` (truncation).
    cut_off: AtomicBool,
    /// The other end's direction has ended (its `CLOSE`, or the transport).
    inbound_ended: AtomicBool,
    /// One task drives the dialed end's close ([`Self::claim_driver`]).
    driver: AtomicBool,
    changed: tokio::sync::Notify,
}

/// A request this session's reader handed to dispatch; released on drop.
#[must_use = "the request counts as admitted only while this is held"]
pub struct Admitted(Arc<SessionDrain>);

impl Drop for Admitted {
    fn drop(&mut self) {
        self.0.admitted.fetch_sub(1, Ordering::AcqRel);
        self.0.changed.notify_waiters();
    }
}

impl SessionDrain {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// §4.0 step 1 for this session: stop admitting. Returns the previous
    /// value. There is no way back: a session that answered `503
    /// session_closing` and then admitted again would have told a caller *not
    /// admitted* about a session it kept using.
    pub fn begin(&self) -> bool {
        let was = self.closing.swap(true, Ordering::AcqRel);
        self.changed.notify_waiters();
        was
    }

    /// `true` for the first caller only: the one that sends `CLOSE`.
    pub(crate) fn claim_driver(&self) -> bool {
        !self.driver.swap(true, Ordering::AcqRel)
    }

    /// Has [`Self::begin`] been called?
    pub fn is_closing(&self) -> bool {
        self.closing.load(Ordering::Acquire)
    }

    /// Count a request handed to dispatch until the returned guard drops.
    pub fn admit(self: &Arc<Self>) -> Admitted {
        self.admitted.fetch_add(1, Ordering::AcqRel);
        Admitted(self.clone())
    }

    /// How many requests are counted now.
    pub fn admitted(&self) -> usize {
        self.admitted.load(Ordering::Acquire)
    }

    /// Has this end sent its `CLOSE`?
    pub fn close_sent(&self) -> bool {
        self.close_sent.load(Ordering::Acquire)
    }

    pub(crate) fn mark_close_sent(&self) {
        self.close_sent.store(true, Ordering::Release);
        self.changed.notify_waiters();
    }

    /// Was the close cut off, ending the session as a truncation?
    pub fn is_cut_off(&self) -> bool {
        self.cut_off.load(Ordering::Acquire)
    }

    pub(crate) fn mark_cut_off(&self) {
        self.cut_off.store(true, Ordering::Release);
        self.changed.notify_waiters();
    }

    /// The other end's direction has ended. Set by the session's reader as it
    /// exits.
    pub(crate) fn mark_inbound_ended(&self) {
        self.inbound_ended.store(true, Ordering::Release);
        self.changed.notify_waiters();
    }

    /// A snapshot for [`crate::remote::RemoteEndpoint::session_close_report`].
    pub(crate) fn report(&self) -> crate::remote::SessionCloseReport {
        crate::remote::SessionCloseReport {
            closing: self.is_closing(),
            close_sent: self.close_sent(),
            cut_off: self.is_cut_off(),
        }
    }

    /// Wait until `ready` holds, re-checked at every change.
    async fn until(&self, ready: impl Fn(&Self) -> bool) {
        loop {
            let changed = self.changed.notified();
            futures_util::pin_mut!(changed);
            changed.as_mut().enable();
            if ready(self) {
                return;
            }
            changed.await;
        }
    }

    /// `fut`, or `false` once `ms` have passed.
    async fn within(ms: u64, fut: impl std::future::Future<Output = ()>) -> bool {
        let deadline = crate::runtime::sleep_ms(ms);
        futures_util::pin_mut!(fut, deadline);
        matches!(
            futures_util::future::select(fut, deadline).await,
            futures_util::future::Either::Left(_)
        )
    }

    /// Until [`Self::begin`] has been called.
    pub(crate) async fn until_closing(&self) {
        self.until(|d| d.is_closing()).await
    }

    /// Until this session is closing and holds no admitted request (§4.0
    /// step 2's condition).
    pub(crate) async fn until_drained(&self) {
        self.until(|d| d.is_closing() && d.admitted() == 0).await
    }

    /// [`Self::until_drained`], cut off at [`DRAIN_DEADLINE_MS`]: `true` when
    /// it drained, `false` when the deadline came first.
    pub(crate) async fn drained_within_deadline(&self) -> bool {
        self.drained_within(DRAIN_DEADLINE_MS).await
    }

    pub(crate) async fn drained_within(&self, ms: u64) -> bool {
        Self::within(ms, self.until_drained()).await
    }

    /// Until the other end's direction has ended, or [`DRAIN_DEADLINE_MS`]
    /// has passed: `true` when it ended.
    pub(crate) async fn inbound_ended_within_deadline(&self) -> bool {
        Self::within(
            DRAIN_DEADLINE_MS,
            self.until(|d| d.inbound_ended.load(Ordering::Acquire)),
        )
        .await
    }

    /// Until this end has finished closing: its `CLOSE` sent, or the close
    /// cut off.
    pub async fn until_closed(&self) {
        self.until(|d| d.close_sent() || d.is_cut_off()).await
    }

    /// When a reader holding the session open should stop waiting for the
    /// other end: at once after a cut-off, and [`DRAIN_DEADLINE_MS`] after our
    /// `CLOSE` (the other end's drain is bounded by its own deadline, so
    /// nothing honest is cut by ours). Never resolves while the session is
    /// open.
    pub(crate) async fn linger(&self) {
        self.until_closed().await;
        if !self.is_cut_off() {
            crate::runtime::sleep_ms(DRAIN_DEADLINE_MS).await;
        }
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn it_drains_only_when_closing_and_nothing_is_admitted() {
        let d = SessionDrain::new();
        let a = d.admit();
        assert!(!d.drained_within(20).await, "not closing");
        assert!(!d.begin(), "the first begin reports it was not closing");
        assert!(!d.drained_within(20).await, "one admitted");
        let waiter = {
            let d = d.clone();
            tokio::spawn(async move { d.drained_within(5_000).await })
        };
        tokio::task::yield_now().await;
        drop(a);
        assert!(waiter.await.unwrap(), "drained once the request answered");
        assert!(
            d.begin(),
            "begin is idempotent and reports the earlier call"
        );
    }

    #[tokio::test]
    async fn a_session_that_never_began_closing_never_drains_however_idle() {
        let d = SessionDrain::new();
        assert_eq!(d.admitted(), 0);
        assert!(
            !d.drained_within(20).await,
            "idle is not closing: §4.0 step 2 follows step 1, never replaces it"
        );
    }
}
