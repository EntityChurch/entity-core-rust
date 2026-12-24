//! ⭐ **The session half of a binding** (`-09-h` step 4 C2, `DESIGN-2026-12-10-a` §2): which peers
//! this shell can name, which remotes are connected, how a connection is made and dropped, and
//! **whether a dispatch that was refused or failed is tried again, and as whom**. The data half
//! (reads, writes, query, execute) is implemented once, in `entity-shell-port`'s `ShellBinding`,
//! over the host's port; a host writes only this half.
//!
//! ⛔ **The retry ladder is session policy, not data** (entity-browser-rust `BR-10d-1`): renew a
//! grant, redial, take a refusal at its word for a while, log every attempt. A host's ladder holds
//! borrowed state (the page's `&Peers`), and a dispatch's future outlives the call that built it, so
//! the session cannot be called back once the first attempt has answered. It hands over an
//! [`Attempts`] instead, **built synchronously when the dispatch is**, owning whatever it will need
//! (a pre-built renew, a pre-built redial); the data half drives it.

use crate::runtime::BoxFuture;

/// One dispatch, as the session sees it before it is sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// The local peer the dispatch is made as.
    pub peer_id: String,
    /// A bare handler URI (local) or `entity://{remote}/{handler}` (remote).
    pub handler_uri: String,
    pub operation: String,
    /// The resource the dispatch names, when it names one.
    pub resource: Option<String>,
}

/// What one attempt came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// An answer, whatever its status. `code` is the refusal's structured code when the answer is a
    /// `system/protocol/error` that carries one.
    Answered { status: u32, code: Option<String> },
    /// No answer: the dispatch itself failed (a transport, the worker channel, a decode, or this
    /// peer's SDK refusing before anything was sent). `status`/`code` when the SDK reported them.
    Failed {
        status: Option<u32>,
        code: Option<String>,
        text: String,
    },
}

impl Outcome {
    /// What [`Attempts::retry`] is asked about: a `403`, answered or reported, or any failure.
    pub fn wants_retry(&self) -> bool {
        match self {
            Outcome::Answered { status, .. } => *status == 403,
            Outcome::Failed { .. } => true,
        }
    }
}

/// [`Attempts::retry`]'s answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Retry {
    /// Report the outcome as it is.
    No,
    /// Send the same dispatch once more. There is never a third attempt.
    Once,
}

/// ⭐ **One dispatch's ladder**, from [`PeerSession::attempts`]. The data half calls
/// [`observe`](Self::observe) after **every** attempt, success included, and
/// [`retry`](Self::retry) at most once, after a first attempt whose
/// [`Outcome::wants_retry`] — so the ladder is bounded at two sends. A cure is seen as the second
/// `observe`.
pub trait Attempts {
    /// The first attempt came to `outcome`. Resolves once whatever the session does about it (a
    /// renew, a redial) is done. Default: [`Retry::No`].
    fn retry(&mut self, outcome: &Outcome) -> BoxFuture<'static, Retry> {
        let _ = outcome;
        Box::pin(async { Retry::No })
    }

    /// Attempt `attempt` (1, then 2 on a retry) came to `outcome`. Default: nothing.
    fn observe(&mut self, attempt: u32, outcome: &Outcome) {
        let _ = (attempt, outcome);
    }
}

/// An [`Attempts`] that never retries and records nothing: the default ladder.
pub struct NoRetry;

impl Attempts for NoRetry {}

/// A boxed [`Attempts`], movable into the dispatch's future: `Send` where
/// [`BoxFuture`] is (native), not on wasm32.
#[cfg(not(target_arch = "wasm32"))]
pub type BoxAttempts = Box<dyn Attempts + Send>;

/// A boxed [`Attempts`], movable into the dispatch's future: `Send` where
/// [`BoxFuture`] is (native), not on wasm32.
#[cfg(target_arch = "wasm32")]
pub type BoxAttempts = Box<dyn Attempts>;

/// ⭐ **What a host supplies besides its port**: the session half of a
/// [`PeerBinding`](crate::PeerBinding), whose data half is [`PeerData`](crate::PeerData).
pub trait PeerSession {
    /// The shell's bound peer: the default tree-scope for verbs.
    fn peer_id(&self) -> &str;

    /// The session's primary peer id (may equal [`Self::peer_id`]).
    fn primary_peer_id(&self) -> String;

    /// All local peer ids in the session, the primary included.
    fn peer_ids(&self) -> Vec<String>;

    /// Connected remote peer ids. Empty when the host has no connections.
    fn connected_peers(&self) -> Vec<String>;

    /// The display label of `peer_id`, when one has been set.
    fn peer_label(&self, peer_id: &str) -> Option<String>;

    /// The primary peer's arm (`"Direct"` / `"Worker"`), for `info`. Default `"local"`.
    fn primary_arm(&self) -> &'static str {
        "local"
    }

    /// ⭐ **The typed road to `peer_id`'s operations** (D2, T1): the handle a window calls the SDK
    /// op with, so a verb calls the SAME op. `entity-shell-port`'s `ShellBinding` supplies it for every
    /// host. The default refuses, and exists only while `PeerData` does: at T3 it becomes required.
    fn dispatch_handle(
        &self,
        peer_id: &str,
    ) -> Result<entity_sdk_dispatch::dispatch_handle::DispatchHandle, String> {
        Err(format!("no peer {peer_id} on this host"))
    }

    /// Drop `peer_id` from the host's connection registry. Idempotent. Default: nothing.
    fn remove_connection(&self, peer_id: &str) {
        let _ = peer_id;
    }

    /// Connect `from_peer` to `address`; resolves to the remote's peer id. Default: not supported.
    fn connect_peer(
        &self,
        _from_peer: &str,
        _address: String,
    ) -> BoxFuture<'static, Result<String, String>> {
        Box::pin(async { Err("connect: not supported by this binding".into()) })
    }

    /// ⭐ The ladder for one dispatch to `target`, built now, driven by the data half. Default:
    /// [`NoRetry`].
    fn attempts(&self, target: &Target) -> BoxAttempts {
        let _ = target;
        Box::new(NoRetry)
    }
}
