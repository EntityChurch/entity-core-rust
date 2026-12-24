//! ⭐ **What a host can fetch over HTTP** — the byte source a published tree is read through
//! (`DESIGN-2026-12-08-j` §3). The page's is the browser's `fetch` (the app's `FetchBinSource`); B's is
//! `published-host::native::HttpBinSource`. A host hands its own through [`crate::port::HostPeer::bytes`].
//! Moved here from `published-host::http`, which re-exports it at the old path.

use std::future::Future;
use std::pin::Pin;

/// Why a two-hop fetch/decode failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PollError {
    /// The fetched bytes did not decode as a bare hashable ECF map.
    Decode(String),
    /// A `.bin` leaf was expected to be a `system/hash` pointer but
    /// carried a different type (e.g. a non-conformant one-hop body).
    NotAPointer,
    /// The pointer's `data` was not a 33-byte wire-hash bstr.
    BadPointer(String),
    /// The fetched content did **not** hash to the address we asked for —
    /// a corrupt or lying origin. The content-network auth gate.
    HashMismatch,
    /// The origin **answered**, and the answer was "that is not here" — HTTP
    /// 404/410, or a filesystem source with no such file.
    ///
    /// Distinct from every other failure in this enum because it is the one an
    /// origin *chooses*. Fetching a hash that a signed root **declares** and
    /// getting this back is the origin failing to produce its own committed
    /// closure — `tree/incomplete-walk`, which `EXTENSION-TREE` §3.3a rules
    /// **terminal** (arch `ROUTING-2026-08-18-l` §5). A 5xx or a dropped
    /// connection is not this: it is retryable, and collapsing the two is how
    /// "withheld" and "unreachable" arrive as the same value.
    ///
    /// **Only 404/410 map here, deliberately.** A 403 or a 5xx on a declared
    /// blob may well be a misconfigured CDN that will serve it next minute;
    /// calling those terminal would turn a transient origin fault into a
    /// permanent resolution failure. The conservative line is "the origin said
    /// it is absent", and nothing weaker.
    NotFound(u16),
    /// Nothing came back: the request never got an answer (offline, a dead
    /// host, a refused connection, CORS). DX §6.2.1's *unheard*: nobody was
    /// looked at. Split from [`Decode`](Self::Decode) for `B-322`, which reports
    /// the eight outcomes unmerged.
    Unheard(String),
    /// The origin answered with a failure status other than 404/410 (a 403, a
    /// 5xx): DX §6.2.1's *faulted*. Retryable, for `NotFound`'s reason.
    Faulted(u16),
}

impl PollError {
    /// **Whether asking again can change this answer.**
    ///
    /// The reasoning is [`NotFound`](PollError::NotFound)'s own doc comment —
    /// *the one outcome an origin chooses*, ruled terminal by `EXTENSION-TREE`
    /// §3.3a — and this method is that paragraph made executable, so a retry
    /// ladder does not have to re-derive it. Two consumers already draw the same
    /// line by hand for a *different* question (`foreign_cache::record` asks
    /// *what happened*, `resolve_page` asks *what do we tell the reader*); this
    /// one asks *do we wait and try again*, which is why it is a third method
    /// and not a share of theirs.
    ///
    /// **Everything else is retryable, deliberately, including the ones that
    /// look like publisher errors.** A body the transport knows was cut off is
    /// [`Unheard`](PollError::Unheard) (DX §20-2); one cut off where it cannot
    /// tell decodes as [`Decode`](PollError::Decode), and a proxy-mangled one
    /// as [`HashMismatch`](PollError::HashMismatch). Those two are *unreadable*
    /// for the report, and both can clear on the next attempt. The
    /// conservative line is the same one the variant states: *the origin said it
    /// is absent*, and nothing weaker.
    ///
    /// The match is exhaustive on purpose — a sixth variant does not get a
    /// default, it gets a decision.
    pub fn is_terminal(&self) -> bool {
        match self {
            PollError::NotFound(_) => true,
            PollError::Decode(_)
            | PollError::Unheard(_)
            | PollError::Faulted(_)
            | PollError::NotAPointer
            | PollError::BadPointer(_)
            | PollError::HashMismatch => false,
        }
    }
}

impl std::fmt::Display for PollError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PollError::Decode(e) => write!(f, "decode failed: {e}"),
            PollError::NotAPointer => write!(f, "tree leaf was not a system/hash pointer"),
            PollError::BadPointer(e) => write!(f, "malformed hash pointer: {e}"),
            PollError::HashMismatch => {
                write!(
                    f,
                    "content did not hash to its address (integrity check failed)"
                )
            }
            PollError::NotFound(status) => {
                write!(f, "origin served no such entity (HTTP {status})")
            }
            PollError::Unheard(e) => write!(f, "no answer: {e}"),
            PollError::Faulted(status) => write!(f, "origin answered HTTP {status}"),
        }
    }
}

/// Map a filesystem read error onto the same distinction an HTTP origin draws.
///
/// A file that is not there is a withheld blob; anything else (permissions, a
/// short read) is a read that did not complete, so nothing arrived: *unheard*
/// (DX §20-2), never a decode failure that blames the publisher. Shared by every filesystem-backed
/// [`BinSource`] so a fixture cannot accidentally report a withholding as a
/// retryable failure — which is precisely the confusion the gates exist to
/// catch.
#[cfg(not(target_arch = "wasm32"))]
pub fn poll_error_for_io(what: &str, e: &std::io::Error) -> PollError {
    if e.kind() == std::io::ErrorKind::NotFound {
        PollError::NotFound(404)
    } else {
        PollError::Unheard(format!("read {what}: {e}"))
    }
}

/// Which half of the entity model a fetched URL belongs to — the cache policy
/// follows the model, not a blanket rule:
/// - [`Freshness::Mutable`] — a **tree node** at a stable path (a `system/hash`
///   pointer `.bin`, or a `.list` enumeration). Republishing changes its content
///   but NOT its URL, so a default-cached copy goes stale → fetch with
///   `cache: no-store`. This is the layer that must always be current.
/// - [`Freshness::Immutable`] — a **content-store blob** at `/content/{hash}`.
///   The URL *is* the content hash (and the body is hash-verified), so a cached
///   copy is always correct AND a changed entity gets a new URL anyway. Left
///   cacheable so content-addressing does its job (no needless re-download).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Freshness {
    Mutable,
    Immutable,
}

/// An async source of raw bytes for a URL — the seam between the
/// transport-free two-hop logic and the actual fetch. The live impl is a
/// browser `fetch()` (`FetchBinSource`, wasm); tests drive an in-memory
/// fixture. The future is intentionally **not** `Send` (a wasm `JsFuture`
/// isn't) so it composes with `spawn_local`. `freshness` lets the caller mark a
/// URL as a mutable tree node vs an immutable content blob (see [`Freshness`]).
pub trait BinSource {
    fn get(
        &self,
        url: String,
        freshness: Freshness,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, PollError>>>>;
}

/// A shared byte source is a byte source: a host holding `Rc<dyn BinSource>` hands it to a generic
/// reader as it is (B-324 4e).
impl<T: BinSource + ?Sized> BinSource for std::rc::Rc<T> {
    fn get(
        &self,
        url: String,
        freshness: Freshness,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, PollError>>>> {
        (**self).get(url, freshness)
    }
}
