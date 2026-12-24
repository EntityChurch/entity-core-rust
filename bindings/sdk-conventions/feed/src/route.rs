//! Who else may serve a feed: a gatherer, and the origin their tree is served at
//! (`APP-CONVENTION-FEED` §6.2).
//!
//! ⭐ **The reading order is the SDK walker's** (`exchange::ensure_current`: live → published →
//! republisher, DX §6.0.1), and the leg set is the host's (`current::Legs`, built where the host's
//! links, origins and gatherers are known). `plan`, `Route` and their `Leg` were that order and set
//! held a second time, and were deleted with the second walker (B-324 4e).

/// A peer who republishes this author, and where their tree is served.
///
/// ⚠ **Where this list comes from is the reader's own declaration**: §6 gives a reader no way to
/// learn that a gatherer exists, so the app keeps a maintained list (`feed_gatherers`) rather than
/// inferring one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gatherer {
    pub peer_id: String,
    pub origin: String,
}
