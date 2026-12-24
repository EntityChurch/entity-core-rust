//! What a feed body's blob comes to when a source resolves it (moved from the app's `feed_body`,
//! B-324 slice 4c: the sources are here; rendering the body stays in the app).

/// The bytes a `Pointer` body names, as the reader was handed them.
///
/// ## Why this exists at all — and it is measured, not anticipated
///
/// EMBED §3 caps an inline payload at `bstr .size (1..16384)`, so **any post
/// over 16 KiB is REQUIRED to take the pointer arm**. Until 2026-09-16 nothing
/// on the reader side resolved one: the publisher wrote the blob and its chunks
/// into the closure, `--verify` confirmed them, and the reader drew the authored
/// fallback — so a long post arrived on screen as **its title alone**, with the
/// bytes sitting at the origin, published and verified.
///
/// It was invisible because every feed fixture on either seat was short. Pointed
/// at `entity-core-papers`' real corpus it fires immediately: **2 of 58 posts**
/// (18,219 B and 17,109 B) are over the ceiling, and they are the two longest —
/// i.e. exactly the subset a reader most wants. *A stated bound is not a
/// measured one; the trigger condition is its own measurement.*
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BodyBlob {
    /// The body is inline. There is nothing to resolve and nothing was owed.
    Inline,
    /// A pointer, resolved — these are the blob's reassembled bytes.
    Resolved(Vec<u8>),
    /// A pointer that was not resolved, and whose situation it is.
    Unresolved(BlobMiss),
}

pub use entity_sdk_exchange::tree::BlobMiss;
