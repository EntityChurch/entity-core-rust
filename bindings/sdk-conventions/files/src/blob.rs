//! ⭐ **A blob over the content store, answered synchronously** — the helpers
//! `writer_handle` and `asset_store` both need, so neither depends on the other
//! for them (`PLAN-2026-11-20-a` P4's design slice, `B-193` item 1).
//!
//! [`poll_now`] / [`held_now`] answer an awaited store call at once when the store
//! can (memory, a scratch store, native SQLite), and [`chunk_hashes_of`] is the
//! one reader of the blob wire shape. Nothing here dispatches or writes.

use std::sync::Arc;

use entity_entity::Entity;
use entity_hash::Hash;
use entity_store::{ContentStore, MemoryContentStore};

/// Poll `fut` once: its answer if it has one now, `None` if it would wait.
/// For a synchronous caller over a store that answers at once (memory, a
/// scratch store, native SQLite) — never a substitute for awaiting on wasm.
pub fn poll_now<F: std::future::Future>(fut: F) -> Option<F::Output> {
    let mut fut = std::pin::pin!(fut);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match fut.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(v) => Some(v),
        std::task::Poll::Pending => None,
    }
}

/// The entity `hash` names from `store`, for a synchronous lookup closure:
/// the awaited `load` polled once ([`poll_now`]). `None` when not held, when
/// the read would wait (a cold body on IndexedDB, which the synchronous `get`
/// it replaces also answered `None`), or when it failed — that last logged, as
/// a lookup's `None` is reported by its caller as *missing*, never silently.
pub fn held_now(store: &dyn ContentStore, hash: &Hash) -> Option<Entity> {
    match poll_now(store.load(hash))? {
        Ok(found) => found,
        Err(e) => {
            tracing::warn!(hash = %hash.to_hex(), error = %e, "a held entity could not be read");
            None
        }
    }
}

/// The chunk hashes a `system/content/blob` entity names, in order.
///
/// **The one place that reads the blob wire shape, and it does not read it.**
/// The entity is staged into a scratch store and handed to the kernel's
/// `blob_chunk_hashes`, whose doc comment exists so downstream handlers can
/// enumerate a blob *"without re-implementing the wire decode"*. Every arm
/// here — the publisher, the browser store, the HTTP consumer — goes through
/// this, so there is one expression of that schema in this crate rather than
/// three that agree until one of them does not (C15).
pub fn chunk_hashes_of(blob: &Entity) -> Result<Vec<Hash>, String> {
    blob_layout(blob).map(|(_, chunks)| chunks)
}

/// A blob's declared total bytes and its chunk hashes, in order — what a fetch
/// that reports progress needs ([`chunk_hashes_of`] is this, without the size).
pub fn blob_layout(blob: &Entity) -> Result<(u64, Vec<Hash>), String> {
    let hash = blob.content_hash;
    let scratch = MemoryContentStore::new();
    scratch
        .put(blob.clone())
        .map_err(|e| format!("stage blob: {e}"))?;
    let scratch: Arc<dyn ContentStore> = Arc::new(scratch);
    // A scratch memory store: the awaited decode answers at once (step 5).
    poll_now(entity_content::blob_chunk_hashes_async(&scratch, &hash))
        .ok_or_else(|| "blob decode over a scratch store would wait".to_string())?
        .map_err(|e| format!("blob {} decodes: {e}", hash.to_hex()))
}

/// Why a blob's bytes could not be put back together from a lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReassembleError {
    /// The blob entity itself is not in the lookup.
    BlobMissing(Hash),
    /// A chunk the blob names is not in the lookup.
    ChunkMissing(Hash),
    /// The blob or a chunk does not read as the wire shape says.
    Malformed(String),
}

/// A `system/content/blob`'s bytes, reassembled from a content lookup (moved from the app's
/// `asset_store`, B-324 4c: a site asset, an app bundle and a feed body all point at one, and the
/// feed's reader is a package).
pub fn reassemble_blob<F>(blob_hash: Hash, lookup: F) -> Result<Vec<u8>, ReassembleError>
where
    F: Fn(&Hash) -> Option<Entity>,
{
    let blob = lookup(&blob_hash).ok_or(ReassembleError::BlobMissing(blob_hash))?;
    let chunks = chunk_hashes_of(&blob).map_err(ReassembleError::Malformed)?;
    let scratch = MemoryContentStore::new();
    scratch
        .put(blob)
        .map_err(|e| ReassembleError::Malformed(format!("stage blob: {e}")))?;
    let scratch: Arc<dyn ContentStore> = Arc::new(scratch);
    for ch in &chunks {
        let e = lookup(ch).ok_or(ReassembleError::ChunkMissing(*ch))?;
        scratch
            .put(e)
            .map_err(|e| ReassembleError::Malformed(format!("stage chunk: {e}")))?;
    }
    // The scratch store is memory, so the awaited reassembly answers at once
    // (K-57: the synchronous `reassemble` goes in step 5).
    poll_now(entity_content::reassemble_async(&scratch, &blob_hash))
        .ok_or_else(|| {
            ReassembleError::Malformed("reassembly over a scratch store would wait".into())
        })?
        .map_err(|e| ReassembleError::Malformed(e.to_string()))
}
