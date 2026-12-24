//! ⭐ **A blob's closure, read through the one transport switch** — the blob and every chunk this
//! peer holds, awaited over [`DispatchHandle`], so a synchronous resolver can run over bytes that
//! were cold (core-rust `-09-h` step 1, entity-browser-rust `B-345`). Hand [`load_closure`]'s answer
//! to a lookup closure and [`crate::blob::reassemble_blob`] runs unchanged.
//!
//! Its own module because [`crate::blob`] promises that nothing in it dispatches.

use entity_entity::Entity;
use entity_hash::Hash;
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;

use crate::blob::chunk_hashes_of;

/// What [`load_closure_outcome`] found.
pub enum ClosureLoad {
    /// The blob and every chunk this peer holds (a missing chunk is left out;
    /// the resolver names it).
    Ready(Vec<Entity>),
    /// The blob is not held.
    Absent,
    /// The blob is held and could not be read.
    Unreadable,
}

/// A blob and every chunk of it this peer holds, read awaited — **the async
/// step before a synchronous reassembly.** What is not held is simply absent,
/// so the resolver reports it missing. A blob that could not be read is an
/// empty closure (the caller held it, so empty is *unreadable*); a chunk that
/// could not be read is left out, and the resolver names it.
pub async fn load_closure(handle: &DispatchHandle, blob: &Hash) -> Vec<Entity> {
    match load_closure_outcome(handle, blob).await {
        ClosureLoad::Ready(c) => c,
        ClosureLoad::Absent | ClosureLoad::Unreadable => Vec::new(),
    }
}

/// [`load_closure`] with *not held* kept apart from *could not be read*: on
/// the Worker arm a caller cannot ask first (`B-72`), so the load is the
/// question.
pub async fn load_closure_outcome(handle: &DispatchHandle, blob: &Hash) -> ClosureLoad {
    let blob_entity = match handle.content_load(blob).await {
        Ok(Some(e)) => e,
        Ok(None) => return ClosureLoad::Absent,
        Err(e) => {
            tracing::warn!(blob = %blob.to_hex(), error = %e, "load_closure: the blob could not be read");
            return ClosureLoad::Unreadable;
        }
    };
    let chunks = chunk_hashes_of(&blob_entity).unwrap_or_default();
    let mut out = Vec::with_capacity(chunks.len() + 1);
    out.push(blob_entity);
    for ch in &chunks {
        match handle.content_load(ch).await {
            Ok(Some(e)) => out.push(e),
            Ok(None) => {}
            Err(e) => {
                tracing::warn!(chunk = %ch.to_hex(), error = %e, "load_closure: a chunk could not be read")
            }
        }
    }
    ClosureLoad::Ready(out)
}

/// Whether this peer holds `blob` **and every chunk of it**, without reading a
/// chunk: *can this be read with an await*, as opposed to *must it be fetched*.
///
/// ⛔ **Held and not in memory is HELD.** After a boot every body is on disk,
/// the blob entity too, and its first synchronous read answers *loading*. Read
/// as *not held*, that skipped the warm that reads it. The chunks are then not
/// checked here: the warm loads the closure, and a resolver names a chunk it
/// lacks.
///
/// Worker: **true** — this arm cannot answer synchronously, so the caller
/// warms, and the warm says whether it was held.
pub fn closure_held(handle: &DispatchHandle, blob: &Hash) -> bool {
    if !handle.answers_content_sync() {
        return true;
    }
    if !handle.content_has(blob) {
        return false;
    }
    match handle.content_get(blob) {
        Some(blob_entity) => chunk_hashes_of(&blob_entity)
            .is_ok_and(|chunks| chunks.iter().all(|h| handle.content_has(h))),
        None => true,
    }
}

/// [`closure_held`] for a caller that can await, answered on both arms: on the
/// Worker arm the blob and each chunk are asked through the proxy (`B-72`).
/// No answer reads as *not held yet*; a held blob that cannot be read is held.
pub async fn closure_held_awaited(handle: &DispatchHandle, blob: &Hash) -> bool {
    if handle.answers_content_sync() {
        return closure_held(handle, blob);
    }
    if !handle.content_held(blob).await.unwrap_or(false) {
        return false;
    }
    let Ok(Some(blob_entity)) = handle.content_load(blob).await else {
        return true;
    };
    let Ok(chunks) = chunk_hashes_of(&blob_entity) else {
        return true;
    };
    for ch in &chunks {
        if !handle.content_held(ch).await.unwrap_or(false) {
            return false;
        }
    }
    true
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use std::sync::Arc;

    use entity_store::{ContentStore, MemoryContentStore};

    /// A held closure loads whole and reassembles; one chunk gone and it is not
    /// held; a blob never held is `Absent`, never an empty `Ready`.
    #[tokio::test(flavor = "current_thread")]
    async fn a_held_closure_loads_whole_and_a_missing_chunk_is_not_held() {
        let store = Arc::new(MemoryContentStore::new());
        let ctx = Arc::new(
            entity_sdk::PeerContextBuilder::new()
                .generate_keypair()
                .content_store(store.clone())
                .build()
                .expect("peer"),
        );
        let handle = DispatchHandle::Direct(ctx);
        let raw: Vec<u8> = (0..entity_content::CANONICAL_CHUNK_SIZE * 2 + 7)
            .map(|i| (i % 251) as u8)
            .collect();
        let dyn_store: Arc<dyn ContentStore> = store.clone();
        let blob = entity_content::create_blob(&dyn_store, &raw).expect("a blob");

        assert!(closure_held(&handle, &blob));
        assert!(closure_held_awaited(&handle, &blob).await);
        let closure = load_closure(&handle, &blob).await;
        let chunks = chunk_hashes_of(&closure[0]).unwrap();
        assert!(
            chunks.len() > 1,
            "more than one chunk, so a missing one can be told apart"
        );
        assert_eq!(closure.len(), chunks.len() + 1, "the blob and every chunk");
        let lookup = |h: &Hash| closure.iter().find(|e| &e.content_hash == h).cloned();
        assert_eq!(
            crate::blob::reassemble_blob(blob, lookup).expect("whole"),
            raw
        );

        assert!(store.remove(&chunks[1]));
        assert!(!closure_held(&handle, &blob), "a chunk is gone");
        assert!(matches!(
            load_closure_outcome(&handle, &Hash::zero()).await,
            ClosureLoad::Absent
        ));
    }
}
