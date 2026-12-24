//! The chunking a bound blob declares, for a reader that chunks bytes again to
//! compare them with it: the reverse write's circuit breaker (§5.5) and
//! `get-request`'s membership check.
//!
//! F-3's own comparison — is the disk's file the entry already bound — is over
//! the whole ENTRY since FILES Amendment 14 ([`crate::entry::bind_entry`]); an
//! entry's blob is canonical (W6), so that comparison chunks nothing twice.

use entity_content::{blob_chunk_size, blob_chunking};
use entity_hash::Hash;
use entity_store::ContentStore;
use entity_types::{CONTENT_CHUNKING_FASTCDC, TYPE_CONTENT_BLOB};

/// How a blob was chunked: `(chunking, chunk_size)`.
pub(crate) type Chunking = (u64, u64);

/// The chunking every producer builds at (CONTENT v3.9 OC1: FastCDC, 1 MiB).
pub(crate) const LOCAL_DEFAULT: Chunking = (
    CONTENT_CHUNKING_FASTCDC,
    entity_content::CANONICAL_CHUNK_SIZE as u64,
);

/// The chunking `blob` declares, or [`LOCAL_DEFAULT`] where this peer does
/// not hold it or it does not say.
pub(crate) async fn chunking_of(cs: &dyn ContentStore, blob: &Hash) -> Chunking {
    match cs.load(blob).await {
        Ok(Some(e)) if e.entity_type == TYPE_CONTENT_BLOB => {
            match (blob_chunking(&e), blob_chunk_size(&e)) {
                (Ok(c), Ok(s)) if s != 0 => (c, s),
                _ => LOCAL_DEFAULT,
            }
        }
        _ => LOCAL_DEFAULT,
    }
}
