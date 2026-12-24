//! Content verification + reassembly (EXTENSION-CONTENT §3.3 + §3.4).
//!
//! `verify_content_async` checks blob completeness — every chunk present,
//! non-empty, each the length the blob's `sizes` names, and total size
//! matches the blob's declaration. Each chunk's entity hash is already
//! verified at receive time per entity fidelity (V7 §1.8), so this is the
//! post-receipt invariant check.
//!
//! ⛔ **A malformed blob is never used** (CONTENT v3.9 §2.1, R1): every decode
//! here — the reassemblers, [`blob_chunk_hashes_async`],
//! [`blob_entity_chunk_hashes`], [`chunks_covering`] — refuses a blob whose
//! `sizes` is absent, not one per chunk, holds a zero, or does not sum to
//! `total_size` ([`VerifyError::MalformedBlob`]), so no consumer selects or
//! reassembles chunks through one.
//!
//! `reassemble_async` concatenates the chunk payloads in blob-declared
//! order. The fast path is `Vec<u8>`; callers streaming to a sink can
//! wrap this and stop allocating.

use std::sync::Arc;

use ciborium::Value;
use entity_ecf::ValueExt;
use entity_entity::Entity;
use entity_hash::Hash;
use entity_store::ContentStore;
use entity_types::{CONTENT_CHUNKING_FIXED, TYPE_CONTENT_BLOB};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum VerifyError {
    #[error("blob not in content store: {0}")]
    BlobMissing(Hash),
    #[error("entity is not a system/content/blob")]
    NotABlob,
    #[error("blob decode failed: {0}")]
    BadBlob(String),
    #[error("chunk missing: {0}")]
    ChunkMissing(Hash),
    #[error("chunk has empty payload: {0}")]
    EmptyChunk(Hash),
    #[error("total size mismatch — blob declares {declared}, actual {actual}")]
    SizeMismatch { declared: u64, actual: u64 },
    /// CONTENT v3.9 §2.1 (R1): the blob is not well-formed — `sizes` absent,
    /// not one per chunk, a size of 0, a sum other than `total_size`, or a
    /// fixed-size blob whose non-final size is not its `chunk_size`. §3.8's
    /// internal predicate `malformed_blob`, never a wire code: a consumer MUST
    /// NOT use the blob for chunk selection or reassembly.
    #[error("malformed blob: {0}")]
    MalformedBlob(String),
    /// CONTENT v3.9 §3.3 (R1): a chunk whose payload is not the length the
    /// blob's `sizes[index]` names — §3.3's `size_mismatch`, per chunk, an
    /// internal predicate.
    #[error(
        "chunk {index} ({chunk}) holds {actual} bytes, the blob's sizes[{index}] is {declared}"
    )]
    ChunkSizeMismatch {
        index: usize,
        chunk: Hash,
        declared: u64,
        actual: u64,
    },
    /// ⛔ K-41: the store HOLDS this hash and could not produce it — a read
    /// that failed, or bytes that do not re-hash (quarantined). Not
    /// `ChunkMissing`/`BlobMissing`: an incomplete upload is fetched again, an
    /// unreadable one is core §3.3's `storage_error`.
    #[error("held and could not be read: {0}: {1}")]
    Unreadable(Hash, String),
}

/// `load`, with a held-and-unreadable body as [`VerifyError::Unreadable`] and
/// an absent one as `missing`.
async fn load_or(
    store: &Arc<dyn ContentStore>,
    hash: &Hash,
    missing: VerifyError,
) -> Result<Entity, VerifyError> {
    match store.load(hash).await {
        Ok(Some(entity)) => Ok(entity),
        Ok(None) => Err(missing),
        Err(e) => Err(VerifyError::Unreadable(*hash, e.to_string())),
    }
}

/// Verify a blob's chunks are all present, non-empty, and total size
/// matches the manifest's `total_size`. Returns Ok(()) on success.
///
/// The blob entity and each chunk are read with `ContentStore::load`, and ⛔ a held body that cannot be
/// read is [`VerifyError::Unreadable`], never `ChunkMissing` — an incomplete
/// upload is fetched again, an unreadable one is `storage_error` (K-41).
pub async fn verify_content_async(
    store: &Arc<dyn ContentStore>,
    blob_hash: &Hash,
) -> Result<(), VerifyError> {
    let manifest = decode_blob_async(store, blob_hash).await?;
    let mut verdict = Completeness::of(&manifest);
    for (i, ch) in manifest.chunks.iter().enumerate() {
        let chunk = load_or(store, ch, VerifyError::ChunkMissing(*ch)).await?;
        let payload_len = chunk_payload_len(&chunk)
            .map_err(|e| VerifyError::BadBlob(format!("chunk decode: {}", e)))?;
        verdict.chunk(i, ch, payload_len)?;
    }
    verdict.end()
}

/// ⛔ **§3.3's completeness verdict, stated once** (`EXTENSION-CONTENT` §3.7:
/// a Conformance row, *"Implementations MUST agree on whether a blob is
/// complete (all chunks present, non-empty, total size matches)"*). Every walk
/// over a blob's chunks runs it: [`verify_content_async`] and both
/// reassemblers. The reassemblers did not, so a blob whose `total_size`
/// disagreed with its chunks, or one with an empty chunk, was materialized
/// here while a peer that verifies refused it (arch `-08-k` §4, a reading).
/// v3.9 R1 adds the per-chunk check `length(payload) == sizes[i]`.
struct Completeness<'a> {
    sizes: &'a [u64],
    declared: u64,
    actual: u64,
}

impl<'a> Completeness<'a> {
    fn of(manifest: &'a Manifest) -> Self {
        Self {
            sizes: &manifest.sizes,
            declared: manifest.total_size,
            actual: 0,
        }
    }

    /// Chunk `index`'s payload, in order: an empty one is not complete, and
    /// one of another length than `sizes[index]` places bytes wrongly (R1).
    fn chunk(&mut self, index: usize, hash: &Hash, payload_len: usize) -> Result<(), VerifyError> {
        if payload_len == 0 {
            return Err(VerifyError::EmptyChunk(*hash));
        }
        let declared = self.sizes.get(index).copied().unwrap_or(0);
        if payload_len as u64 != declared {
            return Err(VerifyError::ChunkSizeMismatch {
                index,
                chunk: *hash,
                declared,
                actual: payload_len as u64,
            });
        }
        self.actual = self.actual.saturating_add(payload_len as u64);
        Ok(())
    }

    /// After the last chunk: the sum is the declared `total_size`.
    fn end(self) -> Result<(), VerifyError> {
        if self.actual != self.declared {
            return Err(VerifyError::SizeMismatch {
                declared: self.declared,
                actual: self.actual,
            });
        }
        Ok(())
    }
}

/// Reassemble a blob's content as a contiguous `Vec<u8>` by walking
/// `chunks` in order and appending each chunk's payload. Errors mirror
/// [`verify_content_async`].
///
/// Public reassembly entry point pinned by SDK-EXTENSION-OPERATIONS §11
/// (per-impl Reassemble location pinning) — Rust's pin is
/// this function at `extensions/content/src/lib.rs`. Pure local helper
/// over a complete closure (no protocol surface; cap discipline is
/// guarded by [`crate::ensure_closure`]).
///
/// The blob entity and each chunk are read with `ContentStore::load`, so what the store keeps on disk is read
/// rather than reported missing (`DESIGN-2026-11-15-b`).
///
/// ⛔ **The blob entity too** (`B-153` M1): a manifest is ~35 bytes per chunk,
/// so past ~1,870 chunks (a ~1.8 GiB file at the default chunk size) it is
/// itself over the large-body line and cold, and a sync read of it said
/// `BlobMissing` for a file the store holds.
pub async fn reassemble_async(
    store: &Arc<dyn ContentStore>,
    blob_hash: &Hash,
) -> Result<Vec<u8>, VerifyError> {
    let manifest = decode_blob_async(store, blob_hash).await?;
    let mut verdict = Completeness::of(&manifest);
    let mut out: Vec<u8> = Vec::with_capacity(manifest.total_size as usize);
    for (i, ch) in manifest.chunks.iter().enumerate() {
        let chunk = load_or(store, ch, VerifyError::ChunkMissing(*ch)).await?;
        let payload = chunk_payload_bytes(&chunk)
            .map_err(|e| VerifyError::BadBlob(format!("chunk decode: {}", e)))?;
        verdict.chunk(i, ch, payload.len())?;
        out.extend_from_slice(&payload);
    }
    verdict.end()?;
    Ok(out)
}

/// Streaming variant of [`reassemble_async`] per DOMAIN-LOCAL-FILES v1.3 §5.3
/// L4 SHOULD. Walks the chunk list in order, fetching one chunk at a
/// time from the store and writing its payload to the caller's sink.
/// Steady-state memory: one chunk-payload (worst case `max_size`); the
/// full reassembled buffer is never materialized.
///
/// `writer` MUST handle the write durably (e.g., be a temp-file in an
/// atomic-write sequence) — this function does not buffer for atomicity.
///
/// The blob entity and each chunk are read with `ContentStore::load`, one chunk at a time, and a held
/// body that cannot be read is [`VerifyError::Unreadable`], never
/// `ChunkMissing` (K-41).
pub async fn reassemble_stream_async<W: std::io::Write>(
    store: &Arc<dyn ContentStore>,
    blob_hash: &Hash,
    mut writer: W,
) -> Result<u64, VerifyError> {
    let manifest = decode_blob_async(store, blob_hash).await?;
    let mut verdict = Completeness::of(&manifest);
    let mut written: u64 = 0;
    for (i, ch) in manifest.chunks.iter().enumerate() {
        let chunk = load_or(store, ch, VerifyError::ChunkMissing(*ch)).await?;
        let payload = chunk_payload_bytes(&chunk)
            .map_err(|e| VerifyError::BadBlob(format!("chunk decode: {}", e)))?;
        verdict.chunk(i, ch, payload.len())?;
        writer
            .write_all(&payload)
            .map_err(|e| VerifyError::BadBlob(format!("write: {e}")))?;
        written += payload.len() as u64;
    }
    // After the bytes: the writer is the caller's atomic temp file (see
    // above), so an `Err` here is a write that is never committed.
    verdict.end()?;
    Ok(written)
}

/// Decode a blob entity to `(total_size, chunk_hashes_in_order)` from
/// the content store. Public so downstream handlers (e.g.,
/// `local/files`) can enumerate a blob's chunks for inline-include
/// without re-implementing the wire decode.
///
/// The blob entity is read with `ContentStore::load`, so a manifest the store
/// keeps on disk (a large file's: ~35 bytes per chunk) is read rather than
/// reported `BlobMissing`.
pub async fn blob_chunk_hashes_async(
    store: &Arc<dyn ContentStore>,
    blob_hash: &Hash,
) -> Result<(u64, Vec<Hash>), VerifyError> {
    decode_blob_async(store, blob_hash)
        .await
        .map(|m| (m.total_size, m.chunks))
}

/// [`blob_chunk_hashes_async`] over a blob entity already in hand (one a
/// request supplied, say) — `(total_size, chunk_hashes_in_order)`, with no
/// store read. A non-blob is [`VerifyError::NotABlob`].
pub fn blob_entity_chunk_hashes(blob: &Entity) -> Result<(u64, Vec<Hash>), VerifyError> {
    decode_blob_entity(blob).map(|m| (m.total_size, m.chunks))
}

/// A blob's chunk hashes with each one's size (v3.9 R1), in order — what a
/// reader needs to place a chunk's bytes or check a chunk it was sent
/// (`length(payload) == sizes[i]`). A malformed blob is refused.
pub fn blob_entity_chunk_sizes(blob: &Entity) -> Result<Vec<(Hash, u64)>, VerifyError> {
    decode_blob_entity(blob).map(|m| m.chunks.into_iter().zip(m.sizes).collect())
}

/// **§3.8 `chunks_covering`** (CONTENT v3.9, Reference; R1 DRAFT 2 §1.4): every
/// chunk that overlaps `[offset, min(offset + length, total_size))`, as
/// `(index, start)` in order. A zero `length`, or an `offset` at or past the
/// end, selects none; a range past the end is clamped. A malformed blob is
/// refused ([`VerifyError::MalformedBlob`]): an offset is trusted only from a
/// size list the blob hash covers. The reader checks every chunk it then
/// receives against `sizes[index]`.
pub fn chunks_covering(
    blob: &Entity,
    offset: u64,
    length: u64,
) -> Result<Vec<(usize, u64)>, VerifyError> {
    let m = decode_blob_entity(blob)?;
    let mut out = Vec::new();
    if length == 0 || offset >= m.total_size {
        return Ok(out);
    }
    let stop = offset.saturating_add(length).min(m.total_size);
    let mut start = 0u64;
    for (i, size) in m.sizes.iter().enumerate() {
        if start >= stop {
            break;
        }
        let end = start + size;
        if end > offset {
            out.push((i, start));
        }
        start = end;
    }
    Ok(out)
}

/// Read the `chunk_size` field off a `system/content/blob` entity
/// (CONTENT v3.5 §3.5 — recorded per-blob at chunking time).
///
/// Used by consumers that need to chunk additional bytes against the
/// same parameters as the blob — notably the DOMAIN-LOCAL-FILES v1.3
/// §5.5 circuit-breaker recompute, which MUST chunk the on-disk file
/// with the incoming blob's `chunk_size` (not the consumer's local
/// default) to preserve "same bytes ⇒ same blob hash" across peers
/// running different chunk-size defaults.
pub fn blob_chunk_size(blob_entity: &Entity) -> Result<u64, VerifyError> {
    if blob_entity.entity_type != TYPE_CONTENT_BLOB {
        return Err(VerifyError::NotABlob);
    }
    let v: Value = ciborium::from_reader(blob_entity.data.as_slice())
        .map_err(|e| VerifyError::BadBlob(format!("cbor: {}", e)))?;
    v.get("chunk_size")
        .and_then(value_to_u64)
        .ok_or_else(|| VerifyError::BadBlob("missing chunk_size".into()))
}

/// A blob's `chunking` (§2.1: `0` fixed-size, `1` FastCDC) — its author's
/// claim about how it was made, as `chunk_size` is ([`blob_chunk_size`]).
pub fn blob_chunking(blob_entity: &Entity) -> Result<u64, VerifyError> {
    if blob_entity.entity_type != TYPE_CONTENT_BLOB {
        return Err(VerifyError::NotABlob);
    }
    let v: Value = ciborium::from_reader(blob_entity.data.as_slice())
        .map_err(|e| VerifyError::BadBlob(format!("cbor: {}", e)))?;
    v.get("chunking")
        .and_then(value_to_u64)
        .ok_or_else(|| VerifyError::BadBlob("missing chunking".into()))
}

/// A decoded, **well-formed** `system/content/blob` (v3.9 §2.1).
struct Manifest {
    total_size: u64,
    chunks: Vec<Hash>,
    sizes: Vec<u64>,
}

/// Decode a blob entity, reading it with `load`; a malformed one is refused.
async fn decode_blob_async(
    store: &Arc<dyn ContentStore>,
    blob_hash: &Hash,
) -> Result<Manifest, VerifyError> {
    let blob = load_or(store, blob_hash, VerifyError::BlobMissing(*blob_hash)).await?;
    decode_blob_entity(&blob)
}

/// ⛔ **The one decode of the blob wire shape, and it refuses a malformed blob**
/// (CONTENT v3.9 §2.1, R1 DRAFT 2 §1.2): `sizes` present, one per chunk, each at
/// least 1, summing to `total_size`; a fixed-size blob (`chunking: 0`) also has
/// every non-final size equal to its `chunk_size`. Nothing else about the
/// declared pair is judged: a reader accepts any pair (one-chunker OC3, the
/// chunk-size proposal's C2).
fn decode_blob_entity(blob: &Entity) -> Result<Manifest, VerifyError> {
    if blob.entity_type != TYPE_CONTENT_BLOB {
        return Err(VerifyError::NotABlob);
    }
    let v: Value = ciborium::from_reader(blob.data.as_slice())
        .map_err(|e| VerifyError::BadBlob(format!("cbor: {}", e)))?;
    let total_size = v
        .get("total_size")
        .and_then(value_to_u64)
        .ok_or_else(|| VerifyError::BadBlob("missing total_size".into()))?;
    let chunks_arr = v
        .get("chunks")
        .and_then(|v| v.as_array().cloned())
        .ok_or_else(|| VerifyError::BadBlob("missing chunks".into()))?;
    let mut hashes: Vec<Hash> = Vec::with_capacity(chunks_arr.len());
    for entry in &chunks_arr {
        hashes.push(decode_hash_record(entry)?);
    }
    let malformed = |why: String| VerifyError::MalformedBlob(why);
    let sizes_arr = v
        .get("sizes")
        .and_then(|v| v.as_array().cloned())
        .ok_or_else(|| malformed("no sizes (not a v3.9 blob)".into()))?;
    let mut sizes: Vec<u64> = Vec::with_capacity(sizes_arr.len());
    for entry in &sizes_arr {
        sizes.push(value_to_u64(entry).ok_or_else(|| malformed("a size is not a uint".into()))?);
    }
    if sizes.len() != hashes.len() {
        return Err(malformed(format!(
            "{} sizes for {} chunks",
            sizes.len(),
            hashes.len()
        )));
    }
    // Read only for the fixed-size rule; absent is judged elsewhere (BadBlob
    // at the accessors), never here.
    let fixed = v.get("chunking").and_then(value_to_u64) == Some(CONTENT_CHUNKING_FIXED);
    let chunk_size = v.get("chunk_size").and_then(value_to_u64);
    let mut sum: u64 = 0;
    for (i, &size) in sizes.iter().enumerate() {
        if size == 0 {
            return Err(malformed(format!("sizes[{i}] is 0")));
        }
        if fixed && i + 1 < sizes.len() && Some(size) != chunk_size {
            return Err(malformed(format!(
                "a fixed-size blob's non-final sizes[{i}] is {size}, its chunk_size {chunk_size:?}"
            )));
        }
        sum = sum
            .checked_add(size)
            .ok_or_else(|| malformed(format!("sizes overflow at {i}")))?;
    }
    if sum != total_size {
        return Err(malformed(format!(
            "sizes sum to {sum}, total_size is {total_size}"
        )));
    }
    Ok(Manifest {
        total_size,
        chunks: hashes,
        sizes,
    })
}

/// Decode a 33-byte `system/hash` bstr (algorithm || digest) per
/// ENTITY-NATIVE-TYPE-SYSTEM §4.5.
fn decode_hash_record(value: &Value) -> Result<Hash, VerifyError> {
    let bytes = value
        .as_bytes()
        .ok_or_else(|| VerifyError::BadBlob("hash entry not a bstr".into()))?;
    Hash::from_bytes(bytes).map_err(|e| VerifyError::BadBlob(e.to_string()))
}

/// The byte length of a `system/content/chunk`'s payload, or `None` when the
/// entity is not one — what a reader holding a chunk checks against the blob's
/// `sizes[i]` (v3.9 R1) before using it.
pub fn chunk_payload_size(chunk: &Entity) -> Option<u64> {
    if chunk.entity_type != entity_types::TYPE_CONTENT_CHUNK {
        return None;
    }
    let v: Value = ciborium::from_reader(chunk.data.as_slice()).ok()?;
    v.get("payload")
        .and_then(|v| v.as_bytes())
        .map(|b| b.len() as u64)
}

fn chunk_payload_len(chunk: &Entity) -> Result<usize, String> {
    let v: Value =
        ciborium::from_reader(chunk.data.as_slice()).map_err(|e| format!("cbor: {}", e))?;
    Ok(v.get("payload")
        .and_then(|v| v.as_bytes().cloned())
        .map(|b| b.len())
        .unwrap_or(0))
}

fn chunk_payload_bytes(chunk: &Entity) -> Result<Vec<u8>, String> {
    let v: Value =
        ciborium::from_reader(chunk.data.as_slice()).map_err(|e| format!("cbor: {}", e))?;
    Ok(v.get("payload")
        .and_then(|v| v.as_bytes().cloned())
        .unwrap_or_default())
}

fn value_to_u64(v: &Value) -> Option<u64> {
    match v {
        Value::Integer(i) => (*i).try_into().ok(),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chunker::{create_blob_fastcdc, create_blob_fixed};
    use entity_store::MemoryContentStore;

    fn store() -> Arc<dyn ContentStore> {
        Arc::new(MemoryContentStore::new())
    }

    #[tokio::test]
    async fn fixed_round_trip_reassembles_to_input() {
        let s = store();
        let raw: Vec<u8> = (0..10_000).map(|i| (i & 0xFF) as u8).collect();
        let h = create_blob_fixed(&s, &raw, 4096).unwrap();
        verify_content_async(&s, &h).await.unwrap();
        let back = reassemble_async(&s, &h).await.unwrap();
        assert_eq!(back, raw);
    }

    #[tokio::test]
    async fn fastcdc_round_trip_reassembles_to_input() {
        let s = store();
        let mut rng_state: u64 = 0xC0FFEE;
        let mut raw = vec![0u8; 1 << 16];
        for b in &mut raw {
            rng_state = rng_state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *b = (rng_state >> 24) as u8;
        }
        let h = create_blob_fastcdc(&s, &raw, 4096).unwrap();
        verify_content_async(&s, &h).await.unwrap();
        let back = reassemble_async(&s, &h).await.unwrap();
        assert_eq!(back, raw);
    }

    #[tokio::test]
    async fn blob_chunk_size_reads_field_from_manifest() {
        // v1.3 Amendment 3 §5.5: the circuit-breaker recompute reads
        // chunk_size off the incoming blob entity. Prove the accessor
        // returns the value used at chunking time.
        let s = store();
        let raw = vec![0xAAu8; 32 * 1024]; // 32 KiB
        let target_a: usize = 4096;
        let target_b: usize = 8192;
        let blob_a_hash = crate::chunker::create_blob_fastcdc(&s, &raw, target_a).unwrap();
        let blob_b_hash = crate::chunker::create_blob_fastcdc(&s, &raw, target_b).unwrap();
        let blob_a = s.load(&blob_a_hash).await.unwrap().unwrap();
        let blob_b = s.load(&blob_b_hash).await.unwrap().unwrap();
        assert_eq!(blob_chunk_size(&blob_a).unwrap() as usize, target_a);
        assert_eq!(blob_chunk_size(&blob_b).unwrap() as usize, target_b);
    }

    #[tokio::test]
    async fn verify_detects_missing_chunk() {
        let s = store();
        let raw = vec![0xAAu8; 8192];
        let h = create_blob_fixed(&s, &raw, 4096).unwrap();
        // Yank the first chunk back out.
        let blob = s.load(&h).await.unwrap().unwrap();
        let v: Value = ciborium::from_reader(blob.data.as_slice()).unwrap();
        let arr = v.get("chunks").unwrap().as_array().unwrap().clone();
        let first_chunk_hash = decode_hash_record(&arr[0]).unwrap();
        s.remove(&first_chunk_hash);
        let err = verify_content_async(&s, &h).await.unwrap_err();
        matches!(err, VerifyError::ChunkMissing(_));
    }

    /// ⛔ **§3.3's completeness verdict is one verdict across every walk**
    /// (`EXTENSION-CONTENT` §3.7, Conformance; arch `-08-k` §4), and **v3.9's
    /// well-formedness is checked by every walk too** (R1 §1.2: *"a consumer
    /// MUST NOT use a malformed blob for chunk selection or reassembly"*). A
    /// blob whose `total_size` disagrees with its `sizes`, one with no `sizes`,
    /// a fixed-size one whose non-final size is not its `chunk_size`, one
    /// carrying an empty chunk, and one whose chunk is not the length its size
    /// names are refused alike by `verify_content_async`, `reassemble_async` and
    /// `reassemble_stream_async`. **Control:** the honest blob passes all three.
    #[tokio::test]
    async fn every_walk_over_a_blob_reaches_one_completeness_verdict() {
        let s = store();
        let raw = vec![0xABu8; 8192];
        let honest = create_blob_fixed(&s, &raw, 4096).unwrap();
        let blob = s.load(&honest).await.unwrap().unwrap();
        type Fields = Vec<(Value, Value)>;
        let rewrite = |f: &dyn Fn(&mut Fields)| {
            let Value::Map(mut fields) = ciborium::from_reader(blob.data.as_slice()).unwrap()
            else {
                unreachable!("a blob's data is a map")
            };
            f(&mut fields);
            s.put(Entity::new(&blob.entity_type, entity_ecf::to_ecf(&Value::Map(fields))).unwrap())
                .unwrap()
        };
        let set = |fields: &mut Fields, key: &str, value: Value| {
            for (k, v) in fields.iter_mut() {
                if k.as_text() == Some(key) {
                    *v = value.clone();
                }
            }
        };
        let uints =
            |xs: &[u64]| Value::Array(xs.iter().map(|x| Value::Integer((*x).into())).collect());
        let lying = rewrite(&|f| set(f, "total_size", Value::Integer(8191.into())));
        let no_sizes = rewrite(&|f| f.retain(|(k, _)| k.as_text() != Some("sizes")));
        let fixed_rule = rewrite(&|f| set(f, "sizes", uints(&[4095, 4097])));
        let (_, chunks) = blob_chunk_hashes_async(&s, &honest).await.unwrap();
        let chunk = s.load(&chunks[0]).await.unwrap().unwrap();
        let Value::Map(mut cf) = ciborium::from_reader(chunk.data.as_slice()).unwrap() else {
            unreachable!("a chunk's data is a map")
        };
        set(&mut cf, "payload", Value::Bytes(Vec::new()));
        let empty = s
            .put(Entity::new(&chunk.entity_type, entity_ecf::to_ecf(&Value::Map(cf))).unwrap())
            .unwrap();
        let with_empty = rewrite(&|f| {
            set(
                f,
                "chunks",
                Value::Array(vec![
                    Value::Bytes(empty.to_bytes().to_vec()),
                    Value::Bytes(chunks[1].to_bytes().to_vec()),
                ]),
            );
            set(f, "chunking", Value::Integer(1.into()));
            set(f, "sizes", uints(&[1, 4096]));
            set(f, "total_size", Value::Integer(4097.into()));
        });
        // The sum is right and each size is at least 1; chunk 0 is 4096 bytes,
        // not 4095. Declared FastCDC so the fixed-size rule is not what refuses.
        let wrong_size = rewrite(&|f| {
            set(f, "chunking", Value::Integer(1.into()));
            set(f, "sizes", uints(&[4095, 4097]));
        });

        for h in [honest, lying, no_sizes, fixed_rule, with_empty, wrong_size] {
            let verified = verify_content_async(&s, &h).await;
            let whole = reassemble_async(&s, &h).await;
            let mut sink = Vec::new();
            let streamed = reassemble_stream_async(&s, &h, &mut sink).await;
            if h == honest {
                assert!(verified.is_ok(), "CONTROL: {verified:?}");
                assert_eq!(whole.unwrap(), raw);
                assert_eq!(streamed.unwrap(), raw.len() as u64);
                continue;
            }
            let expect = |r: &Result<(), VerifyError>| match r {
                Err(VerifyError::MalformedBlob(_)) => [lying, no_sizes, fixed_rule].contains(&h),
                Err(VerifyError::EmptyChunk(c)) => h == with_empty && *c == empty,
                Err(VerifyError::ChunkSizeMismatch {
                    index: 0,
                    declared: 4095,
                    actual: 4096,
                    ..
                }) => h == wrong_size,
                _ => false,
            };
            assert!(expect(&verified), "verify: {verified:?}");
            assert!(
                expect(&whole.map(|_| ())),
                "⛔ reassemble_async returned the bytes of an incomplete blob"
            );
            assert!(
                expect(&streamed.map(|_| ())),
                "⛔ reassemble_stream_async wrote an incomplete blob and reported success"
            );
        }
    }

    /// ⛔ **The chunk list of a malformed blob is not used for selection
    /// either** (R1 §1.2): the hash enumerations a closure fetch and a
    /// local-files admission read refuse it, as `chunks_covering` does.
    #[tokio::test]
    async fn a_malformed_blob_is_refused_for_selection() {
        let s = store();
        let h = create_blob_fixed(&s, &[1u8; 300], 100).unwrap();
        let blob = s.load(&h).await.unwrap().unwrap();
        let Value::Map(mut fields) = ciborium::from_reader(blob.data.as_slice()).unwrap() else {
            unreachable!()
        };
        fields.retain(|(k, _)| k.as_text() != Some("sizes"));
        let bad = Entity::new(&blob.entity_type, entity_ecf::to_ecf(&Value::Map(fields))).unwrap();
        assert!(blob_entity_chunk_hashes(&blob).is_ok(), "CONTROL");
        assert!(matches!(
            blob_entity_chunk_hashes(&bad),
            Err(VerifyError::MalformedBlob(_))
        ));
        assert!(matches!(
            chunks_covering(&bad, 0, 1),
            Err(VerifyError::MalformedBlob(_))
        ));
        let bad_hash = s.put(bad).unwrap();
        assert!(matches!(
            blob_chunk_hashes_async(&s, &bad_hash).await,
            Err(VerifyError::MalformedBlob(_))
        ));
    }

    /// **§3.8 `chunks_covering`** (CT-RANGE's edges): a range on a boundary, one
    /// spanning several chunks, zero length (none), at the end (none), and past
    /// the end (clamped). Sizes `[100, 100, 100]`.
    #[tokio::test]
    async fn chunks_covering_selects_by_the_blobs_own_sizes() {
        let s = store();
        let h = create_blob_fixed(&s, &[7u8; 300], 100).unwrap();
        let blob = s.load(&h).await.unwrap().unwrap();
        let sel = |o, l| chunks_covering(&blob, o, l).unwrap();
        assert_eq!(sel(0, 1), vec![(0, 0)]);
        assert_eq!(sel(99, 2), vec![(0, 0), (1, 100)]);
        assert_eq!(
            sel(100, 100),
            vec![(1, 100)],
            "starts and ends on a boundary"
        );
        assert_eq!(
            sel(150, 1000),
            vec![(1, 100), (2, 200)],
            "clamped past the end"
        );
        assert_eq!(sel(10, 0), Vec::<(usize, u64)>::new(), "zero length");
        assert_eq!(sel(300, 5), Vec::<(usize, u64)>::new(), "at the end");
        assert_eq!(
            blob_entity_chunk_sizes(&blob)
                .unwrap()
                .iter()
                .map(|(_, n)| *n)
                .collect::<Vec<_>>(),
            vec![100, 100, 100]
        );
    }

    /// ⛔ K-41 for the waiting form: a chunk that is held and cannot be read is
    /// `Unreadable`, and an absent one is still `ChunkMissing` — the sync form
    /// answers both `ChunkMissing`, which re-fetches what is held.
    #[tokio::test]
    async fn verify_content_async_names_an_unreadable_chunk_not_a_missing_one() {
        let cold = Arc::new(entity_store::testing::ColdBodiesStore::new());
        let s: Arc<dyn ContentStore> = cold.clone();
        let raw = vec![0xAAu8; 8192];
        let h = create_blob_fixed(&s, &raw, 4096).unwrap();
        verify_content_async(&s, &h).await.unwrap();
        let (_, chunks) = blob_chunk_hashes_async(&s, &h).await.unwrap();
        cold.make_unreadable(chunks[0]);
        assert!(
            matches!(verify_content_async(&s, &h).await, Err(VerifyError::Unreadable(c, _)) if c == chunks[0]),
            "an unreadable chunk is not a missing one"
        );
        let mut sink = Vec::new();
        assert!(matches!(
            reassemble_stream_async(&s, &h, &mut sink).await,
            Err(VerifyError::Unreadable(..))
        ));
        s.remove(&chunks[1]);
        cold.make_unreadable(h);
        assert!(matches!(
            verify_content_async(&s, &h).await,
            Err(VerifyError::Unreadable(b, _)) if b == h
        ));
    }
}
