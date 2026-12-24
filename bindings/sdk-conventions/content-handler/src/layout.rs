//! ⭐ **A blob's layout — its chunks and their sizes — read from either shape a
//! peer may hold** (`B-373`, browser-rust).
//!
//! CONTENT v3.9 (core-rust `647b24c9`, 2026-12-09) made a blob's `sizes`
//! REQUIRED, and the kernel's one decode refuses a blob without it. Every blob
//! stored before that cutover has none: the shape was v3.9's without `sizes`
//! (`total_size`, `chunk_size`, `chunking`, `chunks`). Re-pointing cannot reach
//! most of what names one — a folder's past versions, a signed feed entry, a
//! signed release, a site under a signed root, another peer's copy — so this
//! reads it.
//!
//! - **A v3.9 blob goes through the kernel's decode, unchanged**
//!   ([`entity_content::blob_entity_chunk_sizes`]): every check it makes, it
//!   still makes. A blob that HAS `sizes` and is malformed is refused, as before.
//! - **A blob with no `sizes` member is a pre-v3.9 blob**, and its sizes are
//!   derived, never taken from anyone: a fixed-size blob's from `chunk_size` and
//!   `total_size` (exact, so a walk checks each chunk as it would a v3.9 one); a
//!   FastCDC blob's are not known until its chunks are read, so it has
//!   [`Layout::sizes`] `None` and a walk bounds it by the running sum
//!   ([`Tally`]): nothing past `total_size` is used, and less than it is refused.
//! - ⛔ **Never produced.** Nothing here writes a blob; the canonical producers
//!   (`entity_content::create_blob`) write v3.9 only.

use entity_ecf::{Value, ValueExt};
use entity_entity::Entity;
use entity_hash::Hash;
use entity_types::{CONTENT_CHUNKING_FIXED, TYPE_CONTENT_BLOB};

/// A blob's total, its chunks in order, and the size of each when it is known
/// before the chunk is read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    /// The blob's declared `total_size`.
    pub total_size: u64,
    /// Its chunk hashes, in order.
    pub chunks: Vec<Hash>,
    /// One size per chunk: from the blob (v3.9) or derived from a fixed-size
    /// blob's `chunk_size`. `None` for a pre-v3.9 FastCDC blob.
    pub sizes: Option<Vec<u64>>,
    /// The blob predates v3.9 (it has no `sizes` member).
    pub legacy: bool,
}

impl Layout {
    /// Each chunk with its size when known (`None` only for a pre-v3.9 FastCDC
    /// blob), in order.
    pub fn sized(&self) -> Vec<(Hash, Option<u64>)> {
        match &self.sizes {
            Some(sizes) => self
                .chunks
                .iter()
                .zip(sizes)
                .map(|(h, n)| (*h, Some(*n)))
                .collect(),
            None => self.chunks.iter().map(|h| (*h, None)).collect(),
        }
    }
}

/// The layout of a `system/content/blob` entity, in either shape. A v3.9 blob
/// is decoded by the kernel, which refuses a malformed one; a blob with no
/// `sizes` member is read as pre-v3.9 (module doc).
pub fn layout(blob: &Entity) -> Result<Layout, String> {
    if blob.entity_type != TYPE_CONTENT_BLOB {
        return Err(format!(
            "{} is a {}, not a blob",
            blob.content_hash.to_hex(),
            blob.entity_type
        ));
    }
    let v: Value = ciborium::from_reader(blob.data.as_slice())
        .map_err(|e| format!("blob {} decodes: cbor: {e}", blob.content_hash.to_hex()))?;
    if v.get("sizes").is_some() {
        let sized = entity_content::blob_entity_chunk_sizes(blob)
            .map_err(|e| format!("blob {} decodes: {e}", blob.content_hash.to_hex()))?;
        let total_size = sized.iter().map(|(_, n)| n).sum();
        let (chunks, sizes) = sized.into_iter().unzip();
        return Ok(Layout {
            total_size,
            chunks,
            sizes: Some(sizes),
            legacy: false,
        });
    }
    legacy_layout(&v).map_err(|why| {
        format!(
            "blob {} decodes: a pre-v3.9 blob: {why}",
            blob.content_hash.to_hex()
        )
    })
}

/// A pre-v3.9 blob's layout (no `sizes`): its sizes derived when it is
/// fixed-size, unknown when it is FastCDC.
fn legacy_layout(v: &Value) -> Result<Layout, String> {
    let total_size = v
        .get("total_size")
        .and_then(ValueExt::as_u64)
        .ok_or("missing total_size")?;
    let chunk_size = v
        .get("chunk_size")
        .and_then(ValueExt::as_u64)
        .ok_or("missing chunk_size")?;
    let chunking = v
        .get("chunking")
        .and_then(ValueExt::as_u64)
        .ok_or("missing chunking")?;
    let entries = v
        .get("chunks")
        .and_then(ValueExt::as_array)
        .ok_or("missing chunks")?;
    let mut chunks = Vec::with_capacity(entries.len());
    for entry in entries {
        let bytes = entry.as_bytes().ok_or("a chunk hash is not a bstr")?;
        chunks.push(Hash::from_bytes(bytes).map_err(|e| e.to_string())?);
    }
    if chunks.is_empty() != (total_size == 0) {
        return Err(format!(
            "{} chunks for a total of {total_size}",
            chunks.len()
        ));
    }
    let sizes = if chunking == CONTENT_CHUNKING_FIXED {
        Some(fixed_sizes(total_size, chunk_size, chunks.len())?)
    } else {
        None
    };
    Ok(Layout {
        total_size,
        chunks,
        sizes,
        legacy: true,
    })
}

/// A fixed-size blob's sizes: `chunk_size` each, the last whatever remains,
/// and that remainder in `1..=chunk_size` — the v3.9 fixed-size rule, so a
/// derived list is one the kernel's decode would have accepted.
fn fixed_sizes(total_size: u64, chunk_size: u64, n: usize) -> Result<Vec<u64>, String> {
    if n == 0 {
        return Ok(Vec::new());
    }
    if chunk_size == 0 {
        return Err("chunk_size is 0".into());
    }
    let before_last = chunk_size
        .checked_mul(n as u64 - 1)
        .ok_or("sizes overflow")?;
    let last = total_size
        .checked_sub(before_last)
        .filter(|last| (1..=chunk_size).contains(last))
        .ok_or_else(|| format!("{n} chunks of {chunk_size} cannot make a total of {total_size}"))?;
    let mut sizes = vec![chunk_size; n - 1];
    sizes.push(last);
    Ok(sizes)
}

/// ⛔ **The bound a walk keeps over a blob's chunks** — CONTENT v3.9 R1's
/// *a chunk is used only when its payload is the length `sizes[index]` names*
/// where the size is known, and where it is not (a pre-v3.9 FastCDC blob), the
/// running sum: no chunk that would take the bytes past `total_size`, and a
/// walk that ends short of it refused. Either way a sink is never fed past the
/// declared size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tally {
    total_size: u64,
    used: u64,
}

impl Tally {
    /// A tally over a blob of `total_size` bytes.
    pub fn new(total_size: u64) -> Self {
        Tally {
            total_size,
            used: 0,
        }
    }

    /// Admit chunk `index` (`chunk`), `actual` bytes long, against its declared
    /// size when there is one and the total always.
    pub fn admit(
        &mut self,
        index: usize,
        chunk: &Hash,
        declared: Option<u64>,
        actual: u64,
    ) -> Result<(), String> {
        if let Some(declared) = declared {
            if declared != actual {
                return Err(entity_content::VerifyError::ChunkSizeMismatch {
                    index,
                    chunk: *chunk,
                    declared,
                    actual,
                }
                .to_string());
            }
        }
        if actual == 0 {
            return Err(entity_content::VerifyError::EmptyChunk(*chunk).to_string());
        }
        let used = self
            .used
            .checked_add(actual)
            .filter(|used| *used <= self.total_size)
            .ok_or_else(|| {
                entity_content::VerifyError::SizeMismatch {
                    declared: self.total_size,
                    actual: self.used.saturating_add(actual),
                }
                .to_string()
            })?;
        self.used = used;
        Ok(())
    }

    /// The bytes admitted so far.
    pub fn used(&self) -> u64 {
        self.used
    }

    /// The walk is over: every byte the blob declares was admitted.
    pub fn finish(&self) -> Result<(), String> {
        if self.used == self.total_size {
            Ok(())
        } else {
            Err(entity_content::VerifyError::SizeMismatch {
                declared: self.total_size,
                actual: self.used,
            }
            .to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use entity_content::{chunk_payload_size, create_blob, create_blob_fixed};
    use entity_store::{ContentStore, MemoryContentStore};
    use std::sync::Arc;

    /// A pre-v3.9 blob: the v3.9 entity with its `sizes` member removed —
    /// exactly the shape core-rust wrote before `647b24c9`.
    fn strip_sizes(blob: &Entity) -> Entity {
        let v: Value = ciborium::from_reader(blob.data.as_slice()).unwrap();
        let Value::Map(entries) = v else {
            panic!("a blob is a map")
        };
        let kept: Vec<(Value, Value)> = entries
            .into_iter()
            .filter(|(k, _)| k.as_text() != Some("sizes"))
            .collect();
        Entity::new(TYPE_CONTENT_BLOB, entity_ecf::to_ecf(&Value::Map(kept))).unwrap()
    }

    fn store() -> Arc<dyn ContentStore> {
        Arc::new(MemoryContentStore::new())
    }

    fn load(store: &Arc<dyn ContentStore>, h: &Hash) -> Entity {
        store.load_now(h).unwrap().unwrap().unwrap()
    }

    fn bytes(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i * 31 % 251) as u8).collect()
    }

    #[test]
    fn a_v3_9_blob_reads_as_the_kernel_reads_it() {
        let s = store();
        let h = create_blob(&s, &bytes(3 * 1024 * 1024)).unwrap();
        let blob = load(&s, &h);
        let l = layout(&blob).unwrap();
        assert!(!l.legacy);
        assert_eq!(
            l.sized()
                .into_iter()
                .map(|(h, n)| (h, n.unwrap()))
                .collect::<Vec<_>>(),
            entity_content::blob_entity_chunk_sizes(&blob).unwrap()
        );
        assert_eq!(l.total_size, 3 * 1024 * 1024);
    }

    #[test]
    fn a_pre_v3_9_fixed_size_blob_has_its_sizes_derived_exactly() {
        let s = store();
        let raw = bytes(10_000);
        let h = create_blob_fixed(&s, &raw, 4096).unwrap();
        let v39 = load(&s, &h);
        let old = strip_sizes(&v39);
        assert!(
            entity_content::blob_entity_chunk_sizes(&old).is_err(),
            "the kernel refuses it"
        );
        let l = layout(&old).unwrap();
        assert!(l.legacy);
        assert_eq!(l.sizes, Some(vec![4096, 4096, 1808]));
        assert_eq!(
            l.sized()
                .into_iter()
                .map(|(h, n)| (h, n.unwrap()))
                .collect::<Vec<_>>(),
            entity_content::blob_entity_chunk_sizes(&v39).unwrap()
        );
    }

    #[test]
    fn a_pre_v3_9_fastcdc_blob_has_no_sizes_and_its_chunks_add_up() {
        let s = store();
        let raw = bytes(3 * 1024 * 1024 + 17);
        let h = create_blob(&s, &raw).unwrap();
        let old = strip_sizes(&load(&s, &h));
        let l = layout(&old).unwrap();
        assert!(l.legacy && l.sizes.is_none());
        let mut tally = Tally::new(l.total_size);
        for (i, (c, declared)) in l.sized().iter().enumerate() {
            let n = chunk_payload_size(&load(&s, c)).unwrap();
            tally.admit(i, c, *declared, n).unwrap();
        }
        tally.finish().unwrap();
        assert_eq!(tally.used(), raw.len() as u64);
    }

    #[test]
    fn a_blob_that_has_sizes_and_is_malformed_is_still_refused() {
        let s = store();
        let h = create_blob_fixed(&s, &bytes(10_000), 4096).unwrap();
        let v: Value = ciborium::from_reader(load(&s, &h).data.as_slice()).unwrap();
        let Value::Map(mut entries) = v else { panic!() };
        for (k, val) in entries.iter_mut() {
            if k.as_text() == Some("sizes") {
                *val = Value::Array(vec![Value::Integer(10_000u64.into())]);
            }
        }
        let lying =
            Entity::new(TYPE_CONTENT_BLOB, entity_ecf::to_ecf(&Value::Map(entries))).unwrap();
        assert!(layout(&lying).is_err());
    }

    #[test]
    fn a_pre_v3_9_fixed_size_blob_whose_total_its_chunks_cannot_make_is_refused() {
        assert!(fixed_sizes(10_000, 4096, 2).is_err(), "short");
        assert!(
            fixed_sizes(10_000, 4096, 4).is_err(),
            "a last chunk of 0 or less"
        );
        assert_eq!(fixed_sizes(8192, 4096, 2).unwrap(), vec![4096, 4096]);
        assert!(fixed_sizes(0, 4096, 0).unwrap().is_empty());
    }

    #[test]
    fn the_tally_feeds_nothing_past_the_total_and_refuses_a_short_walk() {
        let h = Hash::sha256_over_bytes(b"a chunk");
        let mut t = Tally::new(10);
        t.admit(0, &h, None, 6).unwrap();
        assert!(t.admit(1, &h, None, 5).is_err(), "past the total");
        assert!(t.finish().is_err(), "short");
        t.admit(1, &h, None, 4).unwrap();
        t.finish().unwrap();
        assert!(
            Tally::new(10).admit(0, &h, Some(4), 5).is_err(),
            "not its declared size"
        );
        assert!(Tally::new(10).admit(0, &h, None, 0).is_err(), "empty");
    }
}
