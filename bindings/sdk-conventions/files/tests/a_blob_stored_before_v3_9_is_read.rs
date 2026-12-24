//! ⭐ **A file stored before CONTENT v3.9 is read** (`B-373`, browser-rust).
//!
//! core-rust `647b24c9` made a blob's `sizes` required, and the kernel's decode
//! refuses a blob without it. Every file a peer stored before that cutover has
//! none, and its person met it as *"could not download / malformed blob"*. This
//! row stores files as such a peer holds them — the v3.9 blob with its `sizes`
//! member removed, which is the shape core-rust wrote before `647b24c9` — in a
//! real peer's `files` namespace, and reads each back through every walk:
//! whole (`read_own_in`), a range (`read_range_in`), a sink
//! (`walk_closure_into`), and a lookup (`blob::reassemble_blob`).
//!
//! Both chunkings: a fixed-size blob's sizes are derived exactly; a FastCDC
//! blob's are not known before its chunks, and only the total bounds it — so a
//! pre-v3.9 blob whose `total_size` lies is refused, not truncated or overrun.
//!
//! Falsify: `entity_sdk_content_handler::layout::layout` sending every blob to
//! the kernel's decode (red: every read here is `no sizes (not a v3.9 blob)`).

mod common;

use std::collections::HashMap;
use std::sync::Arc;

use entity_ecf::Value;
use entity_entity::Entity;
use entity_hash::Hash;
use entity_peer::transport::MemoryTransportRegistry;
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_files::blob;
use entity_sdk_files::file_offer::{self, Holder};
use entity_store::{ContentStore, MemoryContentStore};
use entity_types::TYPE_CONTENT_BLOB;

/// `raw` as a pre-v3.9 peer held it: its blob without `sizes`, and its chunks.
fn stored_before_v3_9(raw: &[u8], fixed: Option<usize>) -> (Entity, Vec<Entity>) {
    let scratch: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let h = match fixed {
        Some(size) => entity_content::create_blob_fixed(&scratch, raw, size),
        None => entity_content::create_blob(&scratch, raw),
    }
    .expect("chunked");
    let load = |h: &Hash| scratch.load_now(h).unwrap().unwrap().unwrap();
    let v39 = load(&h);
    let chunks = entity_content::blob_entity_chunk_hashes(&v39)
        .expect("a v3.9 blob")
        .1
        .iter()
        .map(load)
        .collect();
    (with_member(&v39, "sizes", None), chunks)
}

/// `blob` with its `key` member replaced by `value`, or removed.
fn with_member(blob: &Entity, key: &str, value: Option<Value>) -> Entity {
    let Value::Map(entries) = ciborium::from_reader(blob.data.as_slice()).unwrap() else {
        panic!("a blob is a map")
    };
    let entries = entries
        .into_iter()
        .filter_map(|(k, v)| match k.as_text() == Some(key) {
            true => value.clone().map(|value| (k, value)),
            false => Some((k, v)),
        })
        .collect();
    Entity::new(TYPE_CONTENT_BLOB, entity_ecf::to_ecf(&Value::Map(entries))).unwrap()
}

fn bytes(n: usize) -> Vec<u8> {
    (0..n)
        .map(|i| (i * 31 % 251) as u8 ^ (i >> 13) as u8)
        .collect()
}

/// Ingest a blob and its chunks into this peer's `files` namespace, a chunk at
/// a time and the blob last, as `ingest_into` does.
async fn hold(d: &DispatchHandle, blob: &Entity, chunks: &[Entity]) {
    let ns = file_offer::namespace_resource_for(&d.local_peer_id(), file_offer::NAMESPACE);
    for c in chunks {
        file_offer::ingest_batch(d, &ns, None, vec![c.clone()])
            .await
            .expect("a chunk is ingested");
    }
    file_offer::ingest_batch(d, &ns, Some(blob), Vec::new())
        .await
        .expect("the blob is ingested");
}

async fn every_walk_reads(d: &DispatchHandle, raw: &[u8], blob: &Entity, chunks: &[Entity]) {
    let h = blob.content_hash;
    assert!(
        entity_content::blob_entity_chunk_sizes(blob).is_err(),
        "the kernel refuses this blob, or the row proves nothing"
    );
    assert_eq!(
        file_offer::read_own_in(d, file_offer::NAMESPACE, &h)
            .await
            .expect("read whole"),
        raw
    );
    for (start, end) in [
        (0, 1),
        (4000, 9000),
        (raw.len() as u64 / 2, raw.len() as u64 + 5),
    ] {
        let (got, size) = file_offer::read_range_in(d, file_offer::NAMESPACE, &h, start, end)
            .await
            .expect("read a range");
        assert_eq!(size, raw.len() as u64);
        let end = (end as usize).min(raw.len());
        assert_eq!(got, raw[start as usize..end], "bytes {start}..{end}");
    }
    let mut fed = Vec::new();
    let n = file_offer::walk_closure_into(
        d,
        Holder::Local,
        file_offer::NAMESPACE,
        &h,
        |_, _| {},
        |b| fed.extend_from_slice(b),
    )
    .await
    .expect("walk into a sink");
    assert_eq!((n as usize, fed.as_slice()), (raw.len(), raw));
    let by_hash: HashMap<Hash, Entity> = chunks
        .iter()
        .chain([blob])
        .map(|e| (e.content_hash, e.clone()))
        .collect();
    assert_eq!(
        blob::reassemble_blob(h, |h| by_hash.get(h).cloned()).expect("reassembled"),
        raw
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fixed_size_file_stored_before_v3_9_is_read_by_every_walk() {
    let ctx = common::peer(0x73, &MemoryTransportRegistry::new());
    let d = DispatchHandle::Direct(ctx);
    let raw = bytes(10_000);
    let (old, chunks) = stored_before_v3_9(&raw, Some(4096));
    hold(&d, &old, &chunks).await;
    every_walk_reads(&d, &raw, &old, &chunks).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fastcdc_file_stored_before_v3_9_is_read_by_every_walk() {
    let ctx = common::peer(0x74, &MemoryTransportRegistry::new());
    let d = DispatchHandle::Direct(ctx);
    let raw = bytes(3 * 1024 * 1024 + 17);
    let (old, chunks) = stored_before_v3_9(&raw, None);
    assert!(
        chunks.len() > 1,
        "more than one chunk, or the order is not exercised"
    );
    hold(&d, &old, &chunks).await;
    every_walk_reads(&d, &raw, &old, &chunks).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pre_v3_9_file_whose_total_lies_is_refused_not_truncated() {
    let ctx = common::peer(0x75, &MemoryTransportRegistry::new());
    let d = DispatchHandle::Direct(ctx);
    let raw = bytes(3 * 1024 * 1024 + 17);
    let (old, chunks) = stored_before_v3_9(&raw, None);
    for lie in [raw.len() as u64 - 1, raw.len() as u64 + 1] {
        let lying = with_member(&old, "total_size", Some(Value::Integer(lie.into())));
        hold(&d, &lying, &chunks).await;
        let h = lying.content_hash;
        assert!(
            file_offer::read_own_in(&d, file_offer::NAMESPACE, &h)
                .await
                .is_err(),
            "a total of {lie} for {} bytes is read whole",
            raw.len()
        );
        let mut fed = 0u64;
        let walked = file_offer::walk_closure_into(
            &d,
            Holder::Local,
            file_offer::NAMESPACE,
            &h,
            |_, _| {},
            |b| fed += b.len() as u64,
        )
        .await;
        assert!(walked.is_err(), "a total of {lie} is walked");
        assert!(fed <= lie, "fed {fed} past a declared {lie}");
    }
}
