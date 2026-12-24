//! ⭐ **A file stored before CONTENT v3.9 is placed again** (`B-373` half 2,
//! browser-rust): [`person_files::rechunk_pre_v3_9`] re-points every current
//! file of this peer's own folders whose blob has no `sizes` at the blob the
//! same bytes make today, and leaves everything else alone.
//!
//! The second row is the risk the operator was told about: **two members of a
//! synced folder both convert the same file**, then sync both ways. They must
//! bind the same entry and record no conflict, or the conversion would greet
//! everyone who shares a folder with *Changed on both peers*.
//!
//! Falsify: `is_pre_v3_9` answering `false` always (red: nothing converted);
//! answering `true` always (red: the v3.9 file moves, and a second run
//! converts again).

mod common;

use std::sync::Arc;

use entity_ecf::Value;
use entity_entity::Entity;
use entity_hash::Hash;
use entity_peer::transport::MemoryTransportRegistry;
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_files::file_offer;
use entity_sdk_files::folder_sync::Hold;
use entity_sdk_files::person_files::{self, FileRecord, Rechunked};
use entity_store::{ContentStore, MemoryContentStore};
use entity_types::TYPE_CONTENT_BLOB;

/// `raw` as a pre-v3.9 peer held it: its blob without `sizes`, and its chunks
/// (the reader's row, `a_blob_stored_before_v3_9_is_read`, builds it the same way).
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
    let Value::Map(entries) = ciborium::from_reader(v39.data.as_slice()).unwrap() else {
        panic!("a blob is a map")
    };
    let entries = entries
        .into_iter()
        .filter(|(k, _)| k.as_text() != Some("sizes"))
        .collect();
    let old = Entity::new(TYPE_CONTENT_BLOB, entity_ecf::to_ecf(&Value::Map(entries))).unwrap();
    (old, chunks)
}

fn bytes(n: usize, salt: u8) -> Vec<u8> {
    (0..n)
        .map(|i| (i * 31 % 251) as u8 ^ (i >> 13) as u8 ^ salt)
        .collect()
}

/// The blob these bytes make today: the one producer, whoever runs it.
fn today(raw: &[u8]) -> Hash {
    file_offer::chunk_bytes(raw)
        .expect("chunked")
        .0
        .content_hash
}

/// `raw` bound at `rel` in `folder` as a pre-v3.9 peer left it: the old blob
/// and its chunks in the folders' namespace, delivered into the folder, and the
/// record naming it.
async fn plant(
    d: &DispatchHandle,
    folder: &str,
    rel: &str,
    raw: &[u8],
    fixed: Option<usize>,
    (executable, media_type, modified_at): Declared,
) -> Hash {
    let (old, chunks) = stored_before_v3_9(raw, fixed);
    let ns = file_offer::namespace_resource_for(&d.local_peer_id(), person_files::NAMESPACE);
    for c in &chunks {
        file_offer::ingest_batch(d, &ns, None, vec![c.clone()])
            .await
            .expect("a chunk is ingested");
    }
    file_offer::ingest_batch(d, &ns, Some(&old), Vec::new())
        .await
        .expect("the blob is ingested");
    person_files::mark_delivered(d, folder, &old.content_hash)
        .await
        .expect("delivered");
    let record = FileRecord {
        content: old.content_hash,
        size: Some(raw.len() as u64),
        executable,
        media_type,
        modified_at,
    };
    person_files::bind_file(d, folder, rel, &record)
        .await
        .expect("bound");
    old.content_hash
}

async fn file(d: &DispatchHandle, folder: &str, rel: &str) -> FileRecord {
    person_files::read_own_folder(d, folder)
        .await
        .expect("listed")
        .files
        .into_iter()
        .find(|f| f.rel == rel)
        .unwrap_or_else(|| panic!("{rel} is in the folder"))
        .record
}

async fn is_old(d: &DispatchHandle, blob: &Hash) -> bool {
    file_offer::own_blob_is_pre_v3_9(d, person_files::NAMESPACE, blob)
        .await
        .expect("read")
        .expect("held")
}

/// `(executable, media_type, modified_at)` as the old writer left them.
type Declared = (bool, Option<String>, Option<u64>);

fn plain() -> Declared {
    (false, None, None)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn this_peers_pre_v3_9_files_are_placed_again_and_nothing_else_moves() {
    let ctx = common::peer(0x76, &MemoryTransportRegistry::new());
    let d = DispatchHandle::Direct(ctx);
    let folder = person_files::create_folder(&d, "Old")
        .await
        .expect("a folder")
        .id;

    let fixed = bytes(10_000, 1);
    let cdc = bytes(3 * 1024 * 1024 + 17, 2);
    let declared: Declared = (
        true,
        Some("application/octet-stream".into()),
        Some(1_700_000_000_000),
    );
    let old_fixed = plant(&d, &folder, "run.sh", &fixed, Some(4096), declared.clone()).await;
    let old_cdc = plant(&d, &folder, "trip/photo.bin", &cdc, None, plain()).await;
    assert!(
        is_old(&d, &old_fixed).await && is_old(&d, &old_cdc).await,
        "the fixture is pre-v3.9"
    );
    let fresh = person_files::place_bytes(&d, &folder, "new.txt", b"made today", None, None, None)
        .await
        .expect("placed")
        .content;

    let done = person_files::rechunk_pre_v3_9(&d).await.expect("ran");
    assert_eq!(
        done,
        Rechunked {
            converted: 2,
            unreadable: vec![]
        }
    );

    for (rel, raw) in [("run.sh", &fixed), ("trip/photo.bin", &cdc)] {
        let now = file(&d, &folder, rel).await;
        assert_eq!(
            now.content,
            today(raw),
            "{rel} names the blob its bytes make today"
        );
        assert!(!is_old(&d, &now.content).await, "{rel}");
        assert_eq!(
            &person_files::read_bytes(&d, &folder, &now)
                .await
                .expect("read"),
            raw,
            "{rel}"
        );
    }
    let run = file(&d, &folder, "run.sh").await;
    assert!(run.executable, "the flag carries over");
    assert_eq!(
        (run.media_type, run.modified_at),
        (declared.1, declared.2),
        "the declaration carries over"
    );
    assert_eq!(
        file(&d, &folder, "new.txt").await.content,
        fresh,
        "a v3.9 file is left alone"
    );

    assert_eq!(
        person_files::rechunk_pre_v3_9(&d).await.expect("ran again"),
        Rechunked::default(),
        "a second run converts nothing"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_members_that_convert_the_same_file_bind_the_same_entry_and_record_no_conflict() {
    const OLD: &str = "old.bin";
    let t = common::members(0x77, true).await;
    let raw = bytes(200_000, 3);
    plant(&t.a, &t.folder, OLD, &raw, None, plain()).await;
    let joined = common::sync(&t.b, &t.folder, &t.pa, Hold::Respect).await;
    assert!(joined.kept(), "B's first run: {joined:?}");
    let back = common::sync(&t.a, &t.folder, &t.pb, Hold::Respect).await;
    assert!(back.current(), "A's first run from B: {back:?}");
    assert!(
        is_old(&t.b, &file(&t.b, &t.folder, OLD).await.content).await,
        "B holds the old blob too, or the row proves nothing"
    );

    for (who, d) in [("A", &t.a), ("B", &t.b)] {
        let done = person_files::rechunk_pre_v3_9(d).await.expect("ran");
        assert_eq!(done.converted, 1, "{who}: {done:?}");
    }
    for _ in 0..2 {
        common::sync(&t.b, &t.folder, &t.pa, Hold::Respect).await;
        common::sync(&t.a, &t.folder, &t.pb, Hold::Respect).await;
    }

    for (who, d) in [("A", &t.a), ("B", &t.b)] {
        let open = common::open_conflicts(d, &t.folder).await;
        assert!(
            open.is_empty(),
            "{who} records {} conflict(s) at {:?}",
            open.len(),
            open.iter().map(|c| &c.path).collect::<Vec<_>>()
        );
        let listing = person_files::read_own_folder(d, &t.folder)
            .await
            .expect("listed");
        let names: Vec<&str> = listing.files.iter().map(|f| f.rel.as_str()).collect();
        assert_eq!(
            names,
            vec![common::NAME, OLD],
            "{who}: no copy was kept beside it"
        );
        assert_eq!(file(d, &t.folder, OLD).await.content, today(&raw), "{who}");
    }
}
