//! ⛔ **`local/files:get-request` serves only what the request's resource
//! holds** (CONTENT v3.9 `PROPOSAL-THE-BLOB-CARRIES-ITS-CHUNK-SIZES-…` R2 §2.2;
//! DOMAIN-LOCAL-FILES v1.6 DRAFT 4 §3.2 item 3, §3.5). Step 1 is made against
//! the handler's own record for the path — the blob the disk holds — never
//! against an entity bound there, which a holder of `system/tree:put` on the
//! prefix could have written to name another folder's blob. The validator's
//! `get_request_serves_only_what_the_resource_references` (CT-SCOPE) is the
//! wire row; this drives the handler's own entry point.
//!
//! **Mutation:** in `get_request.rs`, make the record check accept any blob
//! (`Ok(Ok(_)) => {}` for the `hash_mismatch` arm) — the handler then serves B's
//! held chunks at A, and the first refusal below goes red.

#![allow(clippy::disallowed_methods)]

mod common;

use std::sync::Arc;

use ciborium::Value;
use entity_capability::ResourceTarget;
use entity_ecf::ValueExt;
use entity_entity::Entity;
use entity_handler::{Handler, HandlerContext, HandlerResult};
use entity_hash::Hash;
use entity_local_files::{
    BundleEntry, FileData, GetRequestData, LocalFilesHandler, RootConfigData,
};
use entity_store::{ContentStore, LocationIndex, MemoryContentStore, MemoryLocationIndex};

/// A canonical peer id (`Keypair::from_seed([0x11; 32])`): §7.1 judges a path by its peer segment,
/// and a string that is not a peer id names no peer\'s path.
const PEER: &str = "2KHoAk7A5JmhygZJAdBua8iRD1CnBoJRfUBHgZeXNRTeFg";

fn ctx(operation: &str, path: &str, params: Entity) -> HandlerContext {
    let execute = Entity::new(
        "system/protocol/execute",
        entity_ecf::to_ecf(&Value::Map(vec![])),
    )
    .unwrap();
    let ctx = HandlerContext::builder(execute, params)
        .operation(operation)
        .pattern(format!("/{PEER}/host/filesystem"))
        .resource_target(ResourceTarget {
            targets: vec![path.to_string()],
            exclude: vec![],
        })
        .build();
    common::literal_as(ctx, PEER)
}

fn code(res: &HandlerResult) -> Option<String> {
    let v: Value = ciborium::from_reader(res.result.data.as_slice()).ok()?;
    v.get("code").and_then(|c| c.as_text()).map(String::from)
}

async fn write(h: &LocalFilesHandler, path: &str, bytes: &[u8]) -> (Hash, Vec<Hash>) {
    let params = Entity::new(
        "host/filesystem/write-request",
        entity_ecf::to_ecf(&Value::Map(vec![(
            entity_ecf::text("bytes"),
            Value::Bytes(bytes.to_vec()),
        )])),
    )
    .unwrap();
    let res = h.handle(&ctx("write", path, params)).await.unwrap();
    assert_eq!(res.status, 200, "fixture: the write of {path}");
    let blob = FileData::from_entity(&res.result).unwrap().content;
    let (_, chunks) = entity_content::blob_entity_chunk_hashes(&res.included[&blob]).unwrap();
    (blob, chunks)
}

async fn get_request(
    h: &LocalFilesHandler,
    path: &str,
    blob: Hash,
    hashes: &[Hash],
) -> HandlerResult {
    let params = GetRequestData {
        blob_hash: blob,
        hashes: hashes.to_vec(),
    }
    .to_entity()
    .unwrap();
    h.handle(&ctx("get-request", path, params)).await.unwrap()
}

#[tokio::test]
async fn get_request_is_scoped_to_the_record_at_the_requests_path() {
    let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
    let tmp = tempfile::tempdir().unwrap();
    let h = LocalFilesHandler::new(
        PEER.to_string(),
        cs.clone(),
        li.clone(),
        entity_local_files::OwnState::nothing_on_disk(),
    );
    h.add_root_async(
        "shared",
        RootConfigData {
            filesystem_root: tmp.path().to_string_lossy().to_string(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let (a, b) = (
        "host/filesystem/shared/a.txt",
        "host/filesystem/shared/b.txt",
    );
    let (_, _) = write(&h, a, b"the bytes at A").await;
    let (blob_b, chunks_b) = write(&h, b, b"B's bytes, which a caller at A is not served").await;

    // CONTROL: at B, B's blob is served.
    let res = get_request(&h, b, blob_b, &chunks_b).await;
    assert_eq!(res.status, 200, "CONTROL: {:?}", code(&res));
    assert!(
        chunks_b.iter().all(|c| res.included.contains_key(c)),
        "CONTROL: B's chunks"
    );

    // At A, naming B's blob: the store holds it, and nothing is served.
    let res = get_request(&h, a, blob_b, &chunks_b).await;
    assert_eq!(
        (res.status, code(&res).as_deref()),
        (409, Some("hash_mismatch")),
        "⛔ get-request at A served B's blob: step 1 is not scoped to the request's resource"
    );
    assert!(res.included.is_empty());

    // An entry naming B's blob, bound at A as any tree writer could bind it,
    // does not satisfy step 1: the check is against the disk, never the binding.
    let forged = BundleEntry::File {
        content: blob_b,
        executable: false,
    }
    .to_entity()
    .unwrap();
    li.set(&format!("/{PEER}/{a}"), cs.put(forged).unwrap());
    let res = get_request(&h, a, blob_b, &chunks_b).await;
    assert_eq!(
        (res.status, code(&res).as_deref()),
        (409, Some("hash_mismatch")),
        "⛔ a caller-writable binding at A made A serve B's bytes"
    );
    assert!(res.included.is_empty());

    // Step 2: a hash outside the blob's list.
    let res = get_request(&h, b, blob_b, &[blob_b]).await;
    assert_eq!(
        (res.status, code(&res).as_deref()),
        (400, Some("invalid_params"))
    );
}
