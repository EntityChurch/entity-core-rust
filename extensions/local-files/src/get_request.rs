//! `local/files:get-request` — a mounted file's bytes are read through the
//! folder, and only through it (DOMAIN-LOCAL-FILES v1.6 DRAFT 4 §3.2, §3.5;
//! EXTENSION-CONTENT §4.2's convention, and v3.9 R2's step 1).
//!
//! ⛔ **The membership check is scoped to the request's resource and made
//! against THIS HANDLER's record for that path** — the blob the disk holds,
//! computed by this handler (its stat cache, or a fresh chunking of the file) —
//! **never the content of whatever entity is bound there** (CONTENT v3.9
//! `PROPOSAL-THE-BLOB-CARRIES-ITS-CHUNK-SIZES-…` R2 §2.2: *"never a binding a
//! caller could have written"*). A holder of `system/tree:put` under a mapped
//! prefix can bind a record naming another folder's blob; a check against the
//! tree would serve that folder's bytes to it. The caller's capability on the
//! path (operation `get-request`) is the dispatcher's, before this runs.
//!
//! Not built: §3.5's `503 blob_pending_sync` arm for a pending reverse write
//! (this peer tracks no pending set, so a pending new file answers `404`), and
//! §4.6's cut of a chunk from the disk: every index persists its chunks, so a
//! chunk the store does not hold is `missing`.

use std::io::ErrorKind;

use entity_content::{blob_entity_chunk_hashes, blob_hash_of, content_response, create_blob};
use entity_handler::response_budget::{included_entry_cost, plan, Placement};
use entity_handler::{error_entity, HandlerContext, HandlerResult, DEFAULT_RESPONSE_FRAME_BUDGET};
use entity_hash::Hash;
use entity_types::TYPE_CONTENT_BLOB;

use crate::config::resolve_fs_path;
use crate::handler::{bad_request, resource_bare_path, LocalFilesHandler};
use crate::types::GetRequestData;

// ⚠ Every refusal here is spelled `refuse(_, error_entity(CODE, ..))` or
// `bad_request(CODE, ..)`: `error_entity(` and `bad_request(` are the
// carriers `core/handler/tests/status_code_vocabulary.rs` reads, and this
// crate's `not_found` and `forbidden` helpers are not, so a code passed through
// them is invisible to the vocabulary gate.
fn refuse(status: u32, entity: entity_entity::Entity) -> HandlerResult {
    HandlerResult::error(status, entity)
}

fn hash_mismatch(message: &str) -> HandlerResult {
    refuse(409, error_entity("hash_mismatch", message))
}

pub(crate) async fn handle_get_request(
    h: &LocalFilesHandler,
    ctx: &HandlerContext,
) -> HandlerResult {
    let tree_path = match resource_bare_path(ctx, &h.local_peer_id) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let params = match GetRequestData::from_params(&ctx.params) {
        Ok(p) => p,
        Err(e) => return bad_request("invalid_params", &format!("decode get-request: {e}")),
    };
    if params.hashes.is_empty() {
        return bad_request("invalid_params", "get-request names at least one hash");
    }
    let Some(root) = h.find_root_mapping(&tree_path) else {
        return refuse(
            404,
            error_entity(
                "root_mapping_not_found",
                &format!("no root mapping for {tree_path}"),
            ),
        );
    };
    let (fs_path, relative) = match resolve_fs_path(&root, &tree_path) {
        Ok(v) => v,
        Err(e) => return refuse(403, error_entity("path_traversal_rejected", &e)),
    };
    let metadata = match std::fs::metadata(&fs_path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return refuse(
                404,
                error_entity("file_not_found", &format!("file not found: {relative}")),
            )
        }
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {
            return refuse(
                403,
                error_entity("filesystem_refused", &format!("stat: {e}")),
            )
        }
        Err(e) => return refuse(500, error_entity("io_error", &format!("stat: {e}"))),
    };
    if metadata.is_dir() {
        return bad_request(
            "use_list_for_directories",
            "use list operation for directories",
        );
    }

    // ⛔ The HANDLER's record for the path, never the tree binding (R2). The
    // disk is compared under the chunking the named blob declares, when this
    // peer holds it: the same bytes under another pair are another hash (F-3).
    let built_under = crate::bound::chunking_of(h.content_store.as_ref(), &params.blob_hash).await;
    let cached = match h.stat_cache.probe(&fs_path, &metadata) {
        crate::stat_cache::ProbeResult::Hit(cached) => Some(cached),
        _ => None,
    };
    if cached != Some(params.blob_hash) {
        let path = fs_path.clone();
        let (chunking, chunk_size) = built_under;
        let computed = tokio::task::spawn_blocking(move || {
            std::fs::read(&path).map(|raw| blob_hash_of(&raw, chunking, chunk_size))
        })
        .await;
        match computed {
            Ok(Ok(Ok(record))) if record == params.blob_hash => {}
            // Another blob, or one this peer cannot chunk at (the chunk-size
            // proposal's C3: could-not-compute answers *differs*).
            Ok(Ok(_)) => return hash_mismatch("this path's content is not that blob"),
            Ok(Err(e)) if e.kind() == ErrorKind::PermissionDenied => {
                return refuse(
                    403,
                    error_entity("filesystem_refused", &format!("read: {e}")),
                )
            }
            Ok(Err(e)) => return refuse(500, error_entity("io_error", &format!("read: {e}"))),
            Err(e) => {
                return refuse(
                    500,
                    error_entity("io_error", &format!("blocking task: {e}")),
                )
            }
        }
    }

    // The blob the record names. Every index persists it; one the store does
    // not hold is re-indexed from the disk, at the canonical chunking — the only
    // one `chunking_of` answers for a blob this peer does not hold.
    let blob = match h.content_store.load(&params.blob_hash).await {
        Ok(Some(b)) if b.entity_type == TYPE_CONTENT_BLOB => b,
        Ok(Some(_)) => {
            return refuse(
                500,
                error_entity(
                    "storage_error",
                    "the record names an entity that is not a blob",
                ),
            )
        }
        Err(e) => {
            return entity_handler::store_refusal_result(&e, "local/files get-request: the blob")
        }
        Ok(None) => {
            let cs = h.content_store.clone();
            let path = fs_path.clone();
            let indexed = tokio::task::spawn_blocking(move || {
                let raw = std::fs::read(&path).map_err(|e| e.to_string())?;
                create_blob(&cs, &raw).map_err(|e| e.to_string())
            })
            .await;
            match indexed {
                Ok(Ok(record)) if record == params.blob_hash => {}
                Ok(Ok(_)) => {
                    h.stat_cache.forget(&fs_path);
                    return hash_mismatch("the file changed on disk");
                }
                Ok(Err(e)) => return refuse(500, error_entity("io_error", &format!("index: {e}"))),
                Err(e) => {
                    return refuse(
                        500,
                        error_entity("io_error", &format!("blocking task: {e}")),
                    )
                }
            }
            match h.content_store.load(&params.blob_hash).await {
                Ok(Some(b)) => b,
                Ok(None) => {
                    return refuse(
                        500,
                        error_entity("storage_error", "an indexed blob is not in the store"),
                    )
                }
                Err(e) => {
                    return entity_handler::store_refusal_result(
                        &e,
                        "local/files get-request: the blob",
                    )
                }
            }
        }
    };
    let chunks = match blob_entity_chunk_hashes(&blob) {
        Ok((_, chunks)) => chunks,
        Err(e) => {
            return refuse(
                500,
                error_entity("storage_error", &format!("the record's blob: {e}")),
            )
        }
    };
    // Step 2: every requested hash is in the blob's list.
    if let Some(stray) = params.hashes.iter().find(|c| !chunks.contains(c)) {
        return bad_request(
            "invalid_params",
            &format!("a requested chunk is not in the blob: {}", stray.to_hex()),
        );
    }

    // The frame budget (the `deferred` proposal DRAFT 2, as `system/content:get`
    // places it): what fits is included, what does not is deferred, an entity no
    // response can carry is missing + too_large, and a chunk not held is missing.
    let costs: Vec<Option<u64>> = params
        .hashes
        .iter()
        .map(|c| h.content_store.header(c).map(|hd| included_entry_cost(&hd)))
        .collect();
    let placed = plan(DEFAULT_RESPONSE_FRAME_BUDGET, &costs);
    let (mut found, mut missing): (Vec<Hash>, Vec<Hash>) = (vec![], vec![]);
    let (mut deferred, mut too_large): (Vec<Hash>, Vec<Hash>) = (vec![], vec![]);
    let mut included = std::collections::HashMap::new();
    for (c, placement) in params.hashes.iter().zip(placed) {
        match placement {
            None => missing.push(*c),
            Some(Placement::Defer) => deferred.push(*c),
            Some(Placement::TooLarge) => {
                missing.push(*c);
                too_large.push(*c);
            }
            Some(Placement::Include) => match h.content_store.load(c).await {
                Ok(Some(e)) => {
                    included.insert(*c, e);
                    found.push(*c);
                }
                Ok(None) => missing.push(*c),
                Err(e) => {
                    return entity_handler::store_refusal_result(
                        &e,
                        "local/files get-request: a chunk",
                    )
                }
            },
        }
    }
    match content_response(&found, &missing, &deferred, &too_large) {
        Ok(result) => HandlerResult::ok_with_included(result, included),
        Err(e) => refuse(
            500,
            error_entity("internal_error", &format!("encode content-response: {e}")),
        ),
    }
}
