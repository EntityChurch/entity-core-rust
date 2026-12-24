//! **A repository file's bytes are read through the file** — a handler at [`PATTERN`] answering
//! `get-request` on a file entry's own tree path (CONTENT §4.1–§4.4), as `app/feed` serves a post's
//! body and `app/files` a folder's file. Whoever may read a repository's files may read their bytes,
//! and nothing in `system/content` is granted.
//!
//! ## What the body checks (CONTENT §4.4 step 1)
//!
//! 1. The resource lies under the versioned prefix of a repository this peer's catalog lists.
//! 2. The entity bound there is an `app/file-bundle/file` (§2.2) — else `404 not_found`.
//! 3. Its `content` is the `blob_hash` asked — else every hash is `missing`, exactly as *not held*.
//!
//! Step 2 and the answer are [`entity_sdk_content_handler`]'s. **The record at the path is proof**:
//! the prefix is the repository's owner's, and only its commits bind there (§2.2).
//!
//! ⚠ What is served is what the prefix binds **now**: the head's files. A file only an older version
//! names is not served here yet (`app/files` has `get-version-request` for that, FILES A18-1).
//!
//! ⚠ **A prototype name**: `APP-CONVENTION-REPOS` names no handler; a second implementation reads
//! our repositories' bytes only if it asks the same one.

use std::sync::{Arc, Weak};

use entity_capability::{GrantEntry, IdScope, PathScope};
use entity_handler::{
    require_single_resource_path, HandlerContext, HandlerResult, STATUS_BAD_REQUEST,
    STATUS_INTERNAL_ERROR, STATUS_NOT_FOUND,
};
use entity_hash::Hash;
use entity_local_files::BundleEntry;
use entity_sdk::register_handler::{HandlerBody, HandlerSpec, OperationSpec, RegisteredHandler};
use entity_sdk::PeerContext;
use entity_sdk_content_handler::{decode_params, not_served, refuse, serve_admitted};

use crate::records::{catalog_key, repo_key, Catalog, CatalogRow, Repo};

/// Where the handler is bound: `/{owner}/app/repos`.
pub const PATTERN: &str = "app/repos";

/// The operation — CONTENT §4.2's convention name.
pub const GET_REQUEST: &str = entity_sdk_content_handler::GET_REQUEST;

/// **What reading `repo` on `owner` takes**, live (§3.2, §4.1): the records under `app/repos/`, the
/// refs, the files under the prefix and the signatures over them (`system/tree` `get`/`list`); the
/// history (`system/revision` `fetch` + `fetch-entities` on the prefix); and the bytes through the
/// files ([`PATTERN`] `get-request`). The grants an owner gives a reader, as a share gives a folder's.
///
/// ⚠ `fetch-entities` reaches every retained past version of every file: a reader holding these can
/// read what was deleted, as deep as the owner's retention goes.
pub fn read_grants(owner: &str, repo: &Repo) -> Vec<GrantEntry> {
    let refs = format!(
        "/{owner}/system/revision/{}/*",
        entity_revision::prefix_hash(&crate::create::versioned_prefix(owner, repo))
    );
    let prefix = crate::bundle::prefix_dir(owner, &repo.prefix);
    let entry = |handler: &str, resources: Vec<String>, ops: &[&str]| GrantEntry {
        readable: true,
        handlers: PathScope::new(vec![handler.to_string()]),
        resources: PathScope::new(resources),
        operations: IdScope::new(ops.iter().map(|o| o.to_string()).collect()),
        peers: None,
        constraints: None,
        allowances: None,
    };
    vec![
        entry(
            "system/tree",
            vec![
                format!("/{owner}/{}/*", crate::records::repos_key()),
                format!("{prefix}*"),
                refs,
            ],
            &["get", "list"],
        ),
        entry(
            "system/tree",
            vec![format!("/{owner}/system/signature/*")],
            &["get"],
        ),
        entry(
            "system/revision",
            vec![format!("{prefix}*")],
            &["fetch", "fetch-entities"],
        ),
        entry(PATTERN, vec![format!("{prefix}*")], &[GET_REQUEST]),
    ]
}

/// Register the handler on a peer's own context. **Hold the returned handle for the peer's
/// lifetime** — dropping it unregisters.
pub async fn install_on(
    ctx: &Arc<PeerContext>,
    peer_id: &str,
) -> Result<RegisteredHandler, crate::create::RepoActError> {
    let spec = HandlerSpec::new(
        PATTERN,
        "repos",
        vec![OperationSpec::new(GET_REQUEST)
            .with_input(entity_sdk_content_handler::request_type(PATTERN))
            .with_output(entity_sdk_content_handler::CONTENT_RESPONSE)],
    )
    .with_description("repositories: a file's bytes, to a caller who may read the file's path");
    let body = body(Arc::downgrade(ctx), peer_id.to_string());
    ctx.register_handler(spec, body)
        .await
        .map_err(|e| crate::create::RepoActError::Dispatch(format!("repos handler: {e}")))
}

/// **Weak**, because the handler lives in the peer's own registry.
fn body(peer: Weak<PeerContext>, local_pid: String) -> HandlerBody {
    Arc::new(move |ctx: &HandlerContext| {
        let path = require_single_resource_path(
            ctx.resource_target.as_ref(),
            &local_pid,
            "app/repos:get-request (the file's path)",
        );
        let params = decode_params(PATTERN, &ctx.params);
        let peer = peer.upgrade();
        let local_pid = local_pid.clone();
        Box::pin(async move {
            let path = match path {
                Ok(p) => p,
                Err(refused) => return Ok(refused),
            };
            let (blob_hash, hashes) = match params {
                Ok(v) => v,
                Err(why) => return Ok(refuse(STATUS_BAD_REQUEST, "invalid_params", &why)),
            };
            let Some(peer) = peer else {
                return Ok(refuse(
                    STATUS_INTERNAL_ERROR,
                    "internal_error",
                    "the peer is gone",
                ));
            };
            Ok(serve(&peer, &local_pid, &path, &blob_hash, &hashes).await)
        })
    })
}

async fn serve(
    peer: &PeerContext,
    local_pid: &str,
    path: &str,
    blob_hash: &Hash,
    hashes: &[Hash],
) -> HandlerResult {
    let not_found = || {
        refuse(
            STATUS_NOT_FOUND,
            "not_found",
            "no repository file at that path",
        )
    };
    let failed = |e: String| refuse(STATUS_INTERNAL_ERROR, "storage_error", &e);
    // 1. Under a listed repository's prefix.
    match under_a_repository(peer, local_pid, path).await {
        Ok(true) => {}
        Ok(false) => return not_found(),
        Err(e) => return failed(e),
    }
    // 2. A file entry is bound there.
    let record = match peer.store().load(path).await {
        Ok(Some(e)) => e,
        Ok(None) => return not_found(),
        Err(e) => return failed(format!("the file is held and could not be read: {e}")),
    };
    let Ok(BundleEntry::File { content, .. }) = BundleEntry::from_entity(&record) else {
        return not_found();
    };
    // 3. It names the blob asked — else answered exactly as not held.
    if content != *blob_hash {
        return not_served(hashes);
    }
    serve_admitted(peer, blob_hash, hashes).await
}

/// Whether `path` lies under the versioned prefix of a repository this peer's catalog lists.
async fn under_a_repository(peer: &PeerContext, me: &str, path: &str) -> Result<bool, String> {
    let load = |p: String| async move { peer.store().load(&p).await.map_err(|e| e.to_string()) };
    let Some(catalog) = load(format!("/{me}/{}", catalog_key())).await? else {
        return Ok(false);
    };
    let (_, rows) = Catalog::read(&catalog).map_err(|e| e.to_string())?;
    for row in rows {
        let CatalogRow::Entry(e) = row else { continue };
        let Some(record) = load(format!("/{me}/{}", repo_key(&e.id))).await? else {
            continue;
        };
        let Ok(repo) = Repo::from_entity(&record) else {
            continue;
        };
        if path.starts_with(&crate::bundle::prefix_dir(me, &repo.prefix)) {
            return Ok(true);
        }
    }
    Ok(false)
}
