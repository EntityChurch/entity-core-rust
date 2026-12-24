//! **A repository file's bytes are read through the file** — `app/repos` (REPOS Am. 9 13f.1) answering
//! `get-request` and `get-version-request` on a file entry's own tree path (CONTENT §4.1–§4.4), as
//! `app/feed` serves a post's body and `app/files` a folder's file. Whoever may read a repository's
//! files may read their bytes, and nothing in `system/content` is granted (13f.3).
//!
//! ## What the body checks (CONTENT §4.4 step 1)
//!
//! 1. The resource lies under the versioned prefix of a repository this peer's catalog lists — else
//!    `404 not_found`.
//! 2. `get-request`: the entity bound there **now** is an `app/file-bundle/file` (§2.2) — else `404`.
//!    `get-version-request`: `version` is one of the prefix's history (reached from a branch within
//!    [`VERSION_DEPTH`]) and a file entry is bound at the path **in that version's tree** — else every
//!    hash is `missing`.
//! 3. Its `content` is the `blob_hash` asked — else every hash is `missing`, exactly as *not held*.
//! 4. ⛔ **The host admitted those bytes for this repository** (13f.2) — else `missing`.
//!
//! ## ⛔ Step 4: the record at the path is NOT the proof (13f.2, FILES F-6)
//!
//! Whoever placed a record chose its hash, and a merged version binds records another party wrote.
//! So the proof is the host's own: a marker at [`admitted_path`], keyed by `(repository, blob)` and
//! never by path, so it answers for the record in every version that binds it. It is written where
//! the bytes arrived for that repository — **the host's own commit of a directory it read**
//! ([`crate::dir`], §13c.1) — and, once per peer, for every file already in a repository's history
//! ([`admit_history`]), which was served on the record's word until 13f.2. A future road that merges
//! another party's version admits by fetching through that party's `app/repos`, or serves nothing.
//! The ledger is **outside `app/repos/`**: [`read_grants`] covers `app/repos/*`, and the list of a
//! repository's blobs is not a reader's to read.
//!
//! Step 2's answer and the frame budget are [`entity_sdk_content_handler`]'s.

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
use entity_sdk_content_handler::{not_served, refuse, serve_admitted};

use crate::create::RepoActError;
use crate::records::{catalog_key, repo_key, Catalog, CatalogRow, Repo, RepoId};

/// Where the handler is bound: `/{owner}/app/repos`.
pub const PATTERN: &str = "app/repos";

/// The operation — CONTENT §4.2's convention name.
pub const GET_REQUEST: &str = entity_sdk_content_handler::GET_REQUEST;

/// The version road (13f.1): the record at the path in a past version.
pub const GET_VERSION_REQUEST: &str = entity_sdk_content_handler::GET_VERSION_REQUEST;

/// How far back from a branch a version is looked for. Past it, *not held*.
pub const VERSION_DEPTH: usize = 1024;

/// `get-version-request` params (13f.1): the bytes the record at the path in `version` names.
pub fn get_version_request_params(
    version: &Hash,
    blob: &Hash,
    hashes: &[Hash],
) -> Result<entity_entity::Entity, String> {
    entity_sdk_content_handler::get_version_request_params(PATTERN, version, blob, hashes)
}

/// **What reading `repo` on `owner` takes**, live (§3.2, §4.1): the records under `app/repos/`, the
/// refs, the files under the prefix and the signatures over them (`system/tree` `get`/`list`); the
/// history (`system/revision` `fetch` + `fetch-entities` on the prefix); and the bytes through the
/// files ([`PATTERN`] `get-request` and `get-version-request`, 13f.3). The grants an owner gives a
/// reader, as a share gives a folder's.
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
        entry(
            PATTERN,
            vec![format!("{prefix}*")],
            &[GET_REQUEST, GET_VERSION_REQUEST],
        ),
    ]
}

/// Register the handler on a peer's own context. **Hold the returned handle for the peer's
/// lifetime** — dropping it unregisters. The ledger is begun first ([`admit_history`]), so no answer
/// reads it half-written.
pub async fn install_on(
    ctx: &Arc<PeerContext>,
    peer_id: &str,
) -> Result<RegisteredHandler, crate::create::RepoActError> {
    let dispatch_err = |e: String| crate::create::RepoActError::Dispatch(e);
    match admit_history(ctx, peer_id).await {
        Ok(0) => {}
        Ok(n) => tracing::info!(
            blobs = n,
            "repos: the admission ledger begins — every file already in a history is admitted once"
        ),
        Err(e) => {
            return Err(dispatch_err(format!(
                "repos handler: the admission ledger did not begin: {e}"
            )))
        }
    }
    let spec = HandlerSpec::new(
        PATTERN,
        "repos",
        vec![
            OperationSpec::new(GET_REQUEST)
                .with_input(entity_sdk_content_handler::request_type(PATTERN))
                .with_output(entity_sdk_content_handler::CONTENT_RESPONSE),
            OperationSpec::new(GET_VERSION_REQUEST)
                .with_input(entity_sdk_content_handler::version_request_type(PATTERN))
                .with_output(entity_sdk_content_handler::CONTENT_RESPONSE),
        ],
    )
    .with_description("repositories: a file's bytes, at the head or any version, to a caller who may read the file's path");
    let body = body(Arc::downgrade(ctx), peer_id.to_string());
    ctx.register_handler(spec, body)
        .await
        .map_err(|e| dispatch_err(format!("repos handler: {e}")))
}

/// **Weak**, because the handler lives in the peer's own registry.
fn body(peer: Weak<PeerContext>, local_pid: String) -> HandlerBody {
    Arc::new(move |ctx: &HandlerContext| {
        let versioned = ctx.operation == GET_VERSION_REQUEST;
        let path = require_single_resource_path(
            ctx.resource_target.as_ref(),
            &local_pid,
            "app/repos (the file's path)",
        );
        let expected = if versioned {
            entity_sdk_content_handler::version_request_type(PATTERN)
        } else {
            entity_sdk_content_handler::request_type(PATTERN)
        };
        let params = entity_sdk_content_handler::decode_request(&expected, &ctx.params).and_then(
            |r| match (versioned, r.version) {
                (true, None) => Err("version required".to_string()),
                _ => Ok(r),
            },
        );
        let peer = peer.upgrade();
        let local_pid = local_pid.clone();
        Box::pin(async move {
            let path = match path {
                Ok(p) => p,
                Err(refused) => return Ok(refused),
            };
            let request = match params {
                Ok(r) => r,
                Err(why) => return Ok(refuse(STATUS_BAD_REQUEST, "invalid_params", &why)),
            };
            let Some(peer) = peer else {
                return Ok(refuse(
                    STATUS_INTERNAL_ERROR,
                    "internal_error",
                    "the peer is gone",
                ));
            };
            let version = request.version.filter(|_| versioned);
            Ok(serve(
                &peer,
                &local_pid,
                &path,
                version.as_ref(),
                &request.blob,
                &request.hashes,
            )
            .await)
        })
    })
}

/// Steps 1–4 of the module doc, then the answer. The peer's own store: the dispatcher checked the
/// caller's grant on `path` before this body ran.
async fn serve(
    peer: &PeerContext,
    local_pid: &str,
    path: &str,
    version: Option<&Hash>,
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
    let repo = match repository_of(peer, local_pid, path).await {
        Ok(Some(r)) => r,
        Ok(None) => return not_found(),
        Err(e) => return failed(e),
    };
    // 2. The file entry: bound now, or bound in `version`'s tree.
    let record = match version {
        None => match peer.store().load(path).await {
            Ok(Some(e)) => e,
            Ok(None) => return not_found(),
            Err(e) => return failed(format!("the file is held and could not be read: {e}")),
        },
        Some(v) => {
            let prefix = crate::bundle::prefix_dir(local_pid, &repo.prefix);
            match entry_in_version(peer, local_pid, &repo, &path[prefix.len()..], v).await {
                Ok(Some(e)) => e,
                Ok(None) => return not_served(hashes),
                Err(e) => {
                    return failed(format!(
                        "the repository's history is held and could not be read: {e}"
                    ))
                }
            }
        }
    };
    let Ok(BundleEntry::File { content, .. }) = BundleEntry::from_entity(&record) else {
        return match version {
            None => not_found(),
            Some(_) => not_served(hashes),
        };
    };
    // 3. It names the blob asked — else answered exactly as not held.
    if content != *blob_hash {
        return not_served(hashes);
    }
    // 4. The host admitted those bytes for this repository (13f.2).
    match peer
        .store()
        .load(&admitted_path(local_pid, &repo.id, blob_hash))
        .await
    {
        Ok(Some(_)) => serve_admitted(peer, blob_hash, hashes).await,
        Ok(None) => not_served(hashes),
        Err(e) => failed(format!(
            "the admission record is held and could not be read: {e}"
        )),
    }
}

/// The repository this peer's catalog lists whose versioned prefix holds `path`.
async fn repository_of(peer: &PeerContext, me: &str, path: &str) -> Result<Option<Repo>, String> {
    for repo in listed(peer, me).await? {
        if path.starts_with(&crate::bundle::prefix_dir(me, &repo.prefix)) {
            return Ok(Some(repo));
        }
    }
    Ok(None)
}

/// Every repository this peer's catalog lists, each record read.
async fn listed(peer: &PeerContext, me: &str) -> Result<Vec<Repo>, String> {
    let load = |p: String| async move { peer.store().load(&p).await.map_err(|e| e.to_string()) };
    let Some(catalog) = load(format!("/{me}/{}", catalog_key())).await? else {
        return Ok(Vec::new());
    };
    let (_, rows) = Catalog::read(&catalog).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for row in rows {
        let CatalogRow::Entry(e) = row else { continue };
        let Some(record) = load(format!("/{me}/{}", repo_key(&e.id))).await? else {
            continue;
        };
        if let Ok(repo) = Repo::from_entity(&record) {
            out.push(repo);
        }
    }
    Ok(out)
}

/// `/{pid}/system/revision/{prefix_hash}/branches/` — where every branch of `repo` is bound.
fn branches_dir(me: &str, repo: &Repo) -> String {
    format!(
        "/{me}/system/revision/{}/branches/",
        entity_revision::prefix_hash(&crate::create::versioned_prefix(me, repo))
    )
}

/// The versions of `repo`'s history, newest first: every branch and what it reaches, within
/// [`VERSION_DEPTH`]. Stops early when `until` is met.
async fn history(
    peer: &PeerContext,
    me: &str,
    repo: &Repo,
    until: Option<&Hash>,
) -> Result<Vec<(Hash, entity_revision::dag::RevisionEntryData)>, String> {
    use entity_revision::dag::decode_revision_entry;
    let store = peer.store();
    let branches = store
        .list_entities_async(&branches_dir(me, repo))
        .await
        .map_err(|e| e.to_string())?;
    let mut queue: std::collections::VecDeque<_> = branches.into_iter().map(|(_, e)| e).collect();
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    while let Some(entity) = queue.pop_front() {
        if seen.len() >= VERSION_DEPTH || !seen.insert(entity.content_hash) {
            continue;
        }
        let Some(entry) = decode_revision_entry(&entity) else {
            continue;
        };
        for parent in &entry.parents {
            if seen.contains(parent) {
                continue;
            }
            if let Some(p) = store
                .load_by_hash(parent)
                .await
                .map_err(|e| e.to_string())?
            {
                queue.push_back(p);
            }
        }
        let done = until == Some(&entity.content_hash);
        out.push((entity.content_hash, entry));
        if done {
            break;
        }
    }
    Ok(out)
}

/// The entity bound at `rel` in `version`'s tree, when `version` is one of `repo`'s history
/// (13f.1 items 1 and 2); `None` for a version outside it, one not held, or no binding at `rel`.
async fn entry_in_version(
    peer: &PeerContext,
    me: &str,
    repo: &Repo,
    rel: &str,
    version: &Hash,
) -> Result<Option<entity_entity::Entity>, String> {
    use entity_tree::trie::{trie_step, SnapshotNodeData, TrieStep};
    let Some(root) = history(peer, me, repo, Some(version))
        .await?
        .into_iter()
        .find(|(v, _)| v == version)
        .map(|(_, e)| e.root)
    else {
        return Ok(None);
    };
    let store = peer.store();
    let mut node_hash = root;
    let mut level = 0;
    loop {
        let Some(node) = store
            .load_by_hash(&node_hash)
            .await
            .map_err(|e| e.to_string())?
            .and_then(|e| SnapshotNodeData::from_cbor(&e.data))
        else {
            return Ok(None);
        };
        match trie_step(&node, rel, level) {
            TrieStep::Found(h) => return store.load_by_hash(&h).await.map_err(|e| e.to_string()),
            TrieStep::Absent => return Ok(None),
            TrieStep::Descend(sub) => {
                node_hash = sub;
                level += 1;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 13f.2 — the host's own record of the bytes it admitted for each repository
// ---------------------------------------------------------------------------

/// `app/repos-admitted` — one marker per `(repository, blob)`: *these bytes arrived for this
/// repository on this peer*. Host-private, never granted, never part of a version.
const ADMITTED_TYPE: &str = "app/repos-admitted";

/// `/{pid}/app/repos-admitted/{repo_id}/{blob_hex}`.
pub fn admitted_path(peer_id: &str, repo: &RepoId, blob: &Hash) -> String {
    format!(
        "/{peer_id}/{ADMITTED_TYPE}/{}/{}",
        repo.as_str(),
        blob.to_hex()
    )
}

/// Marks the ledger as begun on this peer ([`admit_history`]).
fn ledger_begun_path(peer_id: &str) -> String {
    format!("/{peer_id}/{ADMITTED_TYPE}/.begun")
}

fn marker() -> Result<entity_entity::Entity, String> {
    entity_entity::Entity::new(
        ADMITTED_TYPE,
        entity_ecf::to_ecf(&entity_ecf::Value::Map(Vec::new())),
    )
    .map_err(|e| e.to_string())
}

/// **Admit `blobs` for `repo` on this peer**: the host supplied them itself (its own commit of a
/// directory it read, §13c.1) or fetched them for that repository from the party whose version named
/// them (13f.2). Idempotent; a marker already there is not written again.
pub async fn admit(
    peer: &PeerContext,
    peer_id: &str,
    repo: &RepoId,
    blobs: Vec<Hash>,
) -> Result<usize, RepoActError> {
    let mut written = 0;
    for blob in blobs {
        let path = admitted_path(peer_id, repo, &blob);
        if peer.store().load(&path).await.map_err(stored)?.is_some() {
            continue;
        }
        peer.store()
            .put_async(&path, marker().map_err(RepoActError::Dispatch)?)
            .await
            .map_err(stored)?;
        written += 1;
    }
    Ok(written)
}

/// ⚠ **Once per peer, every file in every listed repository's history is admitted** — until 13f.2 the
/// handler served the head on the record's word, and every repository here was made by this host's
/// own commits (no road merged another party's version), so this admits what those commits
/// supplied and nothing a merge placed. A version not wholly held is skipped, and its files are
/// then not served at that version. Everything after goes through [`admit`].
pub async fn admit_history(peer: &PeerContext, peer_id: &str) -> Result<usize, RepoActError> {
    let begun = ledger_begun_path(peer_id);
    if peer.store().load(&begun).await.map_err(stored)?.is_some() {
        return Ok(0);
    }
    let src = StoreContent(peer);
    let mut admitted = 0;
    for repo in listed(peer, peer_id)
        .await
        .map_err(RepoActError::Dispatch)?
    {
        let mut blobs = std::collections::BTreeSet::new();
        for (version, _) in history(peer, peer_id, &repo, None)
            .await
            .map_err(RepoActError::Dispatch)?
        {
            match crate::bundle::version_files_in(&src, &version).await {
                Ok(files) => blobs.extend(files.entries.values().filter_map(|e| match e {
                    BundleEntry::File { content, .. } => Some(*content),
                    _ => None,
                })),
                Err(e) => tracing::warn!(
                    repo = repo.id.as_str(),
                    version = %version.to_hex(),
                    "repos: a version not wholly held is not admitted: {e}"
                ),
            }
        }
        admitted += admit(peer, peer_id, &repo.id, blobs.into_iter().collect()).await?;
    }
    peer.store()
        .put_async(&begun, marker().map_err(RepoActError::Dispatch)?)
        .await
        .map_err(stored)?;
    Ok(admitted)
}

/// A store failure, as the crate's acts report one.
fn stored(e: impl std::fmt::Display) -> RepoActError {
    RepoActError::Dispatch(e.to_string())
}

/// This peer's store as a [`crate::bundle::Content`].
struct StoreContent<'a>(&'a PeerContext);

impl crate::bundle::Content for StoreContent<'_> {
    async fn load(&self, hash: Hash) -> Result<Option<entity_entity::Entity>, String> {
        self.0
            .store()
            .load_by_hash(&hash)
            .await
            .map_err(|e| e.to_string())
    }
}
