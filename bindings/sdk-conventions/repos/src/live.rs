//! **Reading a repository on another peer, live** (§3.2, §4.1) — a version's files and a file's
//! bytes, from the author over the link to them, as a shared folder's pull and a feed post's body are.
//!
//! - A version is `revision/fetch` at the author, starting at that version (`frontier`), then
//!   `fetch-entities` for the trie nodes and entries below its root, in rounds. Nothing is bound or
//!   moved here: the answer is read into [`VersionFiles`], and the bundle name is recomputed from it.
//! - A file's bytes are `app/repos` `get-request` at the file's own path ([`crate::serve`]), so the
//!   grant on the path is the authority, and the blob and chunks are checked as they arrive.
//!
//! On this peer's own repository both read the local store: same answers, no link.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use entity_entity::{canonical_deletion_marker_hash, Entity};
use entity_hash::Hash;
use entity_local_files::BundleEntry;
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_dispatch::remote_read::{remote_execute, resource_opts};
use entity_sdk_file_bundle::name_of;
use entity_store::ContentStore;

use crate::bundle::{prefix_dir, version_files, VersionFiles};
use crate::create::{versioned_prefix, RepoActError};
use crate::records::Repo;

/// How many hashes one `fetch-entities` asks for.
const BATCH: usize = 256;

/// **`author`'s tree, over the link to them** — what [`crate::read`] reads their records through.
/// The same read a feed's [`entity_sdk_exchange::tree::PeerTreeSource`] makes (`system/tree` `get`
/// at `/{author}/{key}`, the establish ladder), and `Send` where the dispatch is, so a native verb
/// can await it.
#[derive(Clone)]
pub struct Live {
    dispatch: DispatchHandle,
    author: String,
}

impl crate::read::Records for Live {
    fn get(
        &self,
        key: String,
    ) -> impl std::future::Future<Output = Result<Option<Entity>, String>> {
        let (dispatch, author) = (self.dispatch.clone(), self.author.clone());
        async move {
            let path = format!("/{author}/{key}");
            entity_sdk_dispatch::remote_read::read_entity_at(&dispatch, &author, &path)
                .await
                .map_err(|e| e.to_string())
        }
    }
}

impl Live {
    /// The handle every read is made through.
    pub fn dispatch(&self) -> &DispatchHandle {
        &self.dispatch
    }

    /// The publisher read.
    pub fn author(&self) -> &str {
        &self.author
    }
}

/// [`Live`] over `dispatch` to `author`.
pub fn source(dispatch: &DispatchHandle, author: &str) -> Live {
    Live {
        dispatch: dispatch.clone(),
        author: author.to_string(),
    }
}

/// **`version` of `author`'s `repo`, as the bundle it holds**, with its bundle name recomputed.
pub async fn fetch_version(
    dispatch: &DispatchHandle,
    author: &str,
    repo: &Repo,
    version: &Hash,
) -> Result<VersionFiles, RepoActError> {
    if author == dispatch.local_peer_id() {
        return version_files(dispatch, version).await;
    }
    fetch_version_entities(dispatch, author, repo, version)
        .await
        .map(|(files, _)| files)
}

/// [`fetch_version`] from `author`, with **every entity the version is made of**: its entry, its
/// trie's nodes and the entries they bind, as `author` served them. What a keeper keeps (keeping
/// §8.5's `repository` row); the files' blobs are [`file_closure`]'s.
pub async fn fetch_version_entities(
    dispatch: &DispatchHandle,
    author: &str,
    repo: &Repo,
    version: &Hash,
) -> Result<(VersionFiles, Vec<Entity>), RepoActError> {
    let prefix = versioned_prefix(author, repo);
    let uri = format!("entity://{author}/system/revision");

    // The version entry and its root node: one page of `fetch`, begun at the version.
    let fetched = execute(dispatch, &uri, "fetch", fetch_at(&prefix, version), &prefix).await?;
    let fetched = entity_sdk::revision::decode_fetch_result(&fetched)
        .map_err(|e| RepoActError::Dispatch(format!("fetch: {e}")))?;
    let mut held: HashMap<Hash, Entity> = fetched.included;
    let entry = held.get(version).ok_or_else(|| {
        RepoActError::Bundle(format!("{author} did not serve {}", version.to_hex()))
    })?;
    let root = entity_revision::dag::decode_revision_entry(entry)
        .ok_or_else(|| RepoActError::Bundle(format!("{} is not a version", version.to_hex())))?
        .root;

    // The trie, a level at a time, then the entries its leaves name.
    let mut bindings: BTreeMap<String, Hash> = BTreeMap::new();
    let mut level = vec![root];
    while !level.is_empty() {
        take(dispatch, &uri, &prefix, root, &level, &mut held).await?;
        let mut next = Vec::new();
        for h in level {
            let node = held
                .get(&h)
                .and_then(|e| entity_tree::trie::SnapshotNodeData::from_cbor(&e.data))
                .ok_or_else(|| {
                    RepoActError::Bundle(format!("{} is not a trie node", h.to_hex()))
                })?;
            for e in node.data {
                match e {
                    entity_tree::trie::Entry::Bucket(b) => bindings.extend(b),
                    entity_tree::trie::Entry::Link(sub) => next.push(sub),
                }
            }
        }
        level = next;
    }
    let marker = canonical_deletion_marker_hash();
    let deleted = bindings.values().filter(|h| **h == marker).count();
    bindings.retain(|_, h| *h != marker);
    let wanted: Vec<Hash> = bindings.values().copied().collect();
    take(dispatch, &uri, &prefix, root, &wanted, &mut held).await?;

    let mut entries = BTreeMap::new();
    for (rel, h) in bindings {
        let e = held.get(&h).expect("take() answered every hash or refused");
        let entry = BundleEntry::from_entity(e)
            .map_err(|why| RepoActError::Bundle(format!("{rel}: {why}")))?;
        entries.insert(rel, entry);
    }
    let (bundle, _) = name_of(&entries).map_err(RepoActError::Bundle)?;
    Ok((
        VersionFiles {
            bundle,
            entries,
            deleted,
        },
        held.into_values().collect(),
    ))
}

/// **A file's blob and its chunks**, as `author` serves them through the file at `rel`: the closure
/// [`file_bytes`] reassembles, every body checked against the hash that named it.
pub async fn file_closure(
    dispatch: &DispatchHandle,
    author: &str,
    repo: &Repo,
    rel: &str,
    version: &Hash,
    content: &Hash,
) -> Result<Vec<Entity>, RepoActError> {
    use entity_sdk_content_handler::client::{closure_through_at, ClosureMiss};
    if author == dispatch.local_peer_id() {
        return local_closure(dispatch, content).await;
    }
    let path = format!("{}{rel}", prefix_dir(author, &repo.prefix));
    let ask = |v| closure_through_at(dispatch, author, crate::serve::PATTERN, &path, v, content);
    match ask(Some(version)).await {
        Err(ClosureMiss::Refused { .. }) => ask(None).await,
        other => other,
    }
    .map_err(|e| RepoActError::Dispatch(format!("{rel}: {e}")))
}

/// **The bytes of the file at `rel` in `author`'s `repo`**, whose entry names `content`: read through
/// the file's path, the blob and every chunk checked as they arrive ([`crate::serve`]). With
/// `version`, the record at `rel` **in that version** is asked for (`get-version-request`, 13f.1),
/// which is how an older side of a compare is read; a holder that refuses it (one from before
/// Am. 9, or a grant written before 13f.3) is asked for the head's record instead, which serves the
/// file whenever it is unchanged since.
pub async fn file_bytes(
    dispatch: &DispatchHandle,
    author: &str,
    repo: &Repo,
    rel: &str,
    version: Option<&Hash>,
    content: &Hash,
) -> Result<Vec<u8>, RepoActError> {
    use entity_sdk_content_handler::client::{closure_through_at, ClosureMiss};
    let closure = if author == dispatch.local_peer_id() {
        local_closure(dispatch, content).await?
    } else {
        let path = format!("{}{rel}", prefix_dir(author, &repo.prefix));
        let ask =
            |v| closure_through_at(dispatch, author, crate::serve::PATTERN, &path, v, content);
        match ask(version).await {
            Err(ClosureMiss::Refused { .. }) if version.is_some() => ask(None).await,
            other => other,
        }
        .map_err(|e| RepoActError::Dispatch(format!("{rel}: {e}")))?
    };
    let store = entity_store::MemoryContentStore::new();
    for e in closure {
        store
            .put(e)
            .map_err(|e| RepoActError::Bundle(format!("{rel}: {e}")))?;
    }
    let store: Arc<dyn ContentStore> = Arc::new(store);
    entity_content::reassemble_async(&store, content)
        .await
        .map_err(|e| RepoActError::Bundle(format!("{rel}: {e}")))
}

/// This peer's own blob and its chunks.
async fn local_closure(
    dispatch: &DispatchHandle,
    blob: &Hash,
) -> Result<Vec<Entity>, RepoActError> {
    let load = |h: Hash| async move {
        dispatch
            .content_load(&h)
            .await
            .map_err(|e| RepoActError::Dispatch(e.to_string()))?
            .ok_or_else(|| RepoActError::Bundle(format!("{} is not held here", h.to_hex())))
    };
    let b = load(*blob).await?;
    let chunks = entity_sdk_content_handler::layout::layout(&b)
        .map_err(RepoActError::Bundle)?
        .chunks;
    let mut out = vec![b];
    for c in chunks {
        out.push(load(c).await?);
    }
    Ok(out)
}

/// `fetch-entities` for every hash in `wanted` not already held, in batches, re-asking what the
/// answer deferred. A hash the author answers `missing` is a version not whole: refused (`K-58`).
async fn take(
    dispatch: &DispatchHandle,
    uri: &str,
    prefix: &str,
    snapshot: Hash,
    wanted: &[Hash],
    held: &mut HashMap<Hash, Entity>,
) -> Result<(), RepoActError> {
    let mut ask: Vec<Hash> = wanted
        .iter()
        .filter(|h| !held.contains_key(h))
        .copied()
        .collect();
    ask.sort_unstable();
    ask.dedup();
    while !ask.is_empty() {
        let batch: Vec<Hash> = ask.drain(..ask.len().min(BATCH)).collect();
        let params = entity_sdk::revision::build_fetch_entities_params(
            prefix.to_string(),
            snapshot,
            batch.clone(),
        );
        let answer = execute(dispatch, uri, "fetch-entities", params, prefix).await?;
        let answer = entity_sdk::revision::decode_fetch_entities_result(&answer)
            .map_err(|e| RepoActError::Dispatch(format!("fetch-entities: {e}")))?;
        if let Some(h) = answer.missing.first() {
            return Err(RepoActError::Bundle(format!(
                "the author does not serve {} of this version",
                h.to_hex()
            )));
        }
        for (h, e) in answer.included {
            if Entity::new(&e.entity_type, e.data.clone())
                .map(|r| r.content_hash != h)
                .unwrap_or(true)
            {
                return Err(RepoActError::Bundle(format!(
                    "{} did not hash to its key",
                    h.to_hex()
                )));
            }
            held.insert(h, e);
        }
        let progress = batch.iter().any(|h| held.contains_key(h));
        let again: Vec<Hash> = answer
            .deferred
            .into_iter()
            .filter(|h| !held.contains_key(h))
            .collect();
        if !progress && !again.is_empty() {
            return Err(RepoActError::Dispatch(
                "the author deferred every hash asked; no progress".into(),
            ));
        }
        ask.extend(again);
    }
    Ok(())
}

/// `fetch-params` beginning at `version` (H-12's `frontier`), one version deep.
fn fetch_at(prefix: &str, version: &Hash) -> Entity {
    let fields = vec![
        (entity_ecf::text("depth"), entity_ecf::integer(1)),
        (
            entity_ecf::text("frontier"),
            ciborium::Value::Array(vec![ciborium::Value::Bytes(version.to_bytes().to_vec())]),
        ),
        (entity_ecf::text("prefix"), entity_ecf::text(prefix)),
    ];
    Entity::new(
        "system/revision/fetch-params",
        entity_ecf::to_ecf(&ciborium::Value::Map(fields)),
    )
    .expect("fetch-params entity construction is infallible")
}

/// One `system/revision` operation at the author. ⚠ A refusal arrives as an `Ok` with a 4xx status.
async fn execute(
    dispatch: &DispatchHandle,
    uri: &str,
    op: &'static str,
    params: Entity,
    prefix: &str,
) -> Result<Entity, RepoActError> {
    let result = remote_execute(
        dispatch,
        uri.to_string(),
        op.to_string(),
        params,
        resource_opts(prefix),
    )
    .await
    .map_err(|e| RepoActError::Dispatch(format!("{op}: {e}")))?;
    if result.status >= 400 {
        return Err(RepoActError::Refused {
            op,
            status: result.status,
        });
    }
    Ok(result.result)
}
