//! **A static publication of this peer's repositories** (§13.1, §13a.2): exactly what it holds, and the
//! content route a reader with no peer reads a version through.
//!
//! [`plan`] reads the repositories a publisher **names** and answers the entities a publication binds,
//! by key, and the bodies it serves by hash. It writes nothing and signs nothing: the publisher's own
//! pipeline records them under the root it signs. ⛔ **A publication is a set, never a prefix** (§13.1):
//! the refs are under `system/revision/{H}/`, the records under `app/repos/`, and a version's closure
//! under neither.
//!
//! ⛔ **Only the repositories named are published, and the catalog lists only those.** A static
//! publication is public to anyone with the URL, so publishing a repository is the publisher's act for
//! that repository; a repository this peer holds and nobody named is in no part of the answer.
//!
//! [`Origin`] is a published origin's content route as a [`Content`]: with it, [`crate::bundle::version_files_in`]
//! reads a version from the origin through the reader this peer's store uses, every body checked
//! against the hash that named it.

use std::collections::{BTreeMap, HashSet, VecDeque};

use entity_entity::{canonical_deletion_marker_entity, canonical_deletion_marker_hash, Entity};
use entity_hash::Hash;
use entity_local_files::BundleEntry;
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_port::fetch::{BinSource, PollError};

use crate::bundle::{held, trie_walk, version_entry, Content};
use crate::create::{read_repo, versioned_prefix, RepoActError, DEFAULT_CONTENT_NAMESPACE};
use crate::records::{
    catalog_key, commit_key, listing_key, log_head_key, log_page_key, repo_key, signature_key,
    BranchName, Catalog, CatalogEntry, CatalogRow, LogHead, RepoId,
};

/// What a static publication of some repositories holds (§13.1 items 1–5).
#[derive(Debug, Clone, Default)]
pub struct Publication {
    /// Bound in the published tree, by **peer-relative** key: the catalog, each repo record, its
    /// default branch's ref, its log, each version's commit and listing records with their signatures.
    pub keyed: BTreeMap<String, Entity>,
    /// Served by hash only (the content route): every version reached from a published ref by
    /// `parents`, each version's trie nodes and entries, and each file's blob and chunks.
    pub by_hash: Vec<Entity>,
    /// One per repository named, in the order named.
    pub repos: Vec<Published>,
}

/// What was published of one repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Published {
    pub id: RepoId,
    /// The one ref published: the repository's default branch (§13.1 item 2's floor).
    pub branch: BranchName,
    /// The version the branch names.
    pub head: Hash,
    /// Versions in the closure: the head and every ancestor.
    pub versions: usize,
    /// Versions with a commit record, published with its signature.
    pub commits: usize,
}

/// **The publication of `ids`, read from this peer** (§13.1, §13a.2). Refused, and nothing answered,
/// when a named repository is not here, has no default branch, or any part of a version's closure is
/// not held: a publication whose pointers fail is not one (§13.1).
pub async fn plan(dispatch: &DispatchHandle, ids: &[RepoId]) -> Result<Publication, RepoActError> {
    let me = dispatch.local_peer_id();
    let mut out = Publication::default();
    let mut seen: HashSet<Hash> = HashSet::new();
    let mut entries: Vec<CatalogEntry> = Vec::new();
    let stored = stored_catalog(dispatch, &me).await?;

    for id in ids {
        if out.repos.iter().any(|p| &p.id == id) {
            continue;
        }
        let repo = read_repo(dispatch, id)
            .await?
            .ok_or_else(|| RepoActError::NotFound(id.as_str().to_string()))?;
        let record = load_at(dispatch, &me, &repo_key(id))
            .await?
            .ok_or_else(|| RepoActError::NotFound(id.as_str().to_string()))?;
        entries.push(
            match &stored {
                Some((_, rows)) => rows.iter().find(|e| &e.id == id).cloned(),
                None => None,
            }
            .filter(|e| e.repo == record.content_hash)
            .unwrap_or_else(|| CatalogEntry {
                id: id.clone(),
                repo: record.content_hash,
                name: Some(repo.name.clone()),
                description: repo.description.clone(),
            }),
        );
        out.keyed.insert(repo_key(id), record);

        // §13.1 item 2: the default branch, which §3.2 requires to exist.
        let branch_key = format!(
            "system/revision/{}/branches/{}",
            entity_revision::prefix_hash(&versioned_prefix(&me, &repo)),
            repo.default_branch.as_str()
        );
        let reference = load_at(dispatch, &me, &branch_key).await?.ok_or_else(|| {
            RepoActError::Bundle(format!(
                "{}: no branch {} to publish",
                id.as_str(),
                repo.default_branch.as_str()
            ))
        })?;
        let head = reference.content_hash;
        out.keyed.insert(branch_key, reference);

        // §13.1 item 3: the closure of the ref — every version by `parents`, each one's trie and entries,
        // and each file's blob and chunks. Items 1 and 5 per version beside it.
        let mut versions = 0;
        let mut commits = 0;
        let mut queue = VecDeque::from([head]);
        let mut walked: HashSet<Hash> = HashSet::new();
        while let Some(version) = queue.pop_front() {
            if !walked.insert(version) {
                continue;
            }
            versions += 1;
            let entry = version_entry(dispatch, &version).await?;
            queue.extend(entry.parents.iter().copied());
            push(
                &mut out,
                &mut seen,
                held(dispatch, &version, "the version").await?,
            );
            closure_of(dispatch, &mut out, &mut seen, entry.root).await?;
            if signed_record(dispatch, &me, &mut out, &commit_key(&version)).await? {
                commits += 1;
            }
            signed_record(dispatch, &me, &mut out, &listing_key(&version)).await?;
        }

        // §13.1 item 4: the log, when the repository keeps one — its head and every page it names.
        if let Some(log_head) = load_at(dispatch, &me, &log_head_key(id)).await? {
            let current = LogHead::from_entity(&log_head)?.current;
            out.keyed.insert(log_head_key(id), log_head);
            for page in 0..=current {
                if let Some(p) = load_at(dispatch, &me, &log_page_key(id, page)).await? {
                    out.keyed.insert(log_page_key(id, page), p);
                }
            }
        }
        out.repos.push(Published {
            id: id.clone(),
            branch: repo.default_branch.clone(),
            head,
            versions,
            commits,
        });
    }

    // §13.1 item 1's way in: the catalog, listing the repositories published and no other.
    let content_namespace = stored
        .map(|(ns, _)| ns)
        .unwrap_or_else(|| DEFAULT_CONTENT_NAMESPACE.to_string());
    let catalog = Catalog {
        content_namespace,
        entries,
    };
    out.keyed.insert(catalog_key(), catalog.to_entity()?);
    Ok(out)
}

/// A version's trie at `root`: its nodes, the entries it binds and each file's blob and chunks.
async fn closure_of(
    dispatch: &DispatchHandle,
    out: &mut Publication,
    seen: &mut HashSet<Hash>,
    root: Hash,
) -> Result<(), RepoActError> {
    if seen.contains(&root) {
        return Ok(()); // an unchanged version's trie, already carried by a descendant
    }
    let (bindings, nodes) = trie_walk(dispatch, root).await?;
    for node in nodes {
        push(out, seen, held(dispatch, &node, "a trie node").await?);
    }
    let marker = canonical_deletion_marker_hash();
    for (rel, h) in bindings {
        if h == marker {
            push(out, seen, canonical_deletion_marker_entity());
            continue;
        }
        if seen.contains(&h) {
            continue;
        }
        let e = held(dispatch, &h, &rel).await?;
        let entry = BundleEntry::from_entity(&e)
            .map_err(|why| RepoActError::Bundle(format!("{rel}: {why}")))?;
        push(out, seen, e);
        if let BundleEntry::File { content, .. } = entry {
            if seen.contains(&content) {
                continue;
            }
            let blob = held(dispatch, &content, &rel).await?;
            let chunks = entity_sdk_content_handler::layout::layout(&blob)
                .map_err(RepoActError::Bundle)?
                .chunks;
            push(out, seen, blob);
            for c in chunks {
                if !seen.contains(&c) {
                    let chunk = held(dispatch, &c, &rel).await?;
                    push(out, seen, chunk);
                }
            }
        }
    }
    Ok(())
}

/// The record at `key` and its detached signature (§3.3.1, §13a.1), when there is a record.
async fn signed_record(
    dispatch: &DispatchHandle,
    me: &str,
    out: &mut Publication,
    key: &str,
) -> Result<bool, RepoActError> {
    let Some(record) = load_at(dispatch, me, key).await? else {
        return Ok(false);
    };
    let sig_key = signature_key(me, &record.content_hash);
    if let Some(sig) = load_at(dispatch, me, &sig_key).await? {
        out.keyed.insert(sig_key, sig);
    }
    out.keyed.insert(key.to_string(), record);
    Ok(true)
}

fn push(out: &mut Publication, seen: &mut HashSet<Hash>, e: Entity) {
    if seen.insert(e.content_hash) {
        out.by_hash.push(e);
    }
}

/// The catalog this peer keeps, rows that read. A row that does not read is not published.
async fn stored_catalog(
    dispatch: &DispatchHandle,
    me: &str,
) -> Result<Option<(String, Vec<CatalogEntry>)>, RepoActError> {
    let Some(e) = load_at(dispatch, me, &catalog_key()).await? else {
        return Ok(None);
    };
    let (ns, rows) = Catalog::read(&e)?;
    let rows = rows
        .into_iter()
        .filter_map(|r| match r {
            CatalogRow::Entry(e) => Some(e),
            _ => None,
        })
        .collect();
    Ok(Some((ns, rows)))
}

async fn load_at(
    dispatch: &DispatchHandle,
    me: &str,
    key: &str,
) -> Result<Option<Entity>, RepoActError> {
    dispatch
        .load_at(&format!("/{me}/{key}"))
        .await
        .map_err(|e| RepoActError::Dispatch(e.to_string()))
}

/// **A published origin's content route** (`{origin}/content/{aa}/{bb}/{hex}`) as a [`Content`]: a body
/// is checked against the hash that named it before it is answered (`entity_sdk_published::http::fetch_content`).
/// An origin that answers *not here* is `Ok(None)`; every other failure is `Err`, with its sentence.
pub struct Origin<'a> {
    pub bin: &'a dyn BinSource,
    pub origin: &'a str,
}

impl Content for Origin<'_> {
    async fn load(&self, hash: Hash) -> Result<Option<Entity>, String> {
        match entity_sdk_published::http::fetch_content(self.bin, self.origin, &hash).await {
            Ok(e) => Ok(Some(e)),
            Err(PollError::NotFound(_)) => Ok(None),
            Err(e) => Err(format!("{}: {e:?}", hash.to_hex())),
        }
    }
}
