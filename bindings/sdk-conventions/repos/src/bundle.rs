//! **A version's files are a file bundle** (§2.2): binding one under a repository's prefix exactly,
//! and reading a version back as one, with its bundle name — the name a build input carries (§7).
//!
//! Through a [`DispatchHandle`], so the page reads a version as B does. Producing the bundle from a
//! directory is the host's ([`crate::dir`], native): this module binds what it is handed. A version is
//! read through [`Content`], so this peer's store and a published origin's content route (§13.1 item
//! 3, [`crate::publish::Origin`]) are one reader with two backings.
//!
//! ⛔ **Exactly** means both halves: every entry the bundle binds is bound, and every path under the
//! prefix the bundle does not bind is unbound, so the next commit records it as a deletion (REVISION
//! §6.1). A bind that only added would carry a removed file into every later version.

use std::collections::{BTreeMap, HashSet};
use std::future::Future;

use entity_entity::{canonical_deletion_marker_hash, Entity};
use entity_hash::Hash;
use entity_local_files::BundleEntry;
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_file_bundle::{check_well_formed, entry_entity, name_of, redundant};

use crate::create::RepoActError;
use crate::records::Repo;

/// What a bind changed under the prefix.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Bound {
    /// Paths bound to a new or changed entry.
    pub bound: usize,
    /// Paths unbound because the bundle does not bind them.
    pub removed: usize,
    /// Paths already bound to the entry the bundle names.
    pub unchanged: usize,
}

/// **Bind `entries` under `repo`'s prefix on this peer, exactly** (§2.2): each entry at its path, a
/// `redundant` directory skipped (FILE-BUNDLE §2.2 never raises one), and every other path under the
/// prefix unbound. Nothing is committed: the caller commits ([`crate::create`]).
///
/// Refused before anything is written when the set is not a well-formed bundle (§2.1, W3–W5), when an
/// entry is not in the floor format, and when it is a one-file bundle: a repository versions a
/// directory, so its files are never bound at the prefix itself.
///
/// ⚠ Not atomic: a bind that fails part way leaves the prefix part bound, and a later bind of the same
/// bundle finishes it. Removals go first, so a path that turns from a file into a directory never has
/// an entry bound below a file (W3) in between.
pub async fn bind_bundle(
    dispatch: &DispatchHandle,
    repo: &Repo,
    entries: &BTreeMap<String, BundleEntry>,
) -> Result<Bound, RepoActError> {
    repo.check_writable()?;
    check_well_formed(entries).map_err(RepoActError::Bundle)?;
    if entries.contains_key("") {
        return Err(RepoActError::Bundle(
            "a repository versions a directory; a one-file bundle has no paths to bind".into(),
        ));
    }
    let mut want = BTreeMap::new();
    for (rel, entry) in entries {
        if redundant(entries, rel, entry) {
            continue;
        }
        want.insert(
            rel.clone(),
            entry_entity(entry).map_err(RepoActError::Bundle)?,
        );
    }

    let prefix = prefix_dir(&dispatch.local_peer_id(), &repo.prefix);
    let have: BTreeMap<String, Hash> = dispatch
        .bound_paths_under(&prefix)
        .await
        .map_err(RepoActError::Dispatch)?
        .into_iter()
        .filter_map(|(path, hash)| Some((path.strip_prefix(&prefix)?.to_string(), hash)))
        .collect();

    let mut out = Bound::default();
    for rel in have.keys().filter(|rel| !want.contains_key(*rel)) {
        dispatch
            .remove(format!("{prefix}{rel}"))
            .await
            .map_err(|e| RepoActError::Dispatch(e.to_string()))?;
        out.removed += 1;
    }
    for (rel, entity) in want {
        if have.get(&rel) == Some(&entity.content_hash) {
            out.unchanged += 1;
            continue;
        }
        dispatch
            .put(format!("{prefix}{rel}"), entity)
            .await
            .map_err(|e| RepoActError::Dispatch(e.to_string()))?;
        out.bound += 1;
    }
    Ok(out)
}

/// A version read back as the bundle it holds (§2.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionFiles {
    /// The version's bundle name: its trie with the deletion markers removed (FILE-BUNDLE §2.2).
    pub bundle: Hash,
    /// Relative path → entry, markers removed.
    pub entries: BTreeMap<String, BundleEntry>,
    /// Paths the version records as deleted (its markers). Not part of the name.
    pub deleted: usize,
}

/// **Where a version's entities are read, by hash**: this peer's store, or a published origin's content
/// route ([`crate::publish::Origin`]). `Ok(None)`: not held there; `Err`: could not look.
pub trait Content {
    fn load(&self, hash: Hash) -> impl Future<Output = Result<Option<Entity>, String>>;
}

impl Content for DispatchHandle {
    async fn load(&self, hash: Hash) -> Result<Option<Entity>, String> {
        self.content_load(&hash).await.map_err(|e| e.to_string())
    }
}

/// **Read `version` as a file bundle** from what this peer holds: the version entry, its trie, every
/// entry the trie binds. The bundle name is computed here, so a reader never takes it on trust.
///
/// Refused when anything is not held (a version is whole or it is not read, `K-58`), and when a
/// binding is not a file-bundle entry or the set is not well-formed: §2.2, *a party names only
/// well-formed versions*.
pub async fn version_files(
    dispatch: &DispatchHandle,
    version: &Hash,
) -> Result<VersionFiles, RepoActError> {
    version_files_in(dispatch, version).await
}

/// [`version_files`] from any [`Content`]: what a static reader calls over a published origin.
pub async fn version_files_in(
    src: &impl Content,
    version: &Hash,
) -> Result<VersionFiles, RepoActError> {
    let root = version_entry(src, version).await?.root;
    let marker = canonical_deletion_marker_hash();
    let mut entries = BTreeMap::new();
    let mut deleted = 0;
    for (rel, hash) in trie_bindings(src, root).await? {
        if hash == marker {
            deleted += 1;
            continue;
        }
        let e = held(src, &hash, &rel).await?;
        let entry = BundleEntry::from_entity(&e)
            .map_err(|why| RepoActError::Bundle(format!("{rel}: {why}")))?;
        entries.insert(rel, entry);
    }
    let (bundle, _) = name_of(&entries).map_err(RepoActError::Bundle)?;
    Ok(VersionFiles {
        bundle,
        entries,
        deleted,
    })
}

/// ⭐ **The files of the bundle named `name`**, read from `src` by hash (FILE-BUNDLE §2.2): path →
/// entry, `""` alone for a bundle that is one file or link. A build's output read from a published
/// origin, where nothing is bound under a held prefix to list. **The name is recomputed from what was
/// read**, and a set that does not compute `name` is refused, never shown as the bundle's.
/// `Ok(None)`: `src` does not hold `name`.
pub async fn bundle_files_in(
    src: &impl Content,
    name: &Hash,
) -> Result<Option<BTreeMap<String, BundleEntry>>, RepoActError> {
    let Some(top) = src
        .load(*name)
        .await
        .map_err(|e| RepoActError::Dispatch(format!("the bundle: {e}")))?
    else {
        return Ok(None);
    };
    let mut entries = BTreeMap::new();
    if let Ok(entry) = BundleEntry::from_entity(&top) {
        entries.insert(String::new(), entry);
    } else {
        for (rel, hash) in trie_bindings(src, *name).await? {
            let e = held(src, &hash, &rel).await?;
            let entry = BundleEntry::from_entity(&e)
                .map_err(|why| RepoActError::Bundle(format!("{rel}: {why}")))?;
            entries.insert(rel, entry);
        }
    }
    let (computed, _) = name_of(&entries).map_err(RepoActError::Bundle)?;
    if computed != *name {
        return Err(RepoActError::Bundle(format!(
            "what was read names {}, not {}",
            computed.to_hex(),
            name.to_hex()
        )));
    }
    Ok(Some(entries))
}

/// `version`'s entry (`EXTENSION-REVISION` §2.1): its trie's root and its parents.
pub async fn version_entry(
    src: &impl Content,
    version: &Hash,
) -> Result<entity_revision::dag::RevisionEntryData, RepoActError> {
    let entry = held(src, version, "the version").await?;
    entity_revision::dag::decode_revision_entry(&entry)
        .ok_or_else(|| RepoActError::Bundle(format!("{} is not a version", version.to_hex())))
}

/// ⭐ **What `version` binds — each path and the hash of its entry — read from its trie alone**
/// (browser-rust `B-450`): no entry is read, so a published version's folders are listed for the cost
/// of its trie, its nodes read a level at a time and each level together. A file's entry is read
/// when it is shown ([`entry_in`]). Measured before, on a published origin: a version of 1,571 files
/// was ~1,700 requests one after another before its first folder drew; its trie is ~100 nodes,
/// three levels deep.
///
/// What it does not check, that [`version_files_in`] does: that every binding is a well-formed
/// file-bundle entry, and that the set computes the bundle's name. Each node is still the body of the
/// hash that named it (a [`Content`] checks what it serves), so what is listed is what the version
/// binds; a reader that needs the bundle whole, or its name, reads [`version_files_in`].
pub async fn version_bindings_in(
    src: &impl Content,
    version: &Hash,
) -> Result<VersionBindings, RepoActError> {
    let root = version_entry(src, version).await?.root;
    let marker = canonical_deletion_marker_hash();
    let mut bindings = trie_bindings_by_level(src, root).await?;
    let before = bindings.len();
    bindings.retain(|_, h| *h != marker);
    Ok(VersionBindings {
        deleted: before - bindings.len(),
        bindings,
    })
}

/// A version's paths and the hash each entry is kept under ([`version_bindings_in`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionBindings {
    /// Path → the hash of its file-bundle entry. Never a deletion marker.
    pub bindings: BTreeMap<String, Hash>,
    /// Deletion markers the trie carries, counted as [`VersionFiles::deleted`] counts them.
    pub deleted: usize,
}

/// **The entry a version binds at `rel`**, under `hash` ([`VersionBindings::bindings`]), read by hash.
pub async fn entry_in(
    src: &impl Content,
    hash: &Hash,
    rel: &str,
) -> Result<BundleEntry, RepoActError> {
    let e = held(src, hash, rel).await?;
    BundleEntry::from_entity(&e).map_err(|why| RepoActError::Bundle(format!("{rel}: {why}")))
}

/// Nodes asked at once while a trie is read a level at a time: a level of a large trie is a
/// thousand nodes, and the source is somebody's origin.
const NODES_AT_ONCE: usize = 64;

/// [`trie_bindings`], each level's nodes read together ([`NODES_AT_ONCE`] at a time).
async fn trie_bindings_by_level(
    src: &impl Content,
    root: Hash,
) -> Result<BTreeMap<String, Hash>, RepoActError> {
    let mut out = BTreeMap::new();
    let mut seen = HashSet::new();
    let mut level = vec![root];
    while !level.is_empty() {
        level.retain(|h| seen.insert(*h));
        let mut next = Vec::new();
        for some in level.chunks(NODES_AT_ONCE) {
            let read =
                futures_util::future::join_all(some.iter().map(|h| held(src, h, "a trie node")))
                    .await;
            for (h, node) in some.iter().zip(read) {
                let node = entity_tree::trie::SnapshotNodeData::from_cbor(&node?.data).ok_or_else(
                    || RepoActError::Bundle(format!("{} is not a trie node", h.to_hex())),
                )?;
                for entry in node.data {
                    match entry {
                        entity_tree::trie::Entry::Bucket(b) => out.extend(b),
                        entity_tree::trie::Entry::Link(sub) => next.push(sub),
                    }
                }
            }
        }
        level = next;
    }
    Ok(out)
}

/// The `(relative path, hash)` bindings of the trie at `root`, every node read from `src`.
pub(crate) async fn trie_bindings(
    src: &impl Content,
    root: Hash,
) -> Result<BTreeMap<String, Hash>, RepoActError> {
    Ok(trie_walk(src, root).await?.0)
}

/// The trie at `root`: its bindings, and the hash of every node read on the way.
pub(crate) async fn trie_walk(
    src: &impl Content,
    root: Hash,
) -> Result<(BTreeMap<String, Hash>, Vec<Hash>), RepoActError> {
    let mut out = BTreeMap::new();
    let mut nodes = Vec::new();
    let mut pending = vec![root];
    let mut seen = HashSet::new();
    while let Some(h) = pending.pop() {
        if !seen.insert(h) {
            continue;
        }
        let node = held(src, &h, "a trie node").await?;
        nodes.push(h);
        let node = entity_tree::trie::SnapshotNodeData::from_cbor(&node.data)
            .ok_or_else(|| RepoActError::Bundle(format!("{} is not a trie node", h.to_hex())))?;
        for entry in node.data {
            match entry {
                entity_tree::trie::Entry::Bucket(b) => out.extend(b),
                entity_tree::trie::Entry::Link(sub) => pending.push(sub),
            }
        }
    }
    Ok((out, nodes))
}

pub(crate) async fn held(
    src: &impl Content,
    hash: &Hash,
    what: &str,
) -> Result<Entity, RepoActError> {
    src.load(*hash)
        .await
        .map_err(|e| RepoActError::Dispatch(format!("{what}: {e}")))?
        .ok_or_else(|| RepoActError::Bundle(format!("{what} ({}) is not held here", hash.to_hex())))
}

/// `/{me}/{prefix}/`, with exactly one slash at each end.
pub(crate) fn prefix_dir(me: &str, prefix: &str) -> String {
    let p = prefix.trim_matches('/');
    format!("/{me}/{p}/")
}
