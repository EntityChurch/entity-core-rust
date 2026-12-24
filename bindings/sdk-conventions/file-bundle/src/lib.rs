//! **FILE-BUNDLE's name and checks** (`APP-CONVENTION-FILE-BUNDLE`, the stem
//! `PROPOSAL-APP-CONVENTION-SOFTWARE-TREE`): the bundle name a set of entries has (§2.2, derivation 1) and whether
//! they are a file bundle at all (§2.1, W3–W5), and where a holder binds one (§2.3). Pure: no peer, no I/O, so the
//! page, B and a CLI compute one name for one directory. `APP-CONVENTION-REPOS` names a version's files and a build's inputs by it (§7, §13a.1).
//!
//! Moved out of `entity-sdk-workload::bundle` (core-rust, G10), which re-exports it and keeps the I/O half: lifting a
//! directory, holding, reading and presenting a bundle.
//!
//! ⛔ **The name is derive-to-meet, so it is computed in the FLOOR format** (§2.2): every hash under it is SHA-256,
//! and [`floor`] refuses one that is not rather than naming a bundle in another format.

use std::collections::BTreeMap;

use entity_entity::{is_safe_path_segment, Entity};
use entity_hash::{Hash, HASH_ALGORITHM_SHA256};
use entity_local_files::BundleEntry;

/// `app/file-bundle/held/entry/{name_hex}` (§2.3), absolute under `peer_id`: where a bundle whose
/// root is a file or a link is held.
pub fn held_entry_path(peer_id: &str, name: &Hash) -> String {
    format!("/{peer_id}/app/file-bundle/held/entry/{}", name.to_hex())
}

/// `app/file-bundle/held/tree/{name_hex}/` (§2.3), absolute under `peer_id`, with the slash: where a
/// bundle rooted at a directory is held, its entries bound below.
pub fn held_tree_prefix(peer_id: &str, name: &Hash) -> String {
    format!("/{peer_id}/app/file-bundle/held/tree/{}/", name.to_hex())
}

/// The bundle name of `entries`, and the trie nodes that name a directory-rooted bundle (none for
/// a one-file or one-link bundle). Refuses a set that fails W3–W5, and any hash that is not the
/// floor format.
pub fn name_of(entries: &BTreeMap<String, BundleEntry>) -> Result<(Hash, Vec<Entity>), String> {
    check_well_formed(entries)?;
    if let Some(entry) = entries.get("") {
        // W3/W4 leave `""` alone and a file or a link: §2.2's second case.
        let entity = entry_entity(entry)?;
        return Ok((entity.content_hash, Vec::new()));
    }
    let mut bindings: BTreeMap<String, Hash> = BTreeMap::new();
    for (rel, entry) in entries {
        if redundant(entries, rel, entry) {
            continue;
        }
        bindings.insert(rel.clone(), entry_entity(entry)?.content_hash);
    }
    let edit = entity_tree::trie::build_trie_edit(&bindings).map_err(|e| format!("bundle: {e}"))?;
    for node in &edit.nodes {
        floor(&node.content_hash, "a trie node")?;
    }
    Ok((floor(&edit.root, "the trie root")?, edit.nodes))
}

/// EXTENSION-TREE §3's empty-root node: the name of an empty bundle (§2.2).
pub fn empty_name() -> Result<Hash, String> {
    name_of(&BTreeMap::new()).map(|(name, _)| name)
}

/// The entry as stored and bound, refused unless every hash in it is the floor format.
pub fn entry_entity(entry: &BundleEntry) -> Result<Entity, String> {
    if let BundleEntry::File { content, .. } = entry {
        floor(content, "a file's blob")?;
    }
    let entity = entry
        .to_entity()
        .map_err(|e| format!("bundle: an entry does not encode: {e}"))?;
    floor(&entity.content_hash, "an entry")?;
    Ok(entity)
}

/// §2.2: a bundle name is computed in the floor format, and a peer that cannot says so rather than
/// naming one in its home format.
pub fn floor(hash: &Hash, what: &str) -> Result<Hash, String> {
    if hash.format_code() == HASH_ALGORITHM_SHA256 {
        Ok(*hash)
    } else {
        Err(format!(
            "bundle: {what} is in content-hash format {:#04x}, not the floor (SHA-256); this peer \
             cannot name a bundle (§2.2)",
            hash.format_code()
        ))
    }
}

/// A `directory` with a binding below it: redundant, ignored by the name and never raised (§2.2).
pub fn redundant(entries: &BTreeMap<String, BundleEntry>, rel: &str, entry: &BundleEntry) -> bool {
    if !matches!(entry, BundleEntry::Directory) || rel.is_empty() {
        return false;
    }
    let below = format!("{rel}/");
    entries
        .range(below.clone()..)
        .next()
        .is_some_and(|(k, _)| k.starts_with(&below))
}

/// W3–W5 (§2.1), every failing path and rule named in one refusal. W1–W2 are the [`BundleEntry`]
/// type and its decoder.
pub fn check_well_formed(entries: &BTreeMap<String, BundleEntry>) -> Result<(), String> {
    let mut failures = Vec::new();
    if let Some(root) = entries.get("") {
        if matches!(root, BundleEntry::Directory) {
            failures.push("(root): W4 a `directory` is bound at the root".to_string());
        } else if entries.len() > 1 {
            failures.push("(root): W3 entries are bound below a file or a link".to_string());
        }
    }
    for (rel, _) in entries.iter().filter(|(k, _)| !k.is_empty()) {
        if let Some(bad) = rel.split('/').find(|s| !is_safe_path_segment(s)) {
            failures.push(format!(
                "{rel}: W5 the segment {bad:?} is not admitted (or is `.`/`..`)"
            ));
        }
        let mut ancestor = String::new();
        let segments: Vec<&str> = rel.split('/').collect();
        for segment in &segments[..segments.len() - 1] {
            if !ancestor.is_empty() {
                ancestor.push('/');
            }
            ancestor.push_str(segment);
            if matches!(
                entries.get(&ancestor),
                Some(BundleEntry::File { .. } | BundleEntry::Link { .. })
            ) {
                failures.push(format!("{rel}: W3 bound below the file or link {ancestor}"));
                break;
            }
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "bundle: refused, not a file bundle (§2.1): {}",
            failures.join("; ")
        ))
    }
}
