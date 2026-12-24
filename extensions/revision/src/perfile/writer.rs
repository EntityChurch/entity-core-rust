//! ⛔ **What a writing version binds under `.conflicts/`** (§12.3, §11.2,
//! §13.2): exactly what its base state binds there, less the record of every
//! unit it writes. One function, read by every road that mints a writing
//! version from the live tree (`commit`, auto-version).

use std::collections::BTreeMap;

use entity_entity::{canonical_deletion_marker_hash, Entity};
use entity_hash::Hash;

use super::{copy_owner, decide::Record, keep_both_copy, writes_at, CONFLICTS_DIR};

/// The conflict unit `base` holds that `k` is a member of (§4), from its
/// bindings: `(p, members)`. `Err(h)`: the record `h` is not held, which is
/// no answer (§13.1), never *no record*.
pub(super) fn unit_of(
    base: &BTreeMap<String, Hash>,
    k: &str,
    get: &dyn Fn(&Hash) -> Option<Entity>,
) -> Result<Option<(String, Vec<String>)>, Hash> {
    let marker = canonical_deletion_marker_hash();
    let mut owners = Vec::new();
    match k.strip_prefix(CONFLICTS_DIR) {
        Some(p) => owners.push(p.to_string()),
        None => {
            owners.push(k.to_string());
            owners.extend(copy_owner(k));
        }
    }
    for p in owners {
        let rp = format!("{CONFLICTS_DIR}{p}");
        let Some(h) = base.get(&rp).copied().filter(|h| *h != marker) else {
            continue;
        };
        let Some(rec) = get(&h).as_ref().map(|e| Record::from_entity(e).ok()) else {
            return Err(h);
        };
        let Some(rec) = rec else { continue };
        let mut members = vec![p.clone(), rp];
        for (_, e) in &rec.frontier {
            let Some(e) = e else { continue };
            if Some(*e) == rec.shown {
                continue;
            }
            let c = keep_both_copy(&p, e);
            if base.get(&c) == Some(e) {
                members.push(c);
            }
        }
        if members.iter().any(|m| m == k) {
            return Ok(Some((p, members)));
        }
    }
    Ok(None)
}

/// ⛔ **A writing version's records, by §12.3's equation**, from `base` (its
/// one parent's bindings) and `version` (what the road would bind: the live
/// tree, the markers carried):
///
/// - a record the version binds where the base binds none is no write and in
///   no version (§11.2): it is removed;
/// - a record the version binds with other bytes than the base's, for a unit
///   it does not write, is the base's again (§12.3's *writer's trap*: dropping
///   it would be the accept, and close a conflict nobody saw);
/// - **the unit of every path it writes binds the marker at its record**,
///   whichever member it wrote (§13.2; DRAFT 8 §15.2), and **every marker the
///   base binds under `.conflicts/` is carried** (§15.2, as §6.1 carries any).
///
/// `Err(h)`: a record the base binds is not held.
pub fn writer_records(
    base: &BTreeMap<String, Hash>,
    mut version: BTreeMap<String, Hash>,
    get: &dyn Fn(&Hash) -> Option<Entity>,
) -> Result<BTreeMap<String, Hash>, Hash> {
    let marker = canonical_deletion_marker_hash();
    let mut keys: Vec<String> = version
        .iter()
        .filter(|(k, h)| base.get(*k) != Some(*h))
        .map(|(k, _)| k.clone())
        .collect();
    keys.extend(base.keys().filter(|k| !version.contains_key(*k)).cloned());
    // The units the version writes, by any member (§4).
    let mut written: Vec<String> = Vec::new();
    for k in &keys {
        if let Some((p, members)) = unit_of(base, k, get)? {
            if !written.contains(&p)
                && members
                    .iter()
                    .any(|m| writes_at(m, base.get(m).copied(), version.get(m).copied(), marker))
            {
                written.push(p);
            }
        }
    }
    for k in keys {
        let Some(owner) = k.strip_prefix(CONFLICTS_DIR) else {
            continue;
        };
        let (was, now) = (base.get(&k).copied(), version.get(&k).copied());
        match (was, now) {
            // A record (or a marker) the base never bound there: in no version.
            (None, Some(_)) => {
                version.remove(&k);
            }
            // A marker the base binds is carried (§15.2).
            (Some(b), None) if b == marker => {
                version.insert(k.clone(), marker);
            }
            // Other bytes than the base's, and not the accept: the base's again,
            // unless the version writes the unit, whose record leaves.
            (Some(b), Some(n)) if n != marker && !written.iter().any(|p| p == owner) => {
                version.insert(k.clone(), b);
            }
            _ => {}
        }
    }
    // A written unit's record is the base's (`unit_of` found it there): the
    // version binds the marker in its place, present in the live tree or not.
    for p in written {
        version.insert(format!("{CONFLICTS_DIR}{p}"), marker);
    }
    Ok(version)
}
