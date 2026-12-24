//! ⛔ **Records and displays in the live tree** (§10.7, §11.2, §11.3): what a
//! transcription binds and unbinds beyond 3.21's steps.

use std::collections::BTreeMap;

use entity_entity::canonical_deletion_marker_hash;
use entity_hash::Hash;

use super::{copy_owner, CONFLICTS_DIR};
use crate::transcribe::{steps, Step};

/// The steps that move the live tree from the local version `from` to
/// `target`, with `live_records` what the live tree binds under `.conflicts/`
/// now (relative keys):
///
/// - **a record present in the live tree is replaced or unbound without
///   invariant (2)'s condition** (§11.2: no present record is anyone's write),
///   so its step expects what the live tree holds;
/// - **a record the live tree lacks where `from` binds one is the person's
///   accept** and is left alone, as invariant (2) leaves any edit;
/// - **a display that ended is unbound** (§11.3): a record `target` no longer
///   binds, unconditionally as above; a kept copy, only where the live tree
///   still holds `from`'s entity there (a copy a person edited is a live write
///   and stands).
pub(crate) fn transcription_steps(
    from: &BTreeMap<String, Hash>,
    target: &BTreeMap<String, Hash>,
    live_records: &BTreeMap<String, Hash>,
) -> Vec<Step> {
    let marker = canonical_deletion_marker_hash();
    let bound = |h: Option<&Hash>| h.copied().filter(|h| *h != marker);
    let mut out: Vec<Step> = Vec::new();
    for mut s in steps(from, target) {
        if s.path.starts_with(CONFLICTS_DIR) {
            let live = live_records.get(&s.path).copied();
            if live.is_none() && bound(from.get(&s.path)).is_some() {
                continue;
            }
            s.expected = live;
        }
        out.push(s);
    }
    for (k, v) in from {
        if *v == marker || target.contains_key(k) {
            continue;
        }
        if k.starts_with(CONFLICTS_DIR) {
            if let Some(live) = live_records.get(k) {
                out.push(Step {
                    path: k.clone(),
                    expected: Some(*live),
                    to: None,
                });
            }
        } else if copy_owner(k).is_some() {
            out.push(Step {
                path: k.clone(),
                expected: Some(*v),
                to: None,
            });
        }
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

/// ⛔ **A commit keeps the live tree in step** (§11.2, `commit (records)`):
/// the steps that make the live tree's `.conflicts/` (`live_records`,
/// relative keys) bind exactly the records `version` binds there. A record
/// the version does not bind (a written unit's marker, a record the base
/// never bound) is unbound; one it binds with other bytes is replaced (§12.3's
/// writer's trap). Each step expects what the live tree holds, so a write
/// landing after the read stands. A record the version binds is always one the
/// live tree holds: one it lacks is the accept, which the version binds as the
/// marker (§13.2), and a marker binds nothing in the live tree.
pub(crate) fn commit_record_steps(
    version: &BTreeMap<String, Hash>,
    live_records: &BTreeMap<String, Hash>,
) -> Vec<Step> {
    let marker = canonical_deletion_marker_hash();
    let records: BTreeMap<&String, Hash> = version
        .iter()
        .filter(|(k, h)| k.starts_with(CONFLICTS_DIR) && **h != marker)
        .map(|(k, h)| (k, *h))
        .collect();
    let mut out: Vec<Step> = Vec::new();
    for (k, live) in live_records {
        match records.get(k) {
            Some(r) if r == live => {}
            to => out.push(Step {
                path: k.clone(),
                expected: Some(*live),
                to: to.copied(),
            }),
        }
    }
    out
}
