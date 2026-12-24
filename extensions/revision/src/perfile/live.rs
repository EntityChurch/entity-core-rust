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
