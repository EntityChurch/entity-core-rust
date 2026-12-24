//! ⛔ **H-11: one act is one version** (KEPT §3e.3 `[MUST]`, sharpened §3f.3,
//! §3n.3; `EXTENSION-REVISION` §4.4.4 invariants (1) and (2)).
//!
//! `merge` (fast-forward and three-way, and the `pull` that wraps it),
//! `cherry-pick` and `revert` move the tree from the version at head (`from`)
//! to the version they name, and that is the only version they produce:
//!
//! 1. their bindings are applied with auto-version suppressed for their own
//!    prefix ([`Transcribing`], which the engine reads), inside the
//!    per-prefix serialization;
//! 2. each binding is CONDITIONAL on `from` (§3f.3): bound only where the path
//!    still holds what `from`'s trie binds there, skipped where it already
//!    holds the target's value, and otherwise left to the live write that
//!    moved it. A path is unbound only where the target binds the deletion
//!    marker and `from` a value (invariant (1): absence is not deletion, and
//!    the live tree is never the diff baseline);
//! 3. head advances ONCE, after the last binding, by a compare-and-swap from
//!    `from` (invariant (2)). A head that moved answers `200
//!    stale_local_head_retry`: before anything is applied when it moved
//!    before the apply began, and after it otherwise — the bindings already
//!    landed are the conditional ones (§3n.3).
//!
//! Item 3 — the `applying` record and the completion of an apply that did
//! not finish — is not built here yet.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use entity_hash::Hash;

/// ⛔ **The prefixes a transcription is applying now** (H-11 item 1): the
/// revision handler holds one for the length of an apply, and the auto-version
/// engine versions no write under a prefix it holds — *"…except a write made
/// by a transcription of this prefix, which the transcription's own version
/// records."* One value, built once by the peer and handed to both.
///
/// Keyed by the ABSOLUTE prefix (`root_tracker::absolute_prefix`), the form
/// the engine matches a config by.
#[derive(Clone, Default)]
pub struct Transcribing(Arc<Mutex<HashMap<String, usize>>>);

impl Transcribing {
    /// Hold `abs_prefix` until the guard drops.
    pub(crate) fn hold(&self, abs_prefix: &str) -> TranscribingGuard {
        *self
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(abs_prefix.to_string())
            .or_insert(0) += 1;
        TranscribingGuard {
            set: self.clone(),
            prefix: abs_prefix.to_string(),
        }
    }

    /// Whether a transcription of `abs_prefix` is applying now.
    pub fn holds(&self, abs_prefix: &str) -> bool {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(abs_prefix)
    }
}

/// Releases a [`Transcribing::hold`].
pub(crate) struct TranscribingGuard {
    set: Transcribing,
    prefix: String,
}

impl Drop for TranscribingGuard {
    fn drop(&mut self) {
        let mut held = self.set.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = held.get_mut(&self.prefix) {
            *n -= 1;
            if *n == 0 {
                held.remove(&self.prefix);
            }
        }
    }
}

/// One binding of a transcription: `path` (relative to the prefix) moves
/// from what `from`'s trie binds there (`None`: nothing, or the marker) to
/// what the target binds (`None`: an unbind).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Step {
    pub path: String,
    pub expected: Option<Hash>,
    pub to: Option<Hash>,
}

/// The bindings that move the tree from `from` to `target`, in path order
/// (invariant (1)): every path whose target value differs from `from`'s; a
/// target marker is an unbind, and only of a path `from` binds a value at. A
/// path only `from` binds is preserved (absence is not deletion); a live
/// path neither trie binds is never touched.
pub(crate) fn steps(from: &BTreeMap<String, Hash>, target: &BTreeMap<String, Hash>) -> Vec<Step> {
    let marker = entity_entity::canonical_deletion_marker_hash();
    let live = |h: Option<&Hash>| h.copied().filter(|h| *h != marker);
    target
        .iter()
        .filter_map(|(path, to)| {
            let expected = live(from.get(path));
            let to = live(Some(to));
            (expected != to).then(|| Step {
                path: path.clone(),
                expected,
                to,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(b: u8) -> Hash {
        Hash::new(0, [b; 32])
    }

    #[test]
    fn a_step_is_every_change_and_absence_is_never_a_deletion() {
        let m = entity_entity::canonical_deletion_marker_hash();
        let from: BTreeMap<String, Hash> = [
            ("same", h(1)),
            ("edit", h(2)),
            ("del", h(3)),
            ("only_from", h(4)),
            ("was_del", m),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
        let target: BTreeMap<String, Hash> = [
            ("same", h(1)),
            ("edit", h(9)),
            ("del", m),
            ("was_del", h(5)),
            ("new", h(6)),
            ("del_unbound", m),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
        let got = steps(&from, &target);
        let want = vec![
            Step {
                path: "del".into(),
                expected: Some(h(3)),
                to: None,
            },
            Step {
                path: "edit".into(),
                expected: Some(h(2)),
                to: Some(h(9)),
            },
            Step {
                path: "new".into(),
                expected: None,
                to: Some(h(6)),
            },
            Step {
                path: "was_del".into(),
                expected: None,
                to: Some(h(5)),
            },
        ];
        assert_eq!(
            got, want,
            "only_from is preserved; a marker over nothing unbinds nothing"
        );
    }

    #[test]
    fn a_hold_ends_with_its_guard() {
        let t = Transcribing::default();
        assert!(!t.holds("/p/data/"));
        {
            let _a = t.hold("/p/data/");
            let _b = t.hold("/p/data/");
            assert!(t.holds("/p/data/"));
            drop(_a);
            assert!(t.holds("/p/data/"), "a second holder still holds");
        }
        assert!(!t.holds("/p/data/"));
    }
}
