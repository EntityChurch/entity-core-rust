//! ⛔ **A merge a person asks for** (per-file §5, P-4, as amended by §11.4 and
//! §15.3): `merge` or `pull` with a per-call value is **the sync merge of §3,
//! then the caller's decisions at each conflict it leaves open**.
//!
//! - **`source-wins` / `target-wins`** take the frontier writes reachable only
//!   from the remote head, or only from the local one. Where every frontier
//!   write is reachable from both, there is no side, and the conflict stays
//!   open. ⚠ Where the side's writes bind more than one entity, there is no
//!   one write to take, and it stays open too (`PF-ASKED-SIDE`).
//! - **Any other per-call value** decides the open conflict as the rule would
//!   with that value in it ([`BaseRule::under_call`]): a decision where that
//!   rule leaves no record, open where it leaves one.
//! - **Each decision is a write** (§5, §15.3): the version is a writing
//!   version whose parents are the cover, `sorted(N)`, unmarked, and its
//!   records are its base state's (the sync merge's) less the units it writes
//!   ([`super::writer::writer_records`], §12.3, §15.2) — the marker at each
//!   decided unit's record — and **the decided unit's kept copies end** (§11.3:
//!   a display of a conflict the decision closed; `PF-ASKED-COPIES`).
//! - **Nothing decided, no new version**: the answer is the sync merge's.
//!
//! A follow never asks (§5): it goes in by §3 alone, so nothing here runs on
//! one.

use std::collections::BTreeSet;

use entity_entity::{canonical_deletion_marker_entity, canonical_deletion_marker_hash};
use entity_hash::Hash;
use entity_tree::trie::{self, IncompleteWalk};

use super::sync::PfMerge;
use super::{PfResult, PfStop, PfWalk, CONFLICTS_DIR};
use crate::dag::{build_revision_entry, RevisionEntryData};
use crate::merge::{BaseRule, MergeStrategy, PerCallRule, MERGE_RULE_PATH};

/// What a merge a person asked for computed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked {
    /// The sync merge it starts from.
    pub merged: PfMerge,
    /// The writing version, when the caller's value decided any path; its
    /// entry, trie and records are in [`PfWalk::made`].
    pub version: Option<Hash>,
    /// The paths it decided, sorted.
    pub decided: Vec<String>,
    /// The paths still open in what it goes in to, sorted.
    pub open: Vec<String>,
}

impl PfWalk<'_> {
    /// ⛔ **The merge `call` asks for, of `remote` into `local`** (§5).
    pub fn asked_merge(
        &mut self,
        local: Option<Hash>,
        remote: Hash,
        call: &PerCallRule,
    ) -> PfResult<Asked> {
        let heads: Vec<Hash> = local.into_iter().chain([remote]).collect();
        let merged = self.sync_merge(&heads)?;
        let marker = canonical_deletion_marker_hash();
        let rule = match self.at_declared(merged.root, MERGE_RULE_PATH)? {
            Some((h, node)) if h != marker => BaseRule::from_entity(&self.entity(h, node)?),
            _ => None,
        };
        let state = self.bindings(merged.root)?;
        let mut map = (*state).clone();
        let (mut decided, mut open) = (Vec::new(), Vec::new());
        for p in &merged.open {
            let f = self.frontier_of(p, &merged.cover)?;
            let pick = match (&call.strategy, local) {
                (Some(MergeStrategy::SourceWins), _) => self.side(p, &f, remote, local)?,
                (Some(MergeStrategy::TargetWins), Some(l)) => self.side(p, &f, l, Some(remote))?,
                (Some(MergeStrategy::TargetWins), None) => None,
                _ => {
                    let ruled = BaseRule::under_call(rule.as_ref(), call, p);
                    let st = self.decide(p, &f, Some(&ruled))?;
                    match (st.record, st.bind, st.del) {
                        (None, Some(h), _) => Some(h),
                        (None, None, true) => Some(marker),
                        _ => None,
                    }
                }
            };
            match pick {
                // The decision, and the record it closes: in a version the
                // accept is the marker (§13.2), so a decision that keeps what
                // the sync merge shows is a write too.
                Some(h) => {
                    // Its kept copies are displays of the conflict it closes:
                    // they end (§11.3), as a sync merge ends one no state shows.
                    if let Some((_, members)) = self.unit_of(merged.root, p)? {
                        for c in members
                            .iter()
                            .filter(|m| *m != p && !m.starts_with(CONFLICTS_DIR))
                        {
                            map.remove(c);
                        }
                    }
                    map.insert(p.clone(), h);
                    map.insert(format!("{CONFLICTS_DIR}{p}"), marker);
                    decided.push(p.clone());
                }
                None => open.push(p.clone()),
            }
        }
        if decided.is_empty() {
            return Ok(Asked {
                merged,
                version: None,
                decided,
                open,
            });
        }
        // §12.3, §15.2: the base state's records less the decided units'.
        let get = |h: &Hash| self.get(h);
        let declared_by = merged.root.unwrap_or(remote);
        let map = super::writer::writer_records(&state, map, &get).map_err(|missing| {
            PfStop::Incomplete(Box::new(IncompleteWalk {
                missing_hash: missing,
                declared_by,
            }))
        })?;
        if map.values().any(|h| *h == marker) {
            let m = canonical_deletion_marker_entity();
            self.made.insert(m.content_hash, m);
        }
        // A trie that does not build from bindings it was handed is a
        // defect here, never a peer's input.
        let edit = trie::build_trie_edit(&map).map_err(|_| PfStop::Shallow(remote))?;
        for n in edit.nodes {
            self.made.insert(n.content_hash, n);
        }
        let mut parents = merged.cover.clone();
        trie::sorted_parents(&mut parents);
        let entry = build_revision_entry(&RevisionEntryData {
            root: edit.root,
            parents,
        })
        .map_err(|_| PfStop::Shallow(remote))?;
        let version = entry.content_hash;
        self.made.insert(version, entry);
        Ok(Asked {
            merged,
            version: Some(version),
            decided,
            open,
        })
    }

    /// ⛔ **The side a caller took at `p`** (§5): the one entity the writes in
    /// `f` reachable from `from` and not from `not` bind at `p` (the marker
    /// for a delete), or `None` where there is no such write, or several
    /// entities among them (`PF-ASKED-SIDE`).
    fn side(
        &mut self,
        p: &str,
        f: &[Hash],
        from: Hash,
        not: Option<Hash>,
    ) -> PfResult<Option<Hash>> {
        let marker = canonical_deletion_marker_hash();
        let mut ents = BTreeSet::new();
        for v in f {
            let other = match not {
                Some(n) => self.reaches(n, *v)?,
                None => false,
            };
            if !other && self.reaches(from, *v)? {
                ents.insert(self.ent_at(*v, p)?.unwrap_or(marker));
            }
        }
        Ok(match ents.len() {
            1 => ents.pop_first(),
            _ => None,
        })
    }
}
