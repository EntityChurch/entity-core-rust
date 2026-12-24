//! ⛔ **A peer's own resolution** (per-file §9.3, §10.1, §10.2, §11.5, §11.6):
//! after the sync merge, **a write on top of the derived version** binding
//! what this peer's own configuration (`EXTENSION-REVISION` §5.1 steps 1 and
//! 2: a per-type or per-path entry, a built-in strategy or `handler`)
//! resolves of the conflicts the merge left open. One parent, the derived
//! version; no mark; minted in the same going-in.
//!
//! - **Only where the merge minted a derived version** (a cover of two or
//!   more members; §18.2: *"including their gate on a cover of two or more
//!   members"*), and never after a merge a person asked for decided anything.
//! - ⛔ **Never at a frontier holding a resolution** (§10.1): a write to `p`
//!   in a version whose base state shows `p` open. Read from the history, so
//!   a person's resolution and a configuration's are not told apart, and a
//!   configuration never overrides either.
//! - ⛔ **A handler is handed only two entities and at most one base**
//!   (§10.2), `local` the lower floor-format content hash, `remote` the
//!   other: two peers with one configuration mint one write, whichever side
//!   each held. A delete in the frontier is never handed to one (§11.5): the
//!   peer's own `deletion_resolution` decides it.
//! - **A built-in entry decides as the rule would with it in** (§9.3's
//!   table, read through [`PfWalk::decide`]): `source-wins`, `target-wins`
//!   and `lww` have nothing to decide by and leave the path open (§10.2's
//!   last bullet), as `manual` does.
//! - **What it closes, it ends** (§11.3, §19.3): the record binds the marker
//!   (§13.2) and the unit's kept copies are unbound, as a decision a person
//!   asks for ends them ([`super::asked`]).
//!
//! The walk is synchronous and a configuration and a handler are not, so it
//! runs in three steps: [`PfWalk::own_candidates`], then the caller reads the
//! configuration and dispatches, then [`PfWalk::own_resolution`].

use std::collections::BTreeMap;

use entity_entity::{canonical_deletion_marker_entity, canonical_deletion_marker_hash};
use entity_hash::Hash;
use entity_tree::trie::{self, IncompleteWalk};

use super::sync::PfMerge;
use super::{Base, PfResult, PfStop, PfWalk, CONFLICTS_DIR};
use crate::dag::{build_revision_entry, RevisionEntryData};
use crate::merge::{BaseRule, DeletionResolution, MergeStrategy, PerCallRule};

/// An open path this peer's configuration may resolve: no member of its
/// frontier is a resolution (§10.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnCandidate {
    pub path: String,
    /// `p`'s frontier under the cover.
    pub frontier: Vec<Hash>,
    /// The distinct edits in the frontier, lowest floor-format hash first
    /// (§10.2's order), each with its type where its body is held (§5.1 step
    /// 1 reads the type).
    pub edits: Vec<(Hash, Option<String>)>,
    /// The frontier holds a delete (§11.5: never a handler's).
    pub delete: bool,
    /// How many members the per-path base set `B` has.
    pub base_members: usize,
    /// The entity `B`'s one member binds at `p`; `None` where `B` is empty,
    /// has more than one member, or its member deletes.
    pub base: Option<Hash>,
}

impl OwnCandidate {
    /// ⛔ **§10.2's gate**: a handler is handed `{base?, local, remote}` only
    /// where the frontier holds exactly two entities, both edits, and `B` has
    /// at most one member. `(base, local, remote)`, `local` the lower.
    pub fn handler_request(&self) -> Option<(Option<Hash>, Hash, Hash)> {
        match self.edits.as_slice() {
            [(l, _), (r, _)] if !self.delete && self.base_members <= 1 => Some((self.base, *l, *r)),
            _ => None,
        }
    }

    /// The types §5.1 step 1 reads, in §10.2's order, each once.
    pub fn types(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for t in self.edits.iter().filter_map(|(_, t)| t.as_ref()) {
            if !out.contains(t) {
                out.push(t.clone());
            }
        }
        out
    }
}

/// What this peer's configuration said at one candidate.
#[derive(Debug, Clone, PartialEq)]
pub enum OwnDecision {
    /// A built-in entry: its strategy and `deletion_resolution`, each where
    /// the configuration names one. Decided in the walk, as the rule record
    /// would decide with them in.
    Entry {
        strategy: Option<MergeStrategy>,
        deletion: Option<DeletionResolution>,
    },
    /// The entity the peer's handler resolved the path to.
    Resolved(Hash),
}

/// A peer's own resolution, minted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnResolved {
    /// The writing version on top of the derived one; its entry, trie and
    /// records are in [`PfWalk::made`].
    pub version: Hash,
    /// The paths it decided, sorted.
    pub decided: Vec<String>,
    /// The paths still open in it, sorted.
    pub open: Vec<String>,
}

impl PfWalk<'_> {
    /// ⛔ **A resolution** (§10.1): `v` writes `p`, and its base state shows
    /// `p` as an open conflict (a record there).
    pub fn is_resolution(&mut self, v: Hash, p: &str) -> PfResult<bool> {
        if !self.writes(v, p)? {
            return Ok(false);
        }
        let base = self.base_root(v)?;
        Ok(self.record(base, p)?.is_some())
    }

    /// ⛔ **The open paths of `merged` this peer's configuration may resolve**
    /// (§9.3, §10.1): none unless the cover has two or more members; none
    /// whose frontier holds a resolution.
    pub fn own_candidates(&mut self, merged: &PfMerge) -> PfResult<Vec<OwnCandidate>> {
        let mut out = Vec::new();
        if merged.cover.len() < 2 {
            return Ok(out);
        }
        for p in &merged.open {
            let f = self.frontier_of(p, &merged.cover)?;
            let mut resolved = false;
            for v in &f {
                if self.is_resolution(*v, p)? {
                    resolved = true;
                    break;
                }
            }
            if resolved {
                continue;
            }
            let mut delete = false;
            let mut keyed: Vec<(Vec<u8>, Hash, Option<String>)> = Vec::new();
            for v in &f {
                match self.ent_declared(*v, p)? {
                    None => delete = true,
                    Some((h, node)) => {
                        if !keyed.iter().any(|(_, x, _)| *x == h) {
                            let t = self.get(&h).map(|e| e.entity_type);
                            keyed.push((self.floor_key(h, node)?, h, t));
                        }
                    }
                }
            }
            keyed.sort();
            // §23.2's third case: a handler's `base` (§5.1) may be a boundary's
            // binding, and then only a result that leaves `p` open is kept
            // ([`Self::own_resolution`]).
            let b = match self.base_or_boundary(p, &f)? {
                Base::Writes(b) => b,
                Base::Boundary(x) => vec![x],
            };
            let base = match b.as_slice() {
                [one] => self.ent_at(*one, p)?,
                _ => None,
            };
            out.push(OwnCandidate {
                path: p.clone(),
                frontier: f,
                edits: keyed.into_iter().map(|(_, h, t)| (h, t)).collect(),
                delete,
                base_members: b.len(),
                base,
            });
        }
        Ok(out)
    }

    /// ⛔ **Mint the peer's own resolution on top of `derived`** (§9.3): each
    /// decision that resolves binds its entity (the marker where a delete
    /// decides), the marker at its record, and unbinds its kept copies; the
    /// records are the derived state's less the units it writes (§12.3,
    /// §15.2). `None` where nothing resolved: no version.
    ///
    /// ⛔ **A path may come with several decisions, in §5.1's order** (*Which
    /// configuration*: each per-type entry, then the most specific per-path
    /// one, until one decides; [`crate::merge::peer_merge_entries`]): **the
    /// first that decides is the path's**, and a decision that leaves it open
    /// hands it to the next.
    pub fn own_resolution(
        &mut self,
        derived: Hash,
        decisions: &[(OwnCandidate, OwnDecision)],
    ) -> PfResult<Option<OwnResolved>> {
        let marker = canonical_deletion_marker_hash();
        let root = self.entry(derived)?.root;
        let rule = self.rule_in(Some(root))?;
        let state = self.bindings(Some(root))?;
        let mut map = (*state).clone();
        let mut decided: Vec<String> = Vec::new();
        for (c, d) in decisions {
            let p = &c.path;
            if decided.contains(p) {
                continue; // an earlier entry decided it (§5.1)
            }
            let pick = match d {
                OwnDecision::Resolved(h) => {
                    // ⛔ A handler handed a boundary's binding as its base
                    // that resolves `p` gives no answer (per-file Am. 14
                    // §23.2): a base of several would have left it open.
                    if let Base::Boundary(x) = self.base_or_boundary(p, &c.frontier)? {
                        return Err(PfStop::Shallow(x));
                    }
                    Some(*h)
                }
                OwnDecision::Entry { strategy, deletion } => {
                    let call = PerCallRule {
                        strategy: strategy.clone(),
                        deletion_resolution: *deletion,
                        ..PerCallRule::default()
                    };
                    let ruled = BaseRule::under_call(rule.as_ref(), &call, p);
                    let st = self.decide(p, &c.frontier, Some(&ruled))?;
                    match (st.record, st.bind, st.del) {
                        (None, Some(h), _) => Some(h),
                        (None, None, true) => Some(marker),
                        _ => None,
                    }
                }
            };
            let Some(h) = pick else { continue };
            if let Some((_, members)) = self.unit_of(Some(root), p)? {
                for m in members
                    .iter()
                    .filter(|m| *m != p && !m.starts_with(CONFLICTS_DIR))
                {
                    map.remove(m);
                }
            }
            map.insert(p.clone(), h);
            map.insert(format!("{CONFLICTS_DIR}{p}"), marker);
            decided.push(p.clone());
        }
        if decided.is_empty() {
            return Ok(None);
        }
        decided.sort();
        let get = |h: &Hash| self.get(h);
        let map = super::writer::writer_records(&state, map, &get).map_err(|missing| {
            PfStop::Incomplete(Box::new(IncompleteWalk {
                missing_hash: missing,
                declared_by: root,
            }))
        })?;
        if map.values().any(|h| *h == marker) {
            let m = canonical_deletion_marker_entity();
            self.made.insert(m.content_hash, m);
        }
        // A trie that does not build from bindings it was handed is a
        // defect here, never a peer's input.
        let edit = trie::build_trie_edit(&map).map_err(|_| PfStop::Shallow(derived))?;
        for n in edit.nodes {
            self.made.insert(n.content_hash, n);
        }
        let entry = build_revision_entry(&RevisionEntryData {
            root: edit.root,
            parents: vec![derived],
        })
        .map_err(|_| PfStop::Shallow(derived))?;
        let version = entry.content_hash;
        self.made.insert(version, entry);
        Ok(Some(OwnResolved {
            version,
            decided,
            open: open_records(&map, marker),
        }))
    }
}

/// The paths a tree holds a record for, sorted.
fn open_records(map: &BTreeMap<String, Hash>, marker: Hash) -> Vec<String> {
    map.iter()
        .filter(|(_, h)| **h != marker)
        .filter_map(|(k, _)| k.strip_prefix(CONFLICTS_DIR).map(str::to_string))
        .collect()
}
