//! ⛔ **The sync merge** (§3, §9.2, §12.2) and **the checks** (§9.2, §10.3,
//! §10.4, §12.3).

use std::collections::{BTreeMap, BTreeSet};

use entity_entity::{canonical_deletion_marker_entity, canonical_deletion_marker_hash};
use entity_hash::Hash;
use entity_tree::trie;

use super::decide::PfState;
use super::{copy_owner, Descent, PfResult, PfStop, PfWalk, CONFLICTS_DIR};
use crate::merge::{BaseRule, MERGE_RULE_PATH};

/// A sync merge's answer (§3 step 4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PfMerge {
    /// The state's root; the member's own root when the cover has one.
    /// `None`: no version under the heads.
    pub root: Option<Hash>,
    /// `N`, sorted.
    pub cover: Vec<Hash>,
    /// The paths whose conflict is open in the state, sorted.
    pub open: Vec<String>,
    /// The paths where the cover's members differ (§3 step 2): at the path,
    /// its record, or a kept copy of it. A conflict open anywhere else is
    /// inherited, and the merge's answer does not count it (DRAFT 9 §16.1).
    pub differ: BTreeSet<String>,
}

impl PfMerge {
    /// ⛔ **The open paths a merge's answer names** (DRAFT 9 §16.1): those it
    /// computes, where the cover's members differ. A conflict every member
    /// already binds is inherited; `.conflicts/` shows it, the answer does
    /// not. `open` is what is open after the merge (a decision a person asked
    /// for closes some); the test is this merge's cover, whatever closed.
    pub fn said(&self, open: &[String]) -> Vec<String> {
        open.iter()
            .filter(|p| self.differ.contains(*p))
            .cloned()
            .collect()
    }
}

/// ⛔ **A version that does not recompute** (§9.2, §10.4, §12.3): `409
/// derived_mismatch`, naming the version and the first path in byte order
/// where the two differ, or no path (§10.4; a received tree not held).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mismatch {
    pub version: Hash,
    pub path: Option<String>,
}

impl PfWalk<'_> {
    /// ⛔ **The sync merge of `heads`** (§3): the cover; the state at every
    /// path where the cover's members differ or one records a conflict
    /// (§12.2: where every member binds one entity and none a record, that
    /// binding stands, and no frontier is read; where they differ, the
    /// deciding members, [`Self::state_at`]); the records computed from the
    /// state (§10.7). Trie nodes, records and field-merged entities are
    /// kept in [`PfWalk::made`]. Computed over the cover, never over the
    /// heads asked for: one cover, one version.
    pub fn sync_merge(&mut self, heads: &[Hash]) -> PfResult<PfMerge> {
        let cover = self.cover(heads)?;
        let roots: Vec<Hash> = cover
            .iter()
            .map(|v| self.entry(*v).map(|e| e.root))
            .collect::<PfResult<_>>()?;
        match roots.as_slice() {
            [] => {
                return Ok(PfMerge {
                    root: None,
                    cover,
                    open: Vec::new(),
                    differ: BTreeSet::new(),
                })
            }
            [one] => {
                let open = self.open_in(*one)?;
                // One member computes nothing: every conflict it shows is
                // inherited (§16.1).
                return Ok(PfMerge {
                    root: Some(*one),
                    cover,
                    open,
                    differ: BTreeSet::new(),
                });
            }
            _ => {}
        }
        let all0 = self.bindings(Some(roots[0]))?;
        let mut bound: BTreeSet<String> = all0.keys().cloned().collect();
        let mut cand: BTreeSet<String> = BTreeSet::new();
        for r in &roots[1..] {
            for (k, (_, after)) in self.diff(Some(roots[0]), Some(*r))? {
                if after.is_some() {
                    bound.insert(k.clone());
                }
                cand.insert(k);
            }
        }
        // Where the members differ, before any record is held open (§16.1).
        let mut differ: BTreeSet<String> = BTreeSet::new();
        for k in &cand {
            match k.strip_prefix(CONFLICTS_DIR) {
                Some(p) => {
                    differ.insert(p.to_string());
                }
                None => {
                    differ.insert(k.clone());
                    if let Some(o) = copy_owner(k) {
                        differ.insert(o);
                    }
                }
            }
        }
        // A record any member binds holds its path open to a re-read (§12.2).
        let held: Vec<String> = bound
            .iter()
            .filter(|k| k.starts_with(CONFLICTS_DIR))
            .cloned()
            .collect();
        let mut paths = differ.clone();
        paths.extend(held.iter().map(|k| k[CONFLICTS_DIR.len()..].to_string()));
        cand.extend(held);
        // A kept copy some member binds, of a path decided here, is decided too.
        for k in &bound {
            if copy_owner(k).is_some_and(|o| paths.contains(&o)) {
                cand.insert(k.clone());
                paths.insert(k.clone());
            }
        }

        // ⛔ The rule is the state at `.merge-rule`, decided first and by the
        // default rule, and THAT state is `.merge-rule`'s (4.0 §2.3a, §3.6
        // step 2; arch A-19h-3): never decided again under the rule it gave,
        // and where it is open it is displayed like any open path, its record
        // at `.conflicts/.merge-rule`, while the default decides the rest.
        let mut rule_state = None;
        let rule = if paths.contains(MERGE_RULE_PATH) {
            let (f, st) = self.state_over(MERGE_RULE_PATH, &cover, &roots, None)?;
            let rule = match (&st.record, st.bind) {
                (None, Some(h)) if h != canonical_deletion_marker_hash() => {
                    // ⛔ A rule record not held is no answer, never the
                    // default rule (§13.1).
                    let declarer = self.declarer_among(&f, MERGE_RULE_PATH, h)?;
                    BaseRule::from_entity(&self.entity(h, declarer)?)
                }
                _ => None,
            };
            rule_state = Some(st);
            rule
        } else {
            // Every member binds one thing there and none a record.
            self.rule_in(Some(roots[0]))?
        };

        let mut set: BTreeMap<String, (Option<Hash>, bool)> = BTreeMap::new();
        let mut display: BTreeMap<String, Hash> = BTreeMap::new();
        let mut open = Vec::new();
        for p in &paths {
            let st = match rule_state.take_if(|_| p == MERGE_RULE_PATH) {
                Some(st) => st,
                None => self.state_over(p, &cover, &roots, rule.as_ref())?.1,
            };
            set.insert(p.clone(), (st.bind, st.del));
            if let Some(rec) = &st.record {
                let e = rec.to_entity().expect("a conflict record constructs");
                display.insert(format!("{CONFLICTS_DIR}{p}"), e.content_hash);
                self.made.insert(e.content_hash, e);
                open.push(p.clone());
            }
            for (c, e) in &st.copies {
                display.insert(c.clone(), *e);
            }
        }
        for (k, v) in display {
            let decided = set.get(&k).copied().unwrap_or((None, false));
            if k.starts_with(CONFLICTS_DIR) || (decided.0.is_none() && !decided.1) {
                set.insert(k, (Some(v), false));
            }
        }
        // A record or a copy no conflict shows now: the display ended (§11.3).
        for k in &cand {
            set.entry(k.clone()).or_insert((None, false));
        }

        // ⛔ The root is a function of the state alone (§10.6, §11.5): the
        // marker where a delete decides, nothing where no write ever was or a
        // display ended, whatever any member binds there.
        let marker = canonical_deletion_marker_hash();
        let mut map: BTreeMap<String, Hash> = (*all0).clone();
        for (k, (bind, del)) in set {
            match (bind, del) {
                (Some(h), _) => {
                    map.insert(k, h);
                }
                (None, true) => {
                    map.insert(k, marker);
                }
                (None, false) => {
                    map.remove(&k);
                }
            }
        }
        if map.values().any(|h| *h == marker) {
            let m = canonical_deletion_marker_entity();
            self.made.insert(m.content_hash, m);
        }
        let edit = trie::build_trie_edit(&map).map_err(|_| {
            // A trie that does not build from bindings it was handed is a
            // defect here, never a peer's input.
            PfStop::Shallow(roots[0])
        })?;
        for n in edit.nodes {
            self.made.insert(n.content_hash, n);
        }
        Ok(PfMerge {
            root: Some(edit.root),
            cover,
            open,
            differ,
        })
    }

    /// ⛔ **The state at `p` over the cover, at a shallow boundary too**
    /// (per-file Am. 14 §23.2), with the writes it was read from: where every
    /// boundary the frontier walk reaches is superseded, [`Self::state_at`]
    /// over the frontier (the first case, and the third inside the rule).
    /// ⛔ **Where a boundary is not superseded, the second case**: every
    /// member of the cover descends from it and holds every write the walk
    /// found, so it holds every write below it (fact 1), and where every
    /// member binds one entity at `p` and none a record there, that binding;
    /// the writes are the cover's. Otherwise no answer, naming the smallest
    /// boundary a case failed on (§23.3).
    pub(crate) fn state_over(
        &mut self,
        p: &str,
        cover: &[Hash],
        roots: &[Hash],
        rule: Option<&BaseRule>,
    ) -> PfResult<(Vec<Hash>, PfState)> {
        let walk = self.frontier_walk(p, cover)?;
        let Some(refusal) = walk.refusal() else {
            let st = self.state_at(p, &walk.frontier, cover, roots, rule)?;
            return Ok((walk.frontier, st));
        };
        if !walk.unknown.is_empty() {
            return Err(PfStop::Shallow(refusal));
        }
        let mut candidates = walk.open.clone();
        let mut holds_all = true;
        for m in cover {
            for t in walk.open.iter().chain(&walk.frontier) {
                match self.descends(*m, *t)? {
                    Descent::Yes => {}
                    Descent::No => holds_all = false,
                    Descent::Unknown(at) => {
                        holds_all = false;
                        candidates.extend(at);
                    }
                }
            }
        }
        if holds_all {
            let mut binds = BTreeSet::new();
            let mut recorded = false;
            for r in roots {
                binds.insert(self.at(Some(*r), p)?);
                recorded |= self.record(Some(*r), p)?.is_some();
            }
            if let (false, [Some(h)]) = (recorded, binds.into_iter().collect::<Vec<_>>().as_slice())
            {
                let del = *h == canonical_deletion_marker_hash();
                let st = PfState {
                    bind: (!del).then_some(*h),
                    del,
                    ..PfState::default()
                };
                return Ok((cover.to_vec(), st));
            }
        }
        Err(PfStop::Shallow(super::smallest(&candidates)))
    }

    /// ⛔ **The state at `p` where the cover's members differ** (DRAFT 8
    /// §15.1, correcting §12.2). A member's own frontier at `p` is `p`'s
    /// frontier under that member alone; the **deciding members** are those
    /// whose own frontier is the cover's `f`, or every member where none is. Where
    /// every deciding member binds one entity at `p` and none binds a record
    /// at `.conflicts/{p}`, the state is that binding: a member only behind
    /// at `p` (it holds a write `f` descends from) showed nothing a person
    /// decided, and must not reopen a decision a member holding `f` carries.
    /// Elsewhere the frontier is read (§2.2).
    pub(crate) fn state_at(
        &mut self,
        p: &str,
        f: &[Hash],
        cover: &[Hash],
        roots: &[Hash],
        rule: Option<&BaseRule>,
    ) -> PfResult<PfState> {
        // A member's own frontier is `f` exactly when it holds every write in
        // `f`: each write it holds is in the union, and one below a write of
        // `f` it holds is not maximal for it. Read that way, nothing below `f`
        // is walked, where computing the member's own frontier walked into
        // history no member needs (a shallow boundary, `409`, at §16.2's row).
        let mut deciding = Vec::new();
        for (m, r) in cover.iter().zip(roots) {
            let mut holds_all = true;
            for v in f {
                if !self.reaches(*m, *v)? {
                    holds_all = false;
                    break;
                }
            }
            if holds_all {
                deciding.push(*r);
            }
        }
        if deciding.is_empty() {
            deciding = roots.to_vec();
        }
        let mut binds = BTreeSet::new();
        let mut recorded = false;
        for r in &deciding {
            binds.insert(self.at(Some(*r), p)?);
            recorded |= self.record(Some(*r), p)?.is_some();
        }
        if let (false, [Some(h)]) = (recorded, binds.into_iter().collect::<Vec<_>>().as_slice()) {
            let del = *h == canonical_deletion_marker_hash();
            return Ok(PfState {
                bind: (!del).then_some(*h),
                del,
                ..PfState::default()
            });
        }
        self.decide(p, f, rule)
    }

    /// The paths `root` holds a record for, sorted.
    fn open_in(&mut self, root: Hash) -> PfResult<Vec<String>> {
        let all = self.bindings(Some(root))?;
        let marker = canonical_deletion_marker_hash();
        Ok(all
            .iter()
            .filter(|(_, h)| **h != marker)
            .filter_map(|(k, _)| k.strip_prefix(CONFLICTS_DIR).map(str::to_string))
            .collect())
    }

    /// The bucket node of the frontier write in `f` that binds `h` at `q`.
    fn declarer_among(&mut self, f: &[Hash], q: &str, h: Hash) -> PfResult<Hash> {
        for v in f {
            let root = self.entry(*v)?.root;
            if let Some((x, node)) = self.at_declared(Some(root), q)? {
                if x == h {
                    return Ok(node);
                }
            }
        }
        Ok(h)
    }

    // -----------------------------------------------------------------------
    // Checks
    // -----------------------------------------------------------------------

    /// ⛔ **§9.2's check of one derived version, with §10.4's**: two or more
    /// parents, sorted, a cover (none descends from another, none derived);
    /// and its root the sync merge of its parents. A version marked with a
    /// `derived` member that is not `true` is refused too (`PF-DERIVED-FALSE`).
    /// A walk that meets a shallow boundary stops, and the version is
    /// unchecked (§10.3), never refused.
    pub fn check_derived(&mut self, v: Hash) -> PfResult<Option<Mismatch>> {
        let e = self.entry(v)?;
        let refuse = |path: Option<String>| Ok(Some(Mismatch { version: v, path }));
        match e.mark {
            super::Mark::Malformed => return refuse(None),
            super::Mark::Absent => return Ok(None),
            super::Mark::Derived => {}
        }
        if e.parents.len() < 2 {
            return refuse(None);
        }
        let mut sorted = e.parents.clone();
        trie::sorted_parents(&mut sorted);
        if sorted != e.parents || self.cover(&e.parents)? != e.parents {
            return refuse(None);
        }
        let m = self.sync_merge(&e.parents)?;
        if m.root == Some(e.root) {
            self.checked.push(v);
            return Ok(None);
        }
        // The first differing path, where the claimed tree is held to read.
        let path = self
            .diff(m.root, Some(e.root))
            .ok()
            .and_then(|d| d.into_keys().next());
        refuse(path)
    }

    /// ⛔ **§12.3's equation for a writing version**: it binds under
    /// `.conflicts/` exactly what its base state binds there, less the record
    /// of every unit it writes (DRAFT 8 §15.2): where the base binds that
    /// record the version binds the marker, whichever member it wrote, and
    /// every marker the base binds is carried. ⛔ **A marker is compared as a
    /// binding, never as an absence**: read as one value, the check accepted
    /// two byte strings for one change (§15.2's last bullet).
    pub fn check_records(&mut self, v: Hash) -> PfResult<Option<Mismatch>> {
        let e = self.entry(v)?;
        if e.is_derived() {
            return Ok(None);
        }
        let base = self.base_root(v)?;
        let writes = self.write_set(v)?;
        let marker = canonical_deletion_marker_hash();
        let mut keys: BTreeSet<String> = self
            .diff(base, Some(e.root))?
            .into_keys()
            .filter(|k| k.starts_with(CONFLICTS_DIR))
            .collect();
        for p in writes.iter() {
            if !p.starts_with(CONFLICTS_DIR) {
                keys.insert(format!("{CONFLICTS_DIR}{p}"));
            }
        }
        for k in keys {
            let p = &k[CONFLICTS_DIR.len()..];
            let want = match self.at(base, &k)? {
                Some(h) if h != marker && writes.contains(p) => Some(marker),
                carried => carried,
            };
            if self.at(Some(e.root), &k)? != want {
                self.checked.retain(|c| *c != v);
                return Ok(Some(Mismatch {
                    version: v,
                    path: Some(k),
                }));
            }
        }
        self.checked.push(v);
        Ok(None)
    }

    /// ⛔ **Check every version in `head`'s history this peer has not checked**
    /// (§9.2, §12.3), **oldest first** (§13.1). The first that does not
    /// recompute is the answer. A version whose check meets a shallow boundary
    /// is left unchecked (§10.3) and the walk goes on.
    pub fn check_history(&mut self, head: Hash) -> PfResult<Option<Mismatch>> {
        let kept = self.kept;
        let mut todo = Vec::new();
        let mut seen = BTreeSet::new();
        let mut stack = vec![head];
        while let Some(x) = stack.pop() {
            if !seen.insert(x)
                || kept.is_some_and(|k| k.is_checked(&x))
                || self.checked.contains(&x)
            {
                continue;
            }
            let Ok(e) = self.entry(x) else { continue };
            todo.push(x);
            stack.extend(e.parents.iter().copied());
        }
        let mut order: Vec<(u64, Hash)> = todo.iter().map(|x| (self.generation(*x), *x)).collect();
        order.sort();
        for (_, x) in order {
            let answer = if self.entry(x)?.mark == super::Mark::Absent {
                self.check_records(x)
            } else {
                self.check_derived(x)
            };
            match answer {
                Ok(Some(m)) => return Ok(Some(m)),
                Ok(None) => {}
                Err(PfStop::Shallow(_)) => {}
                Err(stop) => return Err(stop),
            }
        }
        Ok(None)
    }
}
