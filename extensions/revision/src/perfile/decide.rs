//! ⛔ **The state at one path, from its frontier** (§2.2, §2.3, §9.3, §10.6):
//! the rule record decides an open frontier, and nothing a peer holds alone
//! enters (§9.1): no peer-local configuration, no handler.

use std::collections::{BTreeMap, BTreeSet};

use entity_entity::{canonical_deletion_marker_hash, Entity};
use entity_hash::Hash;

use entity_tree::trie::IncompleteWalk;

use super::{keep_both_copy, Base, PfResult, PfStop, PfWalk};
use crate::merge::{fields, BaseRule, DeletionResolution, MergeStrategy};

// ---------------------------------------------------------------------------
// The conflict record (§4)
// ---------------------------------------------------------------------------

/// ⛔ **The conflict record** (§4): a `system/revision/conflict` at
/// `.conflicts/{p}`. One statement of its members, shared with every reader
/// (`entity_sdk` re-exports it): [`entity_types::RevisionConflictRecord`].
///
/// ⚠ **The members' names are not in the draft's text** (`PF-RECORD-SHAPE`):
/// `{path, frontier: [{version, entity?}], shown?}` is go's spike's, taken so
/// the two kernels mint one record, and routed for the text.
pub use entity_types::RevisionConflictRecord as Record;

/// A map in ECF key order: length first, then bytes.
fn ecf_map(mut m: Vec<(ciborium::Value, ciborium::Value)>) -> ciborium::Value {
    m.sort_by(|(a, _), (b, _)| {
        let (a, b) = (a.as_text().unwrap_or(""), b.as_text().unwrap_or(""));
        a.len().cmp(&b.len()).then_with(|| a.cmp(b))
    });
    ciborium::Value::Map(m)
}

// ---------------------------------------------------------------------------
// The state at a path
// ---------------------------------------------------------------------------

/// The state at a path (§2.2): what the root binds there, and for an open
/// conflict its record and the copies kept beside it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PfState {
    /// The entity bound; `None` with `del` false is unbound (no write ever).
    pub bind: Option<Hash>,
    /// A delete decides: the root binds the canonical marker (§10.6).
    pub del: bool,
    pub record: Option<Record>,
    pub copies: BTreeMap<String, Hash>,
}

impl PfState {
    fn bound(h: Option<Hash>) -> PfState {
        PfState {
            bind: h,
            del: h.is_none(),
            ..PfState::default()
        }
    }
}

impl PfWalk<'_> {
    /// The floor-format order key of `h` (FOLLOWING 22.3: the SHA-256 form,
    /// compared as unsigned bytes). An entity at another format is read to
    /// re-hash it; one not held is `Incomplete`, named by `declared_by`.
    pub fn floor_key(&self, h: Hash, declared_by: Hash) -> PfResult<Vec<u8>> {
        if h.format_code() == entity_hash::HASH_ALGORITHM_SHA256 {
            return Ok(h.to_bytes());
        }
        let e = self.entity(h, declared_by)?;
        Ok(
            Hash::compute_format(&e.entity_type, &e.data, entity_hash::HASH_ALGORITHM_SHA256)
                .map_or_else(|_| h.to_bytes(), |f| f.to_bytes()),
        )
    }

    /// The entity the write `v` makes at `q`, with the bucket node that binds
    /// it: `None` for a delete.
    pub(crate) fn ent_declared(&mut self, v: Hash, q: &str) -> PfResult<Option<(Hash, Hash)>> {
        let root = self.entry(v)?.root;
        Ok(self
            .at_declared(Some(root), q)?
            .filter(|(h, _)| *h != canonical_deletion_marker_hash()))
    }

    /// ⛔ **The state at `q` from its frontier `f`** (§2.2, §9.3), under
    /// `rule` (`None`: no record bound, the default three-way and
    /// `preserve-on-conflict`).
    pub fn decide(&mut self, q: &str, f: &[Hash], rule: Option<&BaseRule>) -> PfResult<PfState> {
        if f.is_empty() {
            return Ok(PfState::default());
        }
        let mut ents: Vec<(Hash, Option<(Hash, Hash)>)> = Vec::new();
        for v in f {
            ents.push((*v, self.ent_declared(*v, q)?));
        }
        let distinct: BTreeSet<Option<Hash>> =
            ents.iter().map(|(_, e)| e.map(|(h, _)| h)).collect();
        if distinct.len() == 1 {
            // One write, concurrent identical writes, or every one a delete.
            return Ok(PfState::bound(*distinct.iter().next().unwrap()));
        }
        let (strategy, deletion) = match rule {
            Some(r) => (r.strategy_for(q), r.deletion_resolution_for(q)),
            None => (MergeStrategy::ThreeWay, DeletionResolution::default()),
        };
        let mut f: Vec<Hash> = f.to_vec();
        if distinct.contains(&None) {
            match deletion {
                DeletionResolution::DeletionWins => return Ok(PfState::bound(None)),
                DeletionResolution::Deterministic => {
                    let marker = canonical_deletion_marker_hash();
                    let mut low = (marker.to_bytes(), None);
                    for (_, e) in &ents {
                        if let Some((h, node)) = e {
                            let k = self.floor_key(*h, *node)?;
                            if k < low.0 {
                                low = (k, Some(*h));
                            }
                        }
                    }
                    return Ok(PfState::bound(low.1));
                }
                DeletionResolution::ThreeWayFallthrough => {
                    return self.open(q, &f, rule, false);
                }
                DeletionResolution::PreserveOnConflict => {
                    f = ents
                        .iter()
                        .filter(|(_, e)| e.is_some())
                        .map(|(v, _)| *v)
                        .collect();
                    let edits: BTreeSet<Hash> =
                        ents.iter().filter_map(|(_, e)| e.map(|(h, _)| h)).collect();
                    if edits.len() == 1 {
                        return Ok(PfState::bound(edits.into_iter().next()));
                    }
                }
            }
        }
        match strategy {
            MergeStrategy::ThreeWay => {
                if let Some(plan) = self.field_merge_n(q, &f)? {
                    if plan.conflicts.is_empty() {
                        if let Some(x) = plan.at_boundary {
                            return Err(PfStop::Shallow(x));
                        }
                        let h = self.author(&plan, None)?;
                        return Ok(PfState::bound(Some(h)));
                    }
                }
                self.open(q, &f, rule, false)
            }
            MergeStrategy::KeepBoth => {
                let st = self.open(q, &f, rule, true)?;
                if let Some(plan) = self.field_merge_n(q, &f)? {
                    let named = plan.conflicts.iter().any(|k| {
                        rule.and_then(|r| r.keep_both_fields())
                            .is_none_or(|names| names.iter().any(|n| n == k))
                    });
                    if !named {
                        if let Some(x) = plan.at_boundary {
                            return Err(PfStop::Shallow(x));
                        }
                        let h = self.author(&plan, st.bind)?;
                        return Ok(PfState::bound(Some(h)));
                    }
                }
                Ok(st)
            }
            // `manual` opens even where the field merge would resolve
            // (`EXTENSION-REVISION` §2.3); `lww`, `source-wins` and
            // `target-wins` have nothing to decide by in a sync merge, and a
            // handler is never dispatched here (§9.1).
            _ => self.open(q, &f, rule, false),
        }
    }

    /// ⛔ **An open conflict's state** (§2.3): an edit shown at `q` while any
    /// edit is in `f`, chosen by `keep_both_order` (read beside, from each
    /// write's own version) where every edit has a rank and one is greatest,
    /// else the smallest floor-format content hash; under `keep-both` every
    /// other edit beside it at its kept-copy name; and the record.
    fn open(
        &mut self,
        q: &str,
        f: &[Hash],
        rule: Option<&BaseRule>,
        keep_both: bool,
    ) -> PfResult<PfState> {
        let mut edits: Vec<(Hash, Hash, Hash)> = Vec::new(); // (version, entity, node)
        let mut frontier = Vec::new();
        for v in f {
            let e = self.ent_declared(*v, q)?;
            frontier.push((*v, e.map(|(h, _)| h)));
            if let Some((h, node)) = e {
                edits.push((*v, h, node));
            }
        }
        // The distinct edited entities, smallest floor key first.
        let mut ranked: Vec<(Vec<u8>, Hash)> = Vec::new();
        for (_, h, node) in &edits {
            if !ranked.iter().any(|(_, x)| x == h) {
                ranked.push((self.floor_key(*h, *node)?, *h));
            }
        }
        ranked.sort();
        let mut shown = ranked.first().map(|(_, h)| *h);
        if let Some(order) = rule.and_then(|r| r.keep_both_order()) {
            let beside = rule.and_then(|r| r.keep_both_order_beside());
            if let Some(best) = self.greatest_rank(&edits, order, beside)? {
                shown = Some(best);
            }
        }
        frontier.sort_by_key(|(v, _)| v.to_bytes());
        let mut st = PfState {
            bind: shown,
            del: false,
            record: Some(Record {
                path: q.to_string(),
                frontier,
                shown,
            }),
            copies: BTreeMap::new(),
        };
        if keep_both {
            for (_, h) in &ranked {
                if Some(*h) != shown {
                    st.copies.insert(keep_both_copy(q, h), *h);
                }
            }
        }
        Ok(st)
    }

    /// The edit whose `order` rank is the greatest, where every edit has one
    /// and one entity holds the greatest; else `None`.
    fn greatest_rank(
        &mut self,
        edits: &[(Hash, Hash, Hash)],
        order: &str,
        beside: Option<&str>,
    ) -> PfResult<Option<Hash>> {
        let mut best: Option<(u64, Hash)> = None;
        let mut unique = false;
        for (v, h, node) in edits {
            let Some(r) = self.rank(*v, *h, *node, order, beside)? else {
                return Ok(None);
            };
            match best {
                None => {
                    best = Some((r, *h));
                    unique = true;
                }
                Some((b, _)) if r > b => {
                    best = Some((r, *h));
                    unique = true;
                }
                Some((b, bh)) if r == b && bh != *h => unique = false,
                _ => {}
            }
        }
        Ok(best.filter(|_| unique).map(|(_, h)| h))
    }

    /// One edit's rank: `order` of the entity itself, or with `beside`, of the
    /// entity the write's own version binds at the smallest key under
    /// `{beside}{floor hex}/` (KEPT §3r.1).
    fn rank(
        &mut self,
        v: Hash,
        h: Hash,
        node: Hash,
        order: &str,
        beside: Option<&str>,
    ) -> PfResult<Option<u64>> {
        let (target, target_node) = match beside {
            None => (h, node),
            Some(dir) => {
                let hex = hex_of(&self.floor_key(h, node)?);
                let prefix = format!("{dir}{hex}/");
                let root = self.entry(v)?.root;
                let all = self.bindings(Some(root))?;
                let Some((k, x)) = all.range(prefix.clone()..).next() else {
                    return Ok(None);
                };
                if !k.starts_with(&prefix) {
                    return Ok(None);
                }
                let (x, k) = (*x, k.clone());
                let Some((_, decl)) = self.at_declared(Some(root), &k)? else {
                    return Ok(None);
                };
                (x, decl)
            }
        };
        let e = self.entity(target, target_node)?;
        let Ok(ciborium::Value::Map(m)) =
            ciborium::from_reader::<ciborium::Value, _>(e.data.as_slice())
        else {
            return Ok(None);
        };
        Ok(m.iter()
            .find(|(k, _)| k.as_text() == Some(order))
            .and_then(|(_, v)| v.as_integer())
            .and_then(|i| u64::try_from(i128::from(i)).ok()))
    }

    // -----------------------------------------------------------------------
    // The N-way field merge (§9.3)
    // -----------------------------------------------------------------------

    /// ⛔ **§9.3's N-way field merge**: runs when `B` has exactly one member,
    /// and that member and every write in `f` are one type with map `data`.
    /// For each key, the distinct states among `f` that differ from `B`'s:
    /// none, `B`'s; one, it; more than one, the key conflicts. Reads the set,
    /// never an order. `None` where it does not run.
    fn field_merge_n(&mut self, q: &str, f: &[Hash]) -> PfResult<Option<FieldPlan>> {
        // ⛔ The writes first: where they are not one type with map `data`
        // the merge does not run, and the base, which may lie below a shallow
        // boundary, is never read (4.0 §3.5: a walk refuses only where it
        // meets one before it decides).
        let mut maps = Vec::new();
        let mut seen = BTreeSet::new();
        let mut entity_type: Option<String> = None;
        for v in f {
            let Some((h, node)) = self.ent_declared(*v, q)? else {
                return Ok(None);
            };
            if !seen.insert(h) {
                continue;
            }
            let e = self.entity(h, node)?;
            if entity_type.get_or_insert_with(|| e.entity_type.clone()) != &e.entity_type {
                return Ok(None);
            }
            let Some(m) = fields(&e.data) else {
                return Ok(None);
            };
            maps.push(m);
        }
        // ⛔ §23.2's third case: a boundary may stand for the base, and then
        // only an open result is kept (`at_boundary`, read by `decide`).
        let (base, at_boundary) = match self.base_or_boundary(q, f)? {
            Base::Writes(b) => match b.as_slice() {
                [one] => (*one, None),
                _ => return Ok(None),
            },
            Base::Boundary(x) => (x, Some(x)),
        };
        let Some((bh, bnode)) = self.ent_declared(base, q)? else {
            return Ok(None);
        };
        let be = self.entity(bh, bnode)?;
        if entity_type.as_ref() != Some(&be.entity_type) {
            return Ok(None);
        }
        let Some(base_map) = fields(&be.data) else {
            return Ok(None);
        };
        let mut keys: BTreeSet<String> = base_map.keys().cloned().collect();
        for m in &maps {
            keys.extend(m.keys().cloned());
        }
        let mut plan = FieldPlan {
            at_boundary,
            entity_type: be.entity_type.clone(),
            decided: BTreeMap::new(),
            conflicts: BTreeSet::new(),
        };
        for key in keys {
            let base_state = base_map.get(&key);
            let mut changed: Vec<Option<&(Vec<u8>, ciborium::Value)>> = Vec::new();
            for m in &maps {
                let s = m.get(&key);
                let same = |a: Option<&(Vec<u8>, ciborium::Value)>,
                            b: Option<&(Vec<u8>, ciborium::Value)>| {
                    a.map(|x| &x.0) == b.map(|x| &x.0)
                };
                if same(s, base_state) || changed.iter().any(|c| same(*c, s)) {
                    continue;
                }
                changed.push(s);
            }
            match changed.as_slice() {
                [] => {
                    if let Some((_, v)) = base_state {
                        plan.decided.insert(key, v.clone());
                    }
                }
                [one] => {
                    if let Some((_, v)) = one {
                        plan.decided.insert(key, v.clone());
                    }
                }
                _ => {
                    plan.conflicts.insert(key);
                }
            }
        }
        Ok(Some(plan))
    }

    /// The entity a plan decides: every decided key, and each conflicting key
    /// as `shown` has it (keep-both's one entity). Kept in [`Self::made`].
    fn author(&mut self, plan: &FieldPlan, shown: Option<Hash>) -> PfResult<Hash> {
        let mut decided = plan.decided.clone();
        if !plan.conflicts.is_empty() {
            // Keep-both shows an edit, read by the field merge already.
            let Some(e) = shown.and_then(|h| self.get(&h)) else {
                let h = shown.unwrap_or_else(canonical_deletion_marker_hash);
                return Err(PfStop::Incomplete(Box::new(IncompleteWalk {
                    missing_hash: h,
                    declared_by: h,
                })));
            };
            let m = fields(&e.data).unwrap_or_default();
            for k in &plan.conflicts {
                if let Some((_, v)) = m.get(k) {
                    decided.insert(k.clone(), v.clone());
                }
            }
        }
        let m: Vec<(ciborium::Value, ciborium::Value)> = decided
            .into_iter()
            .map(|(k, v)| (entity_ecf::text(&k), v))
            .collect();
        let e = Entity::new(&plan.entity_type, entity_ecf::to_ecf(&ecf_map(m)))
            .expect("a field-merged entity constructs");
        let h = e.content_hash;
        self.made.insert(h, e);
        Ok(h)
    }
}

/// What the N-way field merge decided.
struct FieldPlan {
    /// The boundary that stood for a one-member base (per-file Am. 14 §23.2's
    /// third case): a plan that resolves the path is then no answer, since a
    /// base of several members would leave it open (§5.2).
    at_boundary: Option<Hash>,
    entity_type: String,
    decided: BTreeMap<String, ciborium::Value>,
    conflicts: BTreeSet<String>,
}

fn hex_of(bytes: &[u8]) -> String {
    // The floor key is `algorithm || digest`; the hex a beside path names is
    // the whole hash's, as `Hash::to_hex` writes it.
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
