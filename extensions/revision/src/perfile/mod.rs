//! ⛔ **Per-file DRAFT 7: each file is decided by its own writes, a sync merge
//! decides nothing, and a conflict travels in the version** (arch
//! `PROPOSAL-EACH-FILE-IS-DECIDED-BY-ITS-OWN-WRITES-…`, DRAFT 7, §2–§14).
//! Folded as `EXTENSION-REVISION` 4.0 (through 4.2), and the only merge since:
//! 3.21's pairwise merge and its peer-local conflict store are retired.
//!
//! **Built from the draft's text.** go's spike (`ext/revision/perfile*.go`)
//! was read as interop context where the text is silent on bytes (the record's
//! members, a kept copy's name); each such reading is in
//! `docs/SPEC-AMBIGUITIES.md` (`PF-*`).
//!
//! ⭐ **Synchronous, iterative, over a resolver.** Every walk here runs inside
//! [`entity_store::load_for_sync_walk`]: a pass reads what the store answers
//! at once, notes what would wait, and runs again. So nothing here has a side
//! effect: what a walk computes (trie nodes, records) is kept in
//! [`PfWalk::made`] and stored by the caller after the last pass. History is
//! walked with explicit queues, never recursion: a 10,000-version chain on a
//! host's 2 MiB debug stack (K-85/86).
//!
//! ⛔ **A read the walk cannot make is no answer** (§13.1, §14.2): a trie node
//! or an entity not held is [`PfStop::Incomplete`] naming the node that
//! declares it, never an absence; a version not held below where the walk
//! must go is [`PfStop::Shallow`]. **Nothing computed on a walk that stopped is
//! kept** ([`PfKept`]).

pub mod asked;
pub mod decide;
mod going_in;
pub(crate) use going_in::derived_mismatch_result as derived_mismatch_answer;
pub(crate) mod live;
pub mod own;
pub mod pick;
mod resolve;
pub mod sync;
pub mod writer;

use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet};
use std::sync::{Arc, Mutex};

use entity_entity::{canonical_deletion_marker_hash, Entity};
use entity_hash::Hash;
use entity_tree::trie::{self, IncompleteWalk, SnapshotNodeData, TrieStep};

use crate::dag::{decode_revision_entry, TYPE_REVISION_ENTRY};
use crate::merge::{BaseRule, MERGE_RULE_PATH};

/// The directory of conflict records, at the prefix's top level (§4, §9.5 item 1).
pub const CONFLICTS_DIR: &str = ".conflicts/";

/// A read resolver: an entity by hash, `None` when not held (or, in a pass
/// that will run again, not yet read).
pub type Read<'r> = &'r dyn Fn(&Hash) -> Option<Entity>;

// ---------------------------------------------------------------------------
// The version entry and its mark (§9.2)
// ---------------------------------------------------------------------------

/// The `derived` member of a version entry (§9.2): written only when true.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mark {
    /// No `derived` member: a writing version.
    Absent,
    /// `derived: true`.
    Derived,
    /// A `derived` member that is not `true`: one value has one encoding, so
    /// `derived: false` is no spelling of a writing version. Classified as
    /// writing and refused when checked (`409 derived_mismatch`). Interim
    /// reading `PF-DERIVED-FALSE`.
    Malformed,
}

/// A version entry as per-file reads it: §2.1's `root` and `parents`, and
/// §9.2's mark.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PfEntry {
    pub root: Hash,
    pub parents: Vec<Hash>,
    pub mark: Mark,
}

impl PfEntry {
    /// Derived: marked `derived: true` (§9.2: classifying reads the mark).
    pub fn is_derived(&self) -> bool {
        self.mark == Mark::Derived
    }
}

/// The entry `entity` is, with its mark, or `None` when it is no version.
pub fn decode_entry(entity: &Entity) -> Option<PfEntry> {
    let base = decode_revision_entry(entity)?;
    let value: ciborium::Value = ciborium::from_reader(entity.data.as_slice()).ok()?;
    let mark = match value
        .as_map()?
        .iter()
        .find(|(k, _)| k.as_text() == Some("derived"))
    {
        None => Mark::Absent,
        Some((_, ciborium::Value::Bool(true))) => Mark::Derived,
        Some(_) => Mark::Malformed,
    };
    Some(PfEntry {
        root: base.root,
        parents: base.parents,
        mark,
    })
}

/// ⛔ **A derived version's entry** (§3 step 3, §9.2): `{root, parents:
/// sorted(N), derived: true}`, in ECF order (`root`, then `derived`, then
/// `parents`: length first, then bytes). `parents` sorted as unsigned bytes.
pub fn derived_entry(root: Hash, parents: &[Hash]) -> Entity {
    let mut parents = parents.to_vec();
    trie::sorted_parents(&mut parents);
    let mut fields = vec![
        (
            entity_ecf::text("root"),
            entity_ecf::Value::Bytes(root.to_bytes().to_vec()),
        ),
        (entity_ecf::text("derived"), entity_ecf::Value::Bool(true)),
        (
            entity_ecf::text("parents"),
            entity_ecf::Value::Array(
                parents
                    .iter()
                    .map(|h| entity_ecf::Value::Bytes(h.to_bytes().to_vec()))
                    .collect(),
            ),
        ),
    ];
    fields.sort_by(|(a, _), (b, _)| {
        let (a, b) = (a.as_text().unwrap_or(""), b.as_text().unwrap_or(""));
        a.len().cmp(&b.len()).then_with(|| a.cmp(b))
    });
    Entity::new(
        TYPE_REVISION_ENTRY,
        entity_ecf::to_ecf(&entity_ecf::Value::Map(fields)),
    )
    .expect("a version entry constructs")
}

// ---------------------------------------------------------------------------
// Why a walk stopped
// ---------------------------------------------------------------------------

/// Why a walk stopped short of an answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PfStop {
    /// A trie node or an entity the walk reached and does not hold (§13.1):
    /// `502 incomplete_walk`, `declared_by` the node that names it (§14.2).
    Incomplete(Box<IncompleteWalk>),
    /// History not held, below where the walk had to go (§2.2, §10.3):
    /// `409 shallow_history`. ⛔ It names **the boundary** (4.0 §3.5): the
    /// version held whose parents are not all held, never the parent this
    /// peer does not hold. A version itself not held is named only where the
    /// walk was asked about it.
    Shallow(Hash),
}

pub type PfResult<T> = Result<T, PfStop>;

/// ⛔ **The smallest of `set` as unsigned bytes**: the one boundary a refusal
/// names among several (per-file Am. 14 §23.3, as §3.3 and §3.4 pin theirs).
/// A function of the history, never of the order a walk met them.
fn smallest(set: &BTreeSet<Hash>) -> Hash {
    *set.iter()
        .min_by_key(|h| h.to_bytes())
        .expect("a refusal names at least one boundary")
}

/// What a descent test answers (per-file Am. 14 §23.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Descent {
    Yes,
    No,
    /// No answer: the boundaries the unanswered lines ended at.
    Unknown(BTreeSet<Hash>),
}

/// ⛔ **What a frontier walk found** (§2.2; per-file Am. 14 §23.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrontierWalk {
    /// The writes found that no other found write descends from, sorted.
    pub frontier: Vec<Hash>,
    /// The boundaries a line with no write on it reached: not superseded by
    /// any write found (§23.2's first case fails on each).
    pub open: BTreeSet<Hash>,
    /// The boundaries where a descent test between two found writes ended
    /// unanswered: which of them supersedes the other is not known.
    pub unknown: BTreeSet<Hash>,
}

impl FrontierWalk {
    /// The boundary to name where the frontier is not found (§23.3), or
    /// `None` where it is: every boundary superseded, every test answered.
    pub fn refusal(&self) -> Option<Hash> {
        let all: BTreeSet<Hash> = self.open.union(&self.unknown).copied().collect();
        (!all.is_empty()).then(|| smallest(&all))
    }
}

/// The per-path base, or the boundary that stands for it ([`PfWalk::base_or_boundary`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Base {
    /// `B`: the writes found, maximal.
    Writes(Vec<Hash>),
    /// §23.2's third case: one writing boundary binding the path; a rule
    /// decides with its binding as a one-member base and keeps only an open
    /// result.
    Boundary(Hash),
}

// ---------------------------------------------------------------------------
// What is kept across operations (§12.1, §13.1)
// ---------------------------------------------------------------------------

/// ⛔ **Kept by hash, only from a complete read** (§13.1): each version's
/// write set, each multi-parent writing version's base-state root, each
/// derived version checked, and each generation computed over a history
/// held to its roots (A5: a pull one version behind walked every ancestor to
/// order one version). A walk seeds from it and [`PfWalk::keep`] adds to
/// it only when the walk did not stop: a hash-keyed store keeps a wrong
/// answer forever.
#[derive(Debug, Default)]
pub struct PfKept {
    inner: Mutex<KeptInner>,
}

#[derive(Debug, Default)]
struct KeptInner {
    writes: HashMap<Hash, Arc<BTreeSet<String>>>,
    bases: HashMap<Hash, Option<Hash>>,
    checked: HashSet<Hash>,
    gens: HashMap<Hash, u64>,
}

impl PfKept {
    fn lock(&self) -> std::sync::MutexGuard<'_, KeptInner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether `v` was checked and kept as checked (§9.2: once per hash).
    pub fn is_checked(&self, v: &Hash) -> bool {
        self.lock().checked.contains(v)
    }

    /// Keep what a walk computed ([`PfWalk::keepable`]).
    pub fn absorb(&self, k: Keepable) {
        let mut inner = self.lock();
        inner.writes.extend(k.writes);
        inner.bases.extend(k.bases);
        inner.checked.extend(k.checked);
        inner.gens.extend(k.gens);
    }

    /// How many write sets are kept: for rows that assert a stopped walk
    /// kept nothing.
    pub fn kept_writes(&self) -> usize {
        self.lock().writes.len()
    }
}

/// What a walk computed that may be kept ([`PfWalk::keepable`]).
#[derive(Debug, Clone, Default)]
pub struct Keepable {
    writes: Vec<(Hash, Arc<BTreeSet<String>>)>,
    bases: Vec<(Hash, Option<Hash>)>,
    checked: Vec<Hash>,
    gens: Vec<(Hash, u64)>,
}

// ---------------------------------------------------------------------------
// The walk
// ---------------------------------------------------------------------------

/// One operation's walk context (the PLAN's `PfWalk`): what it has read, what
/// it computed, and the store it reads through.
pub struct PfWalk<'r> {
    read: Read<'r>,
    kept: Option<&'r PfKept>,
    /// Trie nodes and records this walk computed, read before the store.
    pub made: HashMap<Hash, Entity>,
    entries: HashMap<Hash, Arc<PfEntry>>,
    gens: HashMap<Hash, u64>,
    /// The generations in `gens` computed over every ancestor held, to the roots: the only ones
    /// a later walk may take ([`PfKept`]). One that met a version not held is 0 there, and a
    /// deeper history would raise it.
    complete: HashSet<Hash>,
    /// The version that declares each root read, for a root's cut point.
    root_of: HashMap<Hash, Hash>,
    writes: HashMap<Hash, Arc<BTreeSet<String>>>,
    bases: HashMap<Hash, Option<Hash>>,
    bindings: HashMap<Hash, Arc<BTreeMap<String, Hash>>>,
    direct: HashMap<(Hash, String), Arc<FrontierWalk>>,
    /// Write sets computed on this walk, kept by [`Self::keep`].
    new_writes: Vec<Hash>,
    new_bases: Vec<Hash>,
    /// Derived versions this walk checked.
    pub checked: Vec<Hash>,
}

impl<'r> PfWalk<'r> {
    pub fn new(read: Read<'r>, kept: Option<&'r PfKept>) -> Self {
        PfWalk {
            read,
            kept,
            made: HashMap::new(),
            entries: HashMap::new(),
            gens: HashMap::new(),
            complete: HashSet::new(),
            root_of: HashMap::new(),
            writes: HashMap::new(),
            bases: HashMap::new(),
            bindings: HashMap::new(),
            direct: HashMap::new(),
            new_writes: Vec::new(),
            new_bases: Vec::new(),
            checked: Vec::new(),
        }
    }

    /// Keep what this walk computed (§12.1's means), **only after it ended
    /// without stopping** (§13.1): the caller calls this on success alone.
    pub fn keep(&self) {
        if let Some(kept) = self.kept {
            kept.absorb(self.keepable());
        }
    }

    /// What this walk computed that may be kept, owned: a walk run inside a
    /// read-ahead pass hands it out, and the caller keeps it once the last
    /// pass answered.
    pub fn keepable(&self) -> Keepable {
        Keepable {
            writes: self
                .new_writes
                .iter()
                .filter_map(|v| self.writes.get(v).map(|s| (*v, s.clone())))
                .collect(),
            bases: self
                .new_bases
                .iter()
                .filter_map(|v| self.bases.get(v).map(|b| (*v, *b)))
                .collect(),
            checked: self.checked.clone(),
            gens: self
                .complete
                .iter()
                .filter_map(|v| self.gens.get(v).map(|g| (*v, *g)))
                .collect(),
        }
    }

    /// [`Self::keep`] when `result` is an answer, and nothing when the walk
    /// stopped (§13.1).
    pub fn keep_if<T>(&self, result: &PfResult<T>) {
        if result.is_ok() {
            self.keep();
        }
    }

    /// How many write sets this walk computed (kept or not).
    pub fn computed_writes(&self) -> usize {
        self.new_writes.len()
    }

    /// An entity: computed here, else read.
    pub fn get(&self, h: &Hash) -> Option<Entity> {
        self.made.get(h).cloned().or_else(|| (self.read)(h))
    }

    /// The resolver this walk reads trie nodes through: computed nodes first.
    fn node(&self, h: &Hash) -> Option<SnapshotNodeData> {
        self.get(h)
            .and_then(|e| SnapshotNodeData::from_cbor(&e.data))
    }

    /// `v`'s entry, or [`PfStop::Shallow`] when `v` is not held.
    pub fn entry(&mut self, v: Hash) -> PfResult<Arc<PfEntry>> {
        if let Some(e) = self.entries.get(&v) {
            return Ok(e.clone());
        }
        let e = self
            .get(&v)
            .as_ref()
            .and_then(decode_entry)
            .map(Arc::new)
            .ok_or(PfStop::Shallow(v))?;
        self.root_of.entry(e.root).or_insert(v);
        self.entries.insert(v, e.clone());
        Ok(e)
    }

    /// Whether `v` is held as a version.
    pub fn holds(&mut self, v: Hash) -> bool {
        self.entry(v).is_ok()
    }

    /// `v`'s generation: 0 for a version not held (below everything held),
    /// else one more than its highest parent's. A child is always above its
    /// parents, which is all the queues below rely on.
    pub fn generation(&mut self, v: Hash) -> u64 {
        if let Some(g) = self.gens.get(&v) {
            return *g;
        }
        let mut stack = vec![(v, false)];
        while let Some((x, expanded)) = stack.pop() {
            if self.gens.contains_key(&x) {
                continue;
            }
            if let Some(g) = self.kept.and_then(|k| k.lock().gens.get(&x).copied()) {
                self.gens.insert(x, g);
                self.complete.insert(x);
                continue;
            }
            let Ok(e) = self.entry(x) else {
                self.gens.insert(x, 0);
                continue;
            };
            if expanded {
                let g = e
                    .parents
                    .iter()
                    .map(|p| self.gens.get(p).copied().unwrap_or(0))
                    .max()
                    .map_or(1, |m| m + 1);
                self.gens.insert(x, g);
                if e.parents.iter().all(|p| self.complete.contains(p)) {
                    self.complete.insert(x);
                }
            } else {
                stack.push((x, true));
                for p in &e.parents {
                    if !self.gens.contains_key(p) {
                        stack.push((*p, false));
                    }
                }
            }
        }
        self.gens[&v]
    }

    /// What `root` binds at `path`, with the node whose bucket binds it:
    /// `None` where it binds nothing. A node not held is `Incomplete`, its
    /// cut point the node that links it, or for the root the version that
    /// names it.
    pub fn at_declared(&self, root: Option<Hash>, path: &str) -> PfResult<Option<(Hash, Hash)>> {
        let Some(root) = root else { return Ok(None) };
        let mut declared_by = self.root_of.get(&root).copied().unwrap_or(root);
        let mut at = root;
        let mut level = 0usize;
        loop {
            let node = self
                .node(&at)
                .ok_or(PfStop::Incomplete(Box::new(IncompleteWalk {
                    missing_hash: at,
                    declared_by,
                })))?;
            match trie::trie_step(&node, path, level) {
                TrieStep::Found(h) => return Ok(Some((h, at))),
                TrieStep::Absent => return Ok(None),
                TrieStep::Descend(sub) => {
                    declared_by = at;
                    at = sub;
                    level += 1;
                }
            }
        }
    }

    /// What `root` binds at `path` (the marker included).
    pub fn at(&self, root: Option<Hash>, path: &str) -> PfResult<Option<Hash>> {
        Ok(self.at_declared(root, path)?.map(|(h, _)| h))
    }

    /// The entity `h`, which the walk reached through the bucket node
    /// `declared_by`: not held is `Incomplete` (§13.1), never absent.
    pub fn entity(&self, h: Hash, declared_by: Hash) -> PfResult<Entity> {
        self.get(&h)
            .ok_or(PfStop::Incomplete(Box::new(IncompleteWalk {
                missing_hash: h,
                declared_by,
            })))
    }

    /// Every binding `root` holds (cached by root).
    pub fn bindings(&mut self, root: Option<Hash>) -> PfResult<Arc<BTreeMap<String, Hash>>> {
        let Some(root) = root else {
            return Ok(Arc::new(BTreeMap::new()));
        };
        if let Some(b) = self.bindings.get(&root) {
            return Ok(b.clone());
        }
        let declared_by = self.root_of.get(&root).copied().unwrap_or(root);
        let read = |h: &Hash| self.get(h);
        let all = trie::collect_all_bindings_through(&read, root, declared_by)
            .map_err(PfStop::Incomplete)?;
        let all = Arc::new(all);
        self.bindings.insert(root, all.clone());
        Ok(all)
    }

    /// The paths two roots bind differently (slice 1's diff).
    pub fn diff(
        &self,
        a: Option<Hash>,
        b: Option<Hash>,
    ) -> PfResult<BTreeMap<String, trie::TrieChange>> {
        let decl = |r: Option<Hash>| {
            r.map(|r| self.root_of.get(&r).copied().unwrap_or(r))
                .unwrap_or_else(canonical_deletion_marker_hash)
        };
        let read = |h: &Hash| self.get(h);
        trie::trie_diff_with(&read, a, decl(a), b, decl(b)).map_err(PfStop::Incomplete)
    }

    // -----------------------------------------------------------------------
    // Ancestry: maximal, cover (§3 step 1)
    // -----------------------------------------------------------------------

    /// The members of `set` that no other member descends from, sorted as
    /// unsigned bytes. Walks down from all of them by generation and drops a
    /// member another reaches; stops when every queued version is below one.
    pub fn maximal(&mut self, set: &[Hash]) -> PfResult<Vec<Hash>> {
        let members: BTreeSet<Hash> = set.iter().copied().collect();
        if members.len() < 2 {
            return Ok(members.into_iter().collect());
        }
        // Whether a version lies under some popped version, and so under a
        // member: final when it pops, since every version above it popped
        // first. A member popped under one is dropped.
        let mut below: HashMap<Hash, bool> = HashMap::new();
        let mut heap: BinaryHeap<(u64, Hash)> = BinaryHeap::new();
        for &m in &members {
            below.insert(m, false);
            heap.push((self.generation(m), m));
        }
        let mut pending = members.len();
        let mut popped = HashSet::new();
        let mut dropped = BTreeSet::new();
        while pending > 0 {
            let Some((_, v)) = heap.pop() else { break };
            if !popped.insert(v) {
                continue;
            }
            if members.contains(&v) {
                pending -= 1;
                if below[&v] {
                    dropped.insert(v);
                }
            }
            // A version not held has no parents to walk. Along held parents a
            // child's generation is above its parent's, so the stop is sound
            // there; through what is not held, the descent tests below judge.
            let Ok(e) = self.entry(v) else { continue };
            for p in e.parents.clone() {
                if below.insert(p, true).is_none() {
                    heap.push((self.generation(p), p));
                }
            }
        }
        let mut out: Vec<Hash> = members
            .into_iter()
            .filter(|m| !dropped.contains(m))
            .collect();
        // ⛔ Through what is not held, one member may lie beneath another,
        // and a member whose generation met a boundary may have popped before
        // the boundary that hides it (§3.4's `maximal`: *a shallow boundary
        // answers SHALLOW*). Each pair is then a descent test (per-file
        // Am. 14 §23.2), and an unanswered one refuses.
        if out.iter().any(|m| !self.complete.contains(m)) {
            let mut unknown = BTreeSet::new();
            for x in &out {
                for y in &out {
                    if x != y {
                        if let Descent::Unknown(at) = self.descends(*x, *y)? {
                            unknown.extend(at);
                        }
                    }
                }
            }
            if !unknown.is_empty() {
                return Err(PfStop::Shallow(smallest(&unknown)));
            }
        }
        trie::sorted_parents(&mut out);
        Ok(out)
    }

    /// The writing versions under `v` (§3 step 1): `v`, unless it is derived,
    /// whose writing versions are its parents'. Not maximal.
    fn writing_under(&mut self, v: Hash, out: &mut BTreeSet<Hash>) -> PfResult<()> {
        let mut stack = vec![v];
        let mut seen = HashSet::new();
        while let Some(x) = stack.pop() {
            if !seen.insert(x) {
                continue;
            }
            let e = self.entry(x)?;
            if e.is_derived() {
                // §3.4's `under`: a parent not held is SHALLOW, at `x`.
                stack.extend(self.parents_below(x)?);
            } else {
                out.insert(x);
            }
        }
        Ok(())
    }

    /// ⛔ **The cover of `heads`** (§3 step 1): the writing versions under
    /// them that no other one there descends from, sorted.
    pub fn cover(&mut self, heads: &[Hash]) -> PfResult<Vec<Hash>> {
        let mut under = BTreeSet::new();
        for h in heads {
            self.writing_under(*h, &mut under)?;
        }
        let under: Vec<Hash> = under.into_iter().collect();
        self.maximal(&under)
    }

    // -----------------------------------------------------------------------
    // Base state and writes (§2.1, §10.5, §11.2, §13.2, §4)
    // -----------------------------------------------------------------------

    /// ⛔ **`v`'s base state** (§2.1): nothing with no parent; its one
    /// parent's tree; the sync merge of its parents. A derived version's base
    /// state is its own root, checked to be that before anything reads it
    /// (§9.2, §10.3).
    pub fn base_root(&mut self, v: Hash) -> PfResult<Option<Hash>> {
        if let Some(b) = self.bases.get(&v) {
            return Ok(*b);
        }
        if let Some(b) = self.kept.and_then(|k| k.lock().bases.get(&v).copied()) {
            self.bases.insert(v, b);
            return Ok(b);
        }
        let e = self.entry(v)?;
        let b = match e.parents.as_slice() {
            [] => None,
            _ if e.is_derived() => Some(e.root),
            // ⛔ A parent not held: `v` is a boundary, and only that parent
            // says what `v` writes (§3.5).
            _ if self.parents_below(v).is_err() => return Err(PfStop::Shallow(v)),
            [p] => Some(self.entry(*p)?.root),
            // ⛔ The sync merge of the parents is a tree computed here and
            // stored by nobody, unless a derived version names it. Kept by
            // hash, a later operation would read a root nobody stored
            // (`Incomplete`, declared by itself): kept on this walk only.
            parents => {
                let parents = parents.to_vec();
                self.sync_merge(&parents)?.root
            }
        };
        self.bases.insert(v, b);
        Ok(b)
    }

    /// ⛔ **Every path `v` writes** (§2.1), from one diff of its root against
    /// its base state, kept by `v`'s hash. Computed **oldest first** (§13.1):
    /// every version under `v` whose write set is not yet known is computed
    /// before `v`, by generation, so no base state is read before the
    /// versions it is made from.
    pub fn write_set(&mut self, v: Hash) -> PfResult<Arc<BTreeSet<String>>> {
        if let Some(s) = self.known_writes(v) {
            return Ok(s);
        }
        self.entry(v)?;
        // Every held version under v whose writes are not known, oldest
        // first: a base state reads the writes below it, so they are known
        // before it is read. A version below v whose own writes cannot be
        // computed (beyond a shallow boundary) is left unknown here: it stops
        // only a walk that needs it, never v's.
        let mut todo = Vec::new();
        let mut seen = HashSet::new();
        let mut stack = vec![v];
        while let Some(x) = stack.pop() {
            if !seen.insert(x) || self.known_writes(x).is_some() {
                continue;
            }
            let Ok(e) = self.entry(x) else { continue };
            todo.push(x);
            stack.extend(e.parents.iter().copied());
        }
        let mut order: Vec<(u64, Hash)> = todo.iter().map(|x| (self.generation(*x), *x)).collect();
        order.sort();
        for (_, x) in order {
            if self.known_writes(x).is_some() {
                continue;
            }
            match self.compute_writes(x) {
                Ok(s) => {
                    self.writes.insert(x, Arc::new(s));
                    self.new_writes.push(x);
                }
                Err(stop) if x == v => return Err(stop),
                Err(_) => {}
            }
        }
        Ok(self.writes[&v].clone())
    }

    fn known_writes(&mut self, v: Hash) -> Option<Arc<BTreeSet<String>>> {
        if let Some(s) = self.writes.get(&v) {
            return Some(s.clone());
        }
        let s = self.kept.and_then(|k| k.lock().writes.get(&v).cloned())?;
        self.writes.insert(v, s.clone());
        Some(s)
    }

    /// Whether `v` writes `q`.
    pub fn writes(&mut self, v: Hash, q: &str) -> PfResult<bool> {
        Ok(self.write_set(v)?.contains(q))
    }

    fn compute_writes(&mut self, v: Hash) -> PfResult<BTreeSet<String>> {
        let e = self.entry(v)?;
        let mut out = BTreeSet::new();
        if e.is_derived() {
            return Ok(out);
        }
        let base = self.base_root(v)?;
        let marker = canonical_deletion_marker_hash();
        for (k, (before, after)) in self.diff(base, Some(e.root))? {
            if !writes_at(&k, before, after, marker) {
                continue;
            }
            out.insert(k.clone());
            if let Some(owner) = k.strip_prefix(CONFLICTS_DIR) {
                out.insert(owner.to_string());
            }
            if let Some((path, members)) = self.unit_of(base, &k)? {
                out.insert(path);
                out.extend(members);
            }
        }
        Ok(out)
    }

    /// ⛔ **The conflict unit `root` holds that `q` is a member of** (§4): `p`,
    /// its record at `.conflicts/{p}`, and each kept copy `root` binds for it
    /// (the copy of every frontier edit not shown, named from its entity).
    pub fn unit_of(
        &mut self,
        root: Option<Hash>,
        q: &str,
    ) -> PfResult<Option<(String, Vec<String>)>> {
        let mut owners = Vec::new();
        if let Some(p) = q.strip_prefix(CONFLICTS_DIR) {
            owners.push(p.to_string());
        } else {
            owners.push(q.to_string());
            if let Some(o) = copy_owner(q) {
                owners.push(o);
            }
        }
        for p in owners {
            let Some(rec) = self.record(root, &p)? else {
                continue;
            };
            let mut members = vec![p.clone(), format!("{CONFLICTS_DIR}{p}")];
            for (_, ent) in &rec.frontier {
                let Some(ent) = ent else { continue };
                if Some(*ent) == rec.shown {
                    continue;
                }
                let c = keep_both_copy(&p, ent);
                if self.at(root, &c)? == Some(*ent) {
                    members.push(c);
                }
            }
            if members.iter().any(|m| m == q) {
                return Ok(Some((p, members)));
            }
        }
        Ok(None)
    }

    /// The conflict record `root` binds for `p`, or `None` (a marker there,
    /// or nothing, binds no record). A record not held is `Incomplete`
    /// (§13.1: never *no record*).
    pub fn record(&self, root: Option<Hash>, p: &str) -> PfResult<Option<decide::Record>> {
        let Some((h, node)) = self.at_declared(root, &format!("{CONFLICTS_DIR}{p}"))? else {
            return Ok(None);
        };
        if h == canonical_deletion_marker_hash() {
            return Ok(None);
        }
        Ok(decide::Record::from_entity(&self.entity(h, node)?).ok())
    }

    /// ⛔ **The rule record the state at `root` gives** (4.0 §2.3a): the
    /// record bound at `.merge-rule`, validated as it is read, or `None` —
    /// nothing bound, the marker, another type, or **a conflict open there**,
    /// which leaves no rule record until it is resolved. Every reader of a
    /// state's rule reads it here (`merge_rule_reader_sites.rs`); only the
    /// sync merge decides the path itself, under the default rule. A record
    /// not held is `Incomplete` (§13.1), never the default.
    pub fn rule_in(&self, root: Option<Hash>) -> PfResult<Option<BaseRule>> {
        if self.record(root, MERGE_RULE_PATH)?.is_some() {
            return Ok(None);
        }
        match self.at_declared(root, MERGE_RULE_PATH)? {
            Some((h, node)) if h != canonical_deletion_marker_hash() => {
                Ok(BaseRule::from_entity(&self.entity(h, node)?))
            }
            _ => Ok(None),
        }
    }

    // -----------------------------------------------------------------------
    // Frontier and per-path base (§2.2, §9.3, §12.1)
    // -----------------------------------------------------------------------

    /// ⛔ **The frontier of `q` under `heads`** (§2.2), or [`PfStop::Shallow`]
    /// where a shallow boundary leaves it unknown (per-file Am. 14 §23.2):
    /// [`Self::frontier_walk`], refused unless it is [`FrontierWalk::found`].
    pub fn frontier_of(&mut self, q: &str, heads: &[Hash]) -> PfResult<Vec<Hash>> {
        let walk = self.frontier_walk(q, heads)?;
        match walk.refusal() {
            Some(b) => Err(PfStop::Shallow(b)),
            None => Ok(walk.frontier.clone()),
        }
    }

    /// ⛔ **The frontier walk at `q` under `heads`** (§2.2; per-file Am. 14
    /// §23.2). Walked newest first by generation: a version is popped only
    /// after every version above it along held parents, so whether a write
    /// lies above it is final when it pops. Stops when every version still
    /// queued lies below a write.
    ///
    /// ⛔ **A walk never asks whether a boundary writes `q`** (§23.2): a line
    /// with no write on it that reaches a version whose parents are not all
    /// held ends there, and the boundary is [`FrontierWalk::open`] (not
    /// superseded). A line under a write that reaches one ends too: the write
    /// supersedes everything below it (fact 1). Where a found write's
    /// generation met a boundary, whether one found write descends from
    /// another may go through what is not held, so each pair is tested
    /// ([`Self::descends`]), and an unanswered test is
    /// [`FrontierWalk::unknown`], never *no*.
    pub fn frontier_walk(&mut self, q: &str, heads: &[Hash]) -> PfResult<FrontierWalk> {
        let mut covered: HashMap<Hash, bool> = HashMap::new();
        let mut heap: BinaryHeap<(u64, Hash)> = BinaryHeap::new();
        let mut uncovered = 0usize;
        for &h in heads {
            if covered.insert(h, false).is_none() {
                uncovered += 1;
                heap.push((self.generation(h), h));
            }
        }
        let mut out = BTreeSet::new();
        let mut open = BTreeSet::new();
        let mut popped = HashSet::new();
        while uncovered > 0 {
            let Some((_, v)) = heap.pop() else { break };
            if !popped.insert(v) {
                continue;
            }
            let is_covered = covered[&v];
            if !is_covered {
                uncovered -= 1;
            }
            let parents = self.entry(v)?.parents.clone();
            let boundary = !parents.iter().all(|p| self.holds(*p));
            if is_covered {
                // Everything under v lies under a write, and so do its
                // parents: a parent first reached uncovered by another road
                // is covered now. (Skipping v here left that parent counted
                // uncovered, and a superseded write in the frontier: the
                // differential's first run.) Below a boundary, the write
                // supersedes everything (fact 1): the line ends.
                if boundary {
                    continue;
                }
                for p in parents {
                    match covered.get(&p).copied() {
                        None => {
                            covered.insert(p, true);
                            heap.push((self.generation(p), p));
                        }
                        Some(false) if !popped.contains(&p) => {
                            covered.insert(p, true);
                            uncovered -= 1;
                        }
                        _ => {}
                    }
                }
                continue;
            }
            if boundary {
                open.insert(v);
                continue;
            }
            let writes = self.writes(v, q)?;
            if writes {
                out.insert(v);
            }
            for p in parents {
                match covered.get(&p).copied() {
                    None => {
                        covered.insert(p, writes);
                        if !writes {
                            uncovered += 1;
                        }
                        heap.push((self.generation(p), p));
                    }
                    Some(false) if writes && !popped.contains(&p) => {
                        covered.insert(p, true);
                        uncovered -= 1;
                    }
                    _ => {}
                }
            }
        }
        let frontier: Vec<Hash> = out.into_iter().collect();
        let mut unknown = BTreeSet::new();
        if frontier.iter().any(|w| !self.complete.contains(w)) {
            for x in &frontier {
                for y in &frontier {
                    if x != y {
                        if let Descent::Unknown(at) = self.descends(*x, *y)? {
                            unknown.extend(at);
                        }
                    }
                }
            }
        }
        Ok(FrontierWalk {
            frontier,
            open,
            unknown,
        })
    }

    /// The writes to `q` immediately below the write `x`: the frontier walk
    /// at `q` under `x`'s parents.
    fn direct_writes(&mut self, q: &str, x: Hash) -> PfResult<Arc<FrontierWalk>> {
        let key = (x, q.to_string());
        if let Some(d) = self.direct.get(&key) {
            return Ok(d.clone());
        }
        let parents = self.entry(x)?.parents.clone();
        let d = Arc::new(self.frontier_walk(q, &parents)?);
        self.direct.insert(key, d.clone());
        Ok(d)
    }

    /// The writes to `q` immediately below `x`, or [`PfStop::Shallow`] where
    /// a boundary leaves them unknown.
    fn direct_found(&mut self, q: &str, x: Hash) -> PfResult<Arc<FrontierWalk>> {
        let d = self.direct_writes(q, x)?;
        match d.refusal() {
            Some(b) => Err(PfStop::Shallow(b)),
            None => Ok(d),
        }
    }

    /// ⛔ **§9.3's per-path base `B`**: the writes to `q` that every member of
    /// `F` descends from, and that no other such write descends from. Painted
    /// down the writes to `q` from each member, newest first, as a merge base
    /// is found (§12.1's means), stopping below the first writes every member
    /// reaches. **Where a shallow boundary stands in for it, it has no answer**
    /// ([`PfStop::Shallow`]): only a rule that keeps an open result may decide
    /// from one ([`Self::base_or_boundary`]).
    pub fn per_path_base(&mut self, q: &str, f: &[Hash]) -> PfResult<Vec<Hash>> {
        match self.base_or_boundary(q, f)? {
            Base::Writes(b) => Ok(b),
            Base::Boundary(x) => Err(PfStop::Shallow(x)),
        }
    }

    /// ⛔ **The per-path base, or the one writing boundary that stands for it**
    /// (per-file Am. 14 §23.2's third case): every write in `f` descends from
    /// one writing boundary that binds `q`, and the walk down from `f` finds
    /// no write to `q` and reaches no other boundary before it. Then the
    /// writes below are one binding what the boundary binds, or several
    /// (fact 2), and a rule may decide with the boundary's binding as a base
    /// of one member, **keeping the result only where it leaves `q` open**
    /// (§5.2: a base of several leaves it open too). Anywhere else a boundary
    /// leaves the base unknown: [`PfStop::Shallow`].
    pub(crate) fn base_or_boundary(&mut self, q: &str, f: &[Hash]) -> PfResult<Base> {
        if f.is_empty() {
            return Ok(Base::Writes(Vec::new()));
        }
        let mut walks = Vec::with_capacity(f.len());
        for m in f {
            walks.push(self.direct_writes(q, *m)?);
        }
        if walks.iter().any(|d| d.refusal().is_some()) {
            return self.boundary_base(q, &walks).map(Base::Boundary);
        }
        if f.len() > 127 {
            return self.per_path_base_by_sets(q, f).map(Base::Writes);
        }
        const STALE: u128 = 1 << 127;
        let all: u128 = (1u128 << f.len()) - 1;
        let mut flags: HashMap<Hash, u128> = HashMap::new();
        let mut heap: BinaryHeap<(u64, Hash)> = BinaryHeap::new();
        let mut queued = HashSet::new();
        let mut found = Vec::new();
        for (i, d) in walks.iter().enumerate() {
            for w in &d.frontier {
                *flags.entry(*w).or_default() |= 1u128 << i;
                if queued.insert(*w) {
                    heap.push((self.generation(*w), *w));
                }
            }
        }
        while let Some((_, x)) = heap.pop() {
            queued.remove(&x);
            if queued.iter().all(|y| flags[y] & STALE != 0) && flags[&x] & STALE != 0 {
                break;
            }
            let mut fx = flags[&x];
            if fx & all == all && fx & STALE == 0 {
                found.push(x);
                fx |= STALE;
                flags.insert(x, fx);
                // Nothing still queued can be found: what lies below `x` is
                // not read (4.0 §3.5), where it could be a shallow boundary.
                if queued.iter().all(|y| flags[y] & STALE != 0) {
                    break;
                }
            }
            for d in self.direct_found(q, x)?.frontier.clone() {
                let old = flags.get(&d).copied();
                let new = old.unwrap_or(0) | fx;
                if old != Some(new) {
                    flags.insert(d, new);
                    if queued.insert(d) {
                        heap.push((self.generation(d), d));
                    }
                }
            }
        }
        self.maximal(&found).map(Base::Writes)
    }

    /// §23.2's third case over the walks down from each member of `f`: the
    /// one writing boundary binding `q` every one of them met with no write
    /// and no other boundary before it, or [`PfStop::Shallow`] naming the
    /// smallest boundary a walk failed on (§23.3).
    fn boundary_base(&mut self, q: &str, walks: &[Arc<FrontierWalk>]) -> PfResult<Hash> {
        let mut candidates = BTreeSet::new();
        for d in walks {
            candidates.extend(d.open.iter().copied());
            candidates.extend(d.unknown.iter().copied());
        }
        let one = match candidates.iter().collect::<Vec<_>>().as_slice() {
            [x] => Some(**x),
            _ => None,
        };
        if let Some(x) = one {
            let alone = walks
                .iter()
                .all(|d| d.frontier.is_empty() && d.unknown.is_empty() && d.open.len() == 1);
            let e = self.entry(x)?;
            if alone && !e.is_derived() && self.at(Some(e.root), q)?.is_some() {
                return Ok(x);
            }
        }
        Err(PfStop::Shallow(smallest(&candidates)))
    }

    /// [`Self::per_path_base`] by whole sets, for a frontier too wide for the
    /// paint's flags: the writes below every member, maximal.
    fn per_path_base_by_sets(&mut self, q: &str, f: &[Hash]) -> PfResult<Vec<Hash>> {
        let mut common: Option<BTreeSet<Hash>> = None;
        for m in f {
            let mut below = BTreeSet::new();
            let mut stack: Vec<Hash> = self.direct_found(q, *m)?.frontier.clone();
            while let Some(x) = stack.pop() {
                if below.insert(x) {
                    stack.extend(self.direct_found(q, x)?.frontier.iter().copied());
                }
            }
            common = Some(match common {
                None => below,
                Some(c) => c.intersection(&below).copied().collect(),
            });
        }
        let set: Vec<Hash> = common.unwrap_or_default().into_iter().collect();
        self.maximal(&set)
    }

    /// ⛔ **Whether `v` is `head` or one of its ancestors by parent links**
    /// (§2.2's descent), **never a guess**: an unanswered descent
    /// ([`Self::descends`]) is [`PfStop::Shallow`] naming the smallest
    /// boundary its lines ended at (§23.3). A descent through a version not
    /// held read as *does not descend* (pruned on a generation that met it)
    /// made a member that holds a frontier write one that does not.
    pub fn reaches(&mut self, head: Hash, v: Hash) -> PfResult<bool> {
        match self.descends(head, v)? {
            Descent::Yes => Ok(true),
            Descent::No => Ok(false),
            Descent::Unknown(at) => Err(PfStop::Shallow(smallest(&at))),
        }
    }

    /// ⛔ **The descent test, with three answers** (per-file Am. 14 §23.2,
    /// §3.4's `descends`). Walking down from `u` for `t`, a line that reaches a
    /// version whose parents are not all held ends there: with *no* where `t`
    /// descends from that version through held versions (then `t` is no
    /// ancestor of it, a DAG), and otherwise with no answer. *Yes* where a
    /// line finds `t`; *no* where every line ends without it and none
    /// unanswered; otherwise [`Descent::Unknown`], with the boundaries where
    /// the unanswered lines ended. **An unanswered descent is never *no*.**
    pub fn descends(&mut self, u: Hash, t: Hash) -> PfResult<Descent> {
        let (found, cuts) = self.walk_down(u, t)?;
        if found {
            return Ok(Descent::Yes);
        }
        let mut unknown = BTreeSet::new();
        for b in cuts {
            if !self.walk_down(t, b)?.0 {
                unknown.insert(b);
            }
        }
        Ok(if unknown.is_empty() {
            Descent::No
        } else {
            Descent::Unknown(unknown)
        })
    }

    /// One walk down from `head` toward `v` over held parents: whether it
    /// met `v`, and the boundaries it met (a version whose parents are not
    /// all held). It prunes only on an **exact** generation, one computed
    /// over a history held to its roots: such a version at or below `v`'s is
    /// not above `v`. A generation that met a boundary may be raised by a
    /// deeper history, so the walk goes on through it.
    fn walk_down(&mut self, head: Hash, v: Hash) -> PfResult<(bool, BTreeSet<Hash>)> {
        let floor = self.generation(v);
        let mut seen = HashSet::new();
        let mut stack = vec![head];
        let mut cuts = BTreeSet::new();
        while let Some(x) = stack.pop() {
            if x == v {
                return Ok((true, cuts));
            }
            if !seen.insert(x) {
                continue;
            }
            let g = self.generation(x);
            if self.complete.contains(&x) && g <= floor {
                continue;
            }
            for p in self.entry(x)?.parents.clone() {
                if self.holds(p) {
                    stack.push(p);
                } else {
                    cuts.insert(x);
                }
            }
        }
        Ok((false, cuts))
    }

    /// `v`'s parents, each held, or [`PfStop::Shallow`] naming `v`: a version
    /// whose parents are not all held is a boundary, and a walk that must go
    /// below it names it (4.0 §3.5).
    fn parents_below(&mut self, v: Hash) -> PfResult<Vec<Hash>> {
        let parents = self.entry(v)?.parents.clone();
        for p in &parents {
            if !self.holds(*p) {
                return Err(PfStop::Shallow(v));
            }
        }
        Ok(parents)
    }

    /// The binding the write `v` makes at `q`: its entity, or `None` for a
    /// delete (the marker, §10.5).
    pub fn ent_at(&mut self, v: Hash, q: &str) -> PfResult<Option<Hash>> {
        let root = self.entry(v)?.root;
        Ok(self
            .at(Some(root), q)?
            .filter(|h| *h != canonical_deletion_marker_hash()))
    }
}

/// ⛔ **Whether a version binding `after` writes `k` against a base binding
/// `before`** (§2.1 with §10.5, §11.2, §13.2):
/// - **absence is no opinion**: a version that omits `k` writes nothing there;
/// - a delete is the marker: a binding that differs from the base's, the
///   marker read as *unbound*, is a write;
/// - **under `.conflicts/`** nothing present is a write; only the marker where
///   the base binds a record (the accept, carried into the version).
pub fn writes_at(k: &str, before: Option<Hash>, after: Option<Hash>, marker: Hash) -> bool {
    let norm = |h: Option<Hash>| h.filter(|h| *h != marker);
    let Some(after) = after else { return false };
    if k.starts_with(CONFLICTS_DIR) {
        return norm(before).is_some() && after == marker;
    }
    norm(Some(after)) != norm(before)
}

/// ⛔ **A kept copy's name** (§2.3, landed H-8 item 4): `{stem}.keep-both-{hex8}{ext}`,
/// `hex8` the first four bytes of the entity's digest. The same name 3.21's
/// keep-both makes.
pub fn keep_both_copy(path: &str, entity: &Hash) -> String {
    let hex8: String = entity.digest()[0..4]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    crate::merge::keep_both_name(path, &hex8)
}

/// The path a kept copy's name was made from, when `q` has that shape
/// ([`keep_both_copy`] read backwards).
pub fn copy_owner(q: &str) -> Option<String> {
    let (dir, seg) = match q.rfind('/') {
        Some(i) => q.split_at(i + 1),
        None => ("", q),
    };
    const MARK: &str = ".keep-both-";
    let i = seg.find(MARK)?;
    let hex = seg.get(i + MARK.len()..i + MARK.len() + 8)?;
    if i == 0 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(format!("{dir}{}{}", &seg[..i], &seg[i + MARK.len() + 8..]))
}

// Last in the file: production below a `#[cfg(test)]` is invisible to every
// source-scan gate (`the_production_part_ends_at_the_first_cfg_test.rs`).
#[cfg(test)]
mod tests;
