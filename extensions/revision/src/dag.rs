//! Revision DAG — history traversal, common ancestor finding, relationship detection.
//!
//! Pure functions on ContentStore — no mutation, highly testable.
//! Implements EXTENSION-REVISION v2.1 §3.
//!
//! ⛔ **Every walk reads through `load` and answers `Err` when a version this
//! peer holds cannot be read** (PLAN-2026-11-18-a step 3, K-41). Skipping one
//! changes the answer: a shorter history, a different merge base, *diverged*
//! where the truth is *behind*. A version that is not
//! held is skipped, as before.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

use entity_entity::Entity;
use entity_hash::Hash;
use entity_store::{ContentStore, StoreError};

// ---------------------------------------------------------------------------
// Revision entry data (structural version entry)
// ---------------------------------------------------------------------------

/// Entity type for revision entries.
pub const TYPE_REVISION_ENTRY: &str = "system/revision/entry";

/// Decoded revision entry data (EXTENSION-REVISION §2.1).
///
/// Structural only: root trie hash + sorted parent hashes.
/// No metadata (author, timestamp, message removed per PROPOSAL-STRUCTURAL-VERSION-ENTRIES).
#[derive(Debug, Clone)]
pub struct RevisionEntryData {
    pub root: Hash,
    pub parents: Vec<Hash>,
}

/// Decode a revision entry entity's CBOR data.
///
/// ⛔ **Only a `system/revision/entry` is one** (cut B B-5: a typed decode
/// refuses an entity of another type). Every head, branch, tag and parent hash
/// is resolved through here; decoded by shape, any entity with a `root` and a
/// `parents` field was read as a version.
pub fn decode_revision_entry(entity: &Entity) -> Option<RevisionEntryData> {
    if entity.entity_type != TYPE_REVISION_ENTRY {
        return None;
    }
    let val: ciborium::Value = ciborium::from_reader(entity.data.as_slice()).ok()?;
    let map = val.as_map()?;

    let mut root = None;
    let mut parents = None;

    for (k, v) in map {
        match k.as_text()? {
            "root" => {
                if let ciborium::Value::Bytes(b) = v {
                    root = Hash::from_bytes(b).ok();
                }
            }
            "parents" => {
                if let ciborium::Value::Array(arr) = v {
                    let mut p = Vec::new();
                    for item in arr {
                        if let ciborium::Value::Bytes(b) = item {
                            if let Ok(h) = Hash::from_bytes(b) {
                                p.push(h);
                            }
                        }
                    }
                    parents = Some(p);
                }
            }
            _ => {}
        }
    }

    Some(RevisionEntryData {
        root: root?,
        parents: parents?,
    })
}

/// Build a revision entry entity from RevisionEntryData.
/// ECF-encodes with sorted keys. Parents MUST already be sorted.
pub fn build_revision_entry(data: &RevisionEntryData) -> Result<Entity, String> {
    // ECF key ordering: "parents" (7 chars) > "root" (4 chars), so "root" first.
    let fields = vec![
        (
            entity_ecf::text("parents"),
            entity_ecf::Value::Array(
                data.parents
                    .iter()
                    .map(|h| entity_ecf::Value::Bytes(h.to_bytes().to_vec()))
                    .collect(),
            ),
        ),
        (
            entity_ecf::text("root"),
            entity_ecf::Value::Bytes(data.root.to_bytes().to_vec()),
        ),
    ];

    // Keys are already in ECF order: "root" (4) before "parents" (7)
    // Wait — that's wrong. We need length-first: "root" (4) < "parents" (7) in ECF.
    // But the vec above has "parents" first. Let's sort properly.
    let mut sorted_fields = fields;
    sorted_fields.sort_by(|(a, _), (b, _)| {
        let a_text = if let entity_ecf::Value::Text(s) = a {
            s.as_str()
        } else {
            ""
        };
        let b_text = if let entity_ecf::Value::Text(s) = b {
            s.as_str()
        } else {
            ""
        };
        a_text
            .len()
            .cmp(&b_text.len())
            .then_with(|| a_text.cmp(b_text))
    });

    let ecf_data = entity_ecf::to_ecf(&entity_ecf::Value::Map(sorted_fields));
    Entity::new(TYPE_REVISION_ENTRY, ecf_data).map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// DAG traversal (spec §3.2)
// ---------------------------------------------------------------------------

/// Walk version history from `head` via BFS, returning up to `limit` version hashes.
///
/// If `stop_at` is provided, the walk stops when that hash is encountered (exclusive —
/// the stop_at version itself is NOT included in the result).
pub async fn walk_history(
    store: &dyn ContentStore,
    head: Hash,
    limit: usize,
    stop_at: Option<Hash>,
) -> Result<Vec<Hash>, StoreError> {
    let mut result = Vec::new();
    let mut queue = VecDeque::new();
    let mut visited = HashSet::new();

    queue.push_back(head);

    while let Some(current) = queue.pop_front() {
        if result.len() >= limit {
            break;
        }
        if !visited.insert(current) {
            continue;
        }
        if stop_at == Some(current) {
            break;
        }

        let entity = match store.load(&current).await? {
            Some(e) => e,
            None => continue,
        };
        let entry = match decode_revision_entry(&entity) {
            Some(v) => v,
            None => continue,
        };

        result.push(current);

        for parent in &entry.parents {
            if !visited.contains(parent) {
                queue.push_back(*parent);
            }
        }
    }

    Ok(result)
}

/// What one `fetch` walk reached ([`fetch_walk`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchWalk {
    /// The versions, in walk order: each after every walked version that names it as a parent
    /// (R18-1), breadth-first in Kahn's order.
    pub versions: Vec<Hash>,
    /// ⛔ **Exact** (KEPT §3f.4; FOLLOWING §28.2): a version reachable from the walk's start, held,
    /// and either listed in `frontier` or behind no member of `since`, was not returned. A parent this peer does not hold is no such version: it
    /// cannot be served, so naming it as more would send a follower round forever.
    pub more: bool,
}

/// ⛔ **`fetch`'s walk** (EXTENSION-REVISION §4.4.6; KEPT H-12 §3f.4, §3g.1, H-15): every version
/// reachable from `starts` through held entries **and not `since` or behind it**, at most
/// `limit` of them.
///
/// - ⛔ **Each version comes after every walked version that names it as a parent** (FOLLOWING
///   Am. 8 R18-1, `[MUST]`; Kahn's order over the walked set, breadth-first among the ready). So
///   no returned version is an ancestor of an unreturned one, and no `frontier` page repeats a
///   version. Plain breadth-first did: `H → {A, B}`, `A → C`, `B → D → C`, cut after `C`, left `D`
///   in the next frontier, whose page returned `C` again. The whole walked set is read before
///   the first version is returned, since a version is ready only once all its walked children
///   are.
///
/// - **Behind `since` is every ancestor of `since`, by any parent** (§3g.1). [`walk_history`]
///   ended the WHOLE walk at `since`, so a history with a merge returned less than it should, and
///   a version on the merge's other branch was never served.
/// - **`since` is a list, and a member this peer does not hold is dropped alone** (3.21 §4.4.6;
///   H-15): a watermark the responder cannot place, never a fault, and never one that takes the
///   other members with it.
/// - ⛔ **Behind the list is every member and every version reachable from one by parent links**
///   — ancestry, not §3.4's *at or behind*, and that is a reading we filed (SPEC-AMBIGUITIES
///   `REV-SINCE-BEHIND`). `since` names what the caller HOLDS, and a caller holding the content
///   versions under a set node need not hold the set node's own entry: read as *at or behind*, a
///   writing version on a cross-link `X = {A, B}` that the caller never received is served with
///   `X` withheld, the caller's next page asks AT `X` and is served nothing, and only a deepen
///   with no `since` (§4.4.8) brings it — with all of `X`'s history. go's `behindSince` reads it
///   so too. What §26 fixed is `pull`'s START (the content versions under its pointer, which
///   ancestry places exactly); see `rev_since_is_under` and `rev_since_serves_a_set_node_the_caller_lacks`.
/// - `starts` is the head, or H-12's `frontier` (`listed`). ⛔ **A listed version is returned even
///   when it is behind `since`, and the walk from it still stops at `since`** (FOLLOWING Am. 16
///   §28.2, `[MUST]`): a caller can hold a version and not its history (a shallow fetch, a
///   bound), and a responder never refuses an explicit ask because it judges the caller to hold
///   the version. Its parents are behind too (behind is closed under parents), so nothing past it
///   is walked. The head is never listed: a head behind `since` returns nothing.
pub async fn fetch_walk(
    store: &dyn ContentStore,
    starts: &[Hash],
    listed: bool,
    since: &[Hash],
    limit: usize,
) -> Result<FetchWalk, StoreError> {
    fetch_walk_with(store, &Generations::default(), starts, listed, since, limit).await
}

/// [`fetch_walk`], placing each version against `since` by its generation (go `-17-k`, A5): what
/// is behind `since` is expanded only down to the generation of the version asked about, so a
/// fetch one version behind reads a handful of versions, where reading every ancestor of `since`
/// read the whole history. `gens` is the one [`Generations`] the caller keeps for `store`; the
/// answer is [`fetch_walk`]'s exactly.
pub async fn fetch_walk_with(
    store: &dyn ContentStore,
    gens: &Generations,
    starts: &[Hash],
    listed: bool,
    since: &[Hash],
    limit: usize,
) -> Result<FetchWalk, StoreError> {
    let mut behind = Behind::new(store, gens, since).await?;
    // The walked set, in breadth-first discovery order (the tie-break among the ready).
    let mut walked: Vec<(Hash, Vec<Hash>)> = Vec::new();
    let mut seen: HashSet<Hash> = HashSet::new();
    let mut queue: VecDeque<Hash> = VecDeque::new();
    for s in starts {
        if !s.is_zero() && (listed || !behind.contains(s).await?) && seen.insert(*s) {
            queue.push_back(*s);
        }
    }
    while let Some(current) = queue.pop_front() {
        let Some(entry) = store
            .load(&current)
            .await?
            .and_then(|e| decode_revision_entry(&e))
        else {
            continue;
        };
        for p in &entry.parents {
            if !seen.contains(p) && !behind.contains(p).await? && seen.insert(*p) {
                queue.push_back(*p);
            }
        }
        walked.push((current, entry.parents));
    }
    // Kahn: a version is ready once every walked version naming it as a parent is returned.
    let held: HashSet<Hash> = walked.iter().map(|(v, _)| *v).collect();
    let mut children: HashMap<Hash, usize> = HashMap::new();
    for (_, parents) in &walked {
        for p in parents.iter().filter(|p| held.contains(p)) {
            *children.entry(*p).or_default() += 1;
        }
    }
    let parents_of: HashMap<Hash, &Vec<Hash>> = walked.iter().map(|(v, ps)| (*v, ps)).collect();
    let mut ready: VecDeque<Hash> = walked
        .iter()
        .map(|(v, _)| *v)
        .filter(|v| !children.contains_key(v))
        .collect();
    let mut versions = Vec::new();
    while let Some(current) = ready.pop_front() {
        if versions.len() >= limit {
            return Ok(FetchWalk {
                versions,
                more: true,
            });
        }
        versions.push(current);
        for p in parents_of[&current].iter() {
            if let Some(n) = children.get_mut(p) {
                *n -= 1;
                if *n == 0 {
                    ready.push_back(*p);
                }
            }
        }
    }
    Ok(FetchWalk {
        versions,
        more: false,
    })
}

/// ⭐ **Each held version's generation** (go `-17-k`, A5): 0 for a version this store does not
/// hold, else one more than its highest parent's, so a version is always above every held parent
/// and so above every held ancestor. Computed by walking to the roots once, and **kept only when
/// that walk held every ancestor** (a complete read): one that met a version not held would rise
/// when a deeper history arrives, so it is computed again each time.
///
/// ⛔ **One per store** (go's trap, `-17-k`: completeness is per store, not per hash). A version
/// held only by another store is never answered from here: [`Self::of`] asks the store first.
#[derive(Debug, Default)]
pub struct Generations {
    kept: std::sync::Mutex<HashMap<Hash, u64>>,
}

impl Generations {
    fn kept(&self, v: &Hash) -> Option<u64> {
        self.kept
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(v)
            .copied()
    }

    /// `v`'s generation in `store`, and whether it is held there. ⛔ A held version this store
    /// cannot read is `Err` (K-41).
    pub async fn of(&self, store: &dyn ContentStore, v: Hash) -> Result<(u64, bool), StoreError> {
        let Some(entry) = store
            .load(&v)
            .await?
            .and_then(|e| decode_revision_entry(&e))
        else {
            return Ok((0, false));
        };
        if let Some(g) = self.kept(&v) {
            return Ok((g, true));
        }
        let mut gens: HashMap<Hash, u64> = HashMap::new();
        let mut complete: HashSet<Hash> = HashSet::new();
        let mut parents_of: HashMap<Hash, Vec<Hash>> = HashMap::from([(v, entry.parents)]);
        let mut stack = vec![(v, false)];
        while let Some((x, expanded)) = stack.pop() {
            if gens.contains_key(&x) {
                continue;
            }
            if let Some(g) = self.kept(&x) {
                gens.insert(x, g);
                complete.insert(x);
                continue;
            }
            if let std::collections::hash_map::Entry::Vacant(slot) = parents_of.entry(x) {
                match store
                    .load(&x)
                    .await?
                    .and_then(|e| decode_revision_entry(&e))
                {
                    Some(e) => {
                        slot.insert(e.parents);
                    }
                    None => {
                        gens.insert(x, 0);
                        continue;
                    }
                }
            }
            let parents = &parents_of[&x];
            if expanded {
                let g = parents
                    .iter()
                    .map(|p| gens.get(p).copied().unwrap_or(0))
                    .max()
                    .map_or(1, |m| m + 1);
                gens.insert(x, g);
                if parents.iter().all(|p| complete.contains(p)) {
                    complete.insert(x);
                }
            } else {
                stack.push((x, true));
                for p in parents.clone() {
                    if !gens.contains_key(&p) {
                        stack.push((p, false));
                    }
                }
            }
        }
        let g = gens[&v];
        let mut kept = self.kept.lock().unwrap_or_else(|e| e.into_inner());
        kept.extend(complete.iter().map(|x| (*x, gens[x])));
        Ok((g, true))
    }
}

/// ⛔ **Behind `since`: every member this store holds and every version reachable from one by
/// parent links through held entries** (§3g.1, H-15, `REV-SINCE-BEHIND`), decided one version
/// at a time. Every path from a member down to `v` passes only through versions above `v`'s
/// generation, so expanding `since` down to that generation decides `v` exactly. Expanded
/// highest first, and remembered between questions.
struct Behind<'a> {
    store: &'a dyn ContentStore,
    gens: &'a Generations,
    frontier: std::collections::BinaryHeap<(u64, Hash)>,
    queued: HashSet<Hash>,
    expanded: HashSet<Hash>,
}

impl<'a> Behind<'a> {
    async fn new(
        store: &'a dyn ContentStore,
        gens: &'a Generations,
        since: &[Hash],
    ) -> Result<Behind<'a>, StoreError> {
        let mut b = Behind {
            store,
            gens,
            frontier: Default::default(),
            queued: HashSet::new(),
            expanded: HashSet::new(),
        };
        for s in since {
            b.queue(*s).await?;
        }
        Ok(b)
    }

    /// Onto the frontier, if held (a member or a parent not held is behind nothing, H-15).
    async fn queue(&mut self, v: Hash) -> Result<(), StoreError> {
        if self.queued.insert(v) {
            let (g, held) = self.gens.of(self.store, v).await?;
            if held {
                self.frontier.push((g, v));
            }
        }
        Ok(())
    }

    async fn contains(&mut self, v: &Hash) -> Result<bool, StoreError> {
        if self.expanded.contains(v) {
            return Ok(true);
        }
        let (g, held) = self.gens.of(self.store, *v).await?;
        if !held {
            return Ok(false);
        }
        while self.frontier.peek().is_some_and(|(top, _)| *top >= g) {
            let Some((_, x)) = self.frontier.pop() else {
                break;
            };
            let Some(entry) = self
                .store
                .load(&x)
                .await?
                .and_then(|e| decode_revision_entry(&e))
            else {
                continue;
            };
            self.expanded.insert(x);
            for p in entry.parents {
                self.queue(p).await?;
            }
        }
        Ok(self.expanded.contains(v))
    }
}

// ---------------------------------------------------------------------------
// Common ancestor (spec §3.3)
// ---------------------------------------------------------------------------

/// ⭐ **What the merge-base walk found for two heads** (REVISION DRAFT 2 R-3, §3.3; Am. 1 §11.3;
/// FOLLOWING Am. 11 §22.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MergeBase {
    /// *M*: the common ancestors that are not an ancestor of another common ancestor, sorted as
    /// unsigned bytes, never empty. One member is the merge base; more than one fold into a
    /// virtual base (§22.4, Am. 13 §24.3), which reads every member and so no hash order among
    /// them. A function of the two heads and the DAG, so every peer that holds the DAG finds one.
    Members(Vec<Hash>),
    /// Every path from both heads reached a root and none met: independent histories.
    Unrelated,
    /// A walk reached a version whose parents are not all held before *M* was established, so
    /// no base can be chosen here (`409 shallow_history`; `pull` deepens). The version named is,
    /// of those, the one whose hash is smallest as unsigned bytes: one value at every kernel.
    Shallow(Hash),
}

/// Every version reachable from `heads` that this store holds, each with its parents, and those of
/// them whose parents are not all held (a shallow boundary). A version that is not held, or does
/// not decode as one, has no parents to give: the version that names it is the boundary.
async fn ancestry(
    store: &dyn ContentStore,
    heads: &[Hash],
) -> Result<(HashMap<Hash, Vec<Hash>>, HashSet<Hash>), StoreError> {
    let mut held: HashMap<Hash, Vec<Hash>> = HashMap::new();
    let mut boundary = HashSet::new();
    let mut unheld = HashSet::new();
    let mut queue: VecDeque<Hash> = heads.iter().copied().collect();
    while let Some(v) = queue.pop_front() {
        if held.contains_key(&v) || unheld.contains(&v) {
            continue;
        }
        let entry = match store.load(&v).await? {
            Some(e) => decode_revision_entry(&e),
            None => None,
        };
        match entry {
            Some(entry) => {
                queue.extend(entry.parents.iter().copied());
                held.insert(v, entry.parents);
            }
            None => {
                unheld.insert(v);
            }
        }
    }
    for (v, parents) in &held {
        if parents.iter().any(|p| unheld.contains(p)) {
            boundary.insert(*v);
        }
    }
    // A head that is not held is its own boundary: nothing below it can be walked.
    boundary.extend(heads.iter().filter(|h| unheld.contains(*h)).copied());
    Ok((held, boundary))
}

/// ⭐ **The merge base of `a` and `b`** (R-3): [`maximal_common`] of `{a}` and `{b}`.
pub async fn merge_base(
    store: &dyn ContentStore,
    a: Hash,
    b: Hash,
) -> Result<MergeBase, StoreError> {
    maximal_common(store, &[a], &[b]).await
}

/// ⭐ **§3.3's *M* for two sides, each a set of versions read as one** — a head, or a virtual
/// version whose ancestry is its members' together (FOLLOWING Am. 11 §22.4: an inner merge's base
/// is *"found by this same rule over the DAG"*). *C* is every held version that is an ancestor of
/// both sides, a side's own members included; *M* is *C* less every version that is an ancestor of
/// another member of *C*. Any walk may be used; the answer does not depend on it.
///
/// **Shallow** when a boundary (a reached version whose parents are not all held) decides:
/// - one that is **not** a common ancestor: a path from one side reached it without meeting the
///   other's history, so *M* is not established;
/// - ⛔ one that **is** common, when a member of the held *M* is not that boundary or a held
///   descendant of it. Such a member may be an ancestor of the boundary through the versions not
///   held, and then it is not maximal: `a → {B, P}`, `b → {B, Q}`, `B → Y1 → (not held) → z`,
///   `P → z`, `Q → z` holds *M* = {B, z} where the whole DAG's is {B}, and a peer folding both
///   answers a base a peer holding everything does not (`A-RV-6`).
///
/// A common boundary below every member of the held *M* decides nothing: what lies under it is
/// below the base. The version named is the smallest **deciding** boundary, so a walk that stops
/// once *M* is known names the same one. A held common ancestor's held ancestors are common too, so
/// *M* is *C* less every parent of a member of *C*, exactly, wherever no boundary decides.
pub async fn maximal_common(
    store: &dyn ContentStore,
    a: &[Hash],
    b: &[Hash],
) -> Result<MergeBase, StoreError> {
    let (from_a, boundary_a) = ancestry(store, a).await?;
    let (from_b, boundary_b) = ancestry(store, b).await?;
    let common: HashSet<Hash> = from_a
        .keys()
        .filter(|v| from_b.contains_key(*v))
        .copied()
        .collect();
    let below: HashSet<Hash> = common
        .iter()
        .flat_map(|v| from_a[v].iter().copied())
        .collect();
    let mut maximal: Vec<Hash> = common
        .iter()
        .filter(|v| !below.contains(*v))
        .copied()
        .collect();
    let mut children: HashMap<Hash, Vec<Hash>> = HashMap::new();
    for v in &common {
        for p in &from_a[v] {
            children.entry(*p).or_default().push(*v);
        }
    }
    // `v` and every common version above it through held edges.
    let at_or_above = |v: Hash| {
        let mut seen = HashSet::from([v]);
        let mut queue = VecDeque::from([v]);
        while let Some(c) = queue.pop_front() {
            for child in children.get(&c).into_iter().flatten() {
                if seen.insert(*child) {
                    queue.push_back(*child);
                }
            }
        }
        seen
    };
    let shallow = boundary_a
        .union(&boundary_b)
        .filter(|v| {
            !common.contains(*v) || {
                let above = at_or_above(**v);
                maximal.iter().any(|m| !above.contains(m))
            }
        })
        .min_by_key(|v| v.to_bytes());
    if let Some(v) = shallow {
        return Ok(MergeBase::Shallow(*v));
    }
    if maximal.is_empty() {
        return Ok(MergeBase::Unrelated);
    }
    maximal.sort_by_key(|v| v.to_bytes());
    Ok(MergeBase::Members(maximal))
}

// ---------------------------------------------------------------------------
// Ancestor check (spec §3.4)
// ---------------------------------------------------------------------------

/// Check if `potential_ancestor` is an ancestor of `descendant` via BFS.
pub async fn is_ancestor(
    store: &dyn ContentStore,
    potential_ancestor: Hash,
    descendant: Hash,
) -> Result<bool, StoreError> {
    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    queue.push_back(descendant);

    while let Some(current) = queue.pop_front() {
        if current == potential_ancestor {
            return Ok(true);
        }
        if !visited.insert(current) {
            continue;
        }
        if let Some(entity) = store.load(&current).await? {
            if let Some(entry) = decode_revision_entry(&entity) {
                for parent in &entry.parents {
                    queue.push_back(*parent);
                }
            }
        }
    }

    Ok(false)
}

// ---------------------------------------------------------------------------
// Relationship detection (spec §3.4)
// ---------------------------------------------------------------------------

/// Relationship between local and remote heads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Relationship {
    InSync,
    Behind,
    Ahead,
    /// Neither head is an ancestor of the other, read from two **complete** walks — independent
    /// histories included (FOLLOWING Am. 4 §14.1).
    Diverged,
}

/// ⭐ **What [`check_relationship`] answers** (§3.4; FOLLOWING Am. 4 §14.1). Not a fifth
/// relationship: a walk that did not finish has no answer, and the operation that asked answers
/// `409 shallow_history` naming [`Self::Shallow`]'s version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelationshipAnswer {
    /// A walk found the other head (`in_sync`, `behind`, `ahead`; a found answer is never
    /// refused), or both walks were complete (`diverged`).
    Found(Relationship),
    /// Neither walk found the other head, and a version whose parents are not all held was
    /// reached by exactly one walk: of those, the one whose hash is smallest as unsigned bytes
    /// (§11.3's payload; FOLLOWING Am. 6 §16.2).
    Shallow(Hash),
}

/// ⛔ **The relationship between `local` and `remote`, and only from a walk that can give it**
/// (§3.4; FOLLOWING Am. 4 §14.1). `in_sync`, `behind` and `ahead` are found: the walk
/// reached the other head, and nothing it did not reach can undo that. `diverged` is an absence,
/// so it is an answer only when every version whose parents are not all held that either walk
/// reached was reached by both (`EXTENSION-TREE` §3.8: *the absence of a node is never an answer*;
/// FOLLOWING Am. 6 §16.2: a boundary both reach is an ancestor of both heads, so it hides
/// neither). A follower whose fetch was shallower than its distance behind read `diverged` here,
/// and three-way merged.
///
/// ⛔ **Each head is placed by the content versions under it** (3.21 §3.4 `[MUST]`; FOLLOWING
/// §26): `local` is behind when the walk from `remote` reaches every one of [`placed_by`]`(local)`.
/// A set node is named by its members, so when they grow the new one does not descend from the
/// old: by ancestry a remote at `X1 = {A, B}` was `diverged` from a peer at `X2 = {A, B, C}`,
/// which holds everything `X1` holds (`REV-RELATIONSHIP-IS-UNDER`).
pub async fn check_relationship(
    store: &dyn ContentStore,
    local: Hash,
    remote: Hash,
) -> Result<RelationshipAnswer, StoreError> {
    use RelationshipAnswer::{Found, Shallow};
    if local == remote {
        return Ok(Found(Relationship::InSync));
    }
    let under_local = placed_by(store, local).await?;
    let (behind, from_remote) = walk_toward(store, remote, &under_local).await?;
    if behind {
        return Ok(Found(Relationship::Behind));
    }
    let under_remote = placed_by(store, remote).await?;
    let (ahead, from_local) = walk_toward(store, local, &under_remote).await?;
    if ahead {
        return Ok(Found(Relationship::Ahead));
    }
    // ⛔ FOLLOWING Am. 6 §16.2 (R-11i-1): a boundary BOTH walks reached is an ancestor of both
    // heads, and a head behind it would be its own ancestor, so it hides neither: only a boundary
    // reached by exactly one walk leaves the question open.
    Ok(
        match from_remote
            .symmetric_difference(&from_local)
            .min_by_key(|v| v.to_bytes())
        {
            Some(v) => Shallow(*v),
            None => Found(Relationship::Diverged),
        },
    )
}

/// Walk `from`'s ancestry for every one of `targets`: `true` when the walk reached them all
/// (`from` itself counts). Otherwise the walk was complete through what is held, and the set is
/// the reached versions whose parents are not all held ([`ancestry`]'s boundary: `from` itself
/// when it is not held).
async fn walk_toward(
    store: &dyn ContentStore,
    from: Hash,
    targets: &BTreeSet<Hash>,
) -> Result<(bool, HashSet<Hash>), StoreError> {
    let mut left = targets.clone();
    let mut held: HashMap<Hash, Vec<Hash>> = HashMap::new();
    let mut unheld = HashSet::new();
    let mut queue = VecDeque::from([from]);
    while let Some(v) = queue.pop_front() {
        if held.contains_key(&v) || unheld.contains(&v) {
            continue;
        }
        left.remove(&v);
        if left.is_empty() {
            return Ok((true, HashSet::new()));
        }
        match store
            .load(&v)
            .await?
            .as_ref()
            .and_then(decode_revision_entry)
        {
            Some(entry) => {
                queue.extend(entry.parents.iter().copied());
                held.insert(v, entry.parents);
            }
            None => {
                unheld.insert(v);
            }
        }
    }
    let mut boundary: HashSet<Hash> = held
        .iter()
        .filter(|(_, parents)| parents.iter().any(|p| unheld.contains(p)))
        .map(|(v, _)| *v)
        .collect();
    if unheld.contains(&from) {
        boundary.insert(from);
    }
    Ok((false, boundary))
}

// ---------------------------------------------------------------------------
// A version's place in history (EXTENSION-REVISION 3.21 §3.4; FOLLOWING §26)
// ---------------------------------------------------------------------------

/// ⛔ **Is `entry` a set node: a version named by the content versions under it** (3.21 §3.4
/// `[MUST]`). A cross-link is a version with two or more parents each of whose `root` is its own;
/// every other version is a content version. The test reads only the version and its parents'
/// entries: `None` when a parent is not held, and the version cannot be classified here.
///
/// ⭐ **The one classifier.** Every placement reads it through [`content_reached`], so a new kind
/// of set node is one edit there, never a site found later (per-file DRAFT 7 §14.3; gate
/// `parent_reader_sites.rs`). Per-file's derived version is that edit: its mark is in the entity,
/// which `content_reached` holds and this decoded entry does not.
pub async fn is_set_node(
    store: &dyn ContentStore,
    entry: &RevisionEntryData,
) -> Result<Option<bool>, StoreError> {
    if entry.parents.len() < 2 {
        return Ok(Some(false));
    }

    for p in &entry.parents {
        match store
            .load(p)
            .await?
            .as_ref()
            .and_then(decode_revision_entry)
        {
            Some(pe) if pe.root == entry.root => {}
            Some(_) => return Ok(Some(false)),
            None => return Ok(None),
        }
    }
    Ok(Some(true))
}

/// The content versions reached from `starts` by descending through set nodes only (§3.4's
/// `under`, before `maximal`): every one `maximal` keeps, and only ones each of those descends
/// from or is, so *"every one is `h` or an ancestor of `h`"* reads the same over either set.
/// `Err(v)`: `v`, or one of its parents, is not held, so `v` cannot be classified (§3.4's
/// SHALLOW).
pub async fn content_reached(
    store: &dyn ContentStore,
    starts: &[Hash],
) -> Result<Result<BTreeSet<Hash>, Hash>, StoreError> {
    let mut covered = BTreeSet::new();
    let mut seen = HashSet::new();
    let mut stack = starts.to_vec();
    while let Some(v) = stack.pop() {
        if !seen.insert(v) {
            continue;
        }
        let Some(entity) = store.load(&v).await? else {
            return Ok(Err(v));
        };
        let Some(entry) = decode_revision_entry(&entity) else {
            return Ok(Err(v));
        };
        // ⛔ Per-file DRAFT 7 §14.3: a derived version's parents are its cover,
        // so it is placed by the content versions under it, as a cross-link is.
        // Read from the mark (§9.2: classifying reads the mark).
        #[cfg(feature = "perfile")]
        if crate::perfile::decode_entry(&entity).is_some_and(|e| e.is_derived()) {
            stack.extend(entry.parents.iter().copied());
            continue;
        }
        match is_set_node(store, &entry).await? {
            Some(true) => stack.extend(entry.parents.iter().copied()),
            Some(false) => {
                covered.insert(v);
            }
            None => return Ok(Err(v)),
        }
    }
    Ok(Ok(covered))
}

/// The content versions under `starts` (§3.4's `under`, with `maximal`): the members of
/// [`content_reached`] that no other member descends from, sorted as unsigned bytes.
/// `Err(v)`: a version that cannot be classified, or a walk that met a shallow boundary, named as
/// [`check_relationship`] names one.
pub async fn content_under(
    store: &dyn ContentStore,
    starts: &[Hash],
) -> Result<Result<Vec<Hash>, Hash>, StoreError> {
    let covered = match content_reached(store, starts).await? {
        Ok(c) => c,
        Err(v) => return Ok(Err(v)),
    };
    let mut n = Vec::new();
    for &a in &covered {
        let mut descended_from = false;
        for &b in covered.iter().filter(|&&b| b != a) {
            match check_relationship(store, a, b).await? {
                RelationshipAnswer::Found(Relationship::Behind) => {
                    descended_from = true;
                    break;
                }
                RelationshipAnswer::Found(_) => {}
                RelationshipAnswer::Shallow(s) => return Ok(Err(s)),
            }
        }
        if !descended_from {
            n.push(a);
        }
    }
    entity_tree::trie::sorted_parents(&mut n);
    Ok(Ok(n))
}

/// What [`check_relationship`] places `v` by: the content versions under it (§3.4). A version
/// this peer cannot classify is placed by itself, which is ancestry: that can only lose a found
/// answer the cover would give (the walk then meets the same unheld parent and answers
/// `Shallow`), never invent one, since a version's ancestors include everything under it.
async fn placed_by(store: &dyn ContentStore, v: Hash) -> Result<BTreeSet<Hash>, StoreError> {
    Ok(match content_reached(store, &[v]).await? {
        Ok(c) => c,
        Err(_) => BTreeSet::from([v]),
    })
}

// ---------------------------------------------------------------------------
// Two heads with one root (FOLLOWING Am. 10 §21.3; EXTENSION-REVISION 3.20)
// ---------------------------------------------------------------------------

/// Where `merge` moves head when the two heads are diverged with one root (§21.3 steps 1–2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SameRootTarget {
    /// `N` has one member, a version this peer holds.
    Held(Hash),
    /// `{root, parents: sorted(N)}`: a cross-link, stored before head moves to it.
    CrossLink(Hash, Entity),
    /// A version, a parent, or an ancestry walk this peer cannot read through: `409
    /// shallow_history` naming it, as any merge answers (§3.3).
    Shallow(Hash),
}

/// ⛔ **Two heads with one root go to `X`, named by the content versions under them** (FOLLOWING
/// Am. 10 §21.3 `[MUST]`). A *cross-link* is a version with two or more parents each sharing its
/// root; every other version is a *content version*. `N` is the members of `under(local) ∪
/// under(remote)` that no other member descends from, and `X` is `N`'s one member or `{root,
/// parents: sorted(N)}`. Never `max(local, remote)`, which drops the lower head's content
/// versions from head's ancestry (§21.1, K-70 as first built here), and never a cross-link of the
/// two heads themselves, which a stale view re-mints every round (the storm).
///
/// `X` depends only on the content versions covered, so two peers covering the same ones hold
/// one hash (§21.4). `under` is gathered as the content versions reached by descending through
/// cross-links only: the members `under`'s own filtering drops are each descended from by
/// another member reached, so the maximal set is the same `N`. "Descends from" is
/// [`check_relationship`]'s `behind`, so a boundary answers here exactly as it does there.
pub async fn same_root_target(
    store: &dyn ContentStore,
    root: Hash,
    local: Hash,
    remote: Hash,
) -> Result<SameRootTarget, StoreError> {
    let n = match content_under(store, &[local, remote]).await? {
        Ok(n) => n,
        Err(v) => return Ok(SameRootTarget::Shallow(v)),
    };
    if let [only] = n[..] {
        return Ok(SameRootTarget::Held(only));
    }
    let entity = build_revision_entry(&RevisionEntryData { root, parents: n })
        .map_err(StoreError::Internal)?;
    Ok(SameRootTarget::CrossLink(entity.content_hash, entity))
}

#[cfg(test)]
mod tests {

    /// The walks wait now (PLAN-2026-11-18-a step 3); a test drives one to
    /// completion and expects no failed read.
    fn run<T>(f: impl std::future::Future<Output = Result<T, entity_store::StoreError>>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(f)
            .expect("no read fails here")
    }

    /// B-5: an entity of another type with a version's shape is not a version.
    #[test]
    fn only_a_revision_entry_decodes_as_one() {
        let data = RevisionEntryData {
            root: Hash::compute("t", b"root"),
            parents: vec![],
        };
        let entry = build_revision_entry(&data).unwrap();
        assert!(decode_revision_entry(&entry).is_some(), "control");
        let lookalike = Entity::new("app/not-a-version", entry.data.clone()).unwrap();
        assert!(decode_revision_entry(&lookalike).is_none());
    }
    use super::*;
    use entity_store::MemoryContentStore;
    use entity_tree::trie;
    use std::collections::BTreeMap;

    fn make_store() -> MemoryContentStore {
        MemoryContentStore::new()
    }

    /// Create a revision entry with the given trie root and parents.
    fn make_revision_entry(store: &dyn ContentStore, root: Hash, parents: Vec<Hash>) -> Hash {
        let mut sorted = parents;
        trie::sorted_parents(&mut sorted);
        let entry = RevisionEntryData {
            root,
            parents: sorted,
        };
        let entity = build_revision_entry(&entry).unwrap();
        store.put(entity).unwrap()
    }

    /// Counter for generating unique versions.
    use std::sync::atomic::{AtomicU32, Ordering};
    static VERSION_COUNTER: AtomicU32 = AtomicU32::new(0);

    /// Create a revision entry with a unique trie root (different binding each time).
    fn make_version(store: &dyn ContentStore, parents: Vec<Hash>) -> Hash {
        let n = VERSION_COUNTER.fetch_add(1, Ordering::Relaxed);
        let mut bindings = BTreeMap::new();
        // Use a unique key so each version gets a distinct trie root
        bindings.insert(format!("__unique_{}", n), Hash::zero());
        let root = trie::build_trie(store, &bindings).unwrap();
        make_revision_entry(store, root, parents)
    }

    /// `version` and every version reachable from it through held entries (§3g.1's *"behind"*);
    /// empty when `version` is not a held version (H-15). The whole walk [`Behind`] replaced, kept as
    /// the oracle its equivalence row reads.
    async fn ancestors_inclusive(
        store: &dyn ContentStore,
        version: Hash,
    ) -> Result<HashSet<Hash>, StoreError> {
        let mut out = HashSet::new();
        let mut queue = VecDeque::from([version]);
        while let Some(current) = queue.pop_front() {
            if out.contains(&current) {
                continue;
            }
            let Some(entry) = store
                .load(&current)
                .await?
                .and_then(|e| decode_revision_entry(&e))
            else {
                continue;
            };
            out.insert(current);
            queue.extend(entry.parents.into_iter().filter(|p| !out.contains(p)));
        }
        Ok(out)
    }

    /// ⭐ **A5: behind `since`, decided by generation, is every ancestor of `since` exactly**,
    /// over random merge histories, with one [`Generations`] kept across every question on a
    /// store, and versions dropped and held again between questions (a shallow store deepening,
    /// so a generation computed short of the roots must not be kept). Each version, and a hash
    /// held nowhere, is asked in a random order against the whole walk ([`ancestors_inclusive`]).
    ///
    /// Mutations (2026-12-19): the expansion stopping above the asked generation (`>` for `>=`)
    /// → RED; every generation kept, complete or not → RED.
    #[test]
    fn a5_behind_since_by_generation_is_every_ancestor_over_random_histories() {
        let mut seed: u64 = 0xa5_bea1;
        let mut next = move |n: u64| {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) % n
        };
        let stray = Hash::compute("test", b"held by nobody");
        let mut asked = 0usize;
        for _ in 0..200 {
            let store = make_store();
            let gens = Generations::default();
            let mut versions = vec![make_version(&store, vec![])];
            for _ in 0..(4 + next(14)) {
                let one = versions[next(versions.len() as u64) as usize];
                let mut parents = vec![one];
                if next(3) == 0 {
                    let two = versions[next(versions.len() as u64) as usize];
                    if two != one {
                        parents.push(two);
                    }
                }
                versions.push(make_version(&store, parents));
            }
            let mut dropped: Vec<(Hash, Entity)> = Vec::new();
            for _ in 0..6 {
                // Drop one, or hold again what was dropped: the store's depth moves between asks.
                if next(2) == 0 {
                    let v = versions[next(versions.len() as u64) as usize];
                    if let Some(e) = run(store.load(&v)) {
                        store.remove(&v);
                        dropped.push((v, e));
                    }
                } else if let Some((_, e)) = dropped.pop() {
                    store.put(e).unwrap();
                }
                let mut since: Vec<Hash> = (0..next(4))
                    .map(|_| versions[next(versions.len() as u64) as usize])
                    .collect();
                if next(4) == 0 {
                    since.push(stray);
                }
                let mut whole = HashSet::new();
                for s in &since {
                    whole.extend(run(ancestors_inclusive(&store, *s)));
                }
                let mut behind = run(Behind::new(&store, &gens, &since));
                let mut order = versions.clone();
                order.push(stray);
                for i in (1..order.len()).rev() {
                    order.swap(i, next(i as u64 + 1) as usize);
                }
                for v in order {
                    assert_eq!(
                        run(behind.contains(&v)),
                        whole.contains(&v),
                        "behind {since:?}: {v:?}"
                    );
                    asked += 1;
                }
            }
        }
        assert!(asked > 10_000, "{asked} questions");
    }

    /// ⛔ **R18-1 over random merge histories** (FOLLOWING Am. 8 `[MUST]`): a follower paging
    /// with `frontier` (every parent it was told of and not sent) at any page size gets every
    /// version once. go measured 301 repeats in 300 histories under breadth-first, py 20 in 40;
    /// one fixed history picks one order, so the order rule is driven over many.
    ///
    /// Mutation: `fetch_walk` back to breadth-first order → RED.
    #[test]
    fn r18_1_no_frontier_page_repeats_a_version_over_random_merge_histories() {
        let store = make_store();
        let mut seed: u64 = 0x5eed_1814;
        let mut next = move |n: u64| {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) % n
        };
        let mut repeats = 0;
        for _ in 0..300 {
            let mut versions = vec![make_version(&store, vec![])];
            for _ in 0..(4 + next(12)) {
                let one = versions[next(versions.len() as u64) as usize];
                let mut parents = vec![one];
                if next(3) == 0 {
                    let two = versions[next(versions.len() as u64) as usize];
                    if two != one {
                        parents.push(two);
                    }
                }
                versions.push(make_version(&store, parents));
            }
            // Every version not yet named as a parent is a head; one merge of them all.
            let head = make_version(&store, versions.clone());
            let limit = 1 + next(4) as usize;
            let mut returned: Vec<Hash> = Vec::new();
            let mut starts = vec![head];
            loop {
                let page = run(fetch_walk(&store, &starts, false, &[], limit));
                for v in &page.versions {
                    if returned.contains(v) {
                        repeats += 1;
                    } else {
                        returned.push(*v);
                    }
                }
                if !page.more {
                    break;
                }
                starts = Vec::new();
                for v in &returned {
                    let e = run(store.load(v)).unwrap();
                    for p in decode_revision_entry(&e).unwrap().parents {
                        if !returned.contains(&p) && !starts.contains(&p) {
                            starts.push(p);
                        }
                    }
                }
            }
            assert_eq!(returned.len(), versions.len() + 1, "every version, once");
        }
        assert_eq!(
            repeats, 0,
            "⛔ R18-1: a frontier page returned a version again"
        );
    }

    #[test]
    fn test_revision_entry_roundtrip() {
        let store = make_store();
        let root = trie::build_trie(&store, &BTreeMap::new()).unwrap();

        let entry = RevisionEntryData {
            root,
            parents: vec![],
        };
        let entity = build_revision_entry(&entry).unwrap();
        let decoded = decode_revision_entry(&entity).unwrap();

        assert_eq!(decoded.root, root);
        assert!(decoded.parents.is_empty());
    }

    #[test]
    fn test_revision_entry_with_parents() {
        let store = make_store();
        let root = trie::build_trie(&store, &BTreeMap::new()).unwrap();
        let parent1 = make_version(&store, vec![]);
        let parent2 = make_version(&store, vec![]);

        let mut parents = vec![parent2, parent1];
        trie::sorted_parents(&mut parents);

        let entry = RevisionEntryData {
            root,
            parents: parents.clone(),
        };
        let entity = build_revision_entry(&entry).unwrap();
        let decoded = decode_revision_entry(&entity).unwrap();

        assert_eq!(decoded.parents, parents);
    }

    #[test]
    fn test_walk_history_linear() {
        let store = make_store();
        let v1 = make_version(&store, vec![]);
        let v2 = make_version(&store, vec![v1]);
        let v3 = make_version(&store, vec![v2]);

        let history = run(walk_history(&store, v3, 10, None));
        assert_eq!(history.len(), 3);
        assert_eq!(history[0], v3);
        assert_eq!(history[1], v2);
        assert_eq!(history[2], v1);
    }

    #[test]
    fn test_walk_history_with_limit() {
        let store = make_store();
        let v1 = make_version(&store, vec![]);
        let v2 = make_version(&store, vec![v1]);
        let v3 = make_version(&store, vec![v2]);

        let history = run(walk_history(&store, v3, 2, None));
        assert_eq!(history.len(), 2);
    }

    #[test]
    fn test_walk_history_diamond() {
        let store = make_store();
        let root = make_version(&store, vec![]);
        let left = make_version(&store, vec![root]);
        let right = make_version(&store, vec![root]);
        let merge = make_version(&store, vec![left, right]);

        let history = run(walk_history(&store, merge, 10, None));
        assert_eq!(history.len(), 4);
    }

    #[test]
    fn test_walk_history_stop_at() {
        let store = make_store();
        let v1 = make_version(&store, vec![]);
        let v2 = make_version(&store, vec![v1]);
        let v3 = make_version(&store, vec![v2]);

        // Stop at v1 — should return only v3 and v2
        let history = run(walk_history(&store, v3, 10, Some(v1)));
        assert_eq!(history.len(), 2);
        assert_eq!(history[0], v3);
        assert_eq!(history[1], v2);
    }

    #[test]
    fn test_merge_base_linear() {
        let store = make_store();
        let v1 = make_version(&store, vec![]);
        let v2 = make_version(&store, vec![v1]);
        let v3 = make_version(&store, vec![v2]);

        let ancestor = run(merge_base(&store, v2, v3));
        assert_eq!(ancestor, MergeBase::Members(vec![v2]));
    }

    #[test]
    fn test_merge_base_diverged() {
        let store = make_store();
        let root = make_version(&store, vec![]);
        let left = make_version(&store, vec![root]);
        let right = make_version(&store, vec![root]);

        let ancestor = run(merge_base(&store, left, right));
        assert_eq!(ancestor, MergeBase::Members(vec![root]));
    }

    #[test]
    fn test_merge_base_none() {
        let store = make_store();
        let a = make_version(&store, vec![]);
        let b = make_version(&store, vec![]);

        let ancestor = run(merge_base(&store, a, b));
        assert_eq!(ancestor, MergeBase::Unrelated);
    }

    #[test]
    fn test_is_ancestor() {
        let store = make_store();
        let v1 = make_version(&store, vec![]);
        let v2 = make_version(&store, vec![v1]);
        let v3 = make_version(&store, vec![v2]);

        assert!(run(is_ancestor(&store, v1, v3)));
        assert!(run(is_ancestor(&store, v2, v3)));
        assert!(!run(is_ancestor(&store, v3, v1)));
    }

    #[test]
    fn test_check_relationship_all_cases() {
        let store = make_store();
        let root = make_version(&store, vec![]);
        let left = make_version(&store, vec![root]);
        let right = make_version(&store, vec![root]);

        assert_eq!(
            run(check_relationship(&store, root, root)),
            RelationshipAnswer::Found(Relationship::InSync)
        );
        assert_eq!(
            run(check_relationship(&store, root, left)),
            RelationshipAnswer::Found(Relationship::Behind)
        );
        assert_eq!(
            run(check_relationship(&store, left, root)),
            RelationshipAnswer::Found(Relationship::Ahead)
        );
        assert_eq!(
            run(check_relationship(&store, left, right)),
            RelationshipAnswer::Found(Relationship::Diverged)
        );
    }
}
