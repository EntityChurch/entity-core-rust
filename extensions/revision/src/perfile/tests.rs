//! The model's rows (per-file DRAFT 7 §8, §9.7, §10.11, §11.8, §12.5, §13.5),
//! **read from the draft, not from go's tests**, over versions built by hand
//! in one store: a writing version is a tree and its parents; a going-in is
//! [`PfWalk::sync_merge`] and, where the cover has two or more members, the
//! derived entry. Each row names the mutation it was shown red under.

use std::collections::BTreeMap;

use entity_entity::{canonical_deletion_marker_entity, canonical_deletion_marker_hash, Entity};
use entity_hash::Hash;
use entity_store::{ContentStore, MemoryContentStore};
use entity_tree::trie;

use super::*;
use crate::dag::{build_revision_entry, RevisionEntryData};

/// One store and the versions built in it.
struct Hist {
    store: MemoryContentStore,
    kept: PfKept,
}

fn doc(body: &str) -> Entity {
    Entity::new("app/pf/doc", entity_ecf::to_ecf(&entity_ecf::text(body))).unwrap()
}

fn rec(fields: &[(&str, i64)]) -> Entity {
    let m = fields
        .iter()
        .map(|(k, v)| (entity_ecf::text(*k), entity_ecf::integer(*v)))
        .collect();
    Entity::new("app/pf/rec", entity_ecf::to_ecf(&ciborium::Value::Map(m))).unwrap()
}

/// A change to one path: an entity, or a delete (the marker, §10.5).
enum Ch {
    Put(Entity),
    Del,
}

impl Hist {
    fn new() -> Hist {
        let store = MemoryContentStore::new();
        store.put(canonical_deletion_marker_entity()).unwrap();
        Hist {
            store,
            kept: PfKept::default(),
        }
    }

    fn read(&self) -> impl Fn(&Hash) -> Option<Entity> + '_ {
        |h| self.store.load_now(h).and_then(|r| r.ok()).flatten()
    }

    fn put(&self, e: &Entity) -> Hash {
        self.store.put(e.clone()).unwrap()
    }

    fn tree(&self, v: Option<Hash>) -> BTreeMap<String, Hash> {
        let Some(v) = v else { return BTreeMap::new() };
        let read = self.read();
        let mut w = PfWalk::new(&read, None);
        let root = w.entry(v).unwrap().root;
        (*w.bindings(Some(root)).unwrap()).clone()
    }

    /// A writing version on `parents` (the first parent's tree, changed).
    fn write_on(&self, parents: &[Hash], tree: BTreeMap<String, Hash>) -> Hash {
        let edit = trie::build_trie_edit(&tree).unwrap();
        let root = edit.store(&self.store).unwrap();
        let mut parents = parents.to_vec();
        trie::sorted_parents(&mut parents);
        self.put(&build_revision_entry(&RevisionEntryData { root, parents }).unwrap())
    }

    /// A commit: `parent`'s tree with `changes`, as one writing version.
    fn commit(&self, parent: Option<Hash>, changes: Vec<(&str, Ch)>) -> Hash {
        let mut t = self.tree(parent);
        for (p, c) in changes {
            match c {
                Ch::Put(e) => {
                    t.insert(p.to_string(), self.put(&e));
                }
                Ch::Del => {
                    t.insert(p.to_string(), canonical_deletion_marker_hash());
                }
            }
        }
        self.write_on(parent.as_slice(), t)
    }

    /// Going in (§3): the sync merge of `heads`, stored; the member when the
    /// cover has one, else the derived version.
    fn go_in(&self, heads: &[Hash]) -> Hash {
        let read = self.read();
        let mut w = PfWalk::new(&read, Some(&self.kept));
        let m = w.sync_merge(heads).unwrap();
        w.keep();
        for e in w.made.values() {
            self.put(e);
        }
        match m.cover.as_slice() {
            [one] => *one,
            cover => self.put(&derived_entry(m.root.unwrap(), cover)),
        }
    }

    /// A merge a person asks for (§5) of `remote` into `local` under a per-call
    /// `strategy`, stored: the writing version, when it decided anything.
    fn ask(&self, local: Hash, remote: Hash, strategy: &str) -> Option<Hash> {
        let read = self.read();
        let mut w = PfWalk::new(&read, Some(&self.kept));
        let call = crate::merge::PerCallRule::from_call(Some(strategy), None).unwrap();
        let asked = w.asked_merge(Some(local), remote, &call).unwrap();
        w.keep();
        for e in w.made.values() {
            self.put(e);
        }
        asked.version
    }

    fn walk(&self) -> (impl Fn(&Hash) -> Option<Entity> + '_, &PfKept) {
        (self.read(), &self.kept)
    }

    fn at(&self, v: Hash, p: &str) -> Option<Hash> {
        self.tree(Some(v)).get(p).copied()
    }

    fn record(&self, v: Hash, p: &str) -> Option<decide::Record> {
        let h = self.at(v, &format!("{CONFLICTS_DIR}{p}"))?;
        decide::Record::from_entity(&self.read()(&h).unwrap()).ok()
    }
}

fn h(e: &Entity) -> Hash {
    e.content_hash
}

// ---------------------------------------------------------------------------
// §8: order-free, one root, no lost write, the conflict travels
// ---------------------------------------------------------------------------

/// `REV-SYNC-ORDER-FREE`, `REV-SYNC-ONE-ROOT`: three peers' writes, joined in
/// every order and grouping, are one version. Mutation: a cover that keeps a
/// member another descends from (`maximal` returning its input) → RED.
#[test]
fn rev_sync_order_free_one_root() {
    let hs = Hist::new();
    let base = hs.commit(None, vec![("shared", Ch::Put(doc("o")))]);
    let a = hs.commit(Some(base), vec![("a", Ch::Put(doc("a")))]);
    let b = hs.commit(Some(base), vec![("b", Ch::Put(doc("b")))]);
    let c = hs.commit(Some(base), vec![("c", Ch::Put(doc("c")))]);
    let ab = hs.go_in(&[a, b]);
    let ab_c = hs.go_in(&[ab, c]);
    let bc = hs.go_in(&[b, c]);
    let a_bc = hs.go_in(&[a, bc]);
    let ca = hs.go_in(&[c, a]);
    let ca_b = hs.go_in(&[ca, b]);
    let ab_bc = hs.go_in(&[ab, bc]);
    let all = hs.go_in(&[a, b, c, base]);
    for (name, v) in [
        ("a_bc", a_bc),
        ("ca_b", ca_b),
        ("ab_bc", ab_bc),
        ("all", all),
    ] {
        assert_eq!(v, ab_c, "{name}: one cover, one version (§3)");
    }
    let t = hs.tree(Some(ab_c));
    for p in ["a", "b", "c", "shared"] {
        assert!(t.contains_key(p), "{p} is in the joined state");
    }
    // A derived version's parents are its cover, sorted.
    let read = hs.read();
    let mut w = PfWalk::new(&read, None);
    let e = w.entry(ab_c).unwrap();
    assert!(e.is_derived());
    let mut want = vec![a, b, c];
    trie::sorted_parents(&mut want);
    assert_eq!(e.parents, want);
}

/// `REV-SYNC-NO-LOST-WRITE`, `REV-CONFLICT-TRAVELS`, `REV-RESOLVE-BY-ACCEPT`:
/// two edits of one path are an open conflict, its record in the version,
/// naming both; a write that descends from both supersedes both and the
/// record is gone at every peer that goes in. Mutation: a write's coverage
/// not passed to its parents (`covered.insert(p, false)`, counted uncovered),
/// so the frontier keeps writes another write descends from → RED. (A first
/// mutation left the counter saying *covered* and changed nothing: it
/// survived, which measured the edit, not the row.)
#[test]
fn rev_conflict_travels_and_a_write_on_both_closes_it() {
    let hs = Hist::new();
    let base = hs.commit(None, vec![("p", Ch::Put(doc("o")))]);
    let x = hs.commit(Some(base), vec![("p", Ch::Put(doc("x")))]);
    let y = hs.commit(Some(base), vec![("p", Ch::Put(doc("y")))]);
    let d = hs.go_in(&[x, y]);
    let r = hs
        .record(d, "p")
        .expect("an open conflict is recorded in the version (§4)");
    let mut versions: Vec<Hash> = r.frontier.iter().map(|(v, _)| *v).collect();
    let mut want = vec![x, y];
    trie::sorted_parents(&mut want);
    trie::sorted_parents(&mut versions);
    assert_eq!(versions, want, "the record names each frontier write");
    let shown = hs.at(d, "p").unwrap();
    assert!(shown == h(&doc("x")) || shown == h(&doc("y")));
    assert_eq!(r.shown, Some(shown));
    // The same going-in at another peer is the same version.
    assert_eq!(hs.go_in(&[y, x]), d);

    // Accept what is shown: the record's accept is the marker (§13.2).
    let mut t = hs.tree(Some(d));
    t.insert(
        format!("{CONFLICTS_DIR}p"),
        canonical_deletion_marker_hash(),
    );
    let accept = hs.write_on(&[d], t);
    // A third peer, still at y, goes in with the accept.
    let later = hs.go_in(&[accept, y]);
    assert_eq!(
        later, accept,
        "the accept descends from y: the cover is the accept"
    );
    let read = hs.read();
    let mut w = PfWalk::new(&read, None);
    assert_eq!(w.frontier_of("p", &[accept]).unwrap(), vec![accept]);
    assert!(hs.record(accept, "p").is_none());
}

/// `REV-DERIVED-WRITES-NOTHING`: a derived version's write set is empty; a
/// commit on top of it writes only what it changed. Mutation: a derived
/// version's writes computed against its first parent → RED.
#[test]
fn rev_derived_writes_nothing() {
    let hs = Hist::new();
    let base = hs.commit(None, vec![("p", Ch::Put(doc("o")))]);
    let a = hs.commit(Some(base), vec![("a", Ch::Put(doc("a")))]);
    let b = hs.commit(Some(base), vec![("b", Ch::Put(doc("b")))]);
    let d = hs.go_in(&[a, b]);
    let on = hs.commit(Some(d), vec![("q", Ch::Put(doc("q")))]);
    let (read, kept) = hs.walk();
    let mut w = PfWalk::new(&read, Some(kept));
    assert!(w.write_set(d).unwrap().is_empty());
    assert_eq!(
        w.write_set(on).unwrap().iter().cloned().collect::<Vec<_>>(),
        vec!["q".to_string()]
    );
    // The commit on top carries no mark (`REV-DERIVED-MARKED`).
    assert_eq!(w.entry(on).unwrap().mark, Mark::Absent);
}

/// `REV-DELETE-IS-THE-MARKER` (§10.5, §10.6): one peer deletes `p`, another
/// writes elsewhere: the derived root binds the marker at `p`; a version that
/// omits `p` while its base binds it writes nothing there. Mutations: an
/// omitted path read as a delete (`writes_at` absence) → RED; the state's
/// delete spelled as an absence → RED.
#[test]
fn rev_delete_is_the_marker_and_absence_is_no_opinion() {
    let hs = Hist::new();
    let base = hs.commit(
        None,
        vec![("p", Ch::Put(doc("o"))), ("q", Ch::Put(doc("q")))],
    );
    let del = hs.commit(Some(base), vec![("p", Ch::Del)]);
    let other = hs.commit(Some(base), vec![("r", Ch::Put(doc("r")))]);
    let d = hs.go_in(&[del, other]);
    assert_eq!(hs.at(d, "p"), Some(canonical_deletion_marker_hash()));

    // A version that omits `q` (its base binds it) has no opinion there.
    let mut t = hs.tree(Some(base));
    t.remove("q");
    t.insert("s".into(), hs.put(&doc("s")));
    let omits = hs.write_on(&[base], t);
    let (read, kept) = hs.walk();
    let mut w = PfWalk::new(&read, Some(kept));
    assert!(
        !w.writes(omits, "q").unwrap(),
        "absence is no opinion (§10.5)"
    );
    let d2 = hs.go_in(&[omits, other]);
    assert_eq!(
        hs.at(d2, "q"),
        Some(h(&doc("q"))),
        "q stands where nobody wrote it"
    );
}

/// `REV-AGREED-PATH-STANDS` (§12.2): a decision made without a record
/// (`preserve-on-conflict`) stands under a later rule while every cover
/// member binds it. Mutation: the frontier read at every path any member
/// binds (`cand` widened to `bound`) → RED (`p` deleted).
#[test]
fn rev_agreed_path_stands_under_a_later_rule() {
    let hs = Hist::new();
    let base = hs.commit(None, vec![("p", Ch::Put(doc("o")))]);
    let del = hs.commit(Some(base), vec![("p", Ch::Del)]);
    let edit = hs.commit(Some(base), vec![("p", Ch::Put(doc("e")))]);
    let d = hs.go_in(&[del, edit]);
    assert_eq!(
        hs.at(d, "p"),
        Some(h(&doc("e"))),
        "preserve-on-conflict shows the edit"
    );
    assert!(hs.record(d, "p").is_none(), "and records nothing");
    // The rule record changes to deletion-wins, on top of d.
    let rule = Entity::new(
        entity_types::TYPE_REVISION_MERGE_RULE,
        entity_ecf::to_ecf(&ciborium::Value::Map(vec![(
            entity_ecf::text("rules"),
            ciborium::Value::Array(vec![ciborium::Value::Map(vec![
                (entity_ecf::text("pattern"), entity_ecf::text("*")),
                (entity_ecf::text("strategy"), entity_ecf::text("three-way")),
                (
                    entity_ecf::text("deletion_resolution"),
                    entity_ecf::text("deletion-wins"),
                ),
            ])]),
        )])),
    )
    .unwrap();
    let ruled = hs.commit(
        Some(d),
        vec![(crate::merge::MERGE_RULE_PATH, Ch::Put(rule))],
    );
    // A concurrent write to q, from a peer that holds d.
    let q = hs.commit(Some(d), vec![("q", Ch::Put(doc("q")))]);
    let joined = hs.go_in(&[ruled, q]);
    assert_eq!(
        hs.at(joined, "p"),
        Some(h(&doc("e"))),
        "a sync merge never changes what all its inputs show (§12.2)"
    );
}

/// `REV-AGREED-PATH-STANDS`, **the stale-member arm** (DRAFT 8 §15.1, §15.5):
/// `p`'s frontier `{d, e}` is decided by `preserve-on-conflict` (the edit, no
/// record); `X` changes the rule to `deletion-wins` on top; `Z` was written by
/// a peer that last synced before `d` and `e`, so at `p` it binds the older
/// `o`. The cover `{X, Z}` differs at `p`, and only `X` holds the whole
/// frontier: `p` keeps `e`. Control: with `Z` holding the frontier too (on
/// top of the derived version), the members agree and nothing is read.
/// Mutation: §12.2 as DRAFT 7 (the members differ, so the frontier is read
/// under `deletion-wins` and `p` is deleted) → RED.
#[test]
fn rev_agreed_path_stands_when_a_member_is_only_behind() {
    let hs = Hist::new();
    let base = hs.commit(None, vec![("p", Ch::Put(doc("o")))]);
    let del = hs.commit(Some(base), vec![("p", Ch::Del)]);
    let edit = hs.commit(Some(base), vec![("p", Ch::Put(doc("e")))]);
    let d = hs.go_in(&[del, edit]);
    assert_eq!(hs.at(d, "p"), Some(h(&doc("e"))));
    assert!(hs.record(d, "p").is_none());
    let x = hs.commit(
        Some(d),
        vec![(crate::merge::MERGE_RULE_PATH, Ch::Put(deletion_wins()))],
    );
    let z = hs.commit(Some(base), vec![("q", Ch::Put(doc("q")))]);
    assert_eq!(hs.at(z, "p"), Some(h(&doc("o"))), "Z is only behind at p");
    let joined = hs.go_in(&[x, z]);
    assert_eq!(
        hs.at(joined, "p"),
        Some(h(&doc("e"))),
        "the member holding p's whole frontier decides it (§15.1)"
    );
    assert!(hs.record(joined, "p").is_none());
    assert_eq!(hs.at(joined, "q"), Some(h(&doc("q"))));
}

/// `REV-ASKED-MERGE-DECIDES` under `keep-both` (§5; `PF-ASKED-COPIES`): two
/// edits of `p` are shown with one kept beside and a record. Asked
/// `source-wins`, the version is writing, binds the remote's edit at `p` and the
/// marker at the record, **and binds no kept copy of `p`**: the display ended
/// with the conflict (§11.3). It checks (§12.3, §15.2). `target-wins` takes the
/// local edit. Mutation: the decided unit's copies kept → RED.
#[test]
fn rev_asked_merge_decides_and_ends_the_display() {
    let hs = Hist::new();
    let rule = keep_both_rule();
    let base = hs.commit(
        None,
        vec![
            ("p.txt", Ch::Put(doc("o"))),
            (crate::merge::MERGE_RULE_PATH, Ch::Put(rule)),
        ],
    );
    let x = hs.commit(Some(base), vec![("p.txt", Ch::Put(doc("x")))]);
    let y = hs.commit(Some(base), vec![("p.txt", Ch::Put(doc("y")))]);
    let copies = |v: Hash| {
        hs.tree(Some(v))
            .keys()
            .filter(|k| k.starts_with("p.keep-both-"))
            .count()
    };
    let d = hs.go_in(&[x, y]);
    assert!(hs.record(d, "p.txt").is_some(), "control: open");
    assert_eq!(copies(d), 1, "control: one kept beside");
    for (strategy, took) in [("source-wins", doc("y")), ("target-wins", doc("x"))] {
        let v = hs.ask(x, y, strategy).expect("a decision");
        let read = hs.read();
        let mut w = PfWalk::new(&read, None);
        assert!(!w.entry(v).unwrap().is_derived(), "{strategy}: a write");
        assert_eq!(hs.at(v, "p.txt"), Some(h(&took)), "{strategy}");
        assert_eq!(
            hs.at(v, &format!("{CONFLICTS_DIR}p.txt")),
            Some(canonical_deletion_marker_hash()),
            "{strategy}: the record closes as the marker"
        );
        assert_eq!(copies(v), 0, "{strategy}: the display ended");
        assert_eq!(w.check_records(v).unwrap(), None, "{strategy}: it checks");
    }
}

/// ⛔ **A base state no version names is not kept by hash** (§12.1's means,
/// §13.1). A version with two parents and no mark (§5's asked merge) has the
/// sync merge of its parents as its base, a tree computed on the walk and
/// stored by nobody. One operation computes its write set, a later one checks
/// its records: the second must recompute the base, not read a root that was
/// never stored. Found by our harness's S14/asked (`502 incomplete_walk`
/// naming a root declared by itself, at every later pull). Mutation: such a
/// base kept like any other → RED (`Incomplete`).
#[test]
fn a_computed_base_is_recomputed_never_read_from_a_kept_hash() {
    let hs = Hist::new();
    let base = hs.commit(None, vec![("p", Ch::Put(doc("o")))]);
    let x = hs.commit(Some(base), vec![("p", Ch::Put(doc("x")))]);
    let y = hs.commit(Some(base), vec![("p", Ch::Put(doc("y")))]);
    // The asked version, built by hand: the sync merge of {x, y} is never
    // computed into the store.
    let mut t = hs.tree(Some(y));
    t.insert(
        format!("{CONFLICTS_DIR}p"),
        canonical_deletion_marker_hash(),
    );
    let v = hs.write_on(&[x, y], t);
    let (read, kept) = hs.walk();
    let mut w = PfWalk::new(&read, Some(kept));
    assert!(w.writes(v, "p").unwrap(), "setup: v writes p");
    w.keep(); // the walk's computed nodes are not stored
    let mut w = PfWalk::new(&read, Some(kept));
    assert_eq!(w.check_records(v).map_err(|e| format!("{e:?}")), Ok(None));
}

/// A `.merge-rule` record whose one entry is `keep-both` for every path.
fn keep_both_rule() -> Entity {
    Entity::new(
        entity_types::TYPE_REVISION_MERGE_RULE,
        entity_ecf::to_ecf(&ciborium::Value::Map(vec![(
            entity_ecf::text("rules"),
            ciborium::Value::Array(vec![ciborium::Value::Map(vec![
                (entity_ecf::text("pattern"), entity_ecf::text("*")),
                (entity_ecf::text("strategy"), entity_ecf::text("keep-both")),
            ])]),
        )])),
    )
    .unwrap()
}

/// A `.merge-rule` record whose one entry is `deletion-wins` for every path.
fn deletion_wins() -> Entity {
    Entity::new(
        entity_types::TYPE_REVISION_MERGE_RULE,
        entity_ecf::to_ecf(&ciborium::Value::Map(vec![(
            entity_ecf::text("rules"),
            ciborium::Value::Array(vec![ciborium::Value::Map(vec![
                (entity_ecf::text("pattern"), entity_ecf::text("*")),
                (entity_ecf::text("strategy"), entity_ecf::text("three-way")),
                (
                    entity_ecf::text("deletion_resolution"),
                    entity_ecf::text("deletion-wins"),
                ),
            ])]),
        )])),
    )
    .unwrap()
}

/// `REV-FIELD-MERGE-N` (§9.3): three concurrent writes to one record, each
/// changing a different key: one entity holding all three, no record, in
/// every order. Two changing one key differently: open. Mutation: a key two
/// writes changed alike counted twice (no de-duplication) → RED.
#[test]
fn rev_field_merge_n() {
    let hs = Hist::new();
    let base = hs.commit(
        None,
        vec![("r", Ch::Put(rec(&[("a", 0), ("b", 0), ("c", 0)])))],
    );
    let x = hs.commit(
        Some(base),
        vec![("r", Ch::Put(rec(&[("a", 1), ("b", 0), ("c", 0)])))],
    );
    let y = hs.commit(
        Some(base),
        vec![("r", Ch::Put(rec(&[("a", 0), ("b", 2), ("c", 0)])))],
    );
    let z = hs.commit(
        Some(base),
        vec![("r", Ch::Put(rec(&[("a", 0), ("b", 0), ("c", 3)])))],
    );
    let xyz = hs.go_in(&[x, y, z]);
    let x_yz = hs.go_in(&[x, hs.go_in(&[y, z])]);
    assert_eq!(xyz, x_yz);
    assert_eq!(
        hs.at(xyz, "r"),
        Some(h(&rec(&[("a", 1), ("b", 2), ("c", 3)])))
    );
    assert!(hs.record(xyz, "r").is_none());
    // Two changing `a` alike and one changing `b`: still one entity.
    let x2 = hs.commit(
        Some(base),
        vec![("r", Ch::Put(rec(&[("a", 1), ("b", 0), ("c", 1)])))],
    );
    let x3 = hs.commit(
        Some(base),
        vec![("r", Ch::Put(rec(&[("a", 1), ("b", 0), ("c", 2)])))],
    );
    let open = hs.go_in(&[x2, x3]);
    assert!(hs.record(open, "r").is_some(), "c changed two ways: open");
    let alike = hs.go_in(&[x, x2]);
    assert_eq!(
        hs.at(alike, "r"),
        Some(h(&rec(&[("a", 1), ("b", 0), ("c", 1)])))
    );
}

// ---------------------------------------------------------------------------
// §9.2, §10.4, §12.3: checks
// ---------------------------------------------------------------------------

/// `REV-DERIVED-MISMATCH-REFUSED`: a derived version whose root binds the
/// marker at `p` where the sync merge binds an edit and a record is refused,
/// naming it and `p`. `REV-DERIVED-NOT-A-COVER`: parents `{A, B}`, `A` under
/// `B`, refused naming no path. Mutation: `check_derived` accepting any root
/// → RED.
#[test]
fn rev_derived_mismatch_and_not_a_cover_are_refused() {
    let hs = Hist::new();
    let base = hs.commit(None, vec![("p", Ch::Put(doc("o")))]);
    let x = hs.commit(Some(base), vec![("p", Ch::Put(doc("x")))]);
    let y = hs.commit(Some(base), vec![("p", Ch::Put(doc("y")))]);
    let honest = hs.go_in(&[x, y]);
    let mut forged_tree = hs.tree(Some(honest));
    forged_tree.insert("p".into(), canonical_deletion_marker_hash());
    let edit = trie::build_trie_edit(&forged_tree).unwrap();
    let forged_root = edit.store(&hs.store).unwrap();
    let forged = hs.put(&derived_entry(forged_root, &[x, y]));
    let read = hs.read();
    let mut w = PfWalk::new(&read, None);
    assert_eq!(w.check_derived(honest).unwrap(), None);
    assert_eq!(
        w.check_derived(forged).unwrap(),
        Some(sync::Mismatch {
            version: forged,
            path: Some("p".into())
        })
    );
    let not_cover = hs.put(&derived_entry(hs.tree_root(x), &[base, x]));
    assert_eq!(
        w.check_derived(not_cover).unwrap(),
        Some(sync::Mismatch {
            version: not_cover,
            path: None
        })
    );
}

/// `REV-WRITER-RECORDS` (§12.3): a writing version that binds a record its
/// base state does not, or keeps one for a unit it wrote, is refused naming
/// the path. Mutation: the check reading only the diff (a kept record for a
/// written unit unseen) → RED.
#[test]
fn rev_writer_records_are_its_base_states_less_its_units() {
    let hs = Hist::new();
    let base = hs.commit(None, vec![("p", Ch::Put(doc("o")))]);
    let x = hs.commit(Some(base), vec![("p", Ch::Put(doc("x")))]);
    let y = hs.commit(Some(base), vec![("p", Ch::Put(doc("y")))]);
    let d = hs.go_in(&[x, y]);
    let record = hs.at(d, &format!("{CONFLICTS_DIR}p")).unwrap();
    // Writes p and keeps the record: refused at the record's path.
    let keeps = hs.commit(Some(d), vec![("p", Ch::Put(doc("z")))]);
    // Binds a record its base does not.
    let mut t = hs.tree(Some(base));
    t.insert(format!("{CONFLICTS_DIR}q"), record);
    let invents = hs.write_on(&[base], t);
    // Writes p and drops the record (the marker): accepted.
    let mut t = hs.tree(Some(d));
    t.insert("p".into(), hs.put(&doc("z")));
    t.insert(
        format!("{CONFLICTS_DIR}p"),
        canonical_deletion_marker_hash(),
    );
    let honest = hs.write_on(&[d], t);
    let read = hs.read();
    let mut w = PfWalk::new(&read, None);
    let at = |p: &str| Some(format!("{CONFLICTS_DIR}{p}"));
    assert_eq!(
        w.check_records(keeps).unwrap().map(|m| m.path),
        Some(at("p"))
    );
    assert_eq!(
        w.check_records(invents).unwrap().map(|m| m.path),
        Some(at("q"))
    );
    assert_eq!(w.check_records(honest).unwrap(), None);
}

/// `REV-WRITER-RECORDS`, **the marker arms** (DRAFT 8 §15.2, §15.5). `d`
/// holds an open record at `p`.
/// - **an edit at `p` itself** writes the unit: the version binds the marker
///   at `.conflicts/p`, as the accept does. Omitting it is refused there;
/// - **a commit elsewhere on top of the accept** carries the marker. Omitting
///   it is refused there;
/// - the writer ([`writer::writer_records`]) mints both from a live tree
///   that holds the record still, or no marker at all.
///
/// Mutations: the check reading a marker and an absence as one value (DRAFT
/// 7's `norm`) → RED (an edit at `p` omitting the marker is accepted); the writer binding the marker only
/// where the live tree holds the record → RED on the dropped-record arm; the
/// writer not carrying the base's marker → RED on the carried arm.
#[test]
fn rev_writer_records_the_marker_arms() {
    let hs = Hist::new();
    let base = hs.commit(None, vec![("p", Ch::Put(doc("o")))]);
    let x = hs.commit(Some(base), vec![("p", Ch::Put(doc("x")))]);
    let y = hs.commit(Some(base), vec![("p", Ch::Put(doc("y")))]);
    let d = hs.go_in(&[x, y]);
    let rk = format!("{CONFLICTS_DIR}p");
    let record = hs.at(d, &rk).expect("open at p");
    let marker = canonical_deletion_marker_hash();
    let z = hs.put(&doc("z"));

    // An edit at p: the marker, or nothing.
    let mut t = hs.tree(Some(d));
    t.insert("p".into(), z);
    t.insert(rk.clone(), marker);
    let edit_marks = hs.write_on(&[d], t.clone());
    t.remove(&rk);
    let edit_omits = hs.write_on(&[d], t);

    // The accept, then a commit elsewhere on top: carried, or dropped.
    let mut t = hs.tree(Some(d));
    t.insert(rk.clone(), marker);
    let accept = hs.write_on(&[d], t);
    let mut t = hs.tree(Some(accept));
    t.insert("q".into(), hs.put(&doc("q")));
    let carries = hs.write_on(&[accept], t.clone());
    t.remove(&rk);
    let drops = hs.write_on(&[accept], t);

    let read = hs.read();
    let mut w = PfWalk::new(&read, None);
    let check = |w: &mut PfWalk<'_>, v| w.check_records(v).unwrap().map(|m| m.path);
    assert_eq!(check(&mut w, edit_marks), None);
    assert_eq!(check(&mut w, accept), None);
    assert_eq!(check(&mut w, carries), None);
    assert_eq!(
        check(&mut w, edit_omits),
        Some(Some(rk.clone())),
        "an edit at p binds the marker there"
    );
    assert_eq!(
        check(&mut w, drops),
        Some(Some(rk.clone())),
        "a marker the base binds is carried"
    );

    // The writer, from a live tree that still holds the record, and from one
    // that holds no marker where the base binds one.
    let get = |hh: &Hash| read(hh);
    let based = hs.tree(Some(d));
    let mut live = based.clone();
    live.insert("p".into(), z);
    assert_eq!(live.get(&rk), Some(&record));
    let out = writer::writer_records(&based, live.clone(), &get).unwrap();
    assert_eq!(out.get(&rk), Some(&marker), "the edit's unit: the marker");
    live.remove(&rk);
    let out = writer::writer_records(&based, live, &get).unwrap();
    assert_eq!(
        out.get(&rk),
        Some(&marker),
        "the edit's unit, its record gone from the live tree: the marker"
    );
    let based = hs.tree(Some(accept));
    let mut live = based.clone();
    live.remove(&rk);
    live.insert("q".into(), hs.put(&doc("q")));
    let out = writer::writer_records(&based, live, &get).unwrap();
    assert_eq!(out.get(&rk), Some(&marker), "the base's marker: carried");
}

// ---------------------------------------------------------------------------
// §13.1: a read it cannot make is no answer
// ---------------------------------------------------------------------------

/// `REV-MISSING-READ-IS-NO-ANSWER`: a rule record the receiver does not hold
/// stops the computation `Incomplete`, naming the record and the bucket node
/// that binds it, and nothing is kept. Mutation: a rule not held read as the
/// default (`BaseRule` on a miss) → RED.
#[test]
fn rev_missing_read_is_no_answer() {
    let hs = Hist::new();
    let rule = Entity::new(
        entity_types::TYPE_REVISION_MERGE_RULE,
        entity_ecf::to_ecf(&ciborium::Value::Map(vec![(
            entity_ecf::text("rules"),
            ciborium::Value::Array(vec![]),
        )])),
    )
    .unwrap();
    let base = hs.commit(
        None,
        vec![
            ("p", Ch::Put(doc("o"))),
            (crate::merge::MERGE_RULE_PATH, Ch::Put(rule.clone())),
        ],
    );
    let x = hs.commit(Some(base), vec![("p", Ch::Put(doc("x")))]);
    let y = hs.commit(Some(base), vec![("p", Ch::Put(doc("y")))]);
    assert!(hs.store.remove(&rule.content_hash));
    let read = hs.read();
    let mut w = PfWalk::new(&read, Some(&hs.kept));
    // One operation's walk: it learns x's writes, then reaches the rule.
    w.write_set(x).unwrap();
    let answer = w.sync_merge(&[x, y]);
    w.keep_if(&answer);
    assert!(
        w.computed_writes() > 0,
        "the walk computed write sets before it stopped"
    );
    match answer {
        Err(PfStop::Incomplete(walk)) => {
            assert_eq!(walk.missing_hash, rule.content_hash);
            // The rule is read from one cover member's tree; the cut point
            // is the bucket node of whichever tree was read.
            let node_in = |v: Hash| {
                w.at_declared(Some(hs.tree_root(v)), crate::merge::MERGE_RULE_PATH)
                    .unwrap()
                    .unwrap()
                    .1
            };
            let nodes = [node_in(x), node_in(y)];
            assert!(
                nodes.contains(&walk.declared_by),
                "§14.2: the node that names it, got {} of {nodes:?}",
                walk.declared_by
            );
        }
        other => panic!("a rule record not held must stop the merge: {other:?}"),
    }
    assert_eq!(
        hs.kept.kept_writes(),
        0,
        "nothing computed on that walk is kept"
    );
}

/// A `.merge-rule` record: `rules` one entry for every path, then the
/// `keep_both_*` members given, in ECF key order.
fn rule_with(strategy: &str, members: &[(&str, ciborium::Value)]) -> Entity {
    let mut m = vec![(
        entity_ecf::text("rules"),
        ciborium::Value::Array(vec![ciborium::Value::Map(vec![
            (entity_ecf::text("pattern"), entity_ecf::text("*")),
            (entity_ecf::text("strategy"), entity_ecf::text(strategy)),
        ])]),
    )];
    m.extend(
        members
            .iter()
            .map(|(k, v)| (entity_ecf::text(*k), v.clone())),
    );
    m.sort_by(|(a, _), (b, _)| {
        let (a, b) = (a.as_text().unwrap(), b.as_text().unwrap());
        a.len().cmp(&b.len()).then_with(|| a.cmp(b))
    });
    Entity::new(
        entity_types::TYPE_REVISION_MERGE_RULE,
        entity_ecf::to_ecf(&ciborium::Value::Map(m)),
    )
    .unwrap()
}

/// ⛔ **`.merge-rule`'s state is its default-rule decision, and it is recorded
/// when open** (4.0 §2.3a, §3.6 step 2; arch A-19h-3, the row its §3 asks for).
///
/// - **One record.** The rule says `manual` for every path. Two peers each
///   change a different member of it: the default rule field-merges them, and
///   the version binds that one record, with no conflict record. The rule it
///   gives decides the rest (`r`, changed two ways, is open under `manual`).
/// - **Then open.** Both change one member two ways: the default leaves
///   `.merge-rule` open, so `.conflicts/.merge-rule` binds a record naming both
///   writes, the merge's answer names it, the derived version recomputes, and
///   the **default** decides every other path (`s` field-merges, no record).
/// - **Every reader.** While it is open the state gives no rule: a merge a
///   person asks for with no per-call value leaves `q` open under the default,
///   where either side's `keep-both` (a field list naming no field in
///   conflict) would have decided it.
///
/// **Mutations:** `.merge-rule` decided again under the rule it gave → RED
/// (step 1: `manual` opens it); its record skipped → RED (step 2); the asked
/// merge reading the shown rule past the record (`at_declared`) → RED (step 3).
#[test]
fn rev_merge_rule_takes_the_default_rules_state_and_is_recorded_when_open() {
    let hs = Hist::new();
    let rule_path = crate::merge::MERGE_RULE_PATH;
    let order = |t: &str| ("keep_both_order", entity_ecf::text(t));
    let fields = |f: &str| {
        (
            "keep_both_fields",
            ciborium::Value::Array(vec![entity_ecf::text(f)]),
        )
    };
    let base = hs.commit(
        None,
        vec![
            (rule_path, Ch::Put(rule_with("manual", &[]))),
            ("r", Ch::Put(rec(&[("a", 0), ("b", 0)]))),
        ],
    );
    let x = hs.commit(
        Some(base),
        vec![
            (rule_path, Ch::Put(rule_with("manual", &[order("t")]))),
            ("r", Ch::Put(rec(&[("a", 1), ("b", 0)]))),
        ],
    );
    let y = hs.commit(
        Some(base),
        vec![
            (rule_path, Ch::Put(rule_with("manual", &[fields("a")]))),
            ("r", Ch::Put(rec(&[("a", 0), ("b", 2)]))),
        ],
    );
    let d = hs.go_in(&[x, y]);
    let merged = rule_with("manual", &[order("t"), fields("a")]);
    assert_eq!(
        hs.at(d, rule_path),
        Some(h(&merged)),
        "the default rule field-merges the two members into one record"
    );
    assert!(hs.record(d, rule_path).is_none(), "and records nothing");
    assert!(
        hs.record(d, "r").is_some(),
        "control: the rule it gives (`manual`) decides `r`, which the default would field-merge"
    );

    // Both change one member two ways, on top of `d`; `s` changes per member.
    let kb = |t: &str| rule_with("keep-both", &[order(t), fields("zzz")]);
    let s0 = hs.commit(
        Some(d),
        vec![
            (rule_path, Ch::Put(kb("t0"))),
            ("s", Ch::Put(rec(&[("a", 0), ("b", 0)]))),
            ("q", Ch::Put(rec(&[("a", 0)]))),
        ],
    );
    let x2 = hs.commit(
        Some(s0),
        vec![
            (rule_path, Ch::Put(kb("t1"))),
            ("s", Ch::Put(rec(&[("a", 1), ("b", 0)]))),
            ("q", Ch::Put(rec(&[("a", 1)]))),
        ],
    );
    let y2 = hs.commit(
        Some(s0),
        vec![
            (rule_path, Ch::Put(kb("t2"))),
            ("s", Ch::Put(rec(&[("a", 0), ("b", 1)]))),
            ("q", Ch::Put(rec(&[("a", 2)]))),
        ],
    );
    let read = hs.read();
    let mut w = PfWalk::new(&read, Some(&hs.kept));
    let m = w.sync_merge(&[x2, y2]).unwrap();
    assert!(
        m.open.iter().any(|p| p == rule_path),
        "the merge's answer names `.merge-rule` open: {:?}",
        m.open
    );
    let d2 = hs.go_in(&[x2, y2]);
    let rec_at = hs
        .record(d2, rule_path)
        .expect("`.conflicts/.merge-rule` binds a record");
    let mut want = vec![x2, y2];
    trie::sorted_parents(&mut want);
    assert_eq!(
        rec_at.frontier.iter().map(|(v, _)| *v).collect::<Vec<_>>(),
        want,
        "the record names both writes"
    );
    assert_eq!(
        hs.at(d2, "s"),
        Some(h(&rec(&[("a", 1), ("b", 1)]))),
        "the default rule decides every other path"
    );
    assert!(hs.record(d2, "s").is_none());
    assert!(hs.record(d2, "q").is_some(), "control: `q` is open");
    let mut fresh = PfWalk::new(&read, None);
    assert_eq!(
        fresh.check_derived(d2).map_err(|e| format!("{e:?}")),
        Ok(None),
        "it recomputes"
    );

    // A merge a person asks for, carrying no per-call value: no rule, `q`
    // stays open, nothing decided.
    let mut w = PfWalk::new(&read, Some(&hs.kept));
    let asked = w
        .asked_merge(Some(x2), y2, &crate::merge::PerCallRule::default())
        .unwrap();
    assert_eq!(
        asked.version, None,
        "an open `.merge-rule` gives no rule to decide by"
    );
    assert!(asked.open.iter().any(|p| p == "q"), "{:?}", asked.open);
}

impl Hist {
    fn tree_root(&self, v: Hash) -> Hash {
        let read = self.read();
        let mut w = PfWalk::new(&read, None);
        w.entry(v).unwrap().root
    }
}

// ---------------------------------------------------------------------------
// REV-COST, second half: the differential (§12.5)
// ---------------------------------------------------------------------------

/// xorshift64*: reproducible draws, no dependency.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
}

/// Every version `v` descends from, `v` excluded, by an explicit walk of
/// the entries: the definition, with nothing painted or kept.
fn strict_ancestors(hs: &Hist, v: Hash) -> std::collections::HashSet<Hash> {
    let read = hs.read();
    let mut w = PfWalk::new(&read, None);
    let mut out = std::collections::HashSet::new();
    let mut stack = w.entry(v).unwrap().parents.clone();
    while let Some(x) = stack.pop() {
        if out.insert(x) {
            if let Ok(e) = w.entry(x) {
                stack.extend(e.parents.iter().copied());
            }
        }
    }
    out
}

/// A rule record of one entry for every path.
fn rule_record(strategy: &str, deletion: &str) -> Entity {
    Entity::new(
        entity_types::TYPE_REVISION_MERGE_RULE,
        entity_ecf::to_ecf(&ciborium::Value::Map(vec![(
            entity_ecf::text("rules"),
            ciborium::Value::Array(vec![ciborium::Value::Map(vec![
                (entity_ecf::text("pattern"), entity_ecf::text("*")),
                (entity_ecf::text("strategy"), entity_ecf::text(strategy)),
                (
                    entity_ecf::text("deletion_resolution"),
                    entity_ecf::text(deletion),
                ),
            ])]),
        )])),
    )
    .unwrap()
}

/// ⛔ **`REV-COST`'s differential** (§12.5): over random many-peer histories
/// (peers writing, deleting, accepting conflicts and going in with each other
/// in random order, under each rule), the kept write sets and the painted
/// frontier and per-path base equal the definitions computed with nothing
/// kept or painted, at every path of every version's history; and every
/// derived version recomputes from its parents on a walk with nothing kept.
///
/// **It found a defect on its first run**: a version popped under a write did
/// not pass that to its parents, so a parent first reached by another road
/// stayed uncovered and a superseded write was in the frontier.
///
/// Mutations: that defect restored (a covered version's parents not
/// covered) → RED; the per-path base painted by *any* member's reach (`fx &
/// all != 0`) → RED; the frontier walk stopping one uncovered version early
/// → RED. The write sets are compared kept against fresh, which is one code
/// path: what checks them independently is that every derived version
/// recomputes, and the frontiers built on them equal the definition.
#[test]
fn rev_cost_differential_kept_and_painted_equal_the_definitions() {
    const PATHS: [&str; 6] = ["a", "b", "c", "d/x", "d/y", "e"];
    let rules = [
        None,
        Some(rule_record("keep-both", "preserve-on-conflict")),
        Some(rule_record("manual", "three-way-fallthrough")),
        Some(rule_record("three-way", "deletion-wins")),
        Some(rule_record("three-way", "deterministic")),
    ];
    let mut versions_checked = 0usize;
    let mut frontiers_checked = 0usize;
    let mut conflicts_seen = 0usize;
    for seed in 1..=40u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let hs = Hist::new();
        let rule = &rules[(seed % rules.len() as u64) as usize];
        let mut base_changes = vec![("a", Ch::Put(doc("a0"))), ("b", Ch::Put(doc("b0")))];
        if let Some(r) = rule {
            base_changes.push((crate::merge::MERGE_RULE_PATH, Ch::Put(r.clone())));
        }
        let base = hs.commit(None, base_changes);
        let peers = 3 + rng.below(3) as usize;
        let mut heads = vec![base; peers];
        let mut all = vec![base];
        for step in 0..30 {
            let i = rng.below(peers as u64) as usize;
            if rng.below(2) == 0 {
                // A person's save: one to three paths, edited or deleted;
                // where the head records a conflict at one, the save also
                // accepts it (§12.3: the record leaves with the unit).
                let mut t = hs.tree(Some(heads[i]));
                for _ in 0..=rng.below(3) {
                    let p = PATHS[rng.below(PATHS.len() as u64) as usize];
                    if rng.below(4) == 0 {
                        t.insert(p.into(), canonical_deletion_marker_hash());
                    } else {
                        let e = doc(&format!("{seed}-{step}-{p}-{}", rng.below(3)));
                        t.insert(p.into(), hs.put(&e));
                    }
                    let r = format!("{CONFLICTS_DIR}{p}");
                    if t.get(&r)
                        .is_some_and(|h| *h != canonical_deletion_marker_hash())
                    {
                        t.insert(r, canonical_deletion_marker_hash());
                    }
                }
                heads[i] = hs.write_on(&[heads[i]], t);
            } else {
                let j = rng.below(peers as u64) as usize;
                heads[i] = hs.go_in(&[heads[i], heads[j]]);
            }
            all.push(heads[i]);
        }
        all.sort_by_key(|v| v.to_bytes());
        all.dedup();

        // The definitions, with nothing kept and nothing painted.
        let fresh_read = hs.read();
        let mut fresh = PfWalk::new(&fresh_read, None);
        let mut writes: BTreeMap<Hash, std::collections::BTreeSet<String>> = BTreeMap::new();
        let mut anc: BTreeMap<Hash, std::collections::HashSet<Hash>> = BTreeMap::new();
        for v in &all {
            writes.insert(*v, (*fresh.write_set(*v).unwrap()).clone());
            anc.insert(*v, strict_ancestors(&hs, *v));
        }
        // The kept answers, from the walks the run itself made.
        let (read, kept) = hs.walk();
        let mut painted = PfWalk::new(&read, Some(kept));
        for v in &all {
            assert_eq!(
                *painted.write_set(*v).unwrap(),
                writes[v],
                "seed {seed}: the kept write set of {v} is the definition's"
            );
            if painted.entry(*v).unwrap().is_derived() {
                assert_eq!(
                    fresh.check_derived(*v).unwrap(),
                    None,
                    "seed {seed}: {v} recomputes"
                );
            }
            versions_checked += 1;
        }
        let writes_to = |p: &str, v: &Hash| writes[v].contains(p);
        for v in &all {
            let hist: Vec<Hash> = anc[v].iter().copied().chain([*v]).collect();
            for p in PATHS.iter().copied().chain([crate::merge::MERGE_RULE_PATH]) {
                let mut want: Vec<Hash> = hist
                    .iter()
                    .copied()
                    .filter(|w| writes_to(p, w))
                    .filter(|w| {
                        !hist
                            .iter()
                            .any(|x| x != w && writes_to(p, x) && anc[x].contains(w))
                    })
                    .collect();
                trie::sorted_parents(&mut want);
                let got = painted.frontier_of(p, &[*v]).unwrap();
                assert_eq!(got, want, "seed {seed}: the frontier of {p} under {v}");
                frontiers_checked += 1;
                if want.len() > 1 {
                    conflicts_seen += 1;
                    let mut base_want: Vec<Hash> = hist
                        .iter()
                        .copied()
                        .filter(|w| writes_to(p, w) && want.iter().all(|f| anc[f].contains(w)))
                        .collect();
                    base_want = fresh.maximal(&base_want).unwrap();
                    assert_eq!(
                        painted.per_path_base(p, &want).unwrap(),
                        base_want,
                        "seed {seed}: the per-path base of {p} under {v}"
                    );
                }
            }
        }
    }
    assert!(versions_checked > 600, "{versions_checked}");
    assert!(frontiers_checked > 4000, "{frontiers_checked}");
    assert!(
        conflicts_seen > 200,
        "the draws must open frontiers: {conflicts_seen}"
    );
}

/// ⛔ **One name for the records' directory** (§9.5 item 1): the directory this
/// merge writes its records under is the one every files projection reserves
/// ([`entity_types::CONFLICTS_RESERVED`], on in this build). Two literals in
/// two crates: renaming either alone would let the files convention list the
/// records as a person's files and accept a file over them.
#[test]
fn the_records_directory_is_the_one_the_files_projection_reserves() {
    assert_eq!(
        entity_types::CONFLICTS_RESERVED.map(|d| format!("{d}/")),
        Some(CONFLICTS_DIR.to_string())
    );
}

/// ⛔ **One statement of the record's members**: the record this merge writes
/// and reads is the type every reader outside it decodes with
/// (`entity_types::RevisionConflictRecord`, `entity_sdk` re-exports it).
/// Compiles only while they are one type: a local struct here again would be
/// a second decoder that drifts from the one a files convention ports to.
#[test]
fn the_record_this_merge_writes_is_the_type_its_readers_decode() {
    fn one_type(r: decide::Record) -> entity_types::RevisionConflictRecord {
        r
    }
    let v = Hash::compute("test", b"v");
    let r = decide::Record {
        path: "a".into(),
        frontier: vec![(v, None)],
        shown: None,
    };
    assert_eq!(one_type(r.clone()), r);
}

/// A5: **a generation is kept only when it was computed over a history held to its roots**, so
/// a deeper history never meets a kept one it would raise (§13.1's order: a child above its
/// parents). `v0 ← v1 ← v2` with `v1` not held: `v2` is 1, kept nothing. `v1` held again: `v2`
/// is 3, and kept. `v0` then dropped: `v2` is still 3, read from what was kept.
///
/// Mutation (2026-12-19): every generation kept, complete or not → RED (`v2` read as 1 once `v1`
/// is held).
#[test]
fn perfile_a_kept_generation_is_one_a_deeper_history_cannot_raise() {
    let h = Hist::new();
    let v0 = h.commit(None, vec![("a", Ch::Put(doc("0")))]);
    let v1 = h.commit(Some(v0), vec![("a", Ch::Put(doc("1")))]);
    let v2 = h.commit(Some(v1), vec![("a", Ch::Put(doc("2")))]);
    let gen = |v: Hash| {
        let (read, kept) = h.walk();
        let mut w = PfWalk::new(&read, Some(kept));
        let g = w.generation(v);
        w.keep();
        g
    };
    let e1 = h.read()(&v1).unwrap();
    h.store.remove(&v1);
    assert_eq!(gen(v2), 1, "shallow: v1 not held is 0, so v2 is 1");
    h.put(&e1);
    assert_eq!(gen(v2), 3, "held to its root: v0 1, v1 2, v2 3");
    let e0 = h.read()(&v0).unwrap();
    h.store.remove(&v0);
    assert_eq!(gen(v2), 3, "kept: v0 dropped since, and v2 is still 3");
    h.put(&e0);
}

// ---------------------------------------------------------------------------
// A shallow boundary (4.0 §3.4, §3.5; go `-19-e` G-19e-1, R-19e-1)
// ---------------------------------------------------------------------------

/// A record with map `data`: what the field merge reads.
fn fields3(content: i64, k1: i64, k2: i64) -> Entity {
    rec(&[("content", content), ("k1", k1), ("k2", k2)])
}

/// What `heads` go in to, over a walk of `h`'s store: the root and the paths left open.
fn going_in(h: &Hist, heads: &[Hash]) -> PfResult<(Option<Hash>, Vec<String>)> {
    let read = h.read();
    let mut w = PfWalk::new(&read, None);
    w.sync_merge(heads).map(|m| (m.root, m.open))
}

/// ⛔ **REV-SHALLOW-RELATION-3's case: a merge whose decision needs nothing below a boundary
/// completes, and as a peer holding the history computes it.** `w ← X ← {a, b}`, each writing `f`
/// as text, `w` not held. Text does not field-merge, so the per-path base is never needed and
/// nothing below `X` is read. Mutation (2026-12-20): `field_merge_n` reading the base before it
/// looks at the writes (as it did) → RED, `Shallow(X)`.
#[test]
fn perfile_a_merge_whose_decision_reads_nothing_below_a_boundary_completes() {
    let h = Hist::new();
    let w = h.commit(None, vec![("f", Ch::Put(doc("w")))]);
    let x = h.commit(Some(w), vec![("f", Ch::Put(doc("X")))]);
    let a = h.commit(Some(x), vec![("f", Ch::Put(doc("a")))]);
    let b = h.commit(Some(x), vec![("f", Ch::Put(doc("b")))]);
    let deep = going_in(&h, &[a, b]).unwrap();
    assert_eq!(
        deep.1,
        vec!["f".to_string()],
        "fixture: two text edits leave f open"
    );
    let we = h.read()(&w).unwrap();
    h.store.remove(&w);
    assert_eq!(
        going_in(&h, &[a, b]),
        Ok(deep),
        "the shallow merge is the deep one"
    );
    h.put(&we);
}

/// ⛔ **A per-path base above every boundary is found without reading below it**
/// (REV-SHALLOW-COMMON-1 control 2's shape, in map data: `Y1 ← B ← {a2, b2}`, `Y1`'s parent not
/// held). The heads change different keys of `f` over `B`'s write: the field merge resolves from
/// the base `B`, as a peer holding the history computes it. Mutation (2026-12-20): the base's paint
/// not stopping once nothing queued can be found → RED, a `Shallow` from below `B`.
#[test]
fn perfile_a_base_above_every_boundary_is_found_without_reading_below_it() {
    let h = Hist::new();
    let x = h.commit(None, vec![("f", Ch::Put(fields3(0, 0, 0)))]);
    let y1 = h.commit(Some(x), vec![("f", Ch::Put(fields3(1, 0, 0)))]);
    let bb = h.commit(Some(y1), vec![("f", Ch::Put(fields3(2, 0, 0)))]);
    let a2 = h.commit(Some(bb), vec![("f", Ch::Put(fields3(2, 2, 0)))]);
    let b2 = h.commit(Some(bb), vec![("f", Ch::Put(fields3(2, 0, 3)))]);
    let deep = going_in(&h, &[a2, b2]).unwrap();
    assert!(
        deep.1.is_empty(),
        "fixture: the field merge resolves: {deep:?}"
    );
    let xe = h.read()(&x).unwrap();
    h.store.remove(&x);
    assert_eq!(going_in(&h, &[a2, b2]), Ok(deep));
    h.put(&xe);
}

/// ⛔ **A descent through a version not held is unknown, never *no*** (go `5eef93f9`'s hole, which
/// ours had too). `a ← a2 ← a3 ← u ← b`, `u` not held: `b` descends from `a`, and a walk that pruned
/// on `b`'s generation (1, cut at `u`) against `a`'s (2) answered *does not*. Mutation (2026-12-20):
/// `reaches` not judging the boundaries it met → RED, `Ok(false)`.
#[test]
fn perfile_a_descent_through_a_version_not_held_is_unknown_never_no() {
    let h = Hist::new();
    let r = h.commit(None, vec![("f", Ch::Put(doc("r")))]);
    let a = h.commit(Some(r), vec![("f", Ch::Put(doc("a")))]);
    let a2 = h.commit(Some(a), vec![("f", Ch::Put(doc("a2")))]);
    let a3 = h.commit(Some(a2), vec![("f", Ch::Put(doc("a3")))]);
    let u = h.commit(Some(a3), vec![("f", Ch::Put(doc("u")))]);
    let b = h.commit(Some(u), vec![("f", Ch::Put(doc("b")))]);
    let ue = h.read()(&u).unwrap();
    h.store.remove(&u);
    let read = h.read();
    let mut w = PfWalk::new(&read, None);
    assert_eq!(
        w.reaches(b, a),
        Err(PfStop::Shallow(b)),
        "b is the boundary"
    );
    assert_eq!(w.reaches(b, b), Ok(true), "found is never refused");
    drop(w);
    h.put(&ue);
    let read = h.read();
    let mut w = PfWalk::new(&read, None);
    assert_eq!(w.reaches(b, a), Ok(true), "held: found");
    assert_eq!(w.reaches(a, b), Ok(false), "held: an exact no");
}

/// ⛔ **`maximal` does not stop at its last member where a generation met a boundary**
/// (§3.4's `maximal`: *a shallow boundary answers SHALLOW*). `z ← … ← X ← Y1 ← B`, `X` not held, `z`
/// held to its root with a long history: its generation (6) puts it above `B` (2, cut at `X`), so it
/// pops first, and the walk that stopped once every member popped never met `Y1`, and kept `z`
/// beside `B`, which descends from it. Mutation (2026-12-20): the walk stopping at its last member
/// whatever the generations (`while pending > 0`) → RED, `Ok([B, z])`.
#[test]
fn perfile_maximal_does_not_stop_at_its_last_member_above_a_boundary() {
    let h = Hist::new();
    let mut z = h.commit(None, vec![("f", Ch::Put(doc("0")))]);
    for i in 1..6 {
        z = h.commit(Some(z), vec![("f", Ch::Put(doc(&i.to_string())))]);
    }
    let x = h.commit(Some(z), vec![("f", Ch::Put(doc("X")))]);
    let y1 = h.commit(Some(x), vec![("f", Ch::Put(doc("Y1")))]);
    let bb = h.commit(Some(y1), vec![("f", Ch::Put(doc("B")))]);
    {
        let read = h.read();
        let mut w = PfWalk::new(&read, None);
        assert_eq!(
            w.maximal(&[bb, z]),
            Ok(vec![bb]),
            "fixture: held, z is under B"
        );
    }
    h.store.remove(&x);
    let read = h.read();
    let mut w = PfWalk::new(&read, None);
    assert!(
        w.generation(z) > w.generation(bb),
        "fixture: z pops before B"
    );
    assert_eq!(w.maximal(&[bb, z]), Err(PfStop::Shallow(y1)));
}

/// ⛔ **A frontier whose covered road ends at a boundary refuses where a version found uncovered
/// may lie beneath it.** `Z ← u ← Y ← W ← a` and `Y ← Y′`, `Z ← Z2`, `b` derived over `{Z2, Y′}`, `u`
/// not held. `W` writes `q`, so `Z` lies under a write, but the road from `W` stops at `Y`, and `Z`,
/// reached from `b` by a road with no write on it, read as uncovered: the frontier `{W, Z}` where a
/// peer holding the history has `{W}`. Mutation (2026-12-20): `frontier_of` not judging its covered
/// cuts → RED, `Ok([W, Z])`.
#[test]
fn perfile_a_frontier_under_a_write_cut_at_a_boundary_is_no_answer() {
    let h = Hist::new();
    let r = h.commit(None, vec![("q", Ch::Put(doc("r")))]);
    let zz = h.commit(Some(r), vec![("q", Ch::Put(doc("Z")))]);
    let u = h.commit(Some(zz), vec![("g", Ch::Put(doc("u")))]);
    let y = h.commit(Some(u), vec![("h", Ch::Put(doc("Y")))]);
    let ww = h.commit(Some(y), vec![("q", Ch::Put(doc("W")))]);
    let a = h.commit(Some(ww), vec![("k", Ch::Put(doc("a")))]);
    let z2 = h.commit(Some(zz), vec![("m", Ch::Put(doc("Z2")))]);
    let y2 = h.commit(Some(y), vec![("n", Ch::Put(doc("Y2")))]);
    let mut ps = vec![z2, y2];
    trie::sorted_parents(&mut ps);
    let root = h.read()(&y2).and_then(|e| decode_entry(&e)).unwrap().root;
    let b = h.put(&derived_entry(root, &ps));
    {
        let read = h.read();
        let mut w = PfWalk::new(&read, None);
        assert_eq!(
            w.frontier_of("q", &[a, b]),
            Ok(vec![ww]),
            "fixture: held, Z is under W"
        );
    }
    h.store.remove(&u);
    let read = h.read();
    let mut w = PfWalk::new(&read, None);
    assert_eq!(w.frontier_of("q", &[a, b]), Err(PfStop::Shallow(y)));
}

/// ⛔ **A cover through a derived version whose parent is not held names that version** (§3.4's
/// `under`: *a parent not held: SHALLOW*, and the boundary is what a refusal names, §3.5).
/// Mutation (2026-12-20): `writing_under` extending with the parents unjudged → RED,
/// `Shallow(p2)`, the parent not held.
#[test]
fn perfile_a_cover_through_a_derived_version_whose_parent_is_not_held_names_it() {
    let h = Hist::new();
    let r = h.commit(None, vec![("f", Ch::Put(doc("r")))]);
    let p1 = h.commit(Some(r), vec![("f", Ch::Put(doc("1")))]);
    let p2 = h.commit(Some(r), vec![("g", Ch::Put(doc("2")))]);
    let d = h.go_in(&[p1, p2]);
    assert!(
        h.read()(&d)
            .and_then(|e| decode_entry(&e))
            .unwrap()
            .is_derived(),
        "fixture: two members go in to a derived version"
    );
    let other = h.commit(Some(r), vec![("h", Ch::Put(doc("o")))]);
    h.store.remove(&p2);
    let read = h.read();
    let mut w = PfWalk::new(&read, None);
    assert_eq!(w.cover(&[d, other]), Err(PfStop::Shallow(d)));
}

/// ⛔⛔ **REV-SHALLOW-RELATION-3, restated** (per-file Am. 14 §23.5; §23.2's third case). `w ← X ←
/// {a, b}`, `w` not held, map data. `f`: both changed `content` two ways, so the field merge leaves it
/// open over any base, and the boundary's binding as a one-member base decides it: open, its record
/// naming the two writes, the root a peer holding `w` computes. `h`: one head wrote it, that write.
/// `g`: neither did, the members' binding. Mutation (2026-12-20): `base_or_boundary` refusing a
/// boundary (step 1's `per_path_base`) → RED, `Shallow(X)`.
#[test]
fn perfile_rev_shallow_relation_3_completes_over_a_base_at_one_writing_boundary() {
    let h = Hist::new();
    let w = h.commit(None, vec![("f", Ch::Put(fields3(0, 0, 0)))]);
    let x = h.commit(
        Some(w),
        vec![("f", Ch::Put(fields3(1, 0, 0))), ("g", Ch::Put(doc("X")))],
    );
    let a = h.commit(
        Some(x),
        vec![("f", Ch::Put(fields3(2, 0, 0))), ("h", Ch::Put(doc("a")))],
    );
    let b = h.commit(Some(x), vec![("f", Ch::Put(fields3(3, 0, 0)))]);
    let deep = going_in(&h, &[a, b]).unwrap();
    assert_eq!(
        deep.1,
        vec!["f".to_string()],
        "fixture: content changed two ways, f open"
    );
    let we = h.read()(&w).unwrap();
    h.store.remove(&w);
    let shallow = going_in(&h, &[a, b]);
    assert_eq!(
        shallow,
        Ok(deep.clone()),
        "the shallow root is the deep one"
    );
    // Stored, as the operation stores it, still shallow.
    let d = h.go_in(&[a, b]);
    let rec = h.record(d, "f").expect("f's record");
    let mut named: Vec<Hash> = rec.frontier.iter().map(|(v, _)| *v).collect();
    named.sort();
    let mut two = vec![a, b];
    two.sort();
    assert_eq!(named, two, "its record names the two writes");
    assert_eq!(
        h.at(d, "h"),
        h.at(a, "h"),
        "a path one head wrote: that write"
    );
    assert_eq!(
        h.at(d, "g"),
        h.at(x, "g"),
        "a path neither wrote: the members' binding"
    );
    h.put(&we);
}

/// ⛔⛔ **REV-SHALLOW-BASE-AT-A-BOUNDARY** (per-file Am. 14 §23.5; §23.2's third case refusing). The
/// same heads changing different fields of `f` over `X`, in three deep histories one shallow view
/// cannot tell apart: `X` wrote `f` (deep: resolved); `X` binds what a sync merge field-merged from two
/// writes below it, with no record (arch's DAG; deep: open, a base of two); `X` binds what two
/// identical concurrent saves gave (deep: open). Under the default rule (`three-way`) and under
/// `keep-both`. The shallow peer refuses all six naming `X`, and once `w` is held again each gives the
/// deep peer's version. Mutations (2026-12-20): a resolved plan over a boundary kept, in `decide`'s
/// three-way arm → RED (`three-way`, histories 1 and 2 resolve shallow); in its keep-both arm → RED
/// (`keep-both`, the same).
#[test]
fn perfile_rev_shallow_base_at_a_boundary_refuses_where_the_field_merge_would_resolve() {
    let f4 =
        |c: i64, k1: i64, k2: i64, z: i64| rec(&[("content", c), ("k1", k1), ("k2", k2), ("z", z)]);
    let run = |history: u8, keep_both: bool| {
        let h = Hist::new();
        let mut first = vec![("f", Ch::Put(f4(0, 0, 0, 0)))];
        if keep_both {
            first.push((crate::merge::MERGE_RULE_PATH, Ch::Put(keep_both_rule())));
        }
        let r = h.commit(None, first);
        // What X binds at f; in history 0 X writes it, in 1 and 2 it binds w's.
        let (w, z) = match history {
            0 => (h.commit(Some(r), vec![("g", Ch::Put(doc("w")))]), 0),
            1 => {
                // Arch's DAG: two writes to different fields, field-merged by
                // a sync merge, which decides without a write or a record.
                let w1 = h.commit(Some(r), vec![("f", Ch::Put(f4(1, 0, 0, 0)))]);
                let w2 = h.commit(
                    Some(r),
                    vec![("f", Ch::Put(f4(0, 0, 0, 1))), ("g", Ch::Put(doc("w")))],
                );
                (h.go_in(&[w1, w2]), 1)
            }
            _ => {
                // Two identical concurrent saves.
                let w1 = h.commit(Some(r), vec![("f", Ch::Put(f4(1, 0, 0, 0)))]);
                let w2 = h.commit(
                    Some(r),
                    vec![("f", Ch::Put(f4(1, 0, 0, 0))), ("g", Ch::Put(doc("w")))],
                );
                (h.go_in(&[w1, w2]), 0)
            }
        };
        let x = h.commit(Some(w), vec![("f", Ch::Put(f4(1, 0, 0, z)))]);
        assert!(
            h.record(x, "f").is_none(),
            "history {history}, fixture: no record under X"
        );
        let a = h.commit(Some(x), vec![("f", Ch::Put(f4(1, 2, 0, z)))]);
        let b = h.commit(Some(x), vec![("f", Ch::Put(f4(1, 0, 3, z)))]);
        let deep = going_in(&h, &[a, b]).unwrap();
        let we = h.read()(&w).unwrap();
        h.store.remove(&w);
        let shallow = going_in(&h, &[a, b]);
        h.put(&we);
        (deep, shallow, going_in(&h, &[a, b]).unwrap(), x)
    };
    for keep_both in [false, true] {
        for (history, deep_open) in [(0u8, false), (1, true), (2, true)] {
            let (deep, shallow, deepened, x) = run(history, keep_both);
            let at = format!("keep-both {keep_both}, history {history}");
            assert_eq!(!deep.1.is_empty(), deep_open, "{at}, fixture: {deep:?}");
            assert_eq!(
                shallow,
                Err(PfStop::Shallow(x)),
                "{at}: no answer, naming X"
            );
            assert_eq!(deepened, deep, "{at}: deepened, the deep peer's version");
        }
    }
}

/// ⛔ **§23.2's descent test, its *no* at a boundary** (REV-SHALLOW-DESCENT-UNKNOWN's control): `u ←
/// x ← t`, `u` not held: `descends(x, t)` is *no*, since the line ends at `x` and `t` descends from
/// `x`; and `descends(t, x)` is *yes*. Mutation (2026-12-20): every line ending at a boundary read as
/// unanswered (`descends` not asking whether the target descends from it) → RED, `Unknown({x})`.
#[test]
fn perfile_a_descent_that_ends_at_a_boundary_the_target_descends_from_is_no() {
    let h = Hist::new();
    let u = h.commit(None, vec![("f", Ch::Put(doc("u")))]);
    let x = h.commit(Some(u), vec![("f", Ch::Put(doc("x")))]);
    let t = h.commit(Some(x), vec![("f", Ch::Put(doc("t")))]);
    h.store.remove(&u);
    let read = h.read();
    let mut w = PfWalk::new(&read, None);
    assert_eq!(w.descends(x, t), Ok(Descent::No));
    assert_eq!(w.descends(t, x), Ok(Descent::Yes));
}

/// ⛔ **§23.2's second case**: a boundary not superseded, every member of the cover descending from it
/// and binding one entity at `g`, none a record: that binding, with nothing below read. Where a member
/// does not descend from it, no answer naming the boundary. (A member that WRITES the path over the
/// boundary supersedes it: the first case, not this one.) Mutation (2026-12-20): `state_over`
/// refusing wherever the frontier walk met an open boundary → RED, `Shallow(X)` at `g`.
#[test]
fn perfile_a_state_over_an_open_boundary_every_member_descends_from_is_their_binding() {
    let h = Hist::new();
    let w = h.commit(None, vec![("g", Ch::Put(doc("w")))]);
    let x = h.commit(
        Some(w),
        vec![("g", Ch::Put(doc("X"))), ("k", Ch::Put(doc("X")))],
    );
    let a = h.commit(Some(x), vec![("k", Ch::Put(doc("a")))]);
    let b = h.commit(Some(x), vec![("k", Ch::Put(doc("b")))]);
    h.store.remove(&w);
    let read = h.read();
    let mut wk = PfWalk::new(&read, None);
    let roots: Vec<Hash> = [a, b].iter().map(|v| wk.entry(*v).unwrap().root).collect();
    let (_, st) = wk.state_over("g", &[a, b], &roots, None).unwrap();
    assert_eq!(st.bind, h.at(x, "g"), "the members' binding");
    assert!(st.record.is_none());
    drop(wk);
    let c = h.commit(None, vec![("g", Ch::Put(doc("c")))]);
    let read = h.read();
    let mut wk = PfWalk::new(&read, None);
    let rc = wk.entry(c).unwrap().root;
    let ra = wk.entry(a).unwrap().root;
    assert_eq!(
        wk.state_over("g", &[a, c], &[ra, rc], None)
            .map(|(_, st)| st.bind),
        Err(PfStop::Shallow(x)),
        "c does not descend from X: no answer"
    );
}

/// ⛔ **§23.3: of several boundaries a case failed on, the smallest as unsigned bytes**, a function of
/// the history and never of walk order: two heads, each over its own boundary, a path neither wrote,
/// in both byte orders of the two boundaries. Mutation (2026-12-20): `smallest` taking the largest →
/// RED in both orders.
#[test]
fn perfile_a_refusal_names_the_smallest_boundary_whichever_order() {
    let mut seen = Vec::new();
    for salt in ["one", "two", "three", "four"] {
        let h = Hist::new();
        let w1 = h.commit(None, vec![("g", Ch::Put(doc(&format!("w1{salt}"))))]);
        let x1 = h.commit(Some(w1), vec![("k", Ch::Put(doc(&format!("x1{salt}"))))]);
        let w2 = h.commit(None, vec![("g", Ch::Put(doc(&format!("w2{salt}"))))]);
        let x2 = h.commit(Some(w2), vec![("k", Ch::Put(doc(&format!("x2{salt}"))))]);
        h.store.remove(&w1);
        h.store.remove(&w2);
        let read = h.read();
        let mut wk = PfWalk::new(&read, None);
        let small = if x1.to_bytes() < x2.to_bytes() {
            x1
        } else {
            x2
        };
        assert_eq!(wk.frontier_of("g", &[x1, x2]), Err(PfStop::Shallow(small)));
        seen.push(x1.to_bytes() < x2.to_bytes());
    }
    assert!(
        seen.contains(&true) && seen.contains(&false),
        "fixture: both orders built"
    );
}

/// ⛔ **§23.2's third case on a peer's own road**: a handler handed a boundary's binding as its base
/// (§5.1, `base`) that resolves the path gives no answer, since a base of several would have left it
/// open. RELATION-3's shape, its merge open at `f`; a handler's resolution of `f` over it. Shallow: no
/// answer, naming `X`. Held: minted. Mutation (2026-12-20): `own_resolution` not asking where its
/// base stood → RED, `Ok(Some(_))` at the shallow peer.
#[test]
fn perfile_a_handlers_resolution_over_a_base_at_a_boundary_is_no_answer() {
    let h = Hist::new();
    let w = h.commit(None, vec![("f", Ch::Put(fields3(0, 0, 0)))]);
    let x = h.commit(Some(w), vec![("f", Ch::Put(fields3(1, 0, 0)))]);
    let a = h.commit(Some(x), vec![("f", Ch::Put(fields3(2, 0, 0)))]);
    let b = h.commit(Some(x), vec![("f", Ch::Put(fields3(3, 0, 0)))]);
    let d = h.go_in(&[a, b]);
    let resolved = h.put(&fields3(4, 0, 0));
    let mut f = vec![a, b];
    f.sort();
    let c = own::OwnCandidate {
        path: "f".into(),
        frontier: f,
        edits: Vec::new(),
        delete: false,
        base_members: 1,
        base: h.at(x, "f"),
    };
    let decisions = vec![(c, own::OwnDecision::Resolved(resolved))];
    let mint = |h: &Hist| {
        let read = h.read();
        let mut wk = PfWalk::new(&read, None);
        wk.own_resolution(d, &decisions).map(|o| o.is_some())
    };
    assert_eq!(
        mint(&h),
        Ok(true),
        "held: the handler's resolution is minted"
    );
    let we = h.read()(&w).unwrap();
    h.store.remove(&w);
    assert_eq!(
        mint(&h),
        Err(PfStop::Shallow(x)),
        "shallow: no answer, naming X"
    );
    h.put(&we);
}
