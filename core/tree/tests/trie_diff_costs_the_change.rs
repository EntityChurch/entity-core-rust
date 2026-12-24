//! ⛔ **A tree diff costs the change, not the tree** (per-file DRAFT 7 §12.1),
//! and it answers exactly what comparing every binding answers.
//!
//! - **The differential:** over random pairs of tries, small alphabets so
//!   buckets overflow into links at every depth, and pairs whose sizes differ
//!   by orders so one side holds a bucket where the other holds a link,
//!   `trie_diff_async` equals the diff of `collect_all_bindings_async`'s two
//!   maps, in both directions, against the empty trie, and against itself.
//! - **The cost:** one change in a 20,000-path trie reads two nodes per level
//!   it descends, never the tree.
//! - **A read it cannot make is no answer** (§13.1, §14.2): a node not held is
//!   `Incomplete`, naming the node that declares it, never a shorter diff.
//!
//! Mutations: a differing pair of links skipped as if equal → the
//! differential is RED; every position walked as a whole subtree → the cost
//! row is RED; a missing node read as an empty one → the incomplete rows are
//! RED.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};

use entity_entity::Entity;
use entity_hash::Hash;
use entity_store::{ContentStore, LoadFuture, MemoryContentStore, StoreError};
use entity_tree::trie::{
    build_trie, collect_all_bindings_async, trie_diff_async, TrieChange, TrieDiffError,
};

/// Counts every `load`, so a row can say how much of a trie a diff read.
struct Counting {
    inner: MemoryContentStore,
    loads: AtomicUsize,
}

impl ContentStore for Counting {
    fn put(&self, entity: Entity) -> Result<Hash, StoreError> {
        self.inner.put(entity)
    }
    fn has(&self, hash: &Hash) -> bool {
        self.inner.has(hash)
    }
    fn header(&self, hash: &Hash) -> Option<entity_store::Header> {
        self.inner.header(hash)
    }
    fn load<'a>(&'a self, hash: &'a Hash) -> LoadFuture<'a> {
        self.loads.fetch_add(1, Ordering::Relaxed);
        self.inner.load(hash)
    }
    fn remove(&self, hash: &Hash) -> bool {
        self.inner.remove(hash)
    }
    fn len(&self) -> usize {
        self.inner.len()
    }
}

fn counting() -> Counting {
    Counting {
        inner: MemoryContentStore::new(),
        loads: AtomicUsize::new(0),
    }
}

fn value(n: u64) -> Hash {
    Entity::new(
        "app/trie-diff/value",
        entity_ecf::to_ecf(&entity_ecf::integer(n as i64)),
    )
    .unwrap()
    .content_hash
}

/// What a declarer looks like to a row: any hash the walk did not invent.
fn declarer(tag: &str) -> Hash {
    Entity::new(
        "app/trie-diff/declarer",
        entity_ecf::to_ecf(&entity_ecf::text(tag)),
    )
    .unwrap()
    .content_hash
}

/// xorshift64*: rows need reproducible draws, not a dependency.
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

fn random_map(rng: &mut Rng, size: u64, alphabet: u64) -> BTreeMap<String, Hash> {
    (0..size)
        .map(|_| {
            (
                format!("d{}/f{}", rng.below(8), rng.below(alphabet)),
                value(rng.below(5)),
            )
        })
        .collect()
}

/// Comparing every binding: the answer the diff must equal.
fn naive(a: &BTreeMap<String, Hash>, b: &BTreeMap<String, Hash>) -> BTreeMap<String, TrieChange> {
    let mut out = BTreeMap::new();
    for k in a.keys().chain(b.keys()) {
        let (x, y) = (a.get(k).copied(), b.get(k).copied());
        if x != y {
            out.insert(k.clone(), (x, y));
        }
    }
    out
}

fn root(store: &dyn ContentStore, m: &BTreeMap<String, Hash>) -> Option<Hash> {
    (!m.is_empty()).then(|| build_trie(store, m).unwrap())
}

async fn diff(
    store: &dyn ContentStore,
    a: Option<Hash>,
    b: Option<Hash>,
) -> BTreeMap<String, TrieChange> {
    trie_diff_async(store, a, declarer("a"), b, declarer("b"))
        .await
        .unwrap()
}

#[tokio::test]
async fn the_diff_answers_what_comparing_every_binding_answers() {
    let store = MemoryContentStore::new();
    let mut checked = 0;
    for seed in 1..=300u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let alphabet = [4, 40, 400, 4000][rng.below(4) as usize];
        let n = rng.below(600);
        let a = random_map(&mut rng, n, alphabet);
        // b: a edited (changed, removed, added), or an unrelated draw whose
        // size differs by orders, so a bucket meets a link at one position.
        let b = if rng.below(3) == 0 {
            let n = rng.below(40);
            random_map(&mut rng, n, alphabet)
        } else {
            let mut b = a.clone();
            for _ in 0..rng.below(30) {
                let k = format!("d{}/f{}", rng.below(8), rng.below(alphabet));
                match rng.below(3) {
                    0 => {
                        b.remove(&k);
                    }
                    _ => {
                        b.insert(k, value(rng.below(5)));
                    }
                }
            }
            b
        };
        let (ra, rb) = (root(&store, &a), root(&store, &b));
        // The maps the walk reads back, so the row compares the tries' own
        // contents rather than the maps it built them from.
        let read = |r: Option<Hash>| {
            let store = &store;
            async move {
                match r {
                    Some(r) => collect_all_bindings_async(store, r).await.unwrap(),
                    None => BTreeMap::new(),
                }
            }
        };
        let (wa, wb) = (read(ra).await, read(rb).await);
        assert_eq!(wa, a, "seed {seed}: the trie holds what it was built from");
        let want = naive(&wa, &wb);
        assert_eq!(diff(&store, ra, rb).await, want, "seed {seed}: a → b");
        let back: BTreeMap<_, _> = want
            .iter()
            .map(|(k, (x, y))| (k.clone(), (*y, *x)))
            .collect();
        assert_eq!(diff(&store, rb, ra).await, back, "seed {seed}: b → a");
        assert_eq!(
            diff(&store, None, rb).await,
            naive(&BTreeMap::new(), &wb),
            "seed {seed}: ∅ → b"
        );
        assert_eq!(
            diff(&store, ra, None).await,
            naive(&wa, &BTreeMap::new()),
            "seed {seed}: a → ∅"
        );
        assert!(diff(&store, ra, ra).await.is_empty(), "seed {seed}: a → a");
        checked += want.len();
    }
    assert!(
        checked > 3000,
        "the draws must change enough paths to mean something: {checked}"
    );
}

#[tokio::test]
async fn one_change_in_twenty_thousand_paths_reads_two_nodes_a_level() {
    let store = counting();
    let base: BTreeMap<String, Hash> = (0..20_000u64)
        .map(|i| (format!("tree/{:02}/file-{i:05}", i % 97), value(i % 7)))
        .collect();
    let ra = build_trie(&store, &base).unwrap();
    let nodes = entity_tree::trie::collect_node_closure_async(&store, ra)
        .await
        .unwrap()
        .len();

    let edits: [(&str, Option<Hash>); 3] = [
        ("tree/03/file-00003", Some(value(100))), // a changed binding
        ("tree/03/file-00003", None),             // a removed one
        ("tree/new/file", Some(value(101))),      // an added one
    ];
    for (path, to) in edits {
        let mut b = base.clone();
        match to {
            Some(v) => {
                b.insert(path.to_string(), v);
            }
            None => {
                b.remove(path);
            }
        }
        let rb = build_trie(&store, &b).unwrap();
        store.loads.store(0, Ordering::Relaxed);
        let got = diff(&store, Some(ra), Some(rb)).await;
        let read = store.loads.load(Ordering::Relaxed);
        assert_eq!(got, naive(&base, &b), "{path}: the one change");
        // A 20,000-path HAMT of width 32 is about four levels deep; a diff
        // reads both tries' nodes along one path, plus at most the one
        // subtree a bucket/link boundary moved (a split or a collapse).
        assert!(
            read <= 16,
            "{path}: one change read {read} nodes of a {nodes}-node trie: the diff walked the \
             tree, not the change (§12.1)"
        );
        assert!(nodes > 500, "the trie is big enough to tell: {nodes}");
    }
}

#[tokio::test]
async fn a_node_not_held_is_no_answer_and_names_what_declares_it() {
    let store = MemoryContentStore::new();
    let a: BTreeMap<String, Hash> = (0..2_000u64)
        .map(|i| (format!("p/{i:04}"), value(i)))
        .collect();
    let mut b = a.clone();
    b.insert("p/0007".into(), value(9_999));
    let (ra, rb) = (
        build_trie(&store, &a).unwrap(),
        build_trie(&store, &b).unwrap(),
    );

    // A root not held: the cut point is what declared the root.
    let missing_root = declarer("not a node anybody holds");
    match trie_diff_async(
        &store,
        Some(missing_root),
        declarer("va"),
        Some(rb),
        declarer("vb"),
    )
    .await
    {
        Err(TrieDiffError::Incomplete(w)) => {
            assert_eq!(w.missing_hash, missing_root);
            assert_eq!(
                w.declared_by,
                declarer("va"),
                "a root is declared by its version"
            );
        }
        other => panic!("a root not held must be Incomplete, got {other:?}"),
    }

    // An inner node of b on the changed path, removed: the cut point is the
    // node of b whose link names it.
    // The closure names leaf values too; only the nodes the store holds are nodes.
    let nodes_of = |r: Hash| {
        let store = &store;
        async move {
            let mut out = Vec::new();
            for h in entity_tree::trie::collect_node_closure_async(store, r)
                .await
                .unwrap()
            {
                if let Some(n) = entity_tree::trie::load_trie_node_async(store, h)
                    .await
                    .unwrap()
                {
                    out.push((h, n));
                }
            }
            out
        }
    };
    let in_a: std::collections::HashSet<Hash> =
        nodes_of(ra).await.into_iter().map(|(h, _)| h).collect();
    let b_nodes = nodes_of(rb).await;
    let gone = b_nodes
        .iter()
        .map(|(h, _)| *h)
        .find(|h| !in_a.contains(h) && *h != rb)
        .expect("the change rewrote a node below the root");
    let parent = b_nodes
        .iter()
        .find(|(_, n)| n.data.contains(&entity_tree::trie::Entry::Link(gone)))
        .map(|(h, _)| *h)
        .expect("some node of b links the removed node");
    assert!(store.remove(&gone));
    match trie_diff_async(&store, Some(ra), declarer("va"), Some(rb), declarer("vb")).await {
        Err(TrieDiffError::Incomplete(w)) => {
            assert_eq!(w.missing_hash, gone);
            assert_eq!(
                w.declared_by, parent,
                "§14.2: declared_by is the node that declares it"
            );
        }
        Ok(d) => panic!(
            "a node not held answered a diff of {} paths: a shorter diff",
            d.len()
        ),
        Err(other) => panic!("expected Incomplete, got {other}"),
    }
}
