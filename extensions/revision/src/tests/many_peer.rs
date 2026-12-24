//! ⛔ **Our many-peer harness** (per-file DRAFT 7 §8's *Many-peer* rows, §14.6's fold condition:
//! *"the second kernel's own many-peer harness reports K5 at S14/`manual` and S16, and K3 at S5/5
//! and S8"*). Run by `make harness`; `#[ignore]`d, so `make test` stays bounded.
//!
//! **Peers.** N `RevisionHandler`s over their own stores in one process, each following the
//! others by real `pull`s over an in-process wire, every write a real live-tree put (or remove)
//! and `commit`. A round runs every peer's actions concurrently: each peer's own actions in order,
//! different peers interleaved. **Latency is a seeded number of `yield_now`s** at each wire hop and
//! between actions, and every future is polled in a fixed order ([`join_all`]), so a seed is the
//! whole schedule: a run reproduces from its seed, and the report says whether it did.
//!
//! ⭐ **The checker is independent of the kernel's merge** (§14.6: *"built to §2.2's supersession
//! rule and §2.3's display from the text"*). It shares the version decoder and the trie reader
//! (format code) and nothing that merges, places or decides. Read from each peer's DAG and trie
//! after every operation at that peer, never from what the harness wrote or a parent showed (go's
//! two checker holes, §14.1):
//! - **a write** is a version with one parent (or none) binding, at `p` or at a member of `p`'s
//!   unit (its record, a kept copy), something other than its parent binds there (§2.1, §4,
//!   §10.5: present and different; an omission writes nothing). Its entity at `p` is what it binds
//!   there, **or, where it omits `p`, its parent's binding** (DRAFT 8 §15.3: a kernel that drops
//!   `p` in the version that touched its copy shows as a lost write, never as a held one).
//! - **A version with more parents** writes wherever it differs from the sync merge of its parents
//!   (§15.3), which a checker that merges nothing cannot compute. What it reads instead is the one
//!   mark such a difference leaves: **`p` is written where the version binds the marker at
//!   `.conflicts/{p}`** (§15.2: a derived root binds no marker there, and a merge a person asks for
//!   binds it at every unit it decides, §5). Everywhere else it writes nothing — under 3.21 that
//!   is the claim under test.
//! - **superseded** at a peer: that peer's history holds another write to `p` whose version
//!   descends from this one (plain ancestry, §2.2).
//! - **held** at a peer: its head binds the write's entity at `p` (the marker for a delete), or
//!   at the kept-copy name of `p` for that entity (§2.3), or its record at `.conflicts/{p}` names
//!   the write's version (§4).
//! - **K5**: a write in a peer's history neither superseded nor held there. **K3**: after a
//!   settle, peers that are connected end on different heads. **K4**: after a settle, a peer
//!   whose history lacks a write some peer committed (it guards K5 from being vacuous).
//!   **silent**: any operation that did not answer `200`.

#![cfg(test)]

use super::*;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;
use std::task::Poll;

// ---------------------------------------------------------------------------
// The schedule: a seeded generator, latency, and a fixed-order join
// ---------------------------------------------------------------------------

/// splitmix64: small, and the same sequence everywhere.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        if n == 0 {
            0
        } else {
            self.next() % n
        }
    }
}

type Lat = Arc<std::sync::Mutex<Rng>>;

async fn lag(n: u64) {
    for _ in 0..n {
        tokio::task::yield_now().await;
    }
}

fn boxed<'a>(f: impl Future<Output = ()> + 'a) -> Pin<Box<dyn Future<Output = ()> + 'a>> {
    Box::pin(f)
}

/// Polls every future in index order each time any is woken, so the interleaving is a function
/// of the futures alone (no spawn, no scheduler choice).
async fn join_all<'a, T>(mut futs: Vec<Pin<Box<dyn Future<Output = T> + 'a>>>) -> Vec<T> {
    let mut out: Vec<Option<T>> = futs.iter().map(|_| None).collect();
    std::future::poll_fn(|cx| {
        let mut pending = false;
        for (i, f) in futs.iter_mut().enumerate() {
            if out[i].is_none() {
                match f.as_mut().poll(cx) {
                    Poll::Ready(v) => out[i] = Some(v),
                    Poll::Pending => pending = true,
                }
            }
        }
        if pending {
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    })
    .await;
    out.into_iter().map(Option::unwrap).collect()
}

// ---------------------------------------------------------------------------
// A peer
// ---------------------------------------------------------------------------

struct Peer {
    i: usize,
    /// The name others pull this peer by: a canonical peer id of its own, so each remote
    /// pointer (`since`'s default) is this peer's.
    id: String,
    h: Arc<RevisionHandler>,
    s: Arc<MemoryContentStore>,
    l: Arc<MemoryLocationIndex>,
}

fn live_path(rel: &str) -> String {
    format!("/{}/data/{rel}", test_peer_id())
}

impl Peer {
    fn new(i: usize) -> Peer {
        let (s, l) = make_stores();
        Peer {
            i,
            id: entity_crypto::Keypair::from_seed([100 + i as u8; 32])
                .peer_id()
                .as_str()
                .to_string(),
            h: Arc::new(make_handler(s.clone(), l.clone())),
            s,
            l,
        }
    }
    fn head(&self) -> Option<Hash> {
        self.l
            .get(&rev_head_path(&test_peer_id(), &test_ph("data/")))
    }
    fn get(&self, h: &Hash) -> Option<Entity> {
        self.s.load_now(h).and_then(|r| r.ok()).flatten()
    }
    fn put_live(&self, rel: &str, e: Entity) -> Hash {
        let h = self.s.put(e).unwrap();
        self.l.set(&live_path(rel), h);
        h
    }
    async fn commit(&self) -> HandlerResult {
        self.h
            .handle(&owner_ctx("commit", make_params("data/", vec![])))
            .await
            .unwrap()
    }
    /// `pull` from `from`; `asked`, a per-call `strategy` (§5: a merge a person asks for).
    async fn pull(&self, from: &Peer, lat: &Lat, asked: Option<&str>) -> HandlerResult {
        let other = from.h.clone();
        let lat = lat.clone();
        let wire: entity_handler::ExecuteFn = Arc::new(move |_h, op, params, _o| {
            let other = other.clone();
            let lat = lat.clone();
            Box::pin(async move {
                let n = lat.lock().unwrap().below(4);
                lag(n).await;
                let r = other.handle(&owner_ctx(&op, params)).await;
                let n = lat.lock().unwrap().below(4);
                lag(n).await;
                r
            })
        });
        let mut members = vec![("remote", entity_ecf::text(&from.id))];
        members.extend(asked.map(|s| ("strategy", entity_ecf::text(s))));
        let mut ctx = owner_ctx("pull", make_params("data/", members));
        ctx.execute_fn = Some(wire);
        self.h.handle(&ctx).await.unwrap()
    }
}

fn text_entity(s: &str) -> Entity {
    Entity::new("test/type", entity_ecf::to_ecf(&entity_ecf::text(s))).unwrap()
}

fn rule_entity(strategy: &str, deletion: Option<&str>) -> Entity {
    let mut m = vec![
        (entity_ecf::text("pattern"), entity_ecf::text("*")),
        (entity_ecf::text("strategy"), entity_ecf::text(strategy)),
    ];
    if let Some(d) = deletion {
        m.push((entity_ecf::text("deletion_resolution"), entity_ecf::text(d)));
    }
    Entity::new(
        entity_types::TYPE_REVISION_MERGE_RULE,
        entity_ecf::to_ecf(&ciborium::Value::Map(vec![(
            entity_ecf::text("rules"),
            ciborium::Value::Array(vec![ciborium::Value::Map(m)]),
        )])),
    )
    .unwrap()
}

fn short(h: &Hash) -> String {
    h.digest()[..4].iter().map(|b| format!("{b:02x}")).collect()
}

// ---------------------------------------------------------------------------
// The checker, from the text
// ---------------------------------------------------------------------------

const RECORDS: &str = ".conflicts/";
const COPY_MARK: &str = ".keep-both-";

/// §2.3's kept-copy name (landed H-8 item 4), written here from the text:
/// `{stem}.keep-both-{hex8}{ext}`, `{ext}` the last segment's final `.`-suffix unless that `.` is
/// its first character, `hex8` the first four bytes of the entity's digest.
fn copy_name(p: &str, entity: &Hash) -> String {
    let hex8 = short(entity);
    let (dir, seg) = match p.rfind('/') {
        Some(i) => p.split_at(i + 1),
        None => ("", p),
    };
    match seg.rfind('.') {
        Some(i) if i > 0 => format!("{dir}{}{COPY_MARK}{hex8}{}", &seg[..i], &seg[i..]),
        _ => format!("{p}{COPY_MARK}{hex8}"),
    }
}

/// The path a kept-copy name was made from (the name read backwards).
fn copy_of(q: &str) -> Option<String> {
    let (dir, seg) = match q.rfind('/') {
        Some(i) => q.split_at(i + 1),
        None => ("", q),
    };
    let i = seg.find(COPY_MARK)?;
    let hex = seg.get(i + COPY_MARK.len()..i + COPY_MARK.len() + 8)?;
    (i > 0 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| format!("{dir}{}{}", &seg[..i], &seg[i + COPY_MARK.len() + 8..]))
}

/// The unit a binding belongs to (§4): `p` for `p`, `.conflicts/{p}` and `p`'s kept copies.
fn unit_of(k: &str) -> String {
    if let Some(p) = k.strip_prefix(RECORDS) {
        p.to_string()
    } else {
        copy_of(k).unwrap_or_else(|| k.to_string())
    }
}

/// The versions a conflict record names (§4: *"naming each frontier write's version"*). Its own
/// decoder: `{frontier: [{version: bstr, ..}], ..}` (`PF-RECORD-SHAPE`'s interim shape).
fn record_names(e: &Entity) -> Option<Vec<Hash>> {
    if e.entity_type != "system/revision/conflict" {
        return None;
    }
    let v: ciborium::Value = ciborium::from_reader(e.data.as_slice()).ok()?;
    let get = |m: &[(ciborium::Value, ciborium::Value)], k: &str| {
        m.iter()
            .find(|(key, _)| key.as_text() == Some(k))
            .map(|(_, v)| v.clone())
    };
    let mut out = Vec::new();
    for item in get(v.as_map()?, "frontier")?.as_array()? {
        let b = get(item.as_map()?, "version")?;
        out.push(Hash::from_bytes(b.as_bytes()?).ok()?);
    }
    Some(out)
}

/// One write: version, path, and the entity the version binds at the path (the marker for a
/// delete; `None` where a unit member changed and the path is unbound).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Write {
    v: Hash,
    p: String,
    e: Option<Hash>,
}

#[derive(Debug, Clone)]
struct Lost {
    peer: usize,
    w: Write,
    trace: String,
}

/// Caches what is content-addressed (a root's bindings, a version's writes), shared by every
/// peer: the same hash means the same answer everywhere.
#[derive(Default)]
struct Checker {
    trees: HashMap<Hash, Rc<BTreeMap<String, Hash>>>,
    writes: HashMap<Hash, Rc<Vec<Write>>>,
}

impl Checker {
    fn tree(&mut self, peer: &Peer, root: Hash) -> Rc<BTreeMap<String, Hash>> {
        self.trees
            .entry(root)
            .or_insert_with(|| {
                let read = |h: &Hash| peer.get(h);
                Rc::new(trie::collect_all_bindings_with(&read, root))
            })
            .clone()
    }

    fn entry(peer: &Peer, v: &Hash) -> Result<crate::dag::RevisionEntryData, String> {
        peer.get(v)
            .and_then(|e| crate::dag::decode_revision_entry(&e))
            .ok_or_else(|| format!("p{} holds no version {}", peer.i, short(v)))
    }

    /// Every version reachable from `head`, with its parents.
    fn history(peer: &Peer, head: Hash) -> Result<BTreeMap<Hash, Vec<Hash>>, String> {
        let mut out = BTreeMap::new();
        let mut stack = vec![head];
        while let Some(v) = stack.pop() {
            if out.contains_key(&v) {
                continue;
            }
            let e = Self::entry(peer, &v)?;
            stack.extend(e.parents.iter().copied());
            out.insert(v, e.parents);
        }
        Ok(out)
    }

    fn writes_of(
        &mut self,
        peer: &Peer,
        v: Hash,
        parents: &[Hash],
    ) -> Result<Rc<Vec<Write>>, String> {
        if let Some(w) = self.writes.get(&v) {
            return Ok(w.clone());
        }
        let after = self.tree(peer, Self::entry(peer, &v)?.root);
        let w: Vec<Write> = match parents {
            [] | [_] => {
                let before = match parents.first() {
                    Some(p) => self.tree(peer, Self::entry(peer, p)?.root),
                    None => Rc::default(),
                };
                let mut units = BTreeSet::new();
                for (k, h) in after.iter() {
                    if before.get(k) != Some(h) {
                        units.insert(unit_of(k));
                    }
                }
                units
                    .into_iter()
                    .map(|p| Write {
                        v,
                        e: after.get(&p).or_else(|| before.get(&p)).copied(),
                        p,
                    })
                    .collect()
            }
            _ => {
                let marker = entity_entity::canonical_deletion_marker_hash();
                after
                    .iter()
                    .filter(|(k, h)| k.starts_with(RECORDS) && **h == marker)
                    .map(|(k, _)| {
                        let p = unit_of(k);
                        Write {
                            v,
                            e: after.get(&p).copied(),
                            p,
                        }
                    })
                    .collect()
            }
        };
        let w = Rc::new(w);
        self.writes.insert(v, w.clone());
        Ok(w)
    }

    /// K5 at one peer: every write its history holds that is neither superseded nor held.
    fn lost_at(&mut self, peer: &Peer) -> Result<Vec<Lost>, String> {
        let Some(head) = peer.head() else {
            return Ok(Vec::new());
        };
        let hist = Self::history(peer, head)?;
        let mut by_path: BTreeMap<String, Vec<Write>> = BTreeMap::new();
        for (v, parents) in &hist {
            for w in self.writes_of(peer, *v, parents)?.iter() {
                by_path.entry(w.p.clone()).or_default().push(w.clone());
            }
        }
        let shown = self.tree(peer, Self::entry(peer, &head)?.root);
        let marker = entity_entity::canonical_deletion_marker_hash();
        let mut lost = Vec::new();
        for (p, ws) in &by_path {
            let record = shown
                .get(&format!("{RECORDS}{p}"))
                .and_then(|r| peer.get(r))
                .and_then(|e| record_names(&e))
                .unwrap_or_default();
            for w in ws {
                let held = shown.get(p).copied() == w.e
                    || w.e
                        .is_some_and(|e| e != marker && shown.get(&copy_name(p, &e)) == Some(&e))
                    || record.contains(&w.v);
                if held {
                    continue;
                }
                let superseded = ws.iter().any(|o| o.v != w.v && descends(&hist, o.v, w.v));
                if !superseded {
                    lost.push(Lost {
                        peer: peer.i,
                        w: w.clone(),
                        trace: trace(peer, &hist, ws, &shown, p, head),
                    });
                }
            }
        }
        Ok(lost)
    }
}

/// `a` descends from `b` (strictly), by parents within `hist`.
fn descends(hist: &BTreeMap<Hash, Vec<Hash>>, a: Hash, b: Hash) -> bool {
    let mut seen = BTreeSet::new();
    let mut stack: Vec<Hash> = hist.get(&a).cloned().unwrap_or_default();
    while let Some(v) = stack.pop() {
        if v == b {
            return true;
        }
        if seen.insert(v) {
            stack.extend(hist.get(&v).into_iter().flatten().copied());
        }
    }
    false
}

/// The path's whole history at the peer, for a K5 report (§14.1: print it, the red run's trace
/// did not follow the record path).
fn trace(
    peer: &Peer,
    hist: &BTreeMap<Hash, Vec<Hash>>,
    ws: &[Write],
    shown: &BTreeMap<String, Hash>,
    p: &str,
    head: Hash,
) -> String {
    let mut s = format!(
        "  p{} head {} ({} versions)\n",
        peer.i,
        short(&head),
        hist.len()
    );
    for w in ws {
        let parents: Vec<String> = hist[&w.v].iter().map(short).collect();
        s += &format!(
            "    write {} parents [{}] binds {}\n",
            short(&w.v),
            parents.join(","),
            w.e.as_ref().map_or("-".into(), short)
        );
    }
    for (k, h) in shown {
        if unit_of(k) == p {
            s += &format!("    head binds {k} = {}\n", short(h));
        }
    }
    s
}

// ---------------------------------------------------------------------------
// Scenarios
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum Overlap {
    /// A write picks a shared path half the time, else one of its own.
    Mixed,
    /// Every write is to one path.
    SamePath,
}

#[derive(Clone)]
struct Scenario {
    id: &'static str,
    n: usize,
    writers: Option<Vec<usize>>,
    rounds: usize,
    per_round: usize,
    overlap: Overlap,
    /// The last writer deletes the path on odd rounds (S16).
    deletes: bool,
    /// A round's pull asks a per-call `strategy` one time in three, `source-wins` or
    /// `target-wins` by the seed (§5); the settle never asks (a follow goes in by §3 alone).
    asks: bool,
    strategy: &'static str,
    deletion: Option<&'static str>,
    /// Rounds at which the edges between the two sides are cut, then restored.
    cut: Option<(usize, usize, Vec<usize>)>,
}

/// The catalog's scenarios the fold condition names (go's `scenario_catalog_test.go` sizes).
fn catalog() -> Vec<Scenario> {
    let s = |id, n, rounds, per_round, overlap| Scenario {
        id,
        n,
        writers: None,
        rounds,
        per_round,
        overlap,
        deletes: false,
        asks: false,
        strategy: "keep-both",
        deletion: None,
        cut: None,
    };
    let s14 = Scenario {
        writers: Some(vec![0, 2]),
        ..s("S14", 4, 5, 1, Overlap::SamePath)
    };
    vec![
        s("S5/3", 3, 4, 2, Overlap::Mixed),
        s("S5/5", 5, 4, 2, Overlap::Mixed),
        Scenario {
            cut: Some((1, 4, vec![0, 1])),
            ..s("S8", 4, 5, 2, Overlap::Mixed)
        },
        s14.clone(),
        Scenario {
            id: "S14/manual",
            rounds: 6,
            strategy: "manual",
            ..s14.clone()
        },
        Scenario {
            id: "S16",
            rounds: 6,
            strategy: "manual",
            deletion: Some("three-way-fallthrough"),
            deletes: true,
            ..s14.clone()
        },
        // §5 harnessed: S14 under `manual`, its round pulls sometimes a merge a person asks for.
        Scenario {
            id: "S14/asked",
            rounds: 6,
            strategy: "manual",
            asks: true,
            ..s14
        },
    ]
}

#[derive(Default)]
struct Run {
    k3: bool,
    k4: Vec<String>,
    k5: Vec<Lost>,
    silent: Vec<String>,
    writes: usize,
    versions: usize,
    heads: Vec<Option<Hash>>,
    error: Option<String>,
}

impl Run {
    fn red(&self) -> bool {
        self.k3
            || !self.k4.is_empty()
            || !self.k5.is_empty()
            || !self.silent.is_empty()
            || self.error.is_some()
    }
}

struct Ctx<'a> {
    peers: &'a [Peer],
    checker: RefCell<Checker>,
    run: RefCell<Run>,
    lat: Lat,
    committed: RefCell<BTreeSet<Hash>>,
}

impl Ctx<'_> {
    fn check(&self, peer: &Peer, when: &str) {
        match self.checker.borrow_mut().lost_at(peer) {
            Ok(lost) => {
                let mut run = self.run.borrow_mut();
                for mut l in lost {
                    if !run.k5.iter().any(|x| x.peer == l.peer && x.w == l.w) {
                        l.trace = format!("  {when}\n{}", l.trace);
                        run.k5.push(l);
                    }
                }
            }
            Err(e) => self.run.borrow_mut().error = Some(format!("{when}: {e}")),
        }
    }
    fn silent(&self, what: String, r: &HandlerResult) {
        if r.status != STATUS_OK {
            let said = entity_handler::decode_error_entity(&r.result);
            self.run
                .borrow_mut()
                .silent
                .push(format!("{what}: {} {said:?}", r.status));
        }
    }
    /// `MANY_PEER_TRACE=1`: every operation, in the order it completed.
    fn trace(&self, line: impl FnOnce() -> String) {
        if std::env::var_os("MANY_PEER_TRACE").is_some_and(|v| !v.is_empty()) {
            println!("    {}", line());
        }
    }
    async fn pull(&self, i: usize, j: usize, when: &str, asked: Option<&str>) -> bool {
        let before = self.peers[i].head();
        let r = self.peers[i].pull(&self.peers[j], &self.lat, asked).await;
        self.trace(|| {
            let h = |x: Option<Hash>| x.as_ref().map_or("-".into(), short);
            format!(
                "{when} p{i}<-p{j} pull{} {} · head {} -> {} (p{j} at {})",
                asked.map(|s| format!(" ({s})")).unwrap_or_default(),
                r.status,
                h(before),
                h(self.peers[i].head()),
                h(self.peers[j].head())
            )
        });
        self.silent(format!("{when} p{i}<-p{j} pull"), &r);
        self.check(&self.peers[i], &format!("{when} after p{i}<-p{j}"));
        self.peers[i].head() != before
    }
    async fn write(&self, i: usize, rel: &str, body: Option<String>, when: &str) {
        let peer = &self.peers[i];
        match &body {
            Some(b) => {
                peer.put_live(rel, text_entity(b));
            }
            None => {
                peer.l.remove(&live_path(rel));
            }
        }
        let before = peer.head();
        let r = peer.commit().await;
        self.trace(|| {
            let h = |x: Option<Hash>| x.as_ref().map_or("-".into(), short);
            format!(
                "{when} p{i} commit {rel} {} · head {} -> {}",
                r.status,
                h(before),
                h(peer.head())
            )
        });
        self.silent(format!("{when} p{i} commit {rel}"), &r);
        if r.status == STATUS_OK && peer.head() != before {
            self.run.borrow_mut().writes += 1;
            self.committed
                .borrow_mut()
                .insert(extract_version_hash(&r.result));
        }
        self.check(peer, &format!("{when} after p{i} writes {rel}"));
    }
}

enum Act {
    Write(String, Option<String>),
    Pull(usize, Option<&'static str>),
}

async fn run_scenario(sc: &Scenario, seed: u64) -> Run {
    let peers: Vec<Peer> = (0..sc.n).map(Peer::new).collect();
    let mut rng = Rng(seed);
    let ctx = Ctx {
        peers: &peers,
        checker: RefCell::default(),
        run: RefCell::default(),
        lat: Arc::new(std::sync::Mutex::new(Rng(seed ^ 0x5eed))),
        committed: RefCell::default(),
    };
    // The base: the rule, at peer 0, which every peer takes in.
    peers[0].put_live(
        crate::merge::MERGE_RULE_PATH,
        rule_entity(sc.strategy, sc.deletion),
    );
    let cx = &ctx;
    let r = peers[0].commit().await;
    cx.silent("base commit".into(), &r);
    for i in 1..sc.n {
        cx.pull(i, 0, "base", None).await;
    }
    let writers: Vec<usize> = sc.writers.clone().unwrap_or_else(|| (0..sc.n).collect());
    let mut cut: BTreeSet<(usize, usize)> = BTreeSet::new();
    for round in 0..sc.rounds {
        if let Some((at, restore, side)) = &sc.cut {
            let pairs = (0..sc.n)
                .flat_map(|a| (0..sc.n).map(move |b| (a, b)))
                .filter(|(a, b)| side.contains(a) != side.contains(b));
            if round == *at {
                cut.extend(pairs);
            } else if round == *restore {
                cut.clear();
            }
        }
        // Each peer's actions for the round, at seeded times.
        let mut plans: Vec<Vec<(u64, usize, Act)>> = (0..sc.n).map(|_| Vec::new()).collect();
        for (wi, &i) in writers.iter().enumerate() {
            for k in 0..sc.per_round {
                let rel = match sc.overlap {
                    Overlap::SamePath => "shared/s0.txt".to_string(),
                    Overlap::Mixed if rng.below(2) == 0 => format!("shared/s{}.txt", rng.below(2)),
                    Overlap::Mixed => format!("own/p{i}/r{round}k{k}.txt"),
                };
                let delete = sc.deletes && wi == writers.len() - 1 && round % 2 == 1;
                let body = (!delete).then(|| format!("p{i} round {round} write {k} ({seed})"));
                let (t, seq) = (rng.below(3), plans[i].len());
                plans[i].push((t, seq, Act::Write(rel, body)));
            }
        }
        for (i, plan) in plans.iter_mut().enumerate() {
            for j in (0..sc.n).filter(|&j| j != i && !cut.contains(&(i, j))) {
                for _ in 0..1 + rng.below(2) {
                    let (t, seq) = (rng.below(24), plan.len());
                    // Drawn only where the scenario asks: every other scenario's
                    // schedule, and so its seeds, is unchanged.
                    let asked = match sc.asks.then(|| rng.below(6)) {
                        Some(0) => Some("source-wins"),
                        Some(1) => Some("target-wins"),
                        _ => None,
                    };
                    plan.push((t, seq, Act::Pull(j, asked)));
                }
            }
            plan.sort_by_key(|(t, s, _)| (*t, *s));
        }
        let tasks: Vec<Pin<Box<dyn Future<Output = ()> + '_>>> = plans
            .into_iter()
            .enumerate()
            .map(|(i, plan)| {
                boxed(async move {
                    let mut now = 0;
                    for (t, _, act) in plan {
                        lag(t - now).await;
                        now = t;
                        let when = format!("round {round}");
                        match act {
                            Act::Write(rel, body) => cx.write(i, &rel, body, &when).await,
                            Act::Pull(j, asked) => {
                                cx.pull(i, j, &when, asked).await;
                            }
                        }
                    }
                })
            })
            .collect();
        join_all(tasks).await;
    }
    // Settle: every edge, one at a time, until no head moves.
    let mut settled = false;
    for _ in 0..12 {
        let mut moved = false;
        for i in 0..sc.n {
            for j in (0..sc.n).filter(|&j| j != i) {
                moved |= cx.pull(i, j, "settle", None).await;
            }
        }
        if !moved {
            settled = true;
            break;
        }
    }
    for p in &peers {
        cx.check(p, "after the settle");
    }
    let heads: Vec<Option<Hash>> = peers.iter().map(Peer::head).collect();
    let mut run = ctx.run.into_inner();
    run.k3 = !settled || heads.iter().any(|h| *h != heads[0]);
    run.heads = heads;
    let mut all = BTreeSet::new();
    for p in &peers {
        match p.head().map(|h| Checker::history(p, h)) {
            Some(Ok(hist)) => {
                for v in ctx.committed.borrow().iter() {
                    if !hist.contains_key(v) {
                        run.k4.push(format!("p{} lacks {}", p.i, short(v)));
                    }
                }
                all.extend(hist.into_keys());
            }
            Some(Err(e)) => run.error = Some(e),
            None => run.k4.push(format!("p{} has no head", p.i)),
        }
    }
    run.versions = all.len();
    run
}

/// ⛔ **The many-peer harness** (§8, §14.6). `make harness` runs it under `perfile` and, as the
/// control, under 3.21 at the same seeds. `MANY_PEER_ONLY=S14,S16` narrows it,
/// `MANY_PEER_REPS` sets the runs a scenario (10), `MANY_PEER_SEED` the first seed. Under
/// `perfile` any red fails the run; under 3.21 it is the measurement.
#[tokio::test]
#[ignore = "the many-peer harness: `make harness`"]
async fn many_peer_harness() {
    let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    let reps: u64 = env("MANY_PEER_REPS")
        .and_then(|v| v.parse().ok())
        .unwrap_or(10);
    let base: u64 = env("MANY_PEER_SEED")
        .and_then(|v| v.parse().ok())
        .unwrap_or(1_000);
    let only: Vec<String> = env("MANY_PEER_ONLY")
        .map(|v| v.split(',').map(str::to_string).collect())
        .unwrap_or_default();
    let kernel = if cfg!(feature = "perfile") {
        "per-file DRAFT 8"
    } else {
        "3.21 (control)"
    };
    println!(
        "many-peer · kernel {kernel} · commit {} · dirty {} · seeds {base}..{} · reps {reps}",
        env("HARNESS_COMMIT").unwrap_or_else(|| "unknown".into()),
        env("HARNESS_DIRTY").unwrap_or_else(|| "unknown".into()),
        base + reps - 1,
    );
    println!("| scenario | K3 | K4 | K5 | silent | versions per write | reproduces |");
    println!("|---|---|---|---|---|---|---|");
    let mut red = Vec::new();
    for sc in catalog() {
        if !only.is_empty() && !only.iter().any(|o| o == sc.id) {
            continue;
        }
        let (mut k3, mut k4, mut k5, mut silent, mut writes, mut versions) = (0, 0, 0, 0, 0, 0);
        let mut reproduces = true;
        for rep in 0..reps {
            let seed = base + rep;
            let run = run_scenario(&sc, seed).await;
            if rep == 0 {
                reproduces = run_scenario(&sc, seed).await.heads == run.heads;
            }
            k3 += run.k3 as usize;
            k4 += !run.k4.is_empty() as usize;
            k5 += !run.k5.is_empty() as usize;
            silent += !run.silent.is_empty() as usize;
            writes += run.writes;
            versions += run.versions;
            if run.red() {
                red.push(format!(
                    "{} seed {seed}: K3 {} · K4 {:?} · silent {:?} · error {:?}\n{}",
                    sc.id,
                    run.k3,
                    run.k4,
                    run.silent,
                    run.error,
                    run.k5
                        .iter()
                        .map(|l| format!(
                            "  K5: p{} does not hold {} at {} ({})\n{}",
                            l.peer,
                            short(&l.w.v),
                            l.w.p,
                            l.w.e.as_ref().map_or("-".into(), short),
                            l.trace
                        ))
                        .collect::<String>()
                ));
            }
        }
        println!(
            "| {} | {k3}/{reps} | {k4}/{reps} | {k5}/{reps} | {silent}/{reps} | {:.1} | {} |",
            sc.id,
            versions as f64 / writes.max(1) as f64,
            if reproduces { "yes" } else { "NO" }
        );
    }
    for r in &red {
        println!("\n{r}");
    }
    if cfg!(feature = "perfile") {
        assert!(
            red.is_empty(),
            "{} red runs under per-file (above)",
            red.len()
        );
    }
}

// ---------------------------------------------------------------------------
// The checker's own rows: it must see a lost write, and only one
// ---------------------------------------------------------------------------

/// ⭐ **The checker's positive control** (a checker that sees nothing passes every run). On one
/// peer, hand-built versions: base `x` at `p`; `y` written over it (one parent); then a two-parent
/// version whose tree shows `x` again. `y` is in history, not superseded, not held: **K5**. Then
/// each of the three ways it is held or superseded clears it: the head binds `y`; the head binds
/// `y` at its kept-copy name; the head's record names `y`'s version; a later write to `p` that
/// descends from it. And a write to a unit member (the record) is a write to `p`.
#[tokio::test]
async fn many_peer_checker_sees_a_lost_write_and_each_way_it_is_held() {
    let peer = Peer::new(0);
    let marker = entity_entity::canonical_deletion_marker_hash();
    let put = |e: Entity| peer.s.put(e).unwrap();
    let version = |tree: &[(&str, Hash)], parents: &[Hash]| -> Hash {
        let map: BTreeMap<String, Hash> =
            tree.iter().map(|(k, h)| ((*k).to_string(), *h)).collect();
        let root = trie::build_trie(peer.s.as_ref(), &map).unwrap();
        let mut parents = parents.to_vec();
        trie::sorted_parents(&mut parents);
        put(
            crate::dag::build_revision_entry(&crate::dag::RevisionEntryData { root, parents })
                .unwrap(),
        )
    };
    let set_head = |v: Hash| {
        peer.l
            .set(&rev_head_path(&test_peer_id(), &test_ph("data/")), v)
    };
    let lost = |c: &mut Checker| -> Vec<(Hash, String)> {
        c.lost_at(&peer)
            .unwrap()
            .into_iter()
            .map(|l| (l.w.v, l.w.p))
            .collect()
    };
    let (x, y, z) = (
        put(text_entity("x")),
        put(text_entity("y")),
        put(text_entity("z")),
    );
    let other = put(text_entity("elsewhere"));
    let v0 = version(&[("p.txt", x)], &[]);
    let vy = version(&[("p.txt", y)], &[v0]);
    let vo = version(&[("p.txt", x), ("q.txt", other)], &[v0]);
    let mut c = Checker::default();

    // Lost: a merge shows x again.
    set_head(version(&[("p.txt", x), ("q.txt", other)], &[vy, vo]));
    assert_eq!(lost(&mut c), vec![(vy, "p.txt".to_string())], "K5 is seen");

    // Held: bound at p.
    set_head(version(&[("p.txt", y), ("q.txt", other)], &[vy, vo]));
    assert_eq!(lost(&mut c), vec![], "bound at the path");

    // Held: bound at its kept-copy name.
    let copy = copy_name("p.txt", &y);
    assert!(
        copy.starts_with("p.keep-both-") && copy.ends_with(".txt"),
        "{copy}"
    );
    set_head(version(
        &[("p.txt", x), (&copy, y), ("q.txt", other)],
        &[vy, vo],
    ));
    assert_eq!(lost(&mut c), vec![], "kept beside");

    // Held: named in the record.
    let rec = |names: &[Hash]| {
        let frontier = names
            .iter()
            .map(|v| {
                ciborium::Value::Map(vec![(
                    entity_ecf::text("version"),
                    ciborium::Value::Bytes(v.to_bytes().to_vec()),
                )])
            })
            .collect();
        put(Entity::new(
            "system/revision/conflict",
            entity_ecf::to_ecf(&ciborium::Value::Map(vec![(
                entity_ecf::text("frontier"),
                ciborium::Value::Array(frontier),
            )])),
        )
        .unwrap())
    };
    set_head(version(
        &[
            ("p.txt", x),
            (".conflicts/p.txt", rec(&[vy])),
            ("q.txt", other),
        ],
        &[vy, vo],
    ));
    assert_eq!(lost(&mut c), vec![], "named in the record");
    set_head(version(
        &[
            ("p.txt", x),
            (".conflicts/p.txt", rec(&[vo])),
            ("q.txt", other),
        ],
        &[vy, vo],
    ));
    assert_eq!(
        lost(&mut c),
        vec![(vy, "p.txt".to_string())],
        "a record naming another version holds nothing"
    );

    // Superseded: a later write to p descending from vy.
    let m = version(&[("p.txt", x), ("q.txt", other)], &[vy, vo]);
    let vz = version(&[("p.txt", z), ("q.txt", other)], &[m]);
    set_head(vz);
    assert_eq!(
        lost(&mut c),
        vec![],
        "a write descending from it supersedes it"
    );

    // A delete is the marker, and a write to the record is a write to p.
    let vd = version(&[("p.txt", marker), ("q.txt", other)], &[vz]);
    let va = version(
        &[
            ("p.txt", marker),
            (".conflicts/p.txt", marker),
            ("q.txt", other),
        ],
        &[vd],
    );
    let ws = c.writes_of(&peer, va, &[vd]).unwrap();
    assert_eq!(
        ws.iter().map(|w| (w.p.as_str(), w.e)).collect::<Vec<_>>(),
        vec![("p.txt", Some(marker))]
    );
    // An omission writes nothing (§10.5).
    let vom = version(&[("q.txt", other)], &[vd]);
    assert!(c.writes_of(&peer, vom, &[vd]).unwrap().is_empty());

    // §15.3: a write to a unit member that omits `p` holds its parent's binding at `p`.
    let vp = version(
        &[
            ("p.txt", y),
            (".conflicts/p.txt", rec(&[vy])),
            ("q.txt", other),
        ],
        &[vz],
    );
    let vc = version(&[(".conflicts/p.txt", marker), ("q.txt", other)], &[vp]);
    let ws = c.writes_of(&peer, vc, &[vp]).unwrap();
    assert_eq!(
        ws.iter().map(|w| (w.p.as_str(), w.e)).collect::<Vec<_>>(),
        vec![("p.txt", Some(y))],
        "the parent's binding at the omitted path"
    );
    set_head(vc);
    assert!(
        lost(&mut c).iter().any(|(v, p)| *v == vc && p == "p.txt"),
        "a kernel that drops p where it touched p's record loses the write"
    );

    // §15.2, §15.3: a version with two parents writes where it binds the marker at a record.
    let vm = version(
        &[("p.txt", z), (".conflicts/p.txt", marker), ("q.txt", other)],
        &[vy, vo],
    );
    let ws = c.writes_of(&peer, vm, &[vy, vo]).unwrap();
    assert_eq!(
        ws.iter().map(|w| (w.p.as_str(), w.e)).collect::<Vec<_>>(),
        vec![("p.txt", Some(z))],
        "a decision is a write"
    );
    let vn = version(&[("p.txt", z), ("q.txt", other)], &[vy, vo]);
    assert!(
        c.writes_of(&peer, vn, &[vy, vo]).unwrap().is_empty(),
        "control: a merge binding no marker writes nothing"
    );
}

/// ⛔ **§5 under many peers, in `make test`'s per-file lane**: S14/asked (S14 under `manual`, a
/// round's pull asking `source-wins` or `target-wins` one time in three), three seeds. No K3, K4,
/// K5 or silent operation. **Mutation:** an asked merge's base (a tree no version names) kept by
/// hash across operations → RED (silent: `502 incomplete_walk`, seed 1001). The harness found that
/// defect on its first S14/asked run; this row keeps it found.
#[cfg(feature = "perfile")]
#[tokio::test]
async fn perfile_s14_asked_holds() {
    let sc = catalog()
        .into_iter()
        .find(|s| s.id == "S14/asked")
        .expect("S14/asked is in the catalog");
    for seed in 1_000..1_003 {
        let run = run_scenario(&sc, seed).await;
        assert!(
            !run.red(),
            "S14/asked seed {seed}: K3 {} · K4 {:?} · K5 {} · silent {:?} · error {:?}",
            run.k3,
            run.k4,
            run.k5.len(),
            run.silent.first(),
            run.error
        );
    }
}

/// ⛔ **`REV-NEWEST-SAVE-IN-VIEW`** (§10.11), in `make test`'s per-file lane: S14 under `manual`
/// (and S16, one writer deleting), three seeds each. At the end, at every peer, each write no
/// other descends from is bound at the path or named in the record that peer's head holds (the
/// checker's K5, after every operation, not only at the end). Red under 3.21 (K5 10/10 here and at
/// go). **Mutation:** an open conflict's record naming no edit (`decide::open`) → RED, 3/3 both.
#[cfg(feature = "perfile")]
#[tokio::test]
async fn perfile_rev_newest_save_in_view_s14_manual_and_s16() {
    for sc in catalog()
        .into_iter()
        .filter(|s| s.id == "S14/manual" || s.id == "S16")
    {
        for seed in 1_000..1_003 {
            let run = run_scenario(&sc, seed).await;
            assert!(
                !run.red(),
                "{} seed {seed}: K3 {} · K4 {:?} · K5 {:?} · silent {:?} · error {:?}",
                sc.id,
                run.k3,
                run.k4,
                run.k5
                    .iter()
                    .map(|l| (l.peer, &l.w.p, short(&l.w.v)))
                    .collect::<Vec<_>>(),
                run.silent,
                run.error
            );
            assert!(
                run.writes >= 6,
                "control: the writers wrote ({})",
                run.writes
            );
        }
    }
}
