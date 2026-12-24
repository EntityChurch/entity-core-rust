//! ⛔ `REV-ONE-ACT-ONE-VERSION` (KEPT §3e.3 H-11 `[MUST]`; `EXTENSION-REVISION`
//! §6.1's carve-out): **a merge that applies N bindings under auto-version
//! produces one version, the one it names, and head moves once onto it.**
//!
//! Driven through `PeerBuilder`, so the auto-version engine and the revision
//! handler are the peer's own, sharing (or not) one `Transcribing` set: a row
//! that built the two by hand could not see the wiring.
//!
//! - fast-forward of 40 new paths into a copy that holds none of them;
//! - three-way merge whose remote side adds 40 paths.
//!
//! Before: head moved first, then each of the 40 bindings minted a version
//! descending from it, so head ended at a version nobody made, its
//! intermediates each binding the paths not yet applied to the deletion marker.
//!
//! Mutation: the engine's `transcribing.holds` filter removed (or the peer
//! handing the two different sets) → RED (head is not the merged version).
//!
//! And R18-2 (FOLLOWING Am. 8): every head writer runs in ONE head section,
//! so a stale transcription applies nothing and a live write made during one
//! is versioned after it. Rows `a_merge_that_meets_a_moved_head_applies_nothing`
//! and `a_live_write_during_a_merge_is_versioned_after_it` re-take
//! `an_auto_version_begun_before_the_apply_never_captures_it_half_done`, which
//! parked an emit at its head read, inside what is now the section, and waited
//! for the merge to get half done: under R18-2 the merge waits for the emit.
#![cfg(all(not(target_arch = "wasm32"), feature = "revision"))]
// The copy's state is set with the raw index, which runs no hook.
#![allow(clippy::disallowed_methods)]

use entity_crypto::Keypair;
use entity_entity::Entity;
use entity_handler::ExecuteOptions;
use entity_hash::Hash;
use entity_peer::{Peer, PeerBuilder};

const N: usize = 40;

fn peer(seed: u8) -> Peer {
    PeerBuilder::new()
        .keypair(Keypair::from_seed([seed; 32]))
        .build()
        .unwrap()
}

fn map(ty: &str, fields: Vec<(&str, entity_ecf::Value)>) -> Entity {
    // `to_ecf` writes the map in ECF order.
    let fields: Vec<_> = fields
        .into_iter()
        .map(|(k, v)| (entity_ecf::text(k), v))
        .collect();
    Entity::new(ty, entity_ecf::to_ecf(&entity_ecf::Value::Map(fields))).unwrap()
}

fn doc(body: &str) -> Entity {
    Entity::new("app/h11/doc", entity_ecf::to_ecf(&entity_ecf::text(body))).unwrap()
}

async fn op(peer: &Peer, operation: &str, params: Entity) -> ciborium::Value {
    let r = peer
        .execute_with_options(
            "system/revision",
            operation,
            params,
            ExecuteOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        r.status,
        200,
        "{operation}: {:?}",
        entity_handler::decode_error_entity(&r.result)
    );
    ciborium::from_reader(r.result.data.as_slice()).unwrap()
}

fn field(v: &ciborium::Value, k: &str) -> Option<ciborium::Value> {
    v.as_map()?
        .iter()
        .find(|(key, _)| key.as_text() == Some(k))
        .map(|(_, v)| v.clone())
}

fn hash_of(v: &ciborium::Value, k: &str) -> Hash {
    Hash::from_bytes(field(v, k).unwrap().as_bytes().unwrap()).unwrap()
}

struct Copy {
    peer: Peer,
}

impl Copy {
    fn pid(&self) -> String {
        self.peer.peer_id().to_string()
    }
    fn p(&self, rel: &str) -> String {
        format!("/{}/data/{rel}", self.pid())
    }
    fn head_path(&self) -> String {
        format!(
            "/{}/system/revision/{}/head",
            self.pid(),
            entity_revision::prefix_hash(&entity_revision::resolve_prefix("data/", &self.pid()))
        )
    }
    async fn head(&self) -> Option<Hash> {
        self.peer
            .shared()
            .location_index
            .lookup(&self.head_path())
            .await
            .unwrap()
    }
    /// Bound with the raw index: no hook runs, so nothing is versioned.
    fn raw_bind(&self, path: &str, e: &Entity) {
        let shared = self.peer.shared();
        let h = shared.content_store.put(e.clone()).unwrap();
        shared.location_index.set(path, h);
    }
    fn raw_unbind(&self, path: &str) {
        self.peer.shared().location_index.remove(path);
    }
    fn raw_head(&self, to: Option<Hash>) {
        match to {
            Some(h) => self.peer.shared().location_index.set(&self.head_path(), h),
            None => {
                self.peer.shared().location_index.remove(&self.head_path());
            }
        }
    }
    async fn bound(&self, path: &str) -> Option<Hash> {
        self.peer
            .shared()
            .location_index
            .lookup(path)
            .await
            .unwrap()
    }
    async fn auto_version_on(&self) {
        op(
            &self.peer,
            "config",
            map(
                "system/revision/config-params",
                vec![
                    ("action", entity_ecf::text("set")),
                    ("name", entity_ecf::text("h11")),
                    (
                        "config",
                        entity_ecf::Value::Map(vec![
                            (entity_ecf::text("auto_version"), entity_ecf::bool_val(true)),
                            (entity_ecf::text("prefix"), entity_ecf::text("data/")),
                        ]),
                    ),
                ],
            ),
        )
        .await;
    }
    async fn commit(&self) -> Hash {
        let v = op(
            &self.peer,
            "commit",
            map(
                "system/revision/commit-params",
                vec![("prefix", entity_ecf::text("data/"))],
            ),
        )
        .await;
        hash_of(&v, "version")
    }
    async fn merge(&self, remote: Hash) -> ciborium::Value {
        op(
            &self.peer,
            "merge",
            map(
                "system/revision/merge-params",
                vec![
                    ("prefix", entity_ecf::text("data/")),
                    (
                        "remote_version",
                        entity_ecf::Value::Bytes(remote.to_bytes()),
                    ),
                ],
            ),
        )
        .await
    }
}

/// A fast-forward of N paths: head moves once, onto the version applied.
#[tokio::test]
async fn a_fast_forward_of_forty_paths_is_one_version() {
    let c = Copy { peer: peer(0x11) };
    c.auto_version_on().await;
    let before = c.head().await;
    // The version to apply: N paths, committed without auto-version firing.
    for i in 0..N {
        c.raw_bind(&c.p(&format!("f{i:02}")), &doc(&format!("v{i}")));
    }
    let target = c.commit().await;
    // The copy: none of the N paths, head where it was.
    for i in 0..N {
        c.raw_unbind(&c.p(&format!("f{i:02}")));
    }
    c.raw_head(before);

    let answer = c.merge(target).await;
    assert_eq!(
        field(&answer, "status")
            .and_then(|s| s.as_text().map(str::to_string))
            .as_deref(),
        Some("fast_forward")
    );
    for i in 0..N {
        assert!(
            c.bound(&c.p(&format!("f{i:02}"))).await.is_some(),
            "f{i:02} landed"
        );
    }
    assert_eq!(
        c.head().await,
        Some(target),
        "head is not the version the fast-forward applied: its own bindings minted versions \
         (H-11 item 1)"
    );
}

/// A three-way merge whose remote side adds N paths: head moves once, onto
/// the merge version the answer names.
#[tokio::test]
async fn a_three_way_merge_of_forty_paths_is_one_version() {
    let c = Copy { peer: peer(0x12) };
    c.auto_version_on().await;
    c.raw_bind(&c.p("base"), &doc("base"));
    let base = c.commit().await;
    // Remote: base plus N paths.
    for i in 0..N {
        c.raw_bind(&c.p(&format!("r{i:02}")), &doc(&format!("r{i}")));
    }
    let remote = c.commit().await;
    // Local: from base, one path of its own.
    for i in 0..N {
        c.raw_unbind(&c.p(&format!("r{i:02}")));
    }
    c.raw_head(Some(base));
    c.raw_bind(&c.p("mine"), &doc("mine"));
    let local = c.commit().await;
    assert_ne!(local, remote);

    let answer = c.merge(remote).await;
    assert_eq!(
        field(&answer, "status")
            .and_then(|s| s.as_text().map(str::to_string))
            .as_deref(),
        Some("merged")
    );
    let merged = hash_of(&answer, "version");
    for i in 0..N {
        assert!(
            c.bound(&c.p(&format!("r{i:02}"))).await.is_some(),
            "r{i:02} landed"
        );
    }
    assert!(
        c.bound(&c.p("mine")).await.is_some(),
        "the local path is kept"
    );
    assert_eq!(
        c.head().await,
        Some(merged),
        "head is not the merge version: the merge's own bindings minted versions (H-11 item 1)"
    );
}

/// Wait (bounded) until `ready` holds.
async fn until(what: &str, ready: impl Fn() -> bool) {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while !ready() {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("never reached: {what}"));
}

/// The version `v` names: its parents, and the paths its root binds.
async fn version(c: &Copy, v: Hash) -> (Vec<Hash>, std::collections::BTreeMap<String, Hash>) {
    let shared = c.peer.shared();
    let entry = shared.content_store.load(&v).await.unwrap().unwrap();
    let entry = entity_revision::dag::decode_revision_entry(&entry).unwrap();
    let bound =
        entity_tree::trie::collect_all_bindings_async(shared.content_store.as_ref(), entry.root)
            .await
            .unwrap();
    (entry.parents, bound)
}

/// A copy with auto-version on over `data/`, head at `before`, and `target`
/// a version that adds `f00`…`f39`, none of them bound live.
async fn copy_with_target(
    stalls: &std::sync::Arc<entity_store::testing::StallsLookup>,
    seed: u8,
) -> (Copy, Option<Hash>, Hash) {
    let c = Copy {
        peer: PeerBuilder::new()
            .keypair(Keypair::from_seed([seed; 32]))
            .location_index(stalls.clone())
            .build()
            .unwrap(),
    };
    c.auto_version_on().await;
    let before = c.head().await;
    for i in 0..N {
        c.raw_bind(&c.p(&format!("f{i:02}")), &doc(&format!("v{i}")));
    }
    let target = c.commit().await;
    for i in 0..N {
        c.raw_unbind(&c.p(&format!("f{i:02}")));
    }
    c.raw_head(before);
    (c, before, target)
}

/// A live write to `data/live` from another task, through the hooked pipeline
/// (its auto-version runs as the peer's would).
fn live_write(c: &Copy) -> (String, tokio::task::JoinHandle<entity_store::CascadeResult>) {
    let shared = c.peer.shared();
    let live = c.p("live");
    let live_hash = shared.content_store.put(doc("live")).unwrap();
    let pipeline = shared.pipeline.clone();
    let path = live.clone();
    let writer = tokio::spawn(async move {
        pipeline
            .set_async(&path, live_hash, Default::default())
            .await
    });
    (live, writer)
}

/// ⛔ **R18-2: a stale transcription applies NOTHING** (FOLLOWING Am. 8; §4.4.4
/// invariant (2): every head writer is serialized against every other, from
/// its read of head to its advance).
///
/// A live write's auto-version is parked AFTER its transcribing re-check and
/// BEFORE its head CAS (at the applying-record read between them). A merge
/// that read head at `before` starts beside it. The emit advances head; the
/// merge, which may not check head until no other head writer is between its
/// read and its advance, finds head moved and answers `200
/// stale_local_head_retry` with none of its 40 bindings in the live tree.
///
/// Before (kept-version §3n.3, *"land, then swap"*): the merge checked head
/// while the emit was parked, landed its bindings, and lost its swap to the
/// emit — 40 paths live under no version, the caller told nothing happened.
///
/// Mutation: the engine's emit run outside the head section, or
/// `transcribe`'s check outside it → RED.
#[tokio::test]
async fn a_merge_that_meets_a_moved_head_applies_nothing() {
    let stalls = std::sync::Arc::new(entity_store::testing::StallsLookup::new());
    let (c, before, target) = copy_with_target(&stalls, 0x14).await;

    let applying = c.head_path().replace("/head", "/applying");
    stalls.arm(applying.clone());
    let (live, writer) = live_write(&c);
    until("the emit, past its re-check, before its CAS", || {
        stalls.reached(&applying) == 1
    })
    .await;

    let (answer, ()) = tokio::join!(c.merge(target), async {
        // Room for the merge to go as far as it can while the emit is parked.
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        stalls.release(&applying);
        writer.await.unwrap();
    });

    assert_eq!(
        field(&answer, "status")
            .and_then(|s| s.as_text().map(str::to_string))
            .as_deref(),
        Some("stale_local_head_retry"),
        "the merge read head at `before`, and an emit moved it: {answer:?}"
    );
    assert_eq!(
        field(&answer, "version"),
        None,
        "a stale answer names no version"
    );
    for i in 0..N {
        assert_eq!(
            c.bound(&c.p(&format!("f{i:02}"))).await,
            None,
            "⛔ R18-2: a stale transcription applied f{i:02} — live under no version"
        );
    }
    let head = c.head().await.expect("the emit's version");
    let (parents, bound) = version(&c, head).await;
    assert_eq!(
        parents,
        before.into_iter().collect::<Vec<_>>(),
        "the emit chained from `before`"
    );
    assert!(
        bound.contains_key("live"),
        "the live write is the emit's version: {bound:?}"
    );
    assert!(c.bound(&live).await.is_some(), "the live write is kept");
}

/// ⛔ **A live write made DURING a transcription waits, and is versioned after
/// it from the transcription's version** (R18-2's head section; §6.1's
/// carve-out is for the transcription's OWN writes; §6A: *"the next
/// auto-version emit captures the in-flight writes as an intermediate version
/// that descends from `target_version`"*). Also H-11 item 1: no emit runs
/// while the apply is half done, so no version captures it half done.
///
/// The merge is parked halfway through its 40 bindings; a live write from
/// another task arrives. The merge lands as `fast_forward` onto `target`; the
/// live write's emit then versions it with `target` as its parent.
///
/// Before: the engine skipped every write to a prefix being transcribed,
/// whoever made it, so the live write was versioned by nothing until a later
/// write.
///
/// Mutation: `own_transcription` reading the hold alone (any task's write
/// skipped) → RED (head stays `target`; `live` in no version).
#[tokio::test]
async fn a_live_write_during_a_merge_is_versioned_after_it() {
    let stalls = std::sync::Arc::new(entity_store::testing::StallsLookup::new());
    let (c, _before, target) = copy_with_target(&stalls, 0x15).await;

    let half = c.p(&format!("f{:02}", N / 2));
    stalls.arm(half.clone());
    let (answer, ()) = tokio::join!(c.merge(target), async {
        until("the merge's half-way binding", || {
            stalls.reached(&half) == 1
        })
        .await;
        assert!(
            c.bound(&c.p("f00")).await.is_some(),
            "the merge is parked INSIDE its apply (f00 landed)"
        );
        let (_live, writer) = live_write(&c);
        // The live write's emit may run only once the merge has left the section.
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(
            !writer.is_finished(),
            "the live write's emit waited for no head writer"
        );
        stalls.release(&half);
        writer.await.unwrap();
    });

    assert_eq!(
        field(&answer, "status")
            .and_then(|s| s.as_text().map(str::to_string))
            .as_deref(),
        Some("fast_forward"),
        "{answer:?}"
    );
    let head = c.head().await.unwrap();
    assert_ne!(
        head, target,
        "⛔ the live write made during the merge was never versioned"
    );
    let (parents, bound) = version(&c, head).await;
    assert_eq!(
        parents,
        vec![target],
        "the live write's version descends from the merge's"
    );
    assert!(bound.contains_key("live"), "{bound:?}");
    for i in 0..N {
        assert!(bound.contains_key(&format!("f{i:02}")), "f{i:02} carried");
    }
}
