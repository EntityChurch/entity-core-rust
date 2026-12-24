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

/// ⛔ **An auto-version BEGUN before the apply never captures it half done**
/// (H-11 item 1: *"an unfinished apply is never captured as a version"*).
///
/// A live write's auto-version passes the engine's `transcribing` filter
/// before the merge holds the prefix, and is parked at its head read. The
/// merge then applies half its bindings and is parked too. Released, the
/// engine reads head (still `from`) and a tracked root holding half the
/// merge; were it to version that, its CAS would win and the merge would
/// answer `stale_local_head_retry` over a partial version at head.
///
/// Mutation: the engine's re-check after its root read removed → RED (status
/// `stale_local_head_retry`, head not the target).
#[tokio::test]
async fn an_auto_version_begun_before_the_apply_never_captures_it_half_done() {
    let stalls = std::sync::Arc::new(entity_store::testing::StallsLookup::new());
    let c = Copy {
        peer: PeerBuilder::new()
            .keypair(Keypair::from_seed([0x13; 32]))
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

    // A live write; its auto-version parks at its head read, past the filter.
    let head_path = c.head_path();
    stalls.arm(head_path.clone());
    let shared = c.peer.shared();
    let live = c.p("live");
    let live_hash = shared.content_store.put(doc("live")).unwrap();
    let pipeline = shared.pipeline.clone();
    let live_path = live.clone();
    let writer = tokio::spawn(async move {
        pipeline
            .set_async(&live_path, live_hash, Default::default())
            .await
    });
    until("the engine's head read", || stalls.reached(&head_path) == 1).await;

    // The merge, parked halfway through its bindings.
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
        stalls.release(&head_path);
        writer.await.unwrap();
        stalls.release(&half);
    });

    assert_eq!(
        field(&answer, "status")
            .and_then(|s| s.as_text().map(str::to_string))
            .as_deref(),
        Some("fast_forward"),
        "the merge lost its head to a version of its own half-applied tree (H-11 item 1)"
    );
    assert_eq!(c.head().await, Some(target));
    assert!(c.bound(&live).await.is_some(), "the live write is kept");
}
