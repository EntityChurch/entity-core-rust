//! ⛔ **A resolution reaches auto-version** (`EXTENSION-REVISION` §4.4.5:
//! *"the tree.put from resolve triggers auto-version — the resolved state is
//! captured automatically"*). py found its `resolve` bound the user's path
//! bare, so no version ever held a resolution (py `-17-a` §5); this row asks
//! the same of ours, through `PeerBuilder`, so the engine and the handler are
//! the peer's own.
//!
//! A three-way merge records an edit-against-edit conflict at `f`; `resolve`
//! by deletion unbinds `f`; the head the engine moves to must be a version
//! whose trie no longer binds `f` live, descending from the merge.
//!
//! Mutation: `handle_resolve`'s write made under the prefix's transcription
//! hold, so the engine reads it as a transcription's own write and mints
//! nothing → RED (head stays the merge version). ⚠ A synchronous
//! `remove` is NOT that mutation: the handler's index still cascades it.
#![cfg(all(not(target_arch = "wasm32"), feature = "revision"))]
// The copy's state is set with the raw index, which runs no hook.
#![allow(clippy::disallowed_methods)]

use entity_crypto::Keypair;
use entity_entity::Entity;
use entity_handler::ExecuteOptions;
use entity_hash::Hash;
use entity_peer::{Peer, PeerBuilder};

fn map(ty: &str, fields: Vec<(&str, entity_ecf::Value)>) -> Entity {
    let fields: Vec<_> = fields
        .into_iter()
        .map(|(k, v)| (entity_ecf::text(k), v))
        .collect();
    Entity::new(ty, entity_ecf::to_ecf(&entity_ecf::Value::Map(fields))).unwrap()
}

fn doc(body: &str) -> Entity {
    Entity::new(
        "app/resolve/doc",
        entity_ecf::to_ecf(&entity_ecf::text(body)),
    )
    .unwrap()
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
    async fn lookup(&self, path: &str) -> Option<Hash> {
        self.peer
            .shared()
            .location_index
            .lookup(path)
            .await
            .unwrap()
    }
    fn raw_bind(&self, path: &str, e: &Entity) {
        let shared = self.peer.shared();
        let h = shared.content_store.put(e.clone()).unwrap();
        shared.location_index.set(path, h);
    }
    fn raw_head(&self, to: Hash) {
        self.peer.shared().location_index.set(&self.head_path(), to);
    }
    async fn op(&self, operation: &str, fields: Vec<(&str, entity_ecf::Value)>) -> ciborium::Value {
        let mut all = vec![("prefix", entity_ecf::text("data/"))];
        all.extend(fields);
        op(
            &self.peer,
            operation,
            map(&format!("system/revision/{operation}-params"), all),
        )
        .await
    }
    async fn commit(&self) -> Hash {
        hash_of(&self.op("commit", vec![]).await, "version")
    }
    /// The paths version `v`'s root binds.
    async fn bindings(&self, v: Hash) -> (Vec<Hash>, std::collections::BTreeMap<String, Hash>) {
        let shared = self.peer.shared();
        let entry = shared.content_store.load(&v).await.unwrap().unwrap();
        let entry = entity_revision::dag::decode_revision_entry(&entry).unwrap();
        let bound = entity_tree::trie::collect_all_bindings_async(
            shared.content_store.as_ref(),
            entry.root,
        )
        .await
        .unwrap();
        (entry.parents, bound)
    }
}

async fn until_head_moves(c: &Copy, from: Hash) -> Hash {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            if let Some(h) = c.lookup(&c.head_path()).await {
                if h != from {
                    return h;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("head never moved after the resolve: the resolution was not versioned (§4.4.5)")
}

#[tokio::test]
async fn a_resolve_by_deletion_is_versioned_by_auto_version() {
    let c = Copy {
        peer: PeerBuilder::new()
            .keypair(Keypair::from_seed([0x5e; 32]))
            .build()
            .unwrap(),
    };
    // Two sides from one base, each editing `f`, committed before
    // auto-version is on so nothing else moves the head.
    c.raw_bind(&c.p("f"), &doc("base"));
    c.raw_bind(&c.p("g"), &doc("other"));
    let base = c.commit().await;
    c.raw_bind(&c.p("f"), &doc("remote"));
    let remote = c.commit().await;
    c.raw_head(base);
    c.raw_bind(&c.p("f"), &doc("local"));
    let local = c.commit().await;
    assert_ne!(local, remote);

    c.op(
        "config",
        vec![
            ("action", entity_ecf::text("set")),
            ("name", entity_ecf::text("resolve")),
            (
                "config",
                entity_ecf::Value::Map(vec![
                    (entity_ecf::text("auto_version"), entity_ecf::bool_val(true)),
                    (entity_ecf::text("prefix"), entity_ecf::text("data/")),
                ]),
            ),
        ],
    )
    .await;

    let answer = c
        .op(
            "merge",
            vec![(
                "remote_version",
                entity_ecf::Value::Bytes(remote.to_bytes()),
            )],
        )
        .await;
    let conflicts = field(&answer, "conflicts")
        .and_then(|v| v.as_array().map(|a| a.len()))
        .unwrap_or(0);
    assert_eq!(
        conflicts, 1,
        "the merge records one conflict at f: {answer:?}"
    );
    let merged = hash_of(&answer, "version");
    // Quiet first: nothing but the resolve may move head from here, so a
    // version the merge's own writes left queued cannot stand in for it.
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(
        c.lookup(&c.head_path()).await,
        Some(merged),
        "head is the merge version and stays there until the resolve"
    );

    let resolved = c.op("resolve", vec![("path", entity_ecf::text("f"))]).await;
    assert_eq!(
        field(&resolved, "remaining_conflicts").and_then(|v| v.as_integer().map(i128::from)),
        Some(0)
    );
    assert_eq!(c.lookup(&c.p("f")).await, None, "resolve unbound f live");

    let after = until_head_moves(&c, merged).await;
    let (parents, bound) = c.bindings(after).await;
    assert!(
        parents.contains(&merged),
        "the resolution's version descends from the merge"
    );
    // Version tries are keyed relative to the prefix.
    assert_eq!(
        bound.get("f").copied(),
        Some(entity_entity::canonical_deletion_marker_hash()),
        "the version after the resolve binds f to the deletion marker"
    );
    assert!(bound.contains_key("g"), "g is still bound in the version");
}
