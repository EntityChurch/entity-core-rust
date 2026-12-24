//! **The rollback floor a reader keeps per publisher** (DX §20-3, `B-326`, `B-335`): the highest
//! signed-root `seq` it has accepted, and that root's declared prefix.
//!
//! Moved here from the app's `content_site::{cache, session_cache}` (B-324 slice 4d) so a peer with
//! no page keeps it by the same rule. ⭐ **One rule, two transports**: [`load`] and [`raise`] run
//! over a [`TreeIo`], which the page implements for its store handle and `DispatchHandle`
//! implements for B; neither keeps its own copy of the rule.

use std::future::Future;
use std::pin::Pin;

use entity_entity::Entity;

const FLOOR_TYPE: &str = "app/state/published_root_floor";

/// Where the floor for `publisher` is kept in this reader's tree.
pub fn published_root_floor_path(my_peer_id: &str, publisher: &str) -> String {
    format!("/{my_peer_id}/system/cache/{publisher}/published-root/floor")
}

/// What [`published_root_floor_path`] holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedRootFloor {
    /// The highest `seq` this reader has accepted from the publisher.
    pub seq: u64,
    /// The accepted root's declared prefix: what the floor and *seen signing* cover.
    pub prefix: String,
}

impl PublishedRootFloor {
    /// `None` for anything that is not a floor: a record that does not decode protects nothing,
    /// and is reported by the caller rather than guessed at.
    pub fn from_entity(entity: &Entity) -> Option<Self> {
        if entity.entity_type != FLOOR_TYPE {
            return None;
        }
        let value: ciborium::Value = ciborium::from_reader(entity.data.as_slice()).ok()?;
        let map = value.as_map()?;
        let (mut seq, mut prefix) = (None, None);
        for (k, v) in map {
            match k.as_text() {
                Some("seq") => {
                    seq = v
                        .as_integer()
                        .and_then(|i| u64::try_from(i128::from(i)).ok())
                }
                Some("prefix") => prefix = v.as_text().map(str::to_string),
                _ => {}
            }
        }
        Some(Self {
            seq: seq?,
            prefix: prefix?,
        })
    }

    pub fn to_entity(&self) -> Entity {
        let data = entity_ecf::to_ecf(&entity_ecf::cbor_map! {
            "seq" => entity_ecf::integer(self.seq as i64),
            "prefix" => entity_ecf::text(&self.prefix)
        });
        Entity::new(FLOOR_TYPE, data).unwrap()
    }
}

/// A boxed local future, the shape both transports answer in.
pub type TreeFuture<T> = Pin<Box<dyn Future<Output = Result<T, String>>>>;

/// ⭐ **The reader's own tree, read awaited and written awaited** — the two calls a floor needs.
/// An awaited read, because a mirror read misses a prefix nobody subscribed (`B-335`).
pub trait TreeIo {
    fn my_peer_id(&self) -> String;
    fn load(&self, path: String) -> TreeFuture<Option<Entity>>;
    fn put(&self, path: String, entity: Entity) -> TreeFuture<()>;
}

impl TreeIo for entity_sdk_dispatch::dispatch_handle::DispatchHandle {
    fn my_peer_id(&self) -> String {
        self.local_peer_id()
    }
    fn load(&self, path: String) -> TreeFuture<Option<Entity>> {
        let me = self.clone();
        Box::pin(async move { entity_sdk_files::person_files::read_own_entity(&me, &path).await })
    }
    fn put(&self, path: String, entity: Entity) -> TreeFuture<()> {
        let fut = entity_sdk_dispatch::dispatch_handle::DispatchHandle::put(self, path, entity);
        Box::pin(async move { fut.await.map_err(String::from) })
    }
}

/// The floor this reader persisted for `publisher`, or `None`.
pub async fn load(tree: &dyn TreeIo, publisher: &str) -> Option<PublishedRootFloor> {
    let path = published_root_floor_path(&tree.my_peer_id(), publisher);
    match tree.load(path.clone()).await {
        Ok(Some(e)) => {
            let floor = PublishedRootFloor::from_entity(&e);
            if floor.is_none() {
                tracing::warn!(path = %path, "signed session: the persisted rollback floor does not decode — the session's own floor applies");
            }
            floor
        }
        Ok(None) => None,
        Err(e) => {
            tracing::warn!(path = %path, error = %e, "signed session: the persisted rollback floor could not be read — the session's own floor applies");
            None
        }
    }
}

/// Raise the floor for `publisher` to an accepted root's `seq`. **Never lowers it**, and does not
/// rewrite an equal one with the same prefix.
pub async fn raise(
    tree: &dyn TreeIo,
    publisher: &str,
    held: Option<&PublishedRootFloor>,
    seq: u64,
    prefix: String,
) {
    if held.is_some_and(|f| f.seq > seq || (f.seq == seq && f.prefix == prefix)) {
        return;
    }
    let path = published_root_floor_path(&tree.my_peer_id(), publisher);
    if let Err(e) = tree
        .put(path.clone(), PublishedRootFloor { seq, prefix }.to_entity())
        .await
    {
        tracing::warn!(path = %path, error = %e, "signed session: the rollback floor was not kept — it holds for this session only");
    }
}
