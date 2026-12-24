//! **The peers a reader reads other authors through** (`APP-CONVENTION-FEED` §6.2): the record a
//! reader keeps per gatherer, and its one reader over any peer's own tree (B-324 4f). Adding and
//! removing one stay the app's acts.

use entity_ecf::{text, to_ecf, uinteger, Value};
use entity_entity::Entity;
use entity_sdk_convention::app_paths::{self, CONVENTION_NS};
use entity_sdk_port::port::HostPeer;

use crate::route::Gatherer;

/// Our own local type. **Not a convention tag** — `vocab-lint` would be right to
/// call an `app/feed/*` spelling here undeclared vocabulary, and it would be
/// right for a second reason: §6 declares no type for this because it declares no
/// discovery at all.
pub const GATHERER_TYPE: &str = "app/state/feed-gatherer";

/// One peer this profile will read other authors through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GathererRow {
    pub peer_id: String,
    /// When it was added. Local bookkeeping; nothing on the wire reads it.
    pub since: u64,
}

impl GathererRow {
    pub fn to_entity(&self) -> Result<Entity, String> {
        let value = Value::Map(vec![
            (text("peer_id"), text(self.peer_id.clone())),
            (text("since"), uinteger(self.since)),
        ]);
        // `to_ecf`, never `ciborium::into_writer` — canonical map ordering is
        // what the peer will reproduce, and an entity carrying a hash over
        // non-canonical bytes fails the L1 put admission ladder silently.
        Entity::new(GATHERER_TYPE, to_ecf(&value)).map_err(|e| format!("{e:?}"))
    }

    /// **Opens by checking the entity type** (AP42). The tree is a universal
    /// namespace, so a prefix is not a promise about what lives under it.
    pub fn from_entity(e: &Entity) -> Result<Self, String> {
        if e.entity_type != GATHERER_TYPE {
            return Err(format!("not a gatherer record: {}", e.entity_type));
        }
        let value: Value =
            ciborium::from_reader(e.data.as_slice()).map_err(|err| format!("{err}"))?;
        let Value::Map(map) = value else {
            return Err("not a map".into());
        };
        let get = |k: &str| {
            map.iter()
                .find(|(key, _)| key.as_text() == Some(k))
                .map(|(_, v)| v)
        };
        let peer_id = get("peer_id")
            .and_then(|v| v.as_text())
            .ok_or_else(|| "no peer_id".to_string())?
            .to_string();
        let since = get("since")
            .and_then(|v| v.as_integer())
            .and_then(|i| u64::try_from(i).ok());
        Ok(GathererRow {
            peer_id,
            since: since.unwrap_or(0),
        })
    }
}

/// Every gatherer `me` reads through, sorted by peer id. One unreadable row costs that row.
pub fn list(port: &dyn HostPeer, me: &str) -> Vec<GathererRow> {
    use entity_sdk::body_copy::HeldRead;
    let prefix = app_paths::feed_gatherers_prefix(CONVENTION_NS, me);
    let mut out: std::collections::BTreeMap<String, GathererRow> = Default::default();
    for entry in port.list(&prefix) {
        let Some(id) = entry
            .path
            .strip_prefix(&prefix)
            .map(|r| r.trim_start_matches('/'))
        else {
            continue;
        };
        if id.is_empty() || id.contains('/') {
            continue;
        }
        if let HeldRead::Ready(entity) = port.read(&entry.path) {
            if let Ok(row) = GathererRow::from_entity(&entity) {
                out.insert(id.to_string(), row);
            }
        }
    }
    out.into_values().collect()
}

/// The routed gatherers: each with the origin the one lookup finds for it
/// (`published-host::origins::origin_of`, re-keys resolved). A gatherer with no route contributes no
/// leg (it stays on the list; the surface marks it).
pub fn routed(port: &dyn HostPeer) -> Vec<Gatherer> {
    list(port, &port.peer_id())
        .into_iter()
        .filter_map(|row| {
            let origin = entity_sdk_published::origins::origin_of(port, &row.peer_id)?;
            Some(Gatherer {
                origin,
                peer_id: row.peer_id,
            })
        })
        .collect()
}
