//! ⭐ **Who replaced whom — the re-key record, as any host reads it** (`DESIGN-2026-12-08-j` §3).
//!
//! A re-key leaves `retired → replacement` under this peer's
//! [`peer_supersessions_prefix`](app_paths::peer_supersessions_prefix), one flat record per retired
//! peer (the page's `adapters::storage::peer_supersession` writes it, and its module doc carries the
//! whole story: why a record and not a sweep, revalidation, `B-93`). **The record format and the chain
//! walk are here** so a host that holds no page — B — reads the same fact the page does:
//! [`HostPeer::resolve_peer`](crate::port::HostPeer::resolve_peer) on [`DirectPeer`](crate::port::DirectPeer)
//! is [`resolve_in`] over [`in_tree`]. The page answers from its boot-loaded map instead, because a
//! synchronous read of an unwatched prefix on its Worker arm can be empty.

use std::collections::BTreeMap;

use entity_entity::Entity;
use entity_sdk::body_copy::HeldRead;
use entity_sdk_convention::app_paths::{self, CONVENTION_NS};

use crate::port::HostPeer;

/// Entity type for one supersession record (frontend app state).
const SUPERSESSION_TYPE: &str = "app/state/peer_supersession";

/// Longest chain [`resolve_in`] will follow. Re-keys are rare events; a chain longer than this is
/// corruption or a cycle, and the safe answer to both is "stop and return what you have" rather than
/// to keep walking.
pub const MAX_CHAIN: usize = 8;

/// Build the durable record. Stores only the replacement: *when* it happened is the generation
/// marker's job (deployment design P2), and duplicating it here would create a second, quietly-
/// diverging answer to the same question.
pub fn supersession_entity(replacement: &str) -> Entity {
    let data = entity_ecf::to_ecf(&entity_ecf::cbor_map! {
        "superseded_by" => entity_ecf::text(replacement)
    });
    Entity::new(SUPERSESSION_TYPE, data).unwrap()
}

/// Decode a record, or `None` if it is not one / carries no replacement.
pub fn decode(entity: &Entity) -> Option<String> {
    let value: ciborium::Value = ciborium::from_reader(entity.data.as_slice()).ok()?;
    let who = value
        .as_map()?
        .iter()
        .find_map(|(k, v)| match k.as_text() {
            Some("superseded_by") => v.as_text().map(str::to_string),
            _ => None,
        })?;
    if who.is_empty() {
        return None;
    }
    Some(who)
}

/// Resolve `peer_id` against `map`: follow `retired → replacement` to its end. Total: an unknown peer
/// resolves to itself, and a self-record or a cycle stops where it is.
pub fn resolve_in(map: &BTreeMap<String, String>, peer_id: &str) -> String {
    let mut seen: Vec<&str> = Vec::new();
    let mut cur: &str = peer_id;
    for _ in 0..MAX_CHAIN {
        // A self-record (`A→A`) and a cycle (`A→B→A`) are the same hazard; both terminate here
        // rather than looping.
        if seen.contains(&cur) {
            break;
        }
        seen.push(cur);
        match map.get(cur) {
            Some(next) if next != cur => cur = next.as_str(),
            _ => break,
        }
    }
    cur.to_string()
}

/// Every record under `port`'s own registry, `retired → replacement`. A row that is not a record, or
/// names itself, is skipped and does not hide the others.
pub fn in_tree(port: &dyn HostPeer) -> BTreeMap<String, String> {
    let prefix = app_paths::peer_supersessions_prefix(CONVENTION_NS, &port.peer_id());
    let mut map = BTreeMap::new();
    for entry in port.list(&prefix) {
        let Some(retired) = entry.path.strip_prefix(&prefix) else {
            continue;
        };
        if retired.is_empty() || retired.contains('/') {
            continue;
        }
        if let HeldRead::Ready(e) = port.read(&entry.path) {
            if let Some(replacement) = decode(&e).filter(|r| r != retired) {
                map.insert(retired.to_string(), replacement);
            }
        }
    }
    map
}
