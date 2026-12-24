//! **A record's bytes are read through the record** — CONTENT §4.1–§4.4's
//! handler-centric serve, written once (`DESIGN-2026-12-12-a`, browser-rust).
//!
//! CONTENT §4.1: *"A client that has a capability for a handler's path can
//! access the content that handler manages — no additional content-specific
//! capabilities are needed."* §4.2 names the operation,
//! `<handler-uri>:get-request { blob_hash, hashes }` →
//! `system/content/content-response`. §4.4 is the one rule that keeps the
//! handler from being an open proxy to the content store.
//!
//! ## What is here, and what each handler keeps
//!
//! §4.4 has two steps. **Step 1** — *the record at the request's resource,
//! written or validated by the handler, references this blob* — is the
//! convention's: only it knows its record and who may bind one (files: a
//! member can, so the host keeps its own delivery record, F-6; the feed: only
//! the owner can). **Step 2** — every requested hash is the blob or one of its
//! chunks — and the answer within the frame budget are the same for every
//! handler, and live here: [`decode_params`], [`serve_admitted`],
//! [`not_served`], [`refuse`].
//!
//! ⛔ **A hash that is not admitted is answered exactly as a hash not held**
//! (`missing`), never `403`/`409`, so the answer is no oracle for what this
//! peer holds elsewhere (core `-L` L2; `APP-CONVENTION-FILES` A5-1).

pub mod client;
pub mod layout;

use std::collections::HashMap;

use entity_ecf::{bytes as ecf_bytes, text, to_ecf, Value};
use entity_entity::Entity;
use entity_handler::{error_entity, HandlerResult, STATUS_INTERNAL_ERROR};
use entity_hash::Hash;
use entity_sdk::PeerContext;

/// The operation — CONTENT §4.2's convention name.
pub const GET_REQUEST: &str = "get-request";

/// The version road's operation: the record at the path **in a past version** (FILES A18-1, REPOS
/// Am. 9 13f.1 — one shape in two conventions; REPOS Q14 asks whether CONTENT §4.2 states it once).
pub const GET_VERSION_REQUEST: &str = "get-version-request";

/// The answer's type (CONTENT §4.2).
pub const CONTENT_RESPONSE: &str = "system/content/content-response";

/// Payload bytes one answer carries before the rest are `missing` (CONTENT
/// §4.2's frame budget). A reader asks a few chunks at a time, so this binds
/// only a caller asking for more. At least one entity always goes, so a single
/// chunk larger than the budget is still servable.
pub const FRAME_BUDGET: usize = 8 * 1024 * 1024;

/// The request's type for the handler at `pattern`: `{pattern}/get-request`.
pub fn request_type(pattern: &str) -> String {
    format!("{pattern}/{GET_REQUEST}")
}

/// `entity://{owner}/{pattern}` — what a reader dispatches to.
pub fn handler_uri(owner: &str, pattern: &str) -> String {
    format!("entity://{owner}/{pattern}")
}

/// The version road's request type for the handler at `pattern`: `{pattern}/get-version-request`.
pub fn version_request_type(pattern: &str) -> String {
    format!("{pattern}/{GET_VERSION_REQUEST}")
}

/// `get-version-request` params for the handler at `pattern`: the bytes the record at the path in
/// `version` names.
pub fn get_version_request_params(
    pattern: &str,
    version: &Hash,
    blob: &Hash,
    hashes: &[Hash],
) -> Result<Entity, String> {
    request_params(&version_request_type(pattern), Some(version), blob, hashes)
}

/// The request params for the handler at `pattern`: `blob_hash` and the
/// `hashes` wanted (the blob itself, its chunks, or both).
pub fn get_request_params(pattern: &str, blob: &Hash, hashes: &[Hash]) -> Result<Entity, String> {
    request_params(&request_type(pattern), None, blob, hashes)
}

/// A request of type `ty` in `get-request`'s shape: `blob_hash`, `hashes`, and
/// `version` where the operation reads a record in a past version (FILES
/// A18-1's `get-version-request`).
pub fn request_params(
    ty: &str,
    version: Option<&Hash>,
    blob: &Hash,
    hashes: &[Hash],
) -> Result<Entity, String> {
    let mut fields = vec![
        (text("blob_hash"), ecf_bytes(blob.to_bytes())),
        (
            text("hashes"),
            Value::Array(hashes.iter().map(|h| ecf_bytes(h.to_bytes())).collect()),
        ),
    ];
    if let Some(v) = version {
        fields.push((text("version"), ecf_bytes(v.to_bytes())));
    }
    Entity::new(ty, to_ecf(&Value::Map(fields))).map_err(|e| format!("{ty} params: {e}"))
}

/// The request's `(blob_hash, hashes)`, refusing any other type than
/// [`request_type`]`(pattern)`.
pub fn decode_params(pattern: &str, params: &Entity) -> Result<(Hash, Vec<Hash>), String> {
    decode_request(&request_type(pattern), params).map(|r| (r.blob, r.hashes))
}

/// A decoded request in `get-request`'s shape ([`request_params`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub blob: Hash,
    pub hashes: Vec<Hash>,
    /// Present only where the input carries it; an operation that needs it
    /// refuses its absence itself.
    pub version: Option<Hash>,
}

/// [`Request`] from `params`, refusing any type but `expected`.
pub fn decode_request(expected: &str, params: &Entity) -> Result<Request, String> {
    if params.entity_type != expected {
        return Err(format!("expected {expected}, got {}", params.entity_type));
    }
    let value: Value =
        ciborium::from_reader(params.data.as_slice()).map_err(|e| format!("params: {e}"))?;
    let field = |key: &str| {
        value.as_map().and_then(|m| {
            m.iter()
                .find(|(k, _)| k.as_text() == Some(key))
                .map(|(_, v)| v)
        })
    };
    let hash = |v: &Value| {
        v.as_bytes()
            .ok_or("a hash is not a bstr")
            .and_then(|b| Hash::from_bytes(b).map_err(|_| "a hash does not decode"))
    };
    let blob = hash(field("blob_hash").ok_or("blob_hash required")?)?;
    let hashes = field("hashes")
        .and_then(Value::as_array)
        .ok_or("hashes required")?
        .iter()
        .map(hash)
        .collect::<Result<Vec<_>, _>>()?;
    let version = field("version").map(hash).transpose()?;
    Ok(Request {
        blob,
        hashes,
        version,
    })
}

/// Every hash asked, `missing`: the answer for a blob step 1 did not admit,
/// and for one this peer does not hold. The two are the same answer on purpose.
pub fn not_served(hashes: &[Hash]) -> HandlerResult {
    answer(
        Vec::new(),
        hashes.iter().map(|h| ecf_bytes(h.to_bytes())).collect(),
        HashMap::new(),
    )
}

/// §4.4 step 2 and the answer, for a blob the handler's step 1 has ADMITTED at
/// the request's resource. From this peer's own store; the dispatcher checked
/// the caller's grant on the resource before the handler's body ran.
pub async fn serve_admitted(
    peer: &PeerContext,
    blob_hash: &Hash,
    hashes: &[Hash],
) -> HandlerResult {
    let unreadable = |what: &str, e: &dyn std::fmt::Display| {
        refuse(
            STATUS_INTERNAL_ERROR,
            "storage_error",
            &format!("{what} is held and could not be read: {e}"),
        )
    };
    let blob = match peer.store().load_by_hash(blob_hash).await {
        Ok(Some(b)) => b,
        Ok(None) => return not_served(hashes),
        Err(e) => return unreadable("the blob", &e),
    };
    // Either shape (`layout`, `B-373`): a blob stored before CONTENT v3.9 is
    // served as it is held, its chunks named the same way.
    let chunks = match layout::layout(&blob) {
        Ok(l) => l.chunks,
        Err(e) => return unreadable("the blob", &e),
    };

    let mut found = Vec::new();
    let mut missing = Vec::new();
    let mut included: HashMap<Hash, Entity> = HashMap::new();
    let mut used = 0usize;
    for h in hashes {
        // A hash that is neither the blob nor one of its chunks.
        if h != blob_hash && !chunks.contains(h) {
            missing.push(ecf_bytes(h.to_bytes()));
            continue;
        }
        let entity = if h == blob_hash {
            Some(blob.clone())
        } else {
            match peer.store().load_by_hash(h).await {
                Ok(e) => e,
                Err(e) => return unreadable("a chunk", &e),
            }
        };
        match entity {
            Some(e) if used + e.data.len() <= FRAME_BUDGET || included.is_empty() => {
                used += e.data.len();
                found.push(ecf_bytes(h.to_bytes()));
                included.insert(*h, e);
            }
            _ => missing.push(ecf_bytes(h.to_bytes())),
        }
    }
    answer(found, missing, included)
}

/// The `content-response`: `found` / `missing`, the found entities `included`.
fn answer(
    found: Vec<Value>,
    missing: Vec<Value>,
    included: HashMap<Hash, Entity>,
) -> HandlerResult {
    let data = to_ecf(&Value::Map(vec![
        (text("found"), Value::Array(found)),
        (text("missing"), Value::Array(missing)),
    ]));
    match Entity::new(CONTENT_RESPONSE, data) {
        Ok(result) => HandlerResult::ok_with_included(result, included),
        Err(e) => refuse(STATUS_INTERNAL_ERROR, "internal_error", &e.to_string()),
    }
}

/// An error answer with `code` and `message`.
pub fn refuse(status: u32, code: &str, message: &str) -> HandlerResult {
    HandlerResult::error(status, error_entity(code, message))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(n: u8) -> Hash {
        Hash::sha256_over_bytes(&[n])
    }

    #[test]
    fn params_round_trip_under_the_handlers_own_type_and_no_other() {
        let p = get_request_params("app/feed", &h(1), &[h(1), h(2)]).unwrap();
        assert_eq!(p.entity_type, "app/feed/get-request");
        assert_eq!(
            decode_params("app/feed", &p).unwrap(),
            (h(1), vec![h(1), h(2)])
        );
        let err = decode_params("app/files", &p).unwrap_err();
        assert!(err.contains("expected app/files/get-request"), "{err}");
    }

    #[test]
    fn a_version_travels_when_given_and_is_absent_when_not() {
        let ty = "app/files/get-version-request";
        let p = request_params(ty, Some(&h(9)), &h(1), &[h(1)]).unwrap();
        assert_eq!(
            decode_request(ty, &p).unwrap(),
            Request {
                blob: h(1),
                hashes: vec![h(1)],
                version: Some(h(9)),
            }
        );
        let p = request_params(ty, None, &h(1), &[h(1)]).unwrap();
        assert_eq!(decode_request(ty, &p).unwrap().version, None);
    }
}
