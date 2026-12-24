//! The reader's half: **a record's closure, fetched through the record** — the
//! blob a record at `path` names, and every chunk it lists, from `peer`'s
//! handler at `pattern` (CONTENT §4.1–§4.2). The grant on `path` is the whole
//! of the authority; no content namespace is asked.
//!
//! ⛔ **An `included` body is kept only if it re-hashes to its key** (`B-337`):
//! the wire checks a key against the hash an entry carries, never its bytes,
//! so without this a holder would choose the bytes behind a hash we asked for.

use std::collections::HashMap;

use entity_entity::Entity;
use entity_hash::Hash;
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_dispatch::error::DispatchError;
use entity_sdk_dispatch::remote_read::{remote_execute, resource_opts};

use crate::{
    get_request_params, get_version_request_params, handler_uri, GET_REQUEST, GET_VERSION_REQUEST,
};

/// Chunks asked per request. Each answer stays inside the serving side's frame
/// budget whatever the chunk sizes (CONTENT caps a chunk at 2 MiB).
pub const FETCH_BATCH: usize = 4;

/// Why a closure is not in hand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClosureMiss {
    /// The holder answered, and served neither the blob nor some chunk of it:
    /// it does not hold it, or the record at `path` does not name it. The two
    /// are one answer on purpose (CONTENT §4.4).
    NotServed,
    /// The holder refused the request (a status, with its error text).
    Refused { status: u32, detail: String },
    /// A served body did not hash to its key.
    Substituted,
    /// We could not ask: transport, or no open link for a read that opens none.
    Failed(String),
}

impl std::fmt::Display for ClosureMiss {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ClosureMiss::NotServed => write!(f, "the holder did not serve these bytes"),
            ClosureMiss::Refused { status, detail } => write!(f, "refused ({status}): {detail}"),
            ClosureMiss::Substituted => write!(f, "a served body does not hash to its address"),
            ClosureMiss::Failed(why) => write!(f, "{why}"),
        }
    }
}

impl From<DispatchError> for ClosureMiss {
    fn from(e: DispatchError) -> Self {
        ClosureMiss::Failed(e.to_string())
    }
}

/// An error entity's `code: message`, as the handler wrote them.
fn error_text(error: &Entity) -> String {
    let value: Option<entity_ecf::Value> = ciborium::from_reader(error.data.as_slice()).ok();
    let field = |key: &str| {
        value
            .as_ref()
            .and_then(|v| v.as_map())
            .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some(key)))
            .and_then(|(_, v)| v.as_text())
            .map(str::to_string)
    };
    match (field("code"), field("message")) {
        (Some(code), Some(message)) => format!("{code}: {message}"),
        (Some(code), None) => code,
        _ => format!("a {} answer", error.entity_type),
    }
}

/// One `get-request`, or `get-version-request` when `version` is given: the entities served for
/// `hashes`, each re-hashed.
async fn ask(
    dispatch: &DispatchHandle,
    peer: &str,
    pattern: &str,
    path: &str,
    version: Option<&Hash>,
    blob: &Hash,
    hashes: &[Hash],
) -> Result<HashMap<Hash, Entity>, ClosureMiss> {
    let (operation, params) = match version {
        Some(v) => (
            GET_VERSION_REQUEST,
            get_version_request_params(pattern, v, blob, hashes),
        ),
        None => (GET_REQUEST, get_request_params(pattern, blob, hashes)),
    };
    let params = params.map_err(ClosureMiss::Failed)?;
    let result = remote_execute(
        dispatch,
        handler_uri(peer, pattern),
        operation.to_string(),
        params,
        resource_opts(path),
    )
    .await?;
    if result.status != 200 {
        return Err(ClosureMiss::Refused {
            status: result.status,
            detail: error_text(&result.result),
        });
    }
    let mut kept = HashMap::new();
    for (key, entity) in result.included {
        let rehashes = Hash::compute_format(&entity.entity_type, &entity.data, key.format_code())
            .is_ok_and(|h| h == key);
        if !rehashes {
            return Err(ClosureMiss::Substituted);
        }
        kept.insert(key, entity);
    }
    Ok(kept)
}

/// The blob the record at `path` names, then every chunk it lists, in order:
/// `[blob, chunk 0, chunk 1, …]`, as served.
pub async fn closure_through(
    dispatch: &DispatchHandle,
    peer: &str,
    pattern: &str,
    path: &str,
    blob: &Hash,
) -> Result<Vec<Entity>, ClosureMiss> {
    closure_through_at(dispatch, peer, pattern, path, None, blob).await
}

/// [`closure_through`] for the record at `path` **in `version`** when given (`get-version-request`,
/// FILES A18-1 / REPOS 13f.1), else the record bound now.
pub async fn closure_through_at(
    dispatch: &DispatchHandle,
    peer: &str,
    pattern: &str,
    path: &str,
    version: Option<&Hash>,
    blob: &Hash,
) -> Result<Vec<Entity>, ClosureMiss> {
    let mut first = ask(dispatch, peer, pattern, path, version, blob, &[*blob]).await?;
    let blob_entity = first.remove(blob).ok_or(ClosureMiss::NotServed)?;
    let chunks = crate::layout::layout(&blob_entity)
        .map_err(|e| ClosureMiss::Failed(format!("blob decode: {e}")))?
        .chunks;
    let mut held: HashMap<Hash, Entity> = HashMap::new();
    let mut wanted: Vec<Hash> = chunks.clone();
    wanted.dedup();
    while !wanted.is_empty() {
        let batch: Vec<Hash> = wanted.iter().take(FETCH_BATCH).copied().collect();
        let served = ask(dispatch, peer, pattern, path, version, blob, &batch).await?;
        if !batch.iter().any(|h| served.contains_key(h)) {
            return Err(ClosureMiss::NotServed);
        }
        held.extend(served);
        wanted.retain(|h| !held.contains_key(h));
    }
    let mut out = Vec::with_capacity(chunks.len() + 1);
    out.push(blob_entity);
    for h in &chunks {
        out.push(held.get(h).cloned().ok_or(ClosureMiss::NotServed)?);
    }
    Ok(out)
}
