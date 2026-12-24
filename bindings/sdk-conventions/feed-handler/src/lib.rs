//! **A post's bytes are read through the post** — a handler at [`PATTERN`]
//! that answers `get-request` on a feed entry's own tree path (`B-364`,
//! `DESIGN-2026-12-12-a`, browser-rust).
//!
//! ## Why
//!
//! A post whose body is over EMBED §3's inline ceiling carries
//! `{ tag: "pointer", hash }`, and its text is a content blob. CONTENT §4.1:
//! *"A client that has a capability for a handler's path can access the content
//! that handler manages — no additional content-specific capabilities are
//! needed."* So whoever may read the post may read its body, and **the post's
//! path is the permission**: the feed's share grants this handler on the feed
//! prefix ([`read_grant`]) beside the `system/tree` read it already gives, and
//! nothing in `system/content` is granted.
//!
//! ## What the body checks (CONTENT §4.4 step 1), and why the record is proof
//!
//! 1. The resource is under this peer's own feed prefix, `/{owner}/app/feed/`.
//! 2. The entity bound there is an `app/feed/entry` — else `404 not_found`
//!    (the caller can read the path, so that discloses nothing).
//! 3. Its body's pointer, or one of its renditions' pointers, is the
//!    `blob_hash` asked — else every hash is `missing`, exactly as *not held*.
//!
//! Step 2 of §4.4 (every hash is the blob or one of its chunks) and the answer
//! are [`entity_sdk_content_handler`]'s, shared with `app/files`.
//!
//! **The record at the path is proof here, where for a shared folder it is
//! not** (files' F-6): a folder's member may bind a record naming any hash, so
//! files asks its own delivery record. **Nobody but the owner binds under
//! `/{owner}/app/feed/`**: the owner's compose writes its entries, and no share
//! grants a write there. That is a claim, and the gate that holds it is the
//! feed share's grant set (`entity-sdk-files`, `share`).

use std::sync::{Arc, Weak};

use entity_capability::{GrantEntry, IdScope, PathScope};
use entity_ecf::Value;
use entity_entity::Entity;
use entity_handler::{
    require_single_resource_path, HandlerContext, HandlerResult, STATUS_BAD_REQUEST,
    STATUS_INTERNAL_ERROR, STATUS_NOT_FOUND,
};
use entity_hash::Hash;
use entity_sdk::register_handler::{HandlerBody, HandlerSpec, OperationSpec, RegisteredHandler};
use entity_sdk::PeerContext;
use entity_sdk_content_handler::{decode_params, not_served, refuse, serve_admitted};
use entity_sdk_records::embed::{EmbedNode, EmbedPayload};

/// Where the handler is bound: `/{owner}/app/feed`. ⚠ **A prototype name**:
/// `APP-CONVENTION-FEED` names no handler yet, and a second implementation
/// reads our long posts only if it asks the same one (asked of arch,
/// `DESIGN-2026-12-12-a` §4).
pub const PATTERN: &str = "app/feed";

/// The operation — CONTENT §4.2's convention name.
pub const GET_REQUEST: &str = entity_sdk_content_handler::GET_REQUEST;

/// `app/feed/entry` — the record whose body this handler serves.
pub const FEED_ENTRY_TYPE: &str = "app/feed/entry";

/// `entity://{owner}/app/feed` — what a reader dispatches to.
pub fn handler_uri(owner: &str) -> String {
    entity_sdk_content_handler::handler_uri(owner, PATTERN)
}

/// The request params: `blob_hash` and the `hashes` wanted.
pub fn get_request_params(blob: &Hash, hashes: &[Hash]) -> Result<Entity, String> {
    entity_sdk_content_handler::get_request_params(PATTERN, blob, hashes)
}

/// The grant entry that lets a grantee read the body bytes of every post under
/// `prefix` (the feed's `/{owner}/app/feed/`) — **the feed share's byte
/// grant**, beside the `system/tree` `get`/`list` it gives on the same prefix.
pub fn read_grant(prefix: &str) -> GrantEntry {
    let p = if prefix.ends_with('/') {
        prefix.to_string()
    } else {
        format!("{prefix}/")
    };
    GrantEntry {
        readable: true,
        handlers: PathScope::new(vec![PATTERN.to_string()]),
        resources: PathScope::new(vec![format!("{p}*")]),
        operations: IdScope::new(vec![GET_REQUEST.to_string()]),
        peers: None,
        constraints: None,
        allowances: None,
    }
}

/// Every blob a feed entry's body names: the body's own pointer and each
/// rendition's. A `child` payload names an entity, not a blob, and an inline
/// body names none.
pub fn blobs_named(entry: &Entity) -> Result<Vec<Hash>, String> {
    if entry.entity_type != FEED_ENTRY_TYPE {
        return Err(format!("{} is not a feed entry", entry.entity_type));
    }
    let value: Value =
        ciborium::from_reader(entry.data.as_slice()).map_err(|e| format!("entry: {e}"))?;
    let body = value
        .as_map()
        .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("body")))
        .map(|(_, v)| v)
        .ok_or("the entry has no body")?;
    let node = EmbedNode::from_value(body).map_err(|e| format!("body: {e:?}"))?;
    let mut out = Vec::new();
    if let EmbedPayload::Pointer(h) = node.data.payload {
        out.push(h);
    }
    out.extend(node.data.renditions.iter().map(|r| r.pointer));
    Ok(out)
}

/// Register the handler on a peer's own context, on either arm. **Hold the
/// returned handle for the peer's lifetime** — dropping it unregisters.
pub async fn install_on(
    ctx: &Arc<PeerContext>,
    peer_id: &str,
) -> Result<RegisteredHandler, String> {
    let spec = HandlerSpec::new(
        PATTERN,
        "feed",
        vec![OperationSpec::new(GET_REQUEST)
            .with_input(entity_sdk_content_handler::request_type(PATTERN))
            .with_output(entity_sdk_content_handler::CONTENT_RESPONSE)],
    )
    .with_description("the feed: a post's body bytes, to a caller who may read the post's path");
    let body = body(Arc::downgrade(ctx), peer_id.to_string());
    ctx.register_handler(spec, body)
        .await
        .map_err(|e| format!("feed handler: {e}"))
}

/// The body. **Weak**, because the handler lives in the peer's own registry: a
/// strong reference would keep the peer alive through its own handler.
fn body(peer: Weak<PeerContext>, local_pid: String) -> HandlerBody {
    Arc::new(move |ctx: &HandlerContext| {
        let path = require_single_resource_path(
            ctx.resource_target.as_ref(),
            &local_pid,
            "app/feed:get-request (the post's path)",
        );
        let params = decode_params(PATTERN, &ctx.params);
        let peer = peer.upgrade();
        let local_pid = local_pid.clone();
        Box::pin(async move {
            let path = match path {
                Ok(p) => p,
                Err(refused) => return Ok(refused),
            };
            let (blob_hash, hashes) = match params {
                Ok(v) => v,
                Err(why) => {
                    tracing::debug!(%why, "app/feed:get-request: refused, invalid params");
                    return Ok(refuse(STATUS_BAD_REQUEST, "invalid_params", &why));
                }
            };
            let Some(peer) = peer else {
                return Ok(refuse(
                    STATUS_INTERNAL_ERROR,
                    "internal_error",
                    "the peer is gone",
                ));
            };
            Ok(serve(&peer, &local_pid, &path, &blob_hash, &hashes).await)
        })
    })
}

/// The module doc's three checks, then the shared serve.
async fn serve(
    peer: &PeerContext,
    local_pid: &str,
    path: &str,
    blob_hash: &Hash,
    hashes: &[Hash],
) -> HandlerResult {
    let not_found = || refuse(STATUS_NOT_FOUND, "not_found", "no post at that path");
    // 1. Under this peer's own feed prefix: nothing else is this handler's.
    if !path.starts_with(&format!("/{local_pid}/{PATTERN}/")) {
        return not_found();
    }
    // 2. The record at the path is a feed entry.
    let record = match peer.store().load(path).await {
        Ok(Some(entity)) => entity,
        Ok(None) => return not_found(),
        Err(e) => {
            return refuse(
                STATUS_INTERNAL_ERROR,
                "storage_error",
                &format!("the post is held and could not be read: {e}"),
            )
        }
    };
    let Ok(named) = blobs_named(&record) else {
        return not_found();
    };
    // 3. Its body names the blob asked — else answered exactly as not held.
    if !named.contains(blob_hash) {
        return not_served(hashes);
    }
    serve_admitted(peer, blob_hash, hashes).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use entity_ecf::{text, to_ecf};
    use entity_sdk_records::embed::{EmbedData, Rendition};

    fn entry(payload: EmbedPayload, renditions: Vec<Hash>) -> Entity {
        let mut data = EmbedData::new(payload, "a title");
        data.renditions = renditions
            .into_iter()
            .map(|pointer| Rendition {
                pointer,
                media_type: "text/plain".into(),
                capability_tags: vec![],
            })
            .collect();
        let node = EmbedNode {
            media_type: "text/markdown".into(),
            data,
        };
        Entity::new(
            FEED_ENTRY_TYPE,
            to_ecf(&Value::Map(vec![(text("body"), node.to_value())])),
        )
        .unwrap()
    }

    #[test]
    fn a_pointer_body_and_its_renditions_are_the_blobs_an_entry_names_and_an_inline_body_names_none(
    ) {
        let (a, b) = (Hash::sha256_over_bytes(b"a"), Hash::sha256_over_bytes(b"b"));
        assert_eq!(
            blobs_named(&entry(EmbedPayload::Pointer(a), vec![b])).unwrap(),
            vec![a, b]
        );
        assert!(
            blobs_named(&entry(EmbedPayload::Inline(b"hi".to_vec()), vec![]))
                .unwrap()
                .is_empty()
        );
        let not_an_entry = Entity::new("app/feed/index-head", to_ecf(&Value::Map(vec![]))).unwrap();
        assert!(blobs_named(&not_an_entry).is_err());
    }

    #[test]
    fn the_read_grant_is_this_handlers_get_request_on_the_prefix_and_nothing_in_system_content() {
        let g = read_grant("/2Kowner/app/feed");
        assert_eq!(g.handlers, PathScope::new(vec!["app/feed".into()]));
        assert_eq!(
            g.resources,
            PathScope::new(vec!["/2Kowner/app/feed/*".into()])
        );
        assert_eq!(g.operations, IdScope::new(vec!["get-request".into()]));
    }
}
