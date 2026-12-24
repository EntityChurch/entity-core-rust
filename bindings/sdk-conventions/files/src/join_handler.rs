//! ⭐⭐ **`app/folder-sync:join` — ask a peer to join a folder, and the peer
//! writes its own records** (`DESIGN-2026-11-27-s` §4; it replaces
//! `DESIGN-2026-11-27-j` §7b's `keep`). ⚠ **PROVISIONAL**: a prototype operation
//! name, like `app/files`; nothing in arch's conventions names it yet, and it goes
//! back to arch with the design.
//!
//! ## Why a handler, not a tree write
//!
//! One peer writing into another's tree to tell it what to pull is the operator's
//! objection (11-27 (o)). Here the asker **calls** the host, and the host's own
//! body does what the person's join act does at home ([`crate::members::add_member`]):
//! its share of the folder gains `remote` with versions on, and its member record
//! says it pulls the folder from `remote`. The loop's first run then joins.
//!
//! - **The kernel checks the grant before this body runs.** The resource is the
//!   member record's path, `/{host}/app/entity-browser/folder-members/{folder}/{remote}`.
//!   A grant for `join` on `folder-members/*` lets a caller ask, and nothing else.
//!   It gives no `system/tree` write anywhere.
//! - **The path and the params must name the same pairing**, so the grant checked
//!   is the pairing asked for. A refusal comes back on the call, typed: `400`.
//! - **Asking twice is harmless**: every write is a `set`.
//! - **No id is minted and no prefix is chosen here.** The folder is `files/{folder}/`
//!   at both ends (A7-1). ⚠ When the caller is also `remote`, it supplies the id
//!   this host merges into; the authority is this host's grant to it. That is the
//!   one case `DESIGN-2026-11-27-s` §4 sends arch as a question.
//!
//! ⚠ **The body does not check that `remote` shares the folder with this peer.**
//! It could not: that read needs a renew, and the loop already does one. A join
//! `remote` never allowed fails at `remote` on the first run, and the status
//! record says so (K-5).

use std::sync::{Arc, Weak};

use entity_ecf::{text, to_ecf, Value};
use entity_entity::Entity;
use entity_handler::{
    error_entity, require_single_resource_path, HandlerContext, HandlerResult, STATUS_BAD_REQUEST,
    STATUS_INTERNAL_ERROR,
};
use entity_sdk::register_handler::{HandlerBody, HandlerSpec, OperationSpec, RegisteredHandler};
use entity_sdk::PeerContext;

use crate::person_files;

/// Where the handler is bound: `/{host}/app/folder-sync`. ⚠ A prototype name.
pub const PATTERN: &str = "app/folder-sync";

/// The operation.
pub const JOIN: &str = "join";

/// The request: `{folder, remote, label}`.
const JOIN_TYPE: &str = "app/folder-sync/join";

/// The answer: `{folder}`, echoed.
const JOINED_ANSWER: &str = "app/folder-sync/joined";

/// `entity://{host}/app/folder-sync`.
pub fn handler_uri(host: &str) -> String {
    format!("entity://{host}/{PATTERN}")
}

/// What a join asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Join {
    folder: String,
    remote: String,
    /// Titles the host's share when it has none yet; may be empty.
    label: String,
}

/// `join` params.
pub fn join_params(folder: &str, remote: &str, label: &str) -> Result<Entity, String> {
    // ECF order: by length, then bytes — `label` < `folder` < `remote`.
    let data = to_ecf(&Value::Map(vec![
        (text("label"), text(label.to_string())),
        (text("folder"), text(folder.to_string())),
        (text("remote"), text(remote.to_string())),
    ]));
    Entity::new(JOIN_TYPE, data).map_err(|e| format!("join params: {e}"))
}

/// Register the handler on a peer's own context. **Hold the returned handle for
/// the peer's lifetime**: dropping it unregisters.
pub async fn install_on(ctx: &Arc<PeerContext>) -> Result<RegisteredHandler, String> {
    let spec = HandlerSpec::new(
        PATTERN,
        "folder-sync",
        vec![OperationSpec::new(JOIN).with_input(JOIN_TYPE).with_output(JOINED_ANSWER)],
    )
    .with_description("join a folder another peer shares: the host shares it back and pulls it, by its own records");
    ctx.register_handler(spec, body(Arc::downgrade(ctx)))
        .await
        .map_err(|e| format!("folder-sync handler: {e}"))
}

/// The body. **Weak**, as `app/files`' is: a strong reference held by the peer's
/// own handler would keep the peer alive through itself.
fn body(peer: Weak<PeerContext>) -> HandlerBody {
    Arc::new(move |hctx: &HandlerContext| {
        let peer = peer.upgrade();
        let me = peer
            .as_ref()
            .map(|p| p.peer_id().to_string())
            .unwrap_or_default();
        let path = require_single_resource_path(
            hctx.resource_target.as_ref(),
            &me,
            "app/folder-sync:join (the member record's path)",
        );
        let params = decode_params(&hctx.params);
        Box::pin(async move {
            let Some(peer) = peer else {
                return Ok(refuse(
                    STATUS_INTERNAL_ERROR,
                    "internal_error",
                    "the peer is gone",
                ));
            };
            let path = match path {
                Ok(p) => p,
                Err(refused) => return Ok(refused),
            };
            let join = match params {
                Ok(j) => j,
                Err(why) => return Ok(refuse(STATUS_BAD_REQUEST, "invalid_params", &why)),
            };
            Ok(run(&peer, &path, join).await)
        })
    })
}

/// Validate the ask against the path the grant was checked on, then do the
/// person's join act in this peer's own tree.
async fn run(peer: &Arc<PeerContext>, path: &str, join: Join) -> HandlerResult {
    let me = peer.peer_id().to_string();
    if path != crate::members::member_path(&me, &join.folder, &join.remote) {
        return refuse(
            STATUS_BAD_REQUEST,
            "invalid_path",
            "the resource must be this peer's member record for the folder and remote asked for",
        );
    }
    if join.remote == me {
        return refuse(
            STATUS_BAD_REQUEST,
            "invalid_params",
            "a peer does not join a folder from itself",
        );
    }
    let dispatch = entity_sdk_dispatch::dispatch_handle::DispatchHandle::Direct(peer.clone());
    match crate::members::add_member(&dispatch, &join.folder, &join.remote, &join.label).await {
        Ok(()) => answer(&join.folder),
        Err(e) => refuse(
            STATUS_INTERNAL_ERROR,
            "storage_error",
            &format!("the join was not recorded: {e}"),
        ),
    }
}

fn answer(folder: &str) -> HandlerResult {
    let data = to_ecf(&Value::Map(vec![(
        text("folder"),
        text(folder.to_string()),
    )]));
    match Entity::new(JOINED_ANSWER, data) {
        Ok(result) => HandlerResult::ok(result),
        Err(e) => refuse(STATUS_INTERNAL_ERROR, "internal_error", &e.to_string()),
    }
}

fn refuse(status: u32, code: &str, message: &str) -> HandlerResult {
    HandlerResult::error(status, error_entity(code, message))
}

/// `{folder, remote, label}`: the first two required and well formed (F-8's rule
/// for the id), the label optional.
fn decode_params(params: &Entity) -> Result<Join, String> {
    if params.entity_type != JOIN_TYPE {
        return Err(format!("expected {JOIN_TYPE}, got {}", params.entity_type));
    }
    let value: Value =
        ciborium::from_reader(params.data.as_slice()).map_err(|e| format!("cbor: {e}"))?;
    let get = |key: &str| {
        value
            .as_map()
            .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some(key)))
            .and_then(|(_, v)| v.as_text().map(str::to_string))
    };
    let folder = get("folder").ok_or("join has no `folder`")?;
    let remote = get("remote").ok_or("join has no `remote`")?;
    if !person_files::valid_folder_id(&folder) || remote.is_empty() || remote.contains('/') {
        return Err("join names no valid folder or no peer".into());
    }
    Ok(Join {
        folder,
        remote,
        label: get("label").unwrap_or_default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn join_params_round_trip_and_a_half_ask_is_refused() {
        let folder = person_files::mint_folder_id();
        let params = join_params(&folder, "A", "Trip").unwrap();
        assert_eq!(
            decode_params(&params).unwrap(),
            Join {
                folder: folder.clone(),
                remote: "A".into(),
                label: "Trip".into()
            }
        );
        let half = Entity::new(
            JOIN_TYPE,
            to_ecf(&Value::Map(vec![(text("folder"), text(folder.clone()))])),
        )
        .unwrap();
        assert!(decode_params(&half).is_err());
        let wrong = Entity::new("app/other", params.data.clone()).unwrap();
        assert!(decode_params(&wrong).is_err());
        let bad_id = join_params("../x", "A", "").unwrap();
        assert!(decode_params(&bad_id).is_err());
    }
}
