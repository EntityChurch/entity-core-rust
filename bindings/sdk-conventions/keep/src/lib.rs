//! ⭐⭐ **K-6: one keep declaration for any subject** (keeping §8, Amendment 3; browser-rust `B-408`).
//!
//! A peer keeps a subject current from a source because a declaration says so: `app/keep/declaration`
//! at `/{keeper}/keeps/{kind}/{subject}/{from}`, one per (subject, source) (§8.2). It is written and
//! withdrawn only by `app/keep` `keep` / `drop` ([`handler`]), and **only a declaration that operation
//! wrote arms anything** ([`armed`]).
//!
//! | | |
//! |---|---|
//! | [`record`] | the declaration and its path |
//! | [`handler`] | `app/keep` on the keeper: the door, the authority it arms, the write |
//! | [`marks`] | which declarations `keep` wrote: held outside the tree, set by `keep`, released by `drop` (§9.4) |
//! | [`keep`] / [`drop`] | the calls a window, a verb or another of the person's devices makes |
//! | [`armed`] | the declarations of one kind that `keep` wrote: a kind's population (`KeptKind::declared`) |
//! | [`unarmed`] | the ones bound and not marked: planted, replayed, or kept before a restart the marks did not survive |
//!
//! **A keep issues no grant** (§7.2): who may read the keeper's copy is the keeper's grants.

pub mod handler;
pub mod marks;
pub mod record;

use entity_sdk::body_copy::HeldRead;
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_dispatch::op_error::OpError;
use entity_sdk_dispatch::remote_read::{remote_execute, resource_opts};
use entity_sdk_port::port::HostPeer;

pub use handler::{install_on, KindRule, Need, OP_DROP, OP_KEEP, PATTERN};
#[cfg(not(target_arch = "wasm32"))]
pub use marks::FileMarks;
pub use marks::MarkStore;
pub use record::{declaration_path, Declaration, DECLARATION_TYPE};

/// ⭐ **Ask `keeper` to keep `subject` of `kind` current from `from`.** The keeper's own act when
/// `keeper` is the dispatch's own peer; otherwise a call it judges against the caller's capability.
pub async fn keep(
    dispatch: &DispatchHandle,
    keeper: &str,
    kind: &str,
    subject: &str,
    from: &str,
    via: Option<&str>,
) -> Result<(), OpError> {
    let params =
        handler::params(handler::KEEP_TYPE, kind, subject, from, via).map_err(OpError::Invalid)?;
    call(
        dispatch,
        keeper,
        OP_KEEP,
        params,
        &declaration_path(keeper, kind, subject, from),
    )
    .await
}

/// **Stop keeping it**: the declaration is removed, and no later pass runs.
pub async fn drop(
    dispatch: &DispatchHandle,
    keeper: &str,
    kind: &str,
    subject: &str,
    from: &str,
) -> Result<(), OpError> {
    let params =
        handler::params(handler::DROP_TYPE, kind, subject, from, None).map_err(OpError::Invalid)?;
    call(
        dispatch,
        keeper,
        OP_DROP,
        params,
        &declaration_path(keeper, kind, subject, from),
    )
    .await
}

async fn call(
    dispatch: &DispatchHandle,
    keeper: &str,
    op: &str,
    params: entity_entity::Entity,
    at: &str,
) -> Result<(), OpError> {
    let r = remote_execute(
        dispatch,
        format!("entity://{keeper}/{PATTERN}"),
        op.into(),
        params,
        resource_opts(at),
    )
    .await?;
    OpError::ok(r).map(|_| ())
}

/// ⭐ **Every declaration of `kind` on the port's peer that `keep` wrote**, with its path: the data
/// matches the path (`KEEP-ONE-6`), and the keeper holds its mark (`KEEP-ONE-2`, `-7`). A record a tree
/// `put` planted or bound again after `drop` is not in the answer.
pub fn armed(port: &dyn HostPeer, kind: &str) -> Vec<(String, Declaration)> {
    let marks = marks::of(&port.peer_id());
    bound(port, kind)
        .into_iter()
        .filter(|(_, _, hash)| marks.holds(hash))
        .map(|(path, d, _)| (path, d))
        .collect()
}

/// The declarations of `kind` bound on the port's peer whose mark the keeper does not hold: what a
/// status names as *not kept here*, so a keep that lapsed at a restart is kept again by a person.
pub fn unarmed(port: &dyn HostPeer, kind: &str) -> Vec<(String, Declaration)> {
    let marks = marks::of(&port.peer_id());
    bound(port, kind)
        .into_iter()
        .filter(|(_, _, hash)| !marks.holds(hash))
        .map(|(path, d, _)| (path, d))
        .collect()
}

/// Every well-formed declaration of `kind` bound at its own path, with its content hash.
fn bound(port: &dyn HostPeer, kind: &str) -> Vec<(String, Declaration, entity_hash::Hash)> {
    let me = port.peer_id();
    let prefix = record::kind_prefix(&me, kind);
    port.list(&prefix)
        .into_iter()
        .filter_map(|entry| {
            let rest = entry.path.strip_prefix(&prefix)?;
            let mut parts = rest.split('/');
            let (Some(_), Some(_), None) = (parts.next(), parts.next(), parts.next()) else {
                return None;
            };
            let HeldRead::Ready(e) = port.read(&entry.path) else {
                return None;
            };
            let d = Declaration::at(&me, &entry.path, &e).ok()?;
            Some((entry.path.clone(), d, e.content_hash))
        })
        .collect()
}
