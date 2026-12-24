//! ⭐⭐ **The shell's data half, implemented once** (`-09-h` step 4 C2, `DESIGN-2026-12-10-a`).
//!
//! A host supplies its session ([`entity_shell::PeerSession`]) and, for each of its peers, the app
//! SDK's port ([`HostPeers`]); [`ShellBinding`] is then the whole [`PeerBinding`](entity_shell::PeerBinding): it forwards the
//! session and implements [`PeerData`] once. Every read, write,
//! query and dispatch a verb makes goes through the port and its [`DispatchHandle`], so a verb does
//! the same thing on Godot, on the page's Direct arm and on its Worker arm. Before this, Godot wrote
//! through L0 and reported nothing, refused JSON bodies, said *not found* for a cold body, and had no
//! `exec`, `query` or `count` (A10), while the browser did all of it its own way.
//!
//! | verb's call | through |
//! |---|---|
//! | `tree_listing`, `get_entity`, `entity_header` | [`HostPeer::list`], [`HostPeer::read`], [`HostPeer::header`] |
//! | `load_entity` | [`DispatchHandle::load_at`] |
//! | `get_entity_by_hash`, `load_entity_by_hash` | [`DispatchHandle::content_get`], [`DispatchHandle::content_load`] |
//! | `put_entity`, `remove_entity` | [`DispatchHandle::put`], [`DispatchHandle::remove_reporting`] |
//! | `query`, `count` | [`DispatchHandle::query`], [`DispatchHandle::count`] over [`entity_sdk::QueryExpression`] |
//! | `execute` | [`DispatchHandle::execute`], driving the session's [`Attempts`] |
//! | `compute_*` | [`DispatchHandle::execute`] with `entity_sdk::compute`'s request and result helpers |
//! | `bootstrap_*` | the peer's own context, on [`DispatchHandle::Direct`] only |

pub mod format;
pub mod json;

use entity_entity::Entity;
use entity_hash::Hash;
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_dispatch::error::DispatchError;
use entity_sdk_port::port::HostPeer;
use entity_shell::runtime::BoxFuture;
use entity_shell::{
    BoxAttempts, EntityRead, Outcome, PeerData, PeerSession, QueryMatch, QueryResults, Retry,
    Target, TreeListingEntry,
};

/// ⭐ **The one thing a host adds beyond its session**: the port of each peer it holds.
pub trait HostPeers {
    /// `peer_id`'s port, or `None` when this host holds no such peer.
    fn host_peer(&self, peer_id: &str) -> Option<Box<dyn HostPeer + '_>>;
}

/// ⭐ A [`PeerBinding`](entity_shell::PeerBinding) over a host's session and ports. Construct one per verb call, as every
/// binding is.
pub struct ShellBinding<S> {
    session: S,
}

impl<S> ShellBinding<S> {
    pub fn new(session: S) -> Self {
        ShellBinding { session }
    }

    pub fn session(&self) -> &S {
        &self.session
    }
}

impl<S: HostPeers> ShellBinding<S> {
    fn handle(&self, peer_id: &str) -> Result<DispatchHandle, String> {
        self.session
            .host_peer(peer_id)
            .and_then(|port| port.dispatch())
            .ok_or_else(|| format!("no peer {peer_id} on this host"))
    }

    /// The peer's own context, for what only its owner can do (`bootstrap`).
    fn direct(&self, peer_id: &str) -> Option<std::sync::Arc<entity_sdk::PeerContext>> {
        match self.handle(peer_id).ok()? {
            DispatchHandle::Direct(ctx) => Some(ctx),
            _ => None,
        }
    }
}

fn read_of(e: Entity) -> EntityRead {
    EntityRead {
        content_hash: e.content_hash.to_string(),
        entity_type: e.entity_type,
        data: e.data,
    }
}

/// A hash as the shell prints it (`Hash`'s display, `<format>:<hex>`) or as bare hex of its bytes.
fn parse_hash(s: &str) -> Option<Hash> {
    if let Ok(h) = Hash::from_display(s) {
        return Some(h);
    }
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let bytes = (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect::<Option<Vec<u8>>>()?;
    Hash::from_bytes(&bytes).ok()
}

/// What an attempt came to, as the session's ladder reads it.
pub fn outcome_of(r: &Result<entity_handler::HandlerResult, DispatchError>) -> Outcome {
    match r {
        Ok(r) => Outcome::Answered {
            status: r.status,
            code: entity_handler::decode_error_entity(&r.result).and_then(|(code, _)| code),
        },
        Err(e) => Outcome::Failed {
            status: e.status(),
            code: e.code().map(str::to_string),
            text: e.to_string(),
        },
    }
}

/// ⭐ **One dispatch, driven through its ladder**: observed after every attempt, retried at most
/// once and only when the session says so. What `exec` runs, and what a host's own dispatches run
/// through the same ladder: `opts` is sent on every attempt, so a caller that names a resource
/// (`opts.resource`) needs no driver of its own (entity-browser-rust `BR-10q-1`). `target.resource`
/// is the session's key for the ladder; a caller naming one sets both.
pub async fn execute_with(
    handle: DispatchHandle,
    target: Target,
    params: Entity,
    opts: entity_handler::ExecuteOptions,
    mut attempts: BoxAttempts,
) -> Result<entity_handler::HandlerResult, DispatchError> {
    let send = || {
        handle.execute(
            target.handler_uri.clone(),
            target.operation.clone(),
            params.clone(),
            opts.clone(),
        )
    };
    let first = send().await;
    let outcome = outcome_of(&first);
    attempts.observe(1, &outcome);
    if outcome.wants_retry() && attempts.retry(&outcome).await == Retry::Once {
        let again = send().await;
        attempts.observe(2, &outcome_of(&again));
        return again;
    }
    first
}

fn failing<T: 'static>(e: String) -> BoxFuture<'static, Result<T, String>> {
    Box::pin(async move { Err(e) })
}

/// A `put` body: its JSON as canonical ECF, or a null.
fn body(entity_type: &str, params_text: Option<String>) -> Result<Entity, String> {
    let data = match params_text {
        Some(text) => json::to_ecf(&text).map_err(|e| format!("invalid JSON body: {e}"))?,
        None => entity_ecf::to_ecf(&entity_ecf::Value::Null),
    };
    Entity::new(entity_type, data).map_err(|e| format!("entity construction failed: {e}"))
}

/// The session half: the host's, forwarded — and the typed road to each peer, from its port.
impl<S: PeerSession + HostPeers> PeerSession for ShellBinding<S> {
    fn peer_id(&self) -> &str {
        PeerSession::peer_id(&self.session)
    }

    fn dispatch_handle(&self, peer_id: &str) -> Result<DispatchHandle, String> {
        self.handle(peer_id)
    }

    fn primary_peer_id(&self) -> String {
        self.session.primary_peer_id()
    }

    fn peer_ids(&self) -> Vec<String> {
        self.session.peer_ids()
    }

    fn connected_peers(&self) -> Vec<String> {
        self.session.connected_peers()
    }

    fn peer_label(&self, peer_id: &str) -> Option<String> {
        self.session.peer_label(peer_id)
    }

    fn primary_arm(&self) -> &'static str {
        self.session.primary_arm()
    }

    fn remove_connection(&self, peer_id: &str) {
        self.session.remove_connection(peer_id)
    }

    fn connect_peer(
        &self,
        from_peer: &str,
        address: String,
    ) -> BoxFuture<'static, Result<String, String>> {
        self.session.connect_peer(from_peer, address)
    }

    fn attempts(&self, target: &Target) -> BoxAttempts {
        self.session.attempts(target)
    }
}

/// ⭐ The data half: once, over the port.
impl<S: PeerSession + HostPeers> PeerData for ShellBinding<S> {
    fn tree_listing(&self, peer_id: &str, prefix: &str) -> Vec<TreeListingEntry> {
        self.session
            .host_peer(peer_id)
            .map(|port| {
                port.list(prefix)
                    .into_iter()
                    .map(|e| TreeListingEntry { path: e.path })
                    .collect()
            })
            .unwrap_or_default()
    }

    fn get_entity(&self, peer_id: &str, path: &str) -> Option<EntityRead> {
        self.session
            .host_peer(peer_id)?
            .read(path)
            .entity()
            .map(read_of)
    }

    fn entity_header(&self, peer_id: &str, path: &str) -> Option<(String, u64)> {
        self.session
            .host_peer(peer_id)?
            .header(path)
            .map(|h| (h.entity_type, h.size))
    }

    fn load_entity(
        &self,
        peer_id: &str,
        path: &str,
    ) -> BoxFuture<'static, Result<Option<EntityRead>, String>> {
        let Ok(handle) = self.handle(peer_id) else {
            return Box::pin(async { Ok(None) });
        };
        let path = path.to_string();
        Box::pin(async move {
            handle
                .load_at(&path)
                .await
                .map(|read| read.map(read_of))
                .map_err(|e| e.to_string())
        })
    }

    fn get_entity_by_hash(&self, peer_id: &str, hash_hex: &str) -> Option<EntityRead> {
        let hash = parse_hash(hash_hex)?;
        self.handle(peer_id).ok()?.content_get(&hash).map(read_of)
    }

    fn load_entity_by_hash(
        &self,
        peer_id: &str,
        hash_hex: &str,
    ) -> BoxFuture<'static, Result<Option<EntityRead>, String>> {
        let Some(hash) = parse_hash(hash_hex) else {
            return Box::pin(async { Ok(None) });
        };
        let Ok(handle) = self.handle(peer_id) else {
            return Box::pin(async { Ok(None) });
        };
        Box::pin(async move {
            handle
                .content_load(&hash)
                .await
                .map(|read| read.map(read_of))
                .map_err(|e| e.to_string())
        })
    }

    fn put_entity(
        &self,
        peer_id: &str,
        path: &str,
        entity_type: &str,
        params_text: Option<String>,
    ) -> BoxFuture<'static, Result<bool, String>> {
        let entity = match body(entity_type, params_text) {
            Ok(e) => e,
            Err(e) => return failing(e),
        };
        let handle = match self.handle(peer_id) {
            Ok(h) => h,
            Err(e) => return failing(e),
        };
        let writing = handle.put(path.to_string(), entity);
        Box::pin(async move { writing.await.map(|()| true).map_err(String::from) })
    }

    fn remove_entity(
        &self,
        peer_id: &str,
        path: &str,
    ) -> BoxFuture<'static, Result<Option<bool>, String>> {
        let handle = match self.handle(peer_id) {
            Ok(h) => h,
            Err(e) => return failing(e),
        };
        let removing = handle.remove_reporting(path.to_string());
        Box::pin(async move { removing.await.map(Some).map_err(String::from) })
    }

    fn query(
        &self,
        peer_id: &str,
        type_filter: &str,
        limit: usize,
    ) -> BoxFuture<'static, Result<QueryResults, String>> {
        let expression = match entity_sdk::QueryExpression::new()
            .type_filter(type_filter)
            .limit(limit as u64)
            .to_entity()
        {
            Ok(e) => e,
            Err(e) => return failing(e.to_string()),
        };
        let handle = match self.handle(peer_id) {
            Ok(h) => h,
            Err(e) => return failing(e),
        };
        let querying = handle.query(expression);
        Box::pin(async move {
            let results = querying.await.map_err(String::from)?;
            Ok(QueryResults {
                matches: results
                    .matches
                    .into_iter()
                    .map(|m| QueryMatch {
                        path: m.path,
                        entity_type: m.entity_type,
                    })
                    .collect(),
                total: results.total as usize,
                has_more: results.has_more,
            })
        })
    }

    fn count(&self, peer_id: &str, type_filter: &str) -> BoxFuture<'static, Result<usize, String>> {
        let expression = match entity_sdk::QueryExpression::new()
            .type_filter(type_filter)
            .to_entity()
        {
            Ok(e) => e,
            Err(e) => return failing(e.to_string()),
        };
        let handle = match self.handle(peer_id) {
            Ok(h) => h,
            Err(e) => return failing(e),
        };
        let counting = handle.count(expression);
        Box::pin(async move { counting.await.map(|n| n as usize).map_err(String::from) })
    }

    fn execute(
        &self,
        peer_id: &str,
        handler_uri: String,
        operation: String,
        params_text: Option<String>,
    ) -> BoxFuture<'static, Result<String, String>> {
        let params = match params_text {
            None => json::empty_params(),
            Some(text) => match json::params(&text) {
                Ok(p) => p,
                Err(e) => return failing(format!("invalid JSON params: {e}")),
            },
        };
        let handle = match self.handle(peer_id) {
            Ok(h) => h,
            Err(e) => return failing(e),
        };
        let target = Target {
            peer_id: peer_id.to_string(),
            handler_uri,
            operation,
            resource: None,
        };
        // Built now, while the session can be asked; driven after the first answer.
        let attempts = self.session.attempts(&target);
        Box::pin(async move {
            execute_with(
                handle,
                target,
                params,
                entity_handler::ExecuteOptions::default(),
                attempts,
            )
            .await
            .map(|r| format::handler_result(&r))
            .map_err(String::from)
        })
    }

    fn compute_eval(
        &self,
        peer_id: &str,
        expr_path: String,
        budget: Option<u64>,
    ) -> BoxFuture<'static, Result<String, String>> {
        let handle = match self.handle(peer_id) {
            Ok(h) => h,
            Err(e) => return failing(e),
        };
        let (params, opts) =
            entity_sdk::compute::eval_request(expr_path, entity_sdk::EvalOptions { budget });
        let running = handle.execute(
            entity_sdk::compute::HANDLER.to_string(),
            entity_sdk::compute::OP_EVAL.to_string(),
            params,
            opts,
        );
        Box::pin(async move {
            let result = running.await.map_err(String::from)?;
            let eval = entity_sdk::compute::finish_eval(result).map_err(|e| e.to_string())?;
            Ok(format::compute_eval_result(eval))
        })
    }

    fn compute_install(
        &self,
        peer_id: &str,
        root_expression_path: String,
        result_path: Option<String>,
    ) -> BoxFuture<'static, Result<(String, String), String>> {
        let handle = match self.handle(peer_id) {
            Ok(h) => h,
            Err(e) => return failing(e),
        };
        let (params, opts) = entity_sdk::compute::install_request(
            root_expression_path,
            entity_sdk::InstallOptions { result_path },
        );
        let running = handle.execute(
            entity_sdk::compute::HANDLER.to_string(),
            entity_sdk::compute::OP_INSTALL.to_string(),
            params,
            opts,
        );
        Box::pin(async move {
            let result = running.await.map_err(String::from)?;
            let r = entity_sdk::compute::finish_install(result).map_err(|e| e.to_string())?;
            Ok((r.subgraph_path, r.result_path))
        })
    }

    fn compute_uninstall(
        &self,
        peer_id: &str,
        subgraph_path: String,
    ) -> BoxFuture<'static, Result<(), String>> {
        let handle = match self.handle(peer_id) {
            Ok(h) => h,
            Err(e) => return failing(e),
        };
        let (params, opts) = entity_sdk::compute::uninstall_request(subgraph_path);
        let running = handle.execute(
            entity_sdk::compute::HANDLER.to_string(),
            entity_sdk::compute::OP_UNINSTALL.to_string(),
            params,
            opts,
        );
        Box::pin(async move {
            let result = running.await.map_err(String::from)?;
            entity_sdk::compute::finish_uninstall(result).map_err(|e| e.to_string())
        })
    }

    /// An L1 query for the metadata entities `install` writes, bodies included in the one answer,
    /// so the Worker arm (which cannot read its store synchronously) lists the same rows.
    fn compute_list(
        &self,
        peer_id: &str,
    ) -> BoxFuture<'static, entity_shell::binding::ComputeListResult> {
        let handle = match self.handle(peer_id) {
            Ok(h) => h,
            Err(e) => return failing(e),
        };
        let expression = match entity_sdk::QueryExpression::new()
            .type_filter("system/compute/subgraph")
            .path_prefix(format!(
                "/{peer_id}/{}",
                entity_sdk::compute::PROCESSES_PREFIX
            ))
            .limit(1000)
            .include_entities(true)
            .to_entity()
        {
            Ok(e) => e,
            Err(e) => return failing(e.to_string()),
        };
        let querying = handle.query(expression);
        Box::pin(async move {
            let results = querying.await.map_err(String::from)?;
            Ok(results
                .matches
                .into_iter()
                .filter_map(|m| {
                    let entity = m.entity?;
                    let s = entity_sdk::compute::decode_subgraph_entity(&m.path, &entity)?;
                    Some((s.subgraph_path, s.root_expression_path, s.status))
                })
                .collect())
        })
    }

    fn compute_show(
        &self,
        peer_id: &str,
        subgraph_path: String,
    ) -> BoxFuture<'static, entity_shell::binding::ComputeShowResult> {
        let qualified = if subgraph_path.starts_with('/') {
            subgraph_path
        } else {
            format!("/{peer_id}/{subgraph_path}")
        };
        let handle = match self.handle(peer_id) {
            Ok(h) => h,
            Err(e) => return failing(e),
        };
        Box::pin(async move {
            let Some(entity) = handle
                .load_at(&qualified)
                .await
                .map_err(|e| e.to_string())?
            else {
                return Ok(None);
            };
            Ok(
                entity_sdk::compute::decode_subgraph_entity(&qualified, &entity)
                    .map(format::subgraph_rows),
            )
        })
    }

    fn bootstrap_identity(
        &self,
        peer_id: &str,
        threshold: usize,
        label: Option<String>,
    ) -> BoxFuture<'static, Result<Vec<(String, String)>, String>> {
        let Some(ctx) = self.direct(peer_id) else {
            return failing("bootstrap: not supported on this peer's arm".into());
        };
        let bootstrapping = ctx.identity().bootstrap(entity_sdk::BootstrapOptions {
            quorum_threshold: threshold,
            label,
            ..entity_sdk::BootstrapOptions::default()
        });
        Box::pin(async move {
            bootstrapping
                .await
                .map(format::bootstrap_result)
                .map_err(|e| e.to_string())
        })
    }

    fn bootstrap_status(
        &self,
        peer_id: &str,
    ) -> BoxFuture<'static, Result<Vec<(String, String)>, String>> {
        let Some(ctx) = self.direct(peer_id) else {
            return Box::pin(async { Ok(Vec::new()) });
        };
        let reading = ctx.identity().bootstrap_status();
        Box::pin(async move {
            reading
                .await
                .map(format::bootstrap_status)
                .map_err(|e| e.to_string())
        })
    }

    fn export_identity_bundle(&self, peer_id: &str) -> BoxFuture<'static, Result<Vec<u8>, String>> {
        let Some(ctx) = self.direct(peer_id) else {
            return failing("bootstrap export: not supported on this peer's arm".into());
        };
        let exporting = ctx.identity().export_bundle();
        Box::pin(async move {
            let bundle = exporting.await.map_err(|e| e.to_string())?;
            bundle.to_cbor().map_err(|e| e.to_string())
        })
    }

    fn restore_identity_bundle(
        &self,
        peer_id: &str,
        bundle_cbor: Vec<u8>,
    ) -> BoxFuture<'static, Result<Vec<(String, String)>, String>> {
        let bundle = match entity_sdk::IdentityBundle::from_cbor(&bundle_cbor) {
            Ok(b) => b,
            Err(e) => return failing(format!("bundle decode: {e}")),
        };
        let Some(ctx) = self.direct(peer_id) else {
            return failing("bootstrap import: not supported on this peer's arm".into());
        };
        let restoring = ctx.identity().restore_from_bundle(&bundle);
        Box::pin(async move {
            restoring
                .await
                .map(format::bootstrap_result)
                .map_err(|e| e.to_string())
        })
    }
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn a_hash_parses_in_either_spelling_and_both_name_it() {
        let e = Entity::new("app/test/x", entity_ecf::to_ecf(&entity_ecf::text("x"))).unwrap();
        let h = e.content_hash;
        assert_eq!(parse_hash(&h.to_string()), Some(h));
        assert_eq!(parse_hash(&h.to_hex()), Some(h));
        assert_eq!(parse_hash("abc"), None);
        assert_eq!(parse_hash("zz"), None);
    }
}
