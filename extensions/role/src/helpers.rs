//! Shared helpers for the role extension (EXTENSION-ROLE v1.5 §6.2, §5.2).
//!
//! - `is_excluded` — single tree-get used by the runtime assign path
//!   (§4.3 step 4b) and the bootstrap L0 path (§4.5). Per §1.5 RI3 this
//!   helper MUST return a defined answer regardless of bootstrap ordering;
//!   a missing exclusion entity returns `false`.
//! - `resolve_grant_templates` — substitutes `{context}` and `{peer_id}`
//!   into a grant entry's `handlers` and `resources` only, per §5.2.

use std::sync::Arc;

use entity_capability::{GrantEntry, PathScope};
use entity_hash::Hash;
use entity_store::{ContentStore, LocationIndex, StoreError, WritePipeline};

use crate::paths::{path_role_exclusion, prefix_role_derived_peer, resolve_template_str};

/// `is_excluded(context, peer_id)` per §6.2. A single tree lookup; returns
/// `true` iff an exclusion entity is bound at
/// `[/{local_peer}/]system/role/{context}/excluded/{peer_id}`.
///
/// Caller passes the qualified path prefix (`/{local_peer_id}/`); supplying
/// an empty prefix yields a bare-path lookup (unit-test convenience).
// The synchronous form: no production caller is left (the handler reads
// through [`is_excluded_async`], the grant resolver through its reads, at
// `exclusion_path`). ⚠ On a medium whose synchronous read answers *unbound*
// on a failure, an exclusion reads as absent here.
#[allow(clippy::disallowed_methods)]
pub fn is_excluded(
    location_index: &Arc<dyn LocationIndex>,
    qualified_prefix: &str,
    context: &str,
    peer_id: &str,
) -> bool {
    location_index
        .get(&exclusion_path(qualified_prefix, context, peer_id))
        .is_some()
}

/// [`is_excluded`] through the read that waits and fails. ⛔ **`Err` is not
/// *not excluded***: layer 2 refuses what it cannot establish (§6.7.6).
pub async fn is_excluded_async(
    location_index: &dyn LocationIndex,
    qualified_prefix: &str,
    context: &str,
    peer_id: &str,
) -> Result<bool, StoreError> {
    location_index
        .probe(&exclusion_path(qualified_prefix, context, peer_id))
        .await
}

/// Where `peer_id`'s exclusion in `context` is bound — the one statement of it.
pub(crate) fn exclusion_path(qualified_prefix: &str, context: &str, peer_id: &str) -> String {
    format!(
        "{}{}",
        qualified_prefix,
        path_role_exclusion(context, peer_id)
    )
}

/// Why a sweep stopped: the store could not list the tokens (`token: None`),
/// or `token`'s marker or unbind did not land. ⛔ **Nothing past it was
/// unbound without its marker**: an unbind alone revokes nothing (S-7).
#[derive(Debug)]
pub(crate) struct SweepFailure {
    pub(crate) token: Option<Hash>,
    pub(crate) error: StoreError,
}

impl std::fmt::Display for SweepFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.token {
            Some(t) => write!(
                f,
                "the revocation marker for {t} did not land; it stays bound and live: {}",
                self.error
            ),
            None => write!(
                f,
                "the role-derived tokens could not be listed: {}",
                self.error
            ),
        }
    }
}

/// ⛔ **Layer 1's sweep — the ONE statement of it** (§6.5, S-7): every
/// role-derived token at `role-derived/{context}/{peer_id}/` gets a revocation
/// **marker** naming this peer (rev 8 R-h), then its path is unbound as
/// bookkeeping. Returns the swept token hashes, or **the failure: the store
/// could not list them, or the first token whose marker did not land**, still
/// bound.
///
/// ⛔ **K-46: a store failure is never an answer of absence** (-K K8;
/// arch `-17-f` §3). An entry whose header cannot be read is swept as a token —
/// a marker over a hash that is not one is harmless, a missing one over a
/// token is a live revoked cap — and a marker that did not land leaves its
/// binding where it is, since an unbind alone revokes nothing (S-7). ⛔ **And
/// a listing that fails is an `Err`**, where `list` answered *no tokens* and
/// the sweep reported done (step 4).
///
/// Both roads in call this: the handler's `exclude` and the
/// `RoleExclusionSweepHook` an exclusion arriving by sync fires. The hook used
/// to keep its own copy that only unbound — **N1**, a sync-arrived exclusion
/// that revoked nothing, since markers are the sole revocation authority —
/// while every handler row stayed green (go `-11-d` §1, arch `-11-d` §1).
#[allow(clippy::too_many_arguments)] // the sweep's inputs
pub(crate) async fn sweep_role_derived_tokens_on(
    content_store: &dyn ContentStore,
    location_index: &Arc<dyn LocationIndex>,
    pipeline: &Arc<dyn WritePipeline>,
    local_peer_id: &str,
    context: &str,
    peer_id: &str,
) -> Result<Vec<Hash>, SweepFailure> {
    let prefix = format!(
        "/{}/{}",
        local_peer_id,
        prefix_role_derived_peer(context, peer_id)
    );
    let entries = entity_store::scan_all(location_index.as_ref(), &prefix)
        .await
        .map_err(|error| SweepFailure { token: None, error })?;
    let mut revoked = Vec::new();
    for entry in entries {
        // Each swept cap's signature stays bound: *"a signature is not
        // authority (markers are), and an orphaned signature is harmless"*.
        // `header`, not `get`: a body a store keeps off the heap reads `None`
        // from `get`, and that `None` read as *"not a token"* swept nothing.
        let is_cap = content_store
            .header(&entry.hash)
            .is_none_or(|h| h.entity_type == "system/capability/token");
        let failed = |error| SweepFailure {
            token: Some(entry.hash),
            error,
        };
        if is_cap {
            write_marker_on(content_store, pipeline.as_ref(), local_peer_id, entry.hash)
                .await
                .map_err(failed)?;
        }
        let (removed, cascade) = pipeline
            .remove_async(&entry.path, entity_store::EmitContext::default())
            .await;
        entity_handler::refused_as_store_error(&cascade, &entry.path).map_err(failed)?;
        if removed.is_some() && is_cap {
            revoked.push(entry.hash);
        }
    }
    Ok(revoked)
}

/// Write `token`'s revocation marker, `{token, revoked_at}` (§3.6; rev 8's
/// `revoked_by` and rev 5's `expires_at` were withdrawn at revisions 12–13).
/// Idempotent (`entity_handler::write_revocation_marker_async`). ⛔ **`Err`:
/// the store refused it, and nothing is revoked.**
pub(crate) async fn write_marker_on(
    content_store: &dyn ContentStore,
    pipeline: &dyn WritePipeline,
    local_peer_id: &str,
    token: Hash,
) -> Result<(), StoreError> {
    entity_handler::write_revocation_marker_async(
        local_peer_id,
        &token,
        web_time::SystemTime::now()
            .duration_since(web_time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64,
        content_store,
        pipeline,
    )
    .await
}

/// Resolve `{context}` and `{peer_id}` template variables per §5.2. Pure
/// textual substitution — no path canonicalization or validation.
///
/// ⛔ **`handlers` and `resources` only** (§5.2: *"Templates substitute into
/// `handlers` and `resources` dimensions only (not `peers`, `operations`, or
/// constraints)"*). Substituted values are matched as tree paths; an operation
/// name or a peer id is not one. `operations` and `peers` are copied as
/// written. This substituted every dimension from the first release, as go
/// did (arch `-18-j` A-18j-1; go's row `ROLE-TEMPLATE-DIMENSIONS`).
pub fn resolve_grant_templates(grant: &GrantEntry, context: &str, peer_id: &str) -> GrantEntry {
    GrantEntry {
        readable: true,
        handlers: resolve_path_scope(&grant.handlers, context, peer_id),
        resources: resolve_path_scope(&grant.resources, context, peer_id),
        operations: grant.operations.clone(),
        peers: grant.peers.clone(),
        constraints: grant.constraints.clone(),
        allowances: grant.allowances.clone(),
    }
}

fn resolve_path_scope(scope: &PathScope, context: &str, peer_id: &str) -> PathScope {
    PathScope::with_exclude(
        scope
            .include
            .iter()
            .map(|s| resolve_template_str(s, context, peer_id))
            .collect(),
        scope
            .exclude
            .iter()
            .map(|s| resolve_template_str(s, context, peer_id))
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    // Rows build fixtures with the synchronous writes until step 5 deletes them.
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use entity_capability::IdScope;
    use entity_hash::Hash;
    use entity_store::MemoryLocationIndex;

    #[test]
    fn is_excluded_reads_qualified_path() {
        let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let dummy = Hash::compute("system/role/exclusion", b"dummy");
        let prefix = "/peer42/";
        assert!(!is_excluded(&li, prefix, "admin", "alice"));
        li.set("/peer42/system/role/admin/excluded/alice", dummy);
        assert!(is_excluded(&li, prefix, "admin", "alice"));
        assert!(!is_excluded(&li, prefix, "admin", "bob"));
        assert!(!is_excluded(&li, prefix, "other", "alice"));
    }

    #[test]
    fn template_resolution_substitutes_path_scopes() {
        let grant = GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["system/tree".into()]),
            resources: PathScope::new(vec!["shared/{context}/*".into(), "by/{peer_id}/*".into()]),
            operations: IdScope::new(vec!["get".into(), "put".into()]),
            peers: None,
            constraints: None,
            allowances: None,
        };
        let resolved = resolve_grant_templates(&grant, "group/team-alpha", "peerXYZ");
        assert_eq!(resolved.resources.include[0], "shared/group/team-alpha/*");
        assert_eq!(resolved.resources.include[1], "by/peerXYZ/*");
    }

    #[test]
    fn template_resolution_leaves_operations_and_peers_as_written() {
        let grant = GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["*".into()]),
            resources: PathScope::new(vec![]),
            operations: IdScope::new(vec!["op-{context}".into()]),
            peers: Some(IdScope::new(vec!["{peer_id}".into()])),
            constraints: None,
            allowances: None,
        };
        let resolved = resolve_grant_templates(&grant, "ctx", "peerXYZ");
        // §5.2: the id dimensions are not templated.
        assert_eq!(resolved.operations.include[0], "op-{context}");
        assert_eq!(resolved.peers.as_ref().unwrap().include[0], "{peer_id}");
    }
}
