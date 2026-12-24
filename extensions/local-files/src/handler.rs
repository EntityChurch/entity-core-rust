//! `local/files` handler — read, write, list, delete, watch.
//!
//! Spec: DOMAIN-LOCAL-FILES v1.2 §3–§4.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use entity_capability::{GrantEntry, IdScope, PathScope};
use entity_entity::EntityUri;
use entity_handler::{
    error_entity, Handler, HandlerContext, HandlerError, HandlerResult, STATUS_BAD_REQUEST,
    STATUS_FORBIDDEN, STATUS_NOT_FOUND, STATUS_NOT_SUPPORTED,
};
use entity_store::{ContentStore, LocationIndex, StoreError, WritePipeline};

use crate::config::RootMapping;
use crate::operations::{handle_delete, handle_list, handle_read, handle_watch, handle_write};
use crate::own_state::OwnState;
use crate::types::RootConfigData;

pub use crate::types::HANDLER_PATTERN;
pub(crate) const CONFIG_PATH_PREFIX: &str = "system/config/local/files/";

/// `local/files` handler. Owns the in-memory `RootMapping` map and a
/// reference to the watcher registry. The handler is constructed once
/// and registered at peer build; roots are loaded from configs in the
/// tree (`Load`) or added imperatively (`add_root`).
pub struct LocalFilesHandler {
    pub(crate) qualified_pattern: String,
    pub(crate) local_peer_id: String,
    pub(crate) content_store: Arc<dyn ContentStore>,
    pub(crate) location_index: Arc<dyn LocationIndex>,
    /// The write pipeline this handler writes through ([`Self::with_pipeline`]);
    /// until the peer supplies it, an [`entity_store::Unhooked`] over
    /// `location_index` — on a peer the dispatcher, whose synchronous write
    /// runs the consumers (the awaited write polled once).
    pub(crate) pipeline: Arc<dyn WritePipeline>,
    /// ⛔ **What the WATCHER writes through** (core `-C` Amendment 8 §14): a
    /// watcher is this handler's own code, run with no caller, so its flushes
    /// are §6.8 *Autonomous writes* under this handler's own grant. On a peer,
    /// the peer's pipeline bound to that grant
    /// ([`Self::with_own_code_pipeline`]); with none supplied (a deployment
    /// with no peer and so no grants), the handler's pipeline.
    pub(crate) own_code_pipeline: Option<Arc<dyn WritePipeline>>,
    pub(crate) roots: Arc<RwLock<HashMap<String, RootMapping>>>,
    pub(crate) watchers: Arc<RwLock<HashMap<String, crate::watcher::Watcher>>>,
    /// v1.3 §10.2 L7 stat-cache — shared between reverse-write
    /// circuit breaker and watcher fast-path. Single cache per handler
    /// instance so a watcher-driven cache entry suppresses the
    /// reverse-write rechunk on the loop-back path and vice versa.
    pub(crate) stat_cache: Arc<crate::stat_cache::StatCache>,
    /// Which file systems keep modes (FILES A14-4 Q2): where the owner-execute
    /// bit is read from a fresh stat, and where the flag comes from the bound
    /// entry instead ([`Self::with_mode_probe`]).
    pub(crate) modes: Arc<crate::modes::ModeProbe>,
    /// ⛔ **Whether this handler's own grant covers a root** (LOCAL-FILES LF-2,
    /// [`Self::with_root_cover`]). `None` (no peer, so no grants): every root
    /// mounts, as every write lands on the handler's pipeline.
    pub(crate) root_cover: Option<Arc<dyn RootCover>>,
    /// ⛔ **L-10** (DOMAIN-LOCAL-FILES §11c): where this peer's own state lives,
    /// outside every root. [`OwnState::Undetermined`]: no root is configured.
    pub(crate) own_state: OwnState,
}

/// ⛔ **What this handler's grant MUST cover for a root at `prefix` to be
/// mounted** (`PROPOSAL-WRITING-A-LOCAL-FILES-ROOT-IS-ADMINISTRATION-AND-THE-HANDLER-S-GRANT-COVERS-EVERY-ROOT-IT-SERVES`
/// LF-2 §2.2): `system/tree` `get` and `put`, and `system/subscription`
/// `subscribe` and `unsubscribe`, on `{prefix}*`. `prefix` is bare and ends
/// with `/` ([`RootMapping::prefix`]).
pub fn root_cover_entries(prefix: &str) -> Vec<GrantEntry> {
    let on = |handler: &str, ops: [&str; 2]| GrantEntry {
        readable: true,
        handlers: PathScope::new(vec![handler.into()]),
        resources: PathScope::new(vec![format!("{prefix}*")]),
        operations: IdScope::new(ops.iter().map(|o| o.to_string()).collect()),
        peers: None,
        constraints: None,
        allowances: None,
    };
    vec![
        on("system/tree", ["get", "put"]),
        on("system/subscription", ["subscribe", "unsubscribe"]),
    ]
}

/// ⛔ **Does this handler's own grant, judged NOW, cover `entries`?** (LF-2.)
/// The peer answers it over the grant its write pipeline judges by, so a root
/// is mounted exactly when its writes would land. `Err`: the grant could not
/// be read (§6.7.6, never absence), and the root is not mounted either.
#[async_trait]
pub trait RootCover: Send + Sync {
    async fn covers(&self, entries: Vec<GrantEntry>) -> Result<bool, String>;
}

impl LocalFilesHandler {
    /// ⛔ `own_state` is **required**: only the deployer knows where the
    /// peer's key, store and configuration are on disk, and a root that
    /// contains them hands the peer's authority to whoever may read it (L-10).
    /// [`OwnState::Undetermined`] configures no root.
    pub fn new(
        local_peer_id: impl Into<String>,
        content_store: Arc<dyn ContentStore>,
        location_index: Arc<dyn LocationIndex>,
        own_state: OwnState,
    ) -> Self {
        let pid = local_peer_id.into();
        let qualified = format!("/{}/{}", pid, HANDLER_PATTERN);
        Self {
            qualified_pattern: qualified,
            local_peer_id: pid,
            content_store,
            pipeline: Arc::new(entity_store::Unhooked::new(location_index.clone())),
            own_code_pipeline: None,
            location_index,
            roots: Arc::new(RwLock::new(HashMap::new())),
            watchers: Arc::new(RwLock::new(HashMap::new())),
            stat_cache: Arc::new(crate::stat_cache::StatCache::new()),
            modes: Arc::new(crate::modes::ModeProbe::new()),
            root_cover: None,
            own_state,
        }
    }

    /// ⛔ **A root this handler's grant does not cover is not mounted** (LF-2):
    /// neither served nor written, in either direction. Set by the peer, over
    /// the grant [`Self::with_own_code_pipeline`]'s pipeline judges by.
    pub fn with_root_cover(mut self, cover: Arc<dyn RootCover>) -> Self {
        self.root_cover = Some(cover);
        self
    }

    /// ⛔ **LF-2's refusal:** why a root at `prefix` is not mounted, or `None`
    /// when it is (its grant covers [`root_cover_entries`], or there is no
    /// grant to judge by). The message names the prefix.
    async fn mount_refusal(&self, prefix: &str) -> Option<String> {
        let cover = self.root_cover.as_ref()?;
        match cover.covers(root_cover_entries(prefix)).await {
            Ok(true) => None,
            Ok(false) => Some(format!(
                "not mounted: the local/files handler's grant does not cover the prefix {prefix:?} \
                 (system/tree get and put, system/subscription subscribe and unsubscribe on {prefix}*)"
            )),
            Err(e) => Some(format!(
                "not mounted: the local/files handler's grant could not be read to judge the prefix \
                 {prefix:?}: {e}"
            )),
        }
    }

    /// LF-2: a root not mounted says so where its watcher configuration is,
    /// `status: "error"` naming the prefix, under this handler's own grant
    /// (LF-3's `put` on `system/config/local/files/watch/*`). Best effort: the
    /// refusal is the answer either way, and a status write refused is logged.
    async fn report_not_mounted(&self, name: &str, why: &str) {
        tracing::warn!(root = name, reason = why, "local-files: root not mounted");
        let wc = crate::types::WatcherConfigData {
            root_name: name.to_string(),
            status: "error".into(),
            debounce_ms: None,
            error_message: Some(why.to_string()),
        };
        let path = format!(
            "/{}/{}watch/{}",
            self.local_peer_id, CONFIG_PATH_PREFIX, name
        );
        let written = async {
            let entity = wc.to_entity()?;
            let hash = self
                .content_store
                .put(entity)
                .map_err(|e| format!("store watcher config: {e}"))?;
            self.watcher_writes()
                .bind(&path, hash)
                .await
                .map_err(|cascade| refusal_of(&cascade))
        }
        .await;
        if let Err(e) = written {
            tracing::warn!(root = name, error = %e, "local-files: the not-mounted status was not written");
        }
    }

    /// Which file systems keep modes: probed per file system by default
    /// ([`crate::ModeProbe::new`]); [`crate::ModeProbe::fixed`] for a deployment
    /// that knows its mounts. Set before any root is watched.
    pub fn with_mode_probe(mut self, modes: crate::modes::ModeProbe) -> Self {
        self.modes = Arc::new(modes);
        self
    }

    /// ⭐ Write through the awaited write pipeline (PLAN-2026-11-18-a step 4):
    /// the handler's binds and unbinds, and the watcher's flushes. A write
    /// that does not land answers its refusal's own pair, never a result
    /// naming a path nothing is bound at. The pipeline is also the index
    /// this handler reads.
    pub fn with_pipeline(mut self, pipeline: Arc<dyn WritePipeline>) -> Self {
        self.location_index = pipeline.clone();
        self.pipeline = pipeline;
        self
    }

    /// ⛔ **The pipeline the watcher writes through**: the peer's pipeline
    /// bound to this handler's own grant (core `-C` Amendment 8 §14). A flush
    /// to a path the grant does not cover is refused and nothing is bound.
    pub fn with_own_code_pipeline(mut self, pipeline: Arc<dyn WritePipeline>) -> Self {
        self.own_code_pipeline = Some(pipeline);
        self
    }

    /// Where this handler's tree writes go.
    pub(crate) fn writes(&self) -> crate::writes::TreeWrites {
        crate::writes::TreeWrites {
            pipeline: self.pipeline.clone(),
        }
    }

    /// Where the watcher's writes go: its own code's road, never a caller's.
    pub(crate) fn watcher_writes(&self) -> crate::writes::TreeWrites {
        crate::writes::TreeWrites {
            pipeline: self
                .own_code_pipeline
                .clone()
                .unwrap_or_else(|| self.pipeline.clone()),
        }
    }

    /// What a watcher of this handler flushes with: its own code's road.
    pub(crate) fn watcher_bridge(&self) -> crate::watcher::Bridge {
        crate::watcher::Bridge {
            content_store: self.content_store.clone(),
            writes: self.watcher_writes(),
            local_peer_id: self.local_peer_id.clone(),
            stat_cache: self.stat_cache.clone(),
            modes: self.modes.clone(),
        }
    }

    /// Through the awaited write: `Err` when the config
    /// entity was not stored or its binding did not land (the mapping is
    /// then not added, so the in-memory roots never name a config the tree
    /// does not hold).
    ///
    /// ⛔ **A root whose prefix this handler's grant does not cover is
    /// configured and NOT mounted** (LF-2): its config is stored (that is the
    /// administrator's act), nothing of it is served or written, its watcher
    /// configuration reads `status: "error"` naming the prefix, and this
    /// answers `Err` saying so. Extending the grant to the prefix and
    /// reloading ([`Self::load_async`]) mounts it.
    pub async fn add_root_async(&self, name: &str, cfg: RootConfigData) -> Result<(), String> {
        let prefix = RootMapping::from_config(name.to_string(), &cfg, &self.own_state)?.prefix;
        if let Some(why) = self.mount_refusal(&prefix).await {
            self.unmount(name);
            self.persist_root_config(name, &cfg).await?;
            self.report_not_mounted(name, &why).await;
            return Err(why);
        }
        let previous = self.insert_root(name, &cfg)?;
        let persisted = self.persist_root_config(name, &cfg).await;
        if persisted.is_err() {
            // The tree does not hold this config: the roots go back to what
            // they were, so a restart and this session agree.
            let mut roots = self.roots.write().unwrap();
            match previous {
                Some(previous) => roots.insert(name.to_string(), previous),
                None => roots.remove(name),
            };
        }
        persisted
    }

    /// Store `cfg` and bind it at `system/config/local/files/{name}`.
    async fn persist_root_config(&self, name: &str, cfg: &RootConfigData) -> Result<(), String> {
        let entity = cfg.to_entity()?;
        let hash = self
            .content_store
            .put(entity)
            .map_err(|e| format!("store config entity: {e}"))?;
        let path = format!("/{}/{}{}", self.local_peer_id, CONFIG_PATH_PREFIX, name);
        self.writes()
            .bind(&path, hash)
            .await
            .map_err(|cascade| format!("bind config entity at {path}: {}", refusal_of(&cascade)))
    }

    /// LF-2: `name` is not mounted — out of the roots, its watcher stopped —
    /// so a root refused after it was mounted is never left half-mounted.
    fn unmount(&self, name: &str) {
        self.roots.write().unwrap().remove(name);
        if let Some(w) = self.watchers.write().unwrap().remove(name) {
            w.stop();
        }
    }

    /// Insert the mapping `cfg` describes, refused when its prefix overlaps
    /// another root's; the mapping it replaced, if any.
    fn insert_root(&self, name: &str, cfg: &RootConfigData) -> Result<Option<RootMapping>, String> {
        self.insert_mapping(
            name,
            RootMapping::from_config(name.to_string(), cfg, &self.own_state)?,
        )
    }

    /// [`Self::insert_root`] for a mapping already built (the reload).
    fn insert_mapping(
        &self,
        name: &str,
        mapping: RootMapping,
    ) -> Result<Option<RootMapping>, String> {
        let mut roots = self.roots.write().unwrap();
        for (_, existing) in roots.iter() {
            if existing.name == name {
                continue;
            }
            if mapping.prefix.starts_with(&existing.prefix)
                || existing.prefix.starts_with(&mapping.prefix)
            {
                return Err(format!(
                    "prefix {:?} overlaps with existing root {:?} ({:?})",
                    mapping.prefix, existing.name, existing.prefix
                ));
            }
        }
        Ok(roots.insert(name.to_string(), mapping))
    }

    /// Start the filesystem watcher for `root_name`. Idempotent — replaces
    /// any existing watcher for that name. Returns Err if the root is not
    /// registered. Public so peer startup (after `load`) can wire watchers
    /// for rehydrated roots without dispatching an `EXECUTE local/files
    /// watch` (v1.3 §10.2 auto-start SHOULD).
    ///
    /// Awaited (step 5 (d2)): the watcher's seed flush — every file already
    /// under the root — binds through the pipeline before this returns.
    pub async fn start_watcher(&self, root_name: &str, debounce_ms: u64) -> Result<(), String> {
        let root = self
            .roots
            .read()
            .unwrap()
            .get(root_name)
            .cloned()
            .ok_or_else(|| format!("root {root_name:?} not registered"))?;
        let watcher =
            crate::watcher::Watcher::start_writes(root, debounce_ms, self.watcher_bridge())
                .await
                .map_err(|e| format!("start watcher: {e}"))?;
        let mut ws = self.watchers.write().unwrap();
        if let Some(old) = ws.remove(root_name) {
            old.stop();
        }
        ws.insert(root_name.to_string(), watcher);
        Ok(())
    }

    /// Rebuild root-mapping in-memory state from tree configs at
    /// `system/config/local/files/*`. Idempotent. Called once at peer
    /// startup after the content store and location index are populated
    /// (`GUIDE-RESTART-AND-PERSISTENCE.md` §3 RE-1).
    ///
    /// **v1.3 §10.2 auto-start SHOULD**: after rehydrating roots,
    /// auto-start a watcher for each one (default debounce). Without
    /// this, persisted roots are visible to read/write/list/delete but
    /// disk→tree edits never propagate — a silent-failure mode for sync
    /// deployments that the v1.3 §10.1 conditional-MUST closes on
    /// freshly-registered roots but not on rehydrated ones. Watcher
    /// startup failures are logged-not-fatal: the root mapping itself
    /// loaded fine, only the observability path is degraded.
    ///
    /// Through the reads that wait and fail. ⛔ **`Err` when the
    /// config listing or a config body could not be read** — never a root
    /// silently not served (§6.7.6: a failed read is not absence). The roots
    /// read before the failure stay loaded; the caller refuses the startup or
    /// retries.
    pub async fn load_async(&self) -> Result<usize, StoreError> {
        let prefix = format!("/{}/{}", self.local_peer_id, CONFIG_PATH_PREFIX);
        let mut loaded = 0;
        for entry in entity_store::scan_all(self.location_index.as_ref(), &prefix).await? {
            if config_name(&prefix, &entry.path).is_none() {
                continue;
            }
            let ent = self.content_store.load(&entry.hash).await?;
            let Some((name, mapping)) = self.rehydrate(&prefix, &entry.path, ent.as_ref()) else {
                continue;
            };
            // ⛔ LF-2: a root this handler's grant does not cover is not
            // mounted, and its watcher configuration says why.
            if let Some(why) = self.mount_refusal(&mapping.prefix).await {
                self.unmount(&name);
                self.report_not_mounted(&name, &why).await;
                continue;
            }
            // ⛔ And not over another root: a config refused for its cover
            // is stored without `add_root_async`'s overlap check, so a reload
            // under a widened grant must ask it (first by name wins).
            if let Err(why) = self.insert_mapping(&name, mapping) {
                self.unmount(&name);
                self.report_not_mounted(&name, &format!("not mounted: {why}"))
                    .await;
                continue;
            }
            loaded += 1;
        }
        self.after_load(loaded).await;
        Ok(loaded)
    }

    /// One config binding at `path`, read as `ent`: the root it describes,
    /// named, or nothing. Whether it is mounted is [`Self::load_async`]'s.
    fn rehydrate(
        &self,
        prefix: &str,
        path: &str,
        ent: Option<&entity_entity::Entity>,
    ) -> Option<(String, RootMapping)> {
        let rel = config_name(prefix, path)?;
        let ent = ent?;
        if ent.entity_type != crate::types::TYPE_ROOT_CONFIG {
            return None;
        }
        let cfg = match RootConfigData::from_entity(ent) {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(name = rel, error = %e, "skip malformed root config");
                return None;
            }
        };
        match RootMapping::from_config(rel.to_string(), &cfg, &self.own_state) {
            Ok(m) => Some((rel.to_string(), m)),
            Err(e) => {
                tracing::warn!(name = rel, error = %e, "skip root");
                None
            }
        }
    }

    async fn after_load(&self, loaded: usize) {
        if loaded > 0 {
            tracing::info!(loaded, "local-files: rehydrated roots from tree");
            // v1.3 §10.2 auto-start SHOULD. Snapshot names then start
            // watchers — start_watcher takes its own lock.
            let names: Vec<String> = self.roots.read().unwrap().keys().cloned().collect();
            for name in names {
                match self.start_watcher(&name, 2000).await {
                    Ok(()) => tracing::info!(root = name, "watcher auto-started"),
                    Err(e) => tracing::warn!(root = name, error = %e, "watcher auto-start failed"),
                }
            }
        }
    }

    /// Look up the root mapping that owns `bare_tree_path` — longest-prefix
    /// match across the configured roots.
    pub(crate) fn find_root_mapping(&self, bare_tree_path: &str) -> Option<RootMapping> {
        let roots = self.roots.read().unwrap();
        let mut best: Option<&RootMapping> = None;
        for (_, m) in roots.iter() {
            if bare_tree_path.starts_with(&m.prefix)
                && best.is_none_or(|b| m.prefix.len() > b.prefix.len())
            {
                best = Some(m);
            }
        }
        best.cloned()
    }

    pub(crate) fn qualified(&self, bare_path: &str) -> String {
        format!("/{}/{}", self.local_peer_id, bare_path)
    }
}

/// The root name a binding under the config prefix names, or `None` for the
/// watcher-config subnamespace (`system/config/local/files/watch/*`).
/// A refused binding's first halt or error, as `message (code)`.
fn refusal_of(cascade: &entity_store::CascadeResult) -> String {
    cascade
        .consumers_halted
        .first()
        .or(cascade.consumers_errored.first())
        .map(|h| format!("{} ({})", h.error_message, h.wire_code))
        .unwrap_or_else(|| "refused".to_string())
}

fn config_name<'a>(prefix: &str, path: &'a str) -> Option<&'a str> {
    let rel = path.strip_prefix(prefix)?;
    (!rel.is_empty() && !rel.contains('/')).then_some(rel)
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
impl Handler for LocalFilesHandler {
    async fn handle(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        match ctx.operation.as_str() {
            "read" => Ok(handle_read(self, ctx).await),
            "write" => Ok(handle_write(self, ctx).await),
            "list" => Ok(handle_list(self, ctx).await),
            "delete" => Ok(handle_delete(self, ctx).await),
            "watch" => Ok(handle_watch(self, ctx).await),
            "get-request" => Ok(crate::get_request::handle_get_request(self, ctx).await),
            other => Ok(unsupported_operation(&format!(
                "local/files does not support {other}"
            ))),
        }
    }

    fn pattern(&self) -> &str {
        &self.qualified_pattern
    }

    fn name(&self) -> &str {
        "local-files"
    }

    fn operations(&self) -> &[&str] {
        &["read", "write", "list", "delete", "watch", "get-request"]
    }

    fn internal_scope(&self) -> Option<Vec<GrantEntry>> {
        // §3.1: four grants — tree get/put on local/files/*, subscription
        // subscribe/unsubscribe, content ingest/get, tree put on
        // system/content/descriptor/* (gated per-root by publish_descriptors).
        //
        // ⛔ Plus tree get/put on `files/*`, FILES' person folders (Am. 14
        // A14-7 mounts there; our `-10-s` R-10s-1, built ahead of the ruling).
        // The watcher's flush and its declarations are this handler's own
        // writes (core `-C` Am. 8 §14), so without it a root mounted at
        // `files/{id}/` binds nothing. A fixed tree, not one entry per
        // configured root: this grant is minted at start, so a root added
        // while running would be refused until a restart; the bridge writes
        // only under a configured root either way. Changing this scope
        // re-mints the stored grant at the next start (§14.4).
        //
        // ⛔ LF-2: the grant MUST cover every root it serves —
        // `root_cover_entries` — or the root is not mounted. So subscription
        // names `files/*` as tree does. LF-3: reading the root configurations
        // at start, and the watcher configuration `watch` and a not-mounted
        // root's status write.
        Some(vec![
            GrantEntry {
                readable: true,
                handlers: PathScope::new(vec!["system/tree".into()]),
                resources: PathScope::new(vec!["local/files/*".into()]),
                operations: IdScope::new(vec!["get".into(), "put".into()]),
                peers: None,
                constraints: None,
                allowances: None,
            },
            GrantEntry {
                readable: true,
                handlers: PathScope::new(vec!["system/tree".into()]),
                resources: PathScope::new(vec!["files/*".into()]),
                operations: IdScope::new(vec!["get".into(), "put".into()]),
                peers: None,
                constraints: None,
                allowances: None,
            },
            GrantEntry {
                readable: true,
                handlers: PathScope::new(vec!["system/subscription".into()]),
                resources: PathScope::new(vec!["local/files/*".into(), "files/*".into()]),
                operations: IdScope::new(vec!["subscribe".into(), "unsubscribe".into()]),
                peers: None,
                constraints: None,
                allowances: None,
            },
            GrantEntry {
                readable: true,
                handlers: PathScope::new(vec!["system/content".into()]),
                resources: PathScope::new(vec!["system/content".into()]),
                operations: IdScope::new(vec!["ingest".into(), "get".into()]),
                peers: None,
                constraints: None,
                allowances: None,
            },
            GrantEntry {
                readable: true,
                handlers: PathScope::new(vec!["system/tree".into()]),
                resources: PathScope::new(vec!["system/content/descriptor/*".into()]),
                operations: IdScope::new(vec!["put".into()]),
                peers: None,
                constraints: None,
                allowances: None,
            },
            GrantEntry {
                readable: true,
                handlers: PathScope::new(vec!["system/tree".into()]),
                resources: PathScope::new(vec![format!("{CONFIG_PATH_PREFIX}*")]),
                operations: IdScope::new(vec!["get".into()]),
                peers: None,
                constraints: None,
                allowances: None,
            },
            GrantEntry {
                readable: true,
                handlers: PathScope::new(vec!["system/tree".into()]),
                resources: PathScope::new(vec![format!("{CONFIG_PATH_PREFIX}watch/*")]),
                operations: IdScope::new(vec!["put".into()]),
                peers: None,
                constraints: None,
                allowances: None,
            },
        ])
    }
}

// ---------------------------------------------------------------------------
// Shared response helpers
// ---------------------------------------------------------------------------

pub(crate) fn bad_request(code: &str, message: &str) -> HandlerResult {
    HandlerResult::error(STATUS_BAD_REQUEST, error_entity(code, message))
}

/// §3.3's 501 row (0.8.2.7): a handler IS registered at the path and does not
/// implement the named operation. Takes no `code` — the default is mandatory
/// for the generic case and the unit of conformance is the code SLOT, so there
/// is exactly one spelling and a caller cannot supply a synonym.
pub(crate) fn unsupported_operation(message: &str) -> HandlerResult {
    HandlerResult::error(
        STATUS_NOT_SUPPORTED,
        error_entity("unsupported_operation", message),
    )
}

pub(crate) fn not_found(code: &str, message: &str) -> HandlerResult {
    HandlerResult::error(STATUS_NOT_FOUND, error_entity(code, message))
}

pub(crate) fn forbidden(code: &str, message: &str) -> HandlerResult {
    HandlerResult::error(STATUS_FORBIDDEN, error_entity(code, message))
}

/// Extract the bare (peer-stripped) target tree path from the handler
/// context's `resource_target`. Returns `Err` when no resource is set.
// result_large_err: the Err IS the ready-to-return HandlerResult (an
// Entity-carrying 4xx) — boxing it would churn every `?` call site.
#[allow(clippy::result_large_err)]
pub(crate) fn resource_bare_path(
    ctx: &HandlerContext,
    local_peer_id: &str,
) -> Result<String, HandlerResult> {
    // §3.3 + §5.2's subject rule (0.8.2.20). `targets.first()` was the
    // `F68`/`CP-12a` bypass at this handler: a caller-excluded target is
    // skipped by `check_resource_scope` and then read here.
    let target = entity_handler::require_single_resource_path(
        ctx.resource_target.as_ref(),
        local_peer_id,
        "system/local-files (the file path)",
    )?;
    Ok(EntityUri::strip_peer_prefix(&target).to_string())
}

/// [`resource_bare_path`] for `list`, whose resource names a directory: a
/// trailing `/` asks for the listing (§1.4) and is not refused as a binding
/// would be (post-0.8.4 -E E7).
#[allow(clippy::result_large_err)]
pub(crate) fn resource_listing_path(
    ctx: &HandlerContext,
    local_peer_id: &str,
) -> Result<String, HandlerResult> {
    let target = entity_handler::require_single_listing_path(
        ctx.resource_target.as_ref(),
        local_peer_id,
        "system/local-files:list (the directory)",
    )?;
    Ok(EntityUri::strip_peer_prefix(&target).to_string())
}
