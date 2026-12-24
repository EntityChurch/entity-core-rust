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
/// §2.5: a root's configuration, written by whoever administers the peer, at `{ROOT_CONFIG_PREFIX}{root}`.
pub(crate) const ROOT_CONFIG_PREFIX: &str = "system/config/host/filesystem/root/";
/// §2.6: a root's watcher state, written by this handler, at `{WATCH_PREFIX}{root}`. ⛔ A subtree apart
/// from [`ROOT_CONFIG_PREFIX`], so this handler's grant to write one never writes the other.
pub(crate) const WATCH_PREFIX: &str = "system/config/host/filesystem/watch/";

/// Every operation this extension serves, each judged by §7.1 before it runs.
const OPERATIONS: &[&str] = &["read", "write", "list", "delete", "watch", "get-request"];

/// §2.6: a root's watcher configuration, at `system/config/host/filesystem/watch/{root}`. The one
/// place the path is spelled.
pub(crate) fn watcher_config_path(peer_id: &str, root: &str) -> String {
    format!("/{peer_id}/{WATCH_PREFIX}{root}")
}

/// §2.5: where a root's configuration is bound. The one place the path is spelled.
pub(crate) fn root_config_path(peer_id: &str, root: &str) -> String {
    format!("/{peer_id}/{ROOT_CONFIG_PREFIX}{root}")
}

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
    /// §5.6's record and §6.4's evidence, one per root name, for this handler's life.
    pub(crate) disks: Arc<crate::diskstate::DiskStates>,
    /// One change to which roots are configured at a time: a root written ([`Self::add_root_async`])
    /// and a removal judged ([`Self::drop_if_unconfigured`]) never interleave, so a removal's late
    /// event never unmounts the root written after it.
    pub(crate) configuring: Arc<tokio::sync::Mutex<()>>,
    /// §5.4: how long a file a deletion moved to a root's trash is kept.
    pub(crate) trash_retention: std::time::Duration,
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
            disks: Default::default(),
            configuring: Default::default(),
            trash_retention: crate::reverse::DEFAULT_TRASH_RETENTION,
        }
    }

    /// §5.4: how long a root's trash keeps a file a deletion moved there (default 30 days).
    pub fn with_trash_retention(mut self, retention: std::time::Duration) -> Self {
        self.trash_retention = retention;
        self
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
                "not mounted: the host/filesystem handler's grant does not cover the prefix {prefix:?} \
                 (system/tree get and put, system/subscription subscribe and unsubscribe on {prefix}*)"
            )),
            Err(e) => Some(format!(
                "not mounted: the host/filesystem handler's grant could not be read to judge the prefix \
                 {prefix:?}: {e}"
            )),
        }
    }

    /// LF-2: a root not mounted says so where its watcher configuration is,
    /// `status: "error"` naming the prefix, under this handler's own grant
    /// (§2.6, at [`watcher_config_path`]). Best effort: the
    /// refusal is the answer either way, and a status write refused is logged.
    async fn report_not_mounted(&self, name: &str, why: &str) {
        tracing::warn!(
            root = name,
            reason = why,
            "host-filesystem: root not mounted"
        );
        let written = self
            .update_watcher_state(name, |c| {
                c.status = "error".into();
                c.error_message = Some(why.to_string());
            })
            .await;
        if let Err(e) = written {
            tracing::warn!(root = name, error = %e, "host-filesystem: the not-mounted status was not written");
        }
    }

    /// ⛔ **§2.6: rewrite `root`'s watcher configuration through `f`, keeping every field `f`
    /// leaves** — the owner's `confirm_hold`, `max_unbind_fraction` and `debounce_ms` above all,
    /// which a status write must never drop. On the watcher's road: §9 makes every watcher-state
    /// write this handler's own. A binding that does not decode starts from nothing; one that
    /// cannot be read is `Err`, and nothing is written over it.
    pub(crate) async fn update_watcher_state(
        &self,
        root: &str,
        f: impl FnOnce(&mut crate::types::WatcherConfigData),
    ) -> Result<entity_entity::Entity, String> {
        crate::watcher::update_watcher_state(
            self.content_store.as_ref(),
            self.location_index.as_ref(),
            &self.watcher_writes(),
            &self.local_peer_id,
            root,
            f,
        )
        .await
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
        let _one = self.configuring.clone().lock_owned().await;
        let prefix = RootMapping::from_config(name.to_string(), &cfg, &self.own_state)?.prefix;
        if let Some(why) = self.mount_refusal(&prefix).await {
            self.unmount(name);
            self.persist_root_config(name, &cfg).await?;
            self.report_not_mounted(name, &why).await;
            return Err(why);
        }
        let previous = self.insert_root(name, &cfg)?;
        let persisted = self.persist_root_config(name, &cfg).await;
        if persisted.is_ok() {
            // ⛔ §2.5: writing a root's configuration records the root's identity — anew, which
            // is also what ends a halt for a changed one (§6.4).
            let mapping = RootMapping::from_config(name.into(), &cfg, &self.own_state)?;
            let disk = self.disk_of(name);
            disk.record_identity(&mapping.fs_root).await;
            if !mapping.read_only {
                crate::config::adopt_old_trash(&mapping.fs_root);
            }
        }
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

    /// Store `cfg` and bind it at `system/config/host/filesystem/root/{name}` (§2.5).
    async fn persist_root_config(&self, name: &str, cfg: &RootConfigData) -> Result<(), String> {
        let entity = cfg.to_entity()?;
        let hash = self
            .content_store
            .put(entity)
            .map_err(|e| format!("store config entity: {e}"))?;
        let path = root_config_path(&self.local_peer_id, name);
        self.writes()
            .bind(&path, hash)
            .await
            .map_err(|cascade| format!("bind config entity at {path}: {}", refusal_of(&cascade)))
    }

    /// ⛔ **A13-2: a root whose configuration has left the tree is not served from that moment**,
    /// never only after a restart. §8.1's `find_root_mapping` reads the configuration from the
    /// tree; this handler keeps it in [`Self::roots`], so the root is dropped from there when its
    /// configuration is unbound, by whoever unbinds it, and its watcher stops. ⛔ **Nothing under
    /// the root is unbound** (A12-1): the projection stays, and reaches no disk. Judged on the tree
    /// as it stands, so an event older than the root's current configuration drops nothing. A
    /// failed read is not absence: the root stays.
    pub(crate) async fn drop_if_unconfigured(&self, name: &str) {
        let _one = self.configuring.clone().lock_owned().await;
        if !self.roots.read().unwrap().contains_key(name) {
            return;
        }
        match self
            .location_index
            .lookup(&root_config_path(&self.local_peer_id, name))
            .await
        {
            Ok(None) => {
                self.unmount(name);
                tracing::info!(root = name, "host-filesystem: the root's configuration was removed; it is no longer served (A13-2)");
            }
            Ok(Some(_)) => {}
            Err(e) => {
                tracing::warn!(root = name, error = %e, "host-filesystem: whether the root is still configured could not be read; it stays served");
            }
        }
    }

    /// LF-2: `name` is not mounted — out of the roots, its watcher stopped —
    /// so a root refused after it was mounted is never left half-mounted.
    fn unmount(&self, name: &str) {
        self.roots.write().unwrap().remove(name);
        if let Some(w) = self.watchers.write().unwrap().remove(name) {
            w.stop();
        }
    }

    /// Insert the mapping `cfg` describes; the mapping it replaced, if any. Two roots cannot
    /// overlap: each is `host/filesystem/{name}/` (§8.1), so one name replaces itself.
    fn insert_root(&self, name: &str, cfg: &RootConfigData) -> Result<Option<RootMapping>, String> {
        let mapping = RootMapping::from_config(name.to_string(), cfg, &self.own_state)?;
        Ok(self.insert_mapping(name, mapping))
    }

    /// [`Self::insert_root`] for a mapping already built (the reload). The mapping takes the
    /// root's disk state, which outlives any one mapping of it.
    fn insert_mapping(&self, name: &str, mut mapping: RootMapping) -> Option<RootMapping> {
        mapping.disk = self.disk_of(name);
        self.roots
            .write()
            .unwrap()
            .insert(name.to_string(), mapping)
    }

    /// `root`'s disk state, read and written on this handler's own road (§9).
    pub(crate) fn disk_of(&self, root: &str) -> Arc<crate::diskstate::RootDisk> {
        let disk = self.disks.of(root);
        disk.attach(crate::diskstate::Persist {
            content_store: self.content_store.clone(),
            index: self.location_index.clone(),
            writes: self.watcher_writes(),
            path: crate::diskstate::disk_state_path(&self.local_peer_id, root),
        });
        disk
    }

    /// ⛔ **Every road that starts a watcher starts it here** — `watch` and [`Self::start_watcher`]
    /// (boot, the SDK): A15-1's start reconcile ([`crate::reverse::reconcile_at_start`]) runs
    /// before the watcher's walk can bind the disk over a tree that moved while this peer was down.
    pub(crate) async fn start_watcher_writes(
        &self,
        root: crate::config::RootMapping,
        debounce_ms: u64,
    ) -> Result<crate::watcher::Watcher, crate::watcher::WatcherError> {
        crate::reverse::reconcile_at_start(self, &root).await;
        crate::watcher::Watcher::start_writes(root, debounce_ms, self.watcher_bridge()).await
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
        let watcher = match self.start_watcher_writes(root, debounce_ms).await {
            Ok(w) => w,
            // ⛔ §4.5: what it observed, never a running empty folder.
            Err(e) => {
                let why = e.to_string();
                let _ = self
                    .update_watcher_state(root_name, |c| {
                        c.status = "error".into();
                        c.error_message = Some(why.clone());
                    })
                    .await;
                return Err(format!("start watcher: {why}"));
            }
        };
        {
            let mut ws = self.watchers.write().unwrap();
            if let Some(old) = ws.remove(root_name) {
                old.stop();
            }
            ws.insert(root_name.to_string(), watcher);
        }
        let _ = self
            .update_watcher_state(root_name, |c| {
                if c.status != "held" {
                    c.status = "active".into();
                    c.error_message = None;
                }
                c.debounce_ms = Some(debounce_ms);
            })
            .await;
        crate::reverse::retry_pending(self, root_name).await;
        Ok(())
    }

    /// ⛔ **Rescan `root_name` now** (§6.4, §10.2): its identity read again, the whole root walked,
    /// what the walk found flushed, and — only when the walk completed on a root of the recorded
    /// identity — every file bound under the root and positively gone unbound, under §6.4's hold.
    /// Whoever runs the peer may ask for it; the watcher runs one itself after an overflow. A
    /// running watcher is not needed.
    pub async fn rescan_root(&self, root_name: &str) -> Result<(), String> {
        let root = self
            .roots
            .read()
            .unwrap()
            .get(root_name)
            .cloned()
            .ok_or_else(|| format!("root {root_name:?} not registered"))?;
        crate::watcher::rescan_now(&root, &self.watcher_bridge()).await
    }

    /// Rebuild root-mapping in-memory state from tree configs at
    /// `system/config/host/filesystem/root/*`. Idempotent. Called once at peer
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
        let prefix = format!("/{}/{}", self.local_peer_id, ROOT_CONFIG_PREFIX);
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
            self.insert_mapping(&name, mapping);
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
            tracing::info!(loaded, "host-filesystem: rehydrated roots from tree");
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

    /// §8.1 `find_root_mapping`: the root that owns `bare_tree_path` is the **first segment** under
    /// `host/filesystem/`. One lookup, no prefix search: roots cannot overlap.
    pub(crate) fn find_root_mapping(&self, bare_tree_path: &str) -> Option<RootMapping> {
        let rest = bare_tree_path
            .strip_prefix(crate::types::HANDLER_PATTERN)?
            .strip_prefix('/')?;
        let name = rest.split('/').next().filter(|n| !n.is_empty())?;
        self.roots.read().unwrap().get(name).cloned()
    }

    pub(crate) fn qualified(&self, bare_path: &str) -> String {
        format!("/{}/{}", self.local_peer_id, bare_path)
    }
}

/// A refused binding's first halt or error, as `message (code)`.
fn refusal_of(cascade: &entity_store::CascadeResult) -> String {
    cascade
        .consumers_halted
        .first()
        .or(cascade.consumers_errored.first())
        .map(|h| format!("{} ({})", h.error_message, h.wire_code))
        .unwrap_or_else(|| "refused".to_string())
}

/// The root name a binding under [`ROOT_CONFIG_PREFIX`] names, or `None` for anything deeper.
fn config_name<'a>(prefix: &str, path: &'a str) -> Option<&'a str> {
    let rel = path.strip_prefix(prefix)?;
    (!rel.is_empty() && !rel.contains('/')).then_some(rel)
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
impl Handler for LocalFilesHandler {
    async fn handle(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        // Admission is dispatch's (core §5.2): the first entry that covers the request applies, and
        // nothing here re-judges the grant (HOST-FILESYSTEM 0.2 §7.1, withdrawing 0.1's every-link
        // literal check).
        match ctx.operation.as_str() {
            "read" => Ok(handle_read(self, ctx).await),
            "write" => Ok(handle_write(self, ctx).await),
            "list" => Ok(handle_list(self, ctx).await),
            "delete" => Ok(handle_delete(self, ctx).await),
            "watch" => Ok(handle_watch(self, ctx).await),
            "get-request" => Ok(crate::get_request::handle_get_request(self, ctx).await),
            other => Ok(unsupported_operation(&format!(
                "host/filesystem does not support {other}"
            ))),
        }
    }

    fn pattern(&self) -> &str {
        &self.qualified_pattern
    }

    fn name(&self) -> &str {
        "host-filesystem"
    }

    fn operations(&self) -> &[&str] {
        OPERATIONS
    }

    /// §6.3's serve bound for §7.1's row-1 judgement: a ceiling naming this handler and its
    /// operations, authorizing nothing by itself (`serve_bound_scope`). Without it the bound is this
    /// handler's own grant, which names `system/tree`, and no caller's literal entry could pass.
    fn max_scope(&self) -> Option<Vec<GrantEntry>> {
        Some(entity_capability::serve_bound_scope(
            &[crate::types::HANDLER_PATTERN],
            OPERATIONS,
        ))
    }

    fn internal_scope(&self) -> Option<Vec<GrantEntry>> {
        // §3.1: six grants — tree get/put on host/filesystem/*, subscription
        // subscribe/unsubscribe, content ingest/get, tree put on
        // system/content/descriptor/* (gated per-root by publish_descriptors),
        // and the two configuration subtrees below.
        //
        // ⚠ No `files/*`: `local/files` had it for FILES Am. 14's person-folder
        // mount (A14-7, our R-10s-1), a root whose prefix IS `files/{id}/`.
        // 0.1 fixes every root at `host/filesystem/{root}/` (§2.5, §8.1), so
        // that mount cannot be configured here and the grant would be
        // authority with nothing to do. A folder is never a root (arch
        // `-13-n`, HOST-FILESYSTEM proposal Am. 4 §15.1); how the two are
        // linked is G-13q-1, undesigned.
        //
        // ⛔ LF-2: the grant MUST cover every root it serves —
        // `root_cover_entries` — or the root is not mounted. §3.1's last two:
        // `get` on the root configurations, `get`/`put` on the watcher state —
        // two subtrees, so this grant never writes a root's configuration.
        Some(vec![
            GrantEntry {
                readable: true,
                handlers: PathScope::new(vec!["system/tree".into()]),
                resources: PathScope::new(vec!["host/filesystem/*".into()]),
                operations: IdScope::new(vec!["get".into(), "put".into()]),
                peers: None,
                constraints: None,
                allowances: None,
            },
            GrantEntry {
                readable: true,
                handlers: PathScope::new(vec!["system/subscription".into()]),
                resources: PathScope::new(vec!["host/filesystem/*".into()]),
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
                resources: PathScope::new(vec![format!("{ROOT_CONFIG_PREFIX}*")]),
                operations: IdScope::new(vec!["get".into()]),
                peers: None,
                constraints: None,
                allowances: None,
            },
            GrantEntry {
                readable: true,
                handlers: PathScope::new(vec!["system/tree".into()]),
                resources: PathScope::new(vec![format!("{WATCH_PREFIX}*")]),
                operations: IdScope::new(vec!["get".into(), "put".into()]),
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
        "system/host-filesystem (the file path)",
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
        "system/host-filesystem:list (the directory)",
    )?;
    Ok(EntityUri::strip_peer_prefix(&target).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ⛔ §3.1 / §2.6: **this handler's grant reads a root's configuration and never writes it**;
    /// it reads and writes the watcher state, a subtree apart. Judged with the core's matcher
    /// over the declared `internal_scope`. Falsified: the `put` grant back on
    /// `system/config/host/filesystem/*` (0.1's layout) → RED on the root-config arm.
    #[test]
    fn the_handler_grant_writes_watcher_state_and_never_a_root_configuration() {
        let h = LocalFilesHandler::new(
            "p",
            Arc::new(entity_store::MemoryContentStore::new()),
            Arc::new(entity_store::MemoryLocationIndex::new()),
            OwnState::nothing_on_disk(),
        );
        let scope = h.internal_scope().unwrap();
        let covers = |path: &str, op: &str| {
            scope.iter().any(|e| {
                e.handlers.include.iter().any(|x| x == "system/tree")
                    && e.resources
                        .include
                        .iter()
                        .any(|p| entity_capability::matches_pattern(path, p))
                    && e.operations.include.iter().any(|o| o == op)
            })
        };
        let root = format!("{ROOT_CONFIG_PREFIX}shared");
        let watch = format!("{WATCH_PREFIX}shared");
        assert!(covers(&root, "get"), "reads a root's configuration");
        assert!(
            !covers(&root, "put"),
            "⛔ never writes one: exposing a root is the owner's act (§2.5)"
        );
        assert!(
            covers(&watch, "get") && covers(&watch, "put"),
            "the watcher state"
        );
        assert_eq!(scope.len(), 6, "§3.1's six grants");
    }
}
