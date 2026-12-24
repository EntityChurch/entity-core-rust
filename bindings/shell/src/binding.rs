//! `PeerBinding` — embedding-supplied adapter for peer state.
//!
//! Verbs that need to read peer-tier state (alias resolution, tree
//! ops, dispatch) take a `&dyn PeerBinding` argument; the embedding
//! implements the trait against its own peer-router type (egui's
//! `Peers`, Godot's palette context, standalone `entity-shell`'s
//! local peer handle).
//!
//! Phase 3b grows the trait as more verbs lift. Phase 3a-cd surface
//! covers only what `cd`'s alias resolution needs. Per
//! `GUIDE-SHELL-FRAMING.md` §3.6: minimal surface — the crate gets
//! what it needs to dispatch verbs, nothing more.

use crate::session::PeerSession;

/// One entry in a `tree_listing` result. Crate-side type so the
/// `PeerBinding` trait does not force consumers to pull in
/// `entity_store::LocationEntry` (which carries a `Hash` — extra
/// dep weight verbs don't need today). Extend with optional fields
/// (`hash`, `entity_type`) when a verb forces them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeListingEntry {
    /// Fully qualified tree path (`/{peer_id}/...`).
    pub path: String,
}

/// Entity body + type as read from `PeerBinding::get_entity`. Crate-
/// side type so the trait doesn't require consumers to surface the
/// upstream `entity_entity::Entity` (which would pull `entity-entity`
/// + `entity-hash` into the crate's dep graph).
///
/// `content_hash` is the hex-encoded SHA-256 over the ECF-encoded
/// `{data, type}` — the same Hash the store keys entities by. Real
/// bindings surface it (Dom, Godot); test stubs may use any string
/// (empty when not relevant to the test).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntityRead {
    /// Entity type tag (`app/state/setting`, etc.).
    pub entity_type: String,
    /// Raw CBOR bytes — `cat` runs `format::entity_data` over them to
    /// produce the displayable body.
    pub data: Vec<u8>,
    /// Hex-encoded content hash (see struct docs). May be empty when
    /// the binding doesn't surface the hash.
    pub content_hash: String,
}

/// One match in a `query` result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryMatch {
    pub path: String,
    pub entity_type: String,
}

/// Result of a `PeerBinding::query` call. `matches` is bounded by the
/// limit the verb requested; `total` is the unbounded match count;
/// `has_more` is `true` when `matches.len() < total`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryResults {
    pub matches: Vec<QueryMatch>,
    pub total: usize,
    pub has_more: bool,
}

/// One `(subgraph_path, root_expression_path, status)` row per installed
/// subgraph, as returned by [`PeerBinding::compute_list`].
pub type ComputeListResult = Result<Vec<(String, String, String)>, String>;

/// One subgraph's metadata as labeled `(name, value)` rows, or `None` when
/// no subgraph is bound at the queried path ([`PeerBinding::compute_show`]).
pub type ComputeShowResult = Result<Option<Vec<(String, String)>>, String>;

/// ⭐ **The data half of a binding** (`-09-h` step 4 C5): reads, writes, query, execute, compute and
/// bootstrap. ⛔ **Retiring (D2): it only shrinks** — a verb moves onto the typed op a window calls,
/// over [`PeerSession::dispatch_handle`](crate::PeerSession::dispatch_handle), and its methods go
/// (`process` first; gate `cmd/entity-peer/tests/the_stringly_shell_port_only_shrinks.rs`). Implemented once, by `entity-shell-port`'s `ShellBinding`, over a host's port; a host
/// writes only [`PeerSession`] (gate `bindings/shell-port/tests/one_put_entity_implementation.rs`).
///
/// The methods returning owned values (`Vec<String>`, `String`,
/// `Option<String>`) avoid forcing the embedding into a particular
/// borrow / locking shape — implementations are free to clone from
/// a held mutex, read from a snapshot, or build on demand.
pub trait PeerData {
    /// List immediate children at `prefix` within `peer_id`'s tree.
    /// Empty `Vec` for missing or empty prefixes — verbs distinguish
    /// "empty directory" from "no such path" themselves (the location
    /// index treats them the same).
    fn tree_listing(&self, peer_id: &str, prefix: &str) -> Vec<TreeListingEntry>;

    /// Read the entity at `path` within `peer_id`'s tree, or `None`
    /// when no entity exists there. `cat` distinguishes "no such
    /// entity" from any other error via this `Option`.
    fn get_entity(&self, peer_id: &str, path: &str) -> Option<EntityRead>;

    /// The type and size of the entity at `path`, without reading its body:
    /// `Some` when one is bound there even if [`Self::get_entity`] cannot read
    /// it synchronously (a store that keeps large bodies on disk answers a
    /// synchronous read of one with `None`). `cat` asks this before it says
    /// *not found*. Default `None`: a binding whose `get_entity` always reads
    /// what it holds needs nothing here.
    fn entity_header(&self, _peer_id: &str, _path: &str) -> Option<(String, u64)> {
        None
    }

    /// [`Self::get_entity`] through a read that may wait: what `cat` awaits
    /// when the synchronous read misses and [`Self::entity_header`] says an
    /// entity is bound there. A store that keeps bodies on disk answers a
    /// synchronous read of a cold one with `None` (since core step 5 (e),
    /// every body after a boot, small ones too). `Err` is *bound and could
    /// not be read*, never *absent*. Default: the synchronous read, so a
    /// binding whose `get_entity` reads everything it holds needs nothing here.
    fn load_entity(
        &self,
        peer_id: &str,
        path: &str,
    ) -> crate::runtime::BoxFuture<'static, Result<Option<EntityRead>, String>> {
        let read = self.get_entity(peer_id, path);
        Box::pin(async move { Ok(read) })
    }

    /// Read the entity with `hash_hex` content hash from `peer_id`'s
    /// store, or `None` when no such entity is reachable synchronously. Used by
    /// `inspect dump`. Default returns `None` so bindings without
    /// hash-keyed lookup don't need to override.
    fn get_entity_by_hash(&self, _peer_id: &str, _hash_hex: &str) -> Option<EntityRead> {
        None
    }

    /// [`Self::get_entity_by_hash`] through a read that may wait: what `inspect dump` awaits when
    /// the synchronous read misses, so a body a store keeps on disk after a boot is found (`-09-h`
    /// step 4 C5; `dump` said *not found* for a cold one, as `cat` did before A10). `Err` is *held
    /// and could not be read*. Default: the synchronous read.
    fn load_entity_by_hash(
        &self,
        peer_id: &str,
        hash_hex: &str,
    ) -> crate::runtime::BoxFuture<'static, Result<Option<EntityRead>, String>> {
        let read = self.get_entity_by_hash(peer_id, hash_hex);
        Box::pin(async move { Ok(read) })
    }

    /// Write an entity at `path` within `peer_id`'s tree, **waited for and reported**
    /// (entity-browser-rust `B-176`; the one form since `-09-h` step 4 C5 deleted the
    /// fire-and-forget one). `params_text` is an optional JSON body, which the binding parses into
    /// the entity's data (a null when `None`). `Ok(true)`: the write is kept. `Ok(false)`:
    /// dispatched, outcome not reported. `Err`: refused, failed, or the body did not parse. `put`
    /// turns these into `put: kept <path>`, `put: <path>` or the failure. Default: not supported.
    fn put_entity(
        &self,
        _peer_id: &str,
        _path: &str,
        _entity_type: &str,
        _params_text: Option<String>,
    ) -> crate::runtime::BoxFuture<'static, Result<bool, String>> {
        Box::pin(async { Err("put: not supported by this binding".into()) })
    }

    /// Remove the entity at `path` within `peer_id`'s tree, awaited: what `rm` reports.
    /// `Ok(Some(true))` is *removed*, `Ok(Some(false))` is *nothing was there*, `Ok(None)` is
    /// *dispatched, outcome not reported*, and `Err` is *the remove failed*. Default: not
    /// supported.
    fn remove_entity(
        &self,
        _peer_id: &str,
        _path: &str,
    ) -> crate::runtime::BoxFuture<'static, Result<Option<bool>, String>> {
        Box::pin(async { Err("rm: not supported by this binding".into()) })
    }

    /// Query for entities matching `type_filter` (empty = no type
    /// filter) within `peer_id`'s tree, capped at `limit`. Used by
    /// `query`. Default returns an error.
    fn query(
        &self,
        _peer_id: &str,
        _type_filter: &str,
        _limit: usize,
    ) -> crate::runtime::BoxFuture<'static, Result<QueryResults, String>> {
        Box::pin(async { Err("query: not supported by this binding".into()) })
    }

    /// Count entities matching `type_filter` (empty = total). Used by
    /// `count`. Default returns an error.
    fn count(
        &self,
        _peer_id: &str,
        _type_filter: &str,
    ) -> crate::runtime::BoxFuture<'static, Result<usize, String>> {
        Box::pin(async { Err("count: not supported by this binding".into()) })
    }

    /// Execute a handler op against `peer_id`'s tree. Used by `exec`.
    /// The future resolves to a handler-supplied summary string on
    /// success (rendered as the `Dispatch::Complete` chunk) or a
    /// stringified error on failure.
    ///
    /// `params_text` carries any JSON-shaped parameter blob the user
    /// supplied after `<operation>`. The embedding parses it into
    /// whatever shape its dispatch expects (CBOR-encoded
    /// `system/params` entity in egui's case); a `Usage`-style
    /// failure is the embedding's responsibility if the blob doesn't
    /// parse. Keeping JSON parsing embedding-side avoids pulling
    /// `serde_json` into the crate.
    ///
    /// Default returns an error.
    fn execute(
        &self,
        _peer_id: &str,
        _handler_uri: String,
        _operation: String,
        _params_text: Option<String>,
    ) -> crate::runtime::BoxFuture<'static, Result<String, String>> {
        Box::pin(async { Err("exec: not supported by this binding".into()) })
    }

    /// Evaluate the compute expression at `expr_path` within `peer_id`'s
    /// tree. Returns a multi-line human-formatted string (the rendered
    /// info rows) on success, or a user-facing error message on failure.
    ///
    /// `budget` is the optional per-call ops cap (forwards to the SDK's
    /// `EvalOptions.budget`); when `None`, the handler ceiling applies.
    /// Default returns an error so embeddings without `system/compute`
    /// don't need to override.
    fn compute_eval(
        &self,
        _peer_id: &str,
        _expr_path: String,
        _budget: Option<u64>,
    ) -> crate::runtime::BoxFuture<'static, Result<String, String>> {
        Box::pin(async { Err("compute eval: not supported by this binding".into()) })
    }

    /// Install a reactive subgraph rooted at `root_expression_path`.
    /// `result_path` overrides where reactive results are written
    /// (default `<root>/result`).
    ///
    /// On success returns `(subgraph_path, result_path)` — both are
    /// fully-qualified tree paths the handler chose. Default returns
    /// an error.
    fn compute_install(
        &self,
        _peer_id: &str,
        _root_expression_path: String,
        _result_path: Option<String>,
    ) -> crate::runtime::BoxFuture<'static, Result<(String, String), String>> {
        Box::pin(async { Err("compute install: not supported by this binding".into()) })
    }

    /// Uninstall the subgraph at `subgraph_path`. Default returns an
    /// error.
    fn compute_uninstall(
        &self,
        _peer_id: &str,
        _subgraph_path: String,
    ) -> crate::runtime::BoxFuture<'static, Result<(), String>> {
        Box::pin(async { Err("compute uninstall: not supported by this binding".into()) })
    }

    /// List installed subgraphs for `peer_id`. Each row carries
    /// `(subgraph_path, root_expression_path, status)`. Async so the
    /// Worker arm can satisfy it via an L1 query round-trip; the Direct
    /// arm resolves immediately. Default returns an empty list.
    fn compute_list(
        &self,
        _peer_id: &str,
    ) -> crate::runtime::BoxFuture<'static, ComputeListResult> {
        Box::pin(async { Ok(Vec::new()) })
    }

    /// Show one subgraph's metadata as labeled rows ready for
    /// `VerbOutput::Info`-style rendering. `Ok(None)` when no subgraph is
    /// bound at `subgraph_path`. Async so the Worker arm can satisfy it
    /// via an on-demand `Get`; the Direct arm resolves immediately.
    /// Default returns `Ok(None)`.
    fn compute_show(
        &self,
        _peer_id: &str,
        _subgraph_path: String,
    ) -> crate::runtime::BoxFuture<'static, ComputeShowResult> {
        Box::pin(async { Ok(None) })
    }

    /// Bootstrap this peer's identity stack. `threshold`/`label` come
    /// from the verb's flag args; Phase 1 SDK rejects `threshold > 1`
    /// with `multi_signer_unsupported` — surface that error verbatim
    /// rather than pre-validating here.
    ///
    /// Returns labeled rows describing the outcome (Bootstrapped vs
    /// AlreadyBootstrapped) — verbs format these as
    /// `VerbOutput::Info`. Default returns an error.
    fn bootstrap_identity(
        &self,
        _peer_id: &str,
        _threshold: usize,
        _label: Option<String>,
    ) -> crate::runtime::BoxFuture<'static, Result<Vec<(String, String)>, String>> {
        Box::pin(async { Err("bootstrap: not supported by this binding".into()) })
    }

    /// L0 status read. Resolves to labeled rows describing the current
    /// bootstrap state (`bootstrapped`, `identity`, `quorum`,
    /// `peer_config`). Awaited: a peer-config that cannot be read is an
    /// `Err`, never *not bootstrapped* (K-57). Default resolves to empty.
    fn bootstrap_status(
        &self,
        _peer_id: &str,
    ) -> crate::runtime::BoxFuture<'static, Result<Vec<(String, String)>, String>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    /// Export this peer's identity as a portable CBOR bundle. Resolves
    /// to the encoded bytes ready for hex-encoding by the verb. Awaited:
    /// the stack is read through reads that may wait and fail (K-57).
    /// Default resolves to an error.
    fn export_identity_bundle(
        &self,
        _peer_id: &str,
    ) -> crate::runtime::BoxFuture<'static, Result<Vec<u8>, String>> {
        Box::pin(async { Err("bootstrap export: not supported by this binding".into()) })
    }

    /// Decode CBOR-encoded bundle bytes + restore the identity stack.
    /// Returns labeled rows describing the restored stack. Default
    /// returns an error.
    fn restore_identity_bundle(
        &self,
        _peer_id: &str,
        _bundle_cbor: Vec<u8>,
    ) -> crate::runtime::BoxFuture<'static, Result<Vec<(String, String)>, String>> {
        Box::pin(async { Err("bootstrap import: not supported by this binding".into()) })
    }
}

/// What a verb takes: a binding's two halves, [`PeerSession`] (the host's) and [`PeerData`]
/// (`ShellBinding`'s). Implemented for every type that has both; nothing implements it by hand.
pub trait PeerBinding: PeerSession + PeerData {}

impl<T: PeerSession + PeerData + ?Sized> PeerBinding for T {}
