//! Three-way merge framework — path-by-path merge with configurable strategies.
//!
//! Implements spec §4.3.4 merge algorithm and §5 merge strategy framework.

use std::collections::BTreeMap;

use entity_entity::{canonical_deletion_marker_hash, Entity};
use entity_hash::Hash;
use entity_store::{ContentStore, LocationIndex, StoreError};

/// EXTENSION-REVISION v3.1 §2.3 Amendment 4 — `merge-config.deletion_resolution`.
/// Applies when the three-way merge classifies a (local, remote) pair as
/// "both changed differently" AND exactly one side is the canonical
/// deletion marker. Default `preserve-on-conflict`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DeletionResolution {
    /// Entity supersedes the deletion marker. Edit-loss risk: the delete
    /// signal is silently discarded. Recommended for collaborative edit
    /// workflows. Default.
    #[default]
    PreserveOnConflict,
    /// Deletion marker supersedes the entity. Sticky delete; the edit
    /// signal is silently discarded. Recommended for security-sensitive
    /// workflows (e.g., access-control revocation).
    DeletionWins,
    /// Surface as a conflict entity (same shape as edit-vs-edit).
    ThreeWayFallthrough,
    /// Deterministic: lower-hash wins. The marker hash is canonical so
    /// the outcome is stable across peers.
    Deterministic,
}

impl DeletionResolution {
    /// Parse a `deletion_resolution` string. Returns `None` for any
    /// rejected-at-config-write value (`lww`, `keep-both`) and for
    /// unknown values.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "preserve-on-conflict" => Some(Self::PreserveOnConflict),
            "deletion-wins" => Some(Self::DeletionWins),
            "three-way-fallthrough" => Some(Self::ThreeWayFallthrough),
            "deterministic" => Some(Self::Deterministic),
            _ => None,
        }
    }

    /// Per v3.1 §2.3: `lww` and `keep-both` MUST be rejected at
    /// config-write time. Implementations encountering either return
    /// `invalid_strategy` rather than silently accepting.
    pub fn is_rejected_at_config_write(s: &str) -> bool {
        matches!(s, "lww" | "keep-both")
    }
}

/// A merge rule for one call — both halves of §2.3's rule, carried on `merge`
/// and on `pull` (H-7, `PROPOSAL-A-KEPT-VERSION-KEEPS-EVERY-BYTE-IT-NAMES-AND-A-
/// CONFIG-DELETE-NAMES-ITS-PREFIX` DRAFT 4 §3c.3).
///
/// - `strategy` decides every **edit-against-edit** path of the merge, and
///   `deletion_resolution` every **delete-against-edit** path, each above every
///   step of §5.1's cascade. A half left `None` is resolved by the cascade.
/// - The values are read for that one merge and **never written** — there is no
///   field on this type that reaches the store.
/// - Built only through [`PerCallRule::from_call`], which is the one statement of
///   §3c.3 item 4's refusal; `merge` and `pull` both call it, so the rule cannot
///   drift between the two operations that carry it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PerCallRule {
    pub strategy: Option<MergeStrategy>,
    pub deletion_resolution: Option<DeletionResolution>,
    /// H-8 item 2: the fields a `keep-both` keeps both for, outranking the
    /// merge base's record's list (FOLLOWING §4.3 item 3). `None`: the
    /// record's, else every field. Read by [`keep_both_fields_of`].
    pub keep_both_fields: Option<Vec<String>>,
    /// H-8 item 3: the field whose greater unsigned value keeps the path,
    /// before the deterministic order ([`keep_both_ranked`]).
    pub keep_both_order: Option<String>,
    /// KEPT §3r.1: where each side's rank is read — beside the entry, under
    /// `{beside}{entity_hex}/` in that side's head — rather than from the
    /// entry's own `data`. Carried as received; [`beside_path_of`] reads a
    /// value that is no clean relative directory as absent.
    pub keep_both_order_beside: Option<String>,
}

/// ⛔ **H-8's field list, read one way wherever it arrives** — a rule record's
/// member or a call's (KEPT §3p.1, our `R-10u-3`): a list of names; **empty,
/// or holding a name that is not text, reads as absent** (every field), never
/// as *"keep both for nothing"*, a strategy §2.3 does not offer.
pub fn keep_both_fields_of(names: &[ciborium::Value]) -> Option<Vec<String>> {
    let names: Option<Vec<String>> = names
        .iter()
        .map(|n| n.as_text().map(str::to_string))
        .collect();
    names.filter(|n| !n.is_empty())
}

/// ⛔ **KEPT §3r.1's `keep_both_order_beside`, read one way wherever it arrives**
/// — a call's member or a rule record's (FOLLOWING Am. 5): a path relative to
/// the prefix, ending in `/`, with no leading `/` and no empty, `.` or `..`
/// segment. **Any other value reads as absent**, so the read never leaves the
/// prefix.
pub fn beside_path_of(beside: &str) -> Option<&str> {
    let dir = beside.strip_suffix('/')?;
    dir.split('/')
        .all(|seg| !matches!(seg, "" | "." | ".."))
        .then_some(beside)
}

impl PerCallRule {
    /// Validate a per-call rule as received (§3c.3 item 4). `Err(reason)` is a
    /// `400 invalid_strategy`, answered before anything is fetched or merged.
    ///
    /// - **`deletion_resolution`** must be one of §2.3's four named values.
    ///   `keep-both` and `lww` are refused (the config-write rejection, applied
    ///   at the moment a per-call value is written), and so is anything else —
    ///   including a handler path, which §2.3's table admits but which this peer
    ///   cannot dispatch for a deletion and which a call has no way to qualify;
    ///   accepting it would resolve the path by the default the caller asked to
    ///   override.
    /// - **`strategy`** must be in §2.3's table. `lww` is accepted (v3.10: it
    ///   stays in the vocabulary and degrades to a conflict entity). The
    ///   `handler` sentinel is refused: a call cannot carry its companion
    ///   `handler` path, and §2.3 refuses the sentinel without one.
    /// - **An empty string is not a spelling of absent** (one value, one
    ///   encoding): it is outside both tables and is refused.
    pub fn from_call(
        strategy: Option<&str>,
        deletion_resolution: Option<&str>,
    ) -> Result<Self, String> {
        let strategy = match strategy {
            None => None,
            Some(STRATEGY_HANDLER_SENTINEL) => {
                return Err(
                    "strategy: \"handler\" is the custom-dispatch sentinel and needs its \
                     companion `handler` path, which a per-call rule cannot carry \
                     (EXTENSION-REVISION §2.3; H-7 §3c.3 item 4)"
                        .to_string(),
                );
            }
            Some(s) => Some(MergeStrategy::parse(s, None).ok_or_else(|| {
                format!(
                    "strategy: {s:?} is not in EXTENSION-REVISION §2.3's table (three-way, \
                     source-wins, target-wins, lww, keep-both, manual)"
                )
            })?),
        };
        let deletion_resolution = match deletion_resolution {
            None => None,
            Some(s) => Some(DeletionResolution::parse(s).ok_or_else(|| {
                format!(
                    "deletion_resolution: {s:?} is not a per-call value (EXTENSION-REVISION \
                     §2.3; H-7 §3c.3 item 4): use one of preserve-on-conflict | \
                     deletion-wins | three-way-fallthrough | deterministic"
                )
            })?),
        };
        Ok(Self {
            strategy,
            deletion_resolution,
            keep_both_fields: None,
            keep_both_order: None,
            keep_both_order_beside: None,
        })
    }

    /// H-8 items 2–3, per call: carried as received (their members' types are
    /// the decoder's to refuse), never written.
    pub fn with_keep_both(mut self, fields: Option<Vec<String>>, order: Option<String>) -> Self {
        self.keep_both_fields = fields;
        self.keep_both_order = order;
        self
    }

    /// KEPT §3r.1, per call: carried as received, never written.
    pub fn with_keep_both_order_beside(mut self, beside: Option<String>) -> Self {
        self.keep_both_order_beside = beside;
        self
    }
}

/// The trie-relative path at which a prefix binds its rule record — at the
/// prefix's **top level only** (REVISION DRAFT 2 §4.3 item 1). `notes/.merge-rule`
/// is an ordinary path.
pub const MERGE_RULE_PATH: &str = ".merge-rule";

/// ⛔ **The merge base's rule record** (REVISION DRAFT 2 R-4, Am. 1 §11.2): one
/// rule both peers read from the version both hold, so a merge does not depend
/// on peer-local config the other side cannot see.
///
/// Built only by [`BaseRule::from_entity`], which is where the record is
/// validated: it arrives inside another peer's versions, so no write-time
/// check can be relied on (§4.3 item 1).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct BaseRule {
    /// The usable entries, in the record's order: the first match decides.
    entries: Vec<RuleEntry>,
    /// H-8's field list; `None` is every field.
    keep_both_fields: Option<Vec<String>>,
    /// H-8 item 3's order field, carried again by FOLLOWING Am. 5.
    keep_both_order: Option<String>,
    /// KEPT §3r.1's beside path (FOLLOWING Am. 5), already read through
    /// [`beside_path_of`].
    keep_both_order_beside: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
struct RuleEntry {
    pattern: String,
    strategy: MergeStrategy,
    deletion_resolution: Option<DeletionResolution>,
}

impl BaseRule {
    /// The record an entity at `.merge-rule` is, or `None` when it is none.
    ///
    /// - **Another type is no record** (`None`): step 0 is skipped.
    /// - **A record of this type is a record**, whatever its `rules` hold: a
    ///   malformed `rules` leaves no entries, and every path takes the default
    ///   (§11.2: falling to peer-local config would reopen §4.1).
    /// - **An entry is skipped** where §2.3's write-time rejection contract
    ///   would refuse it (the one statement of it,
    ///   `validate_merge_config_for_write` and `validate_merge_pattern_for_write`,
    ///   serves both roads), where its `strategy` is absent or outside §2.3's
    ///   table, and ⛔ **where it names a handler** — `strategy: "handler"`, a
    ///   `handler` member on any strategy, or a `deletion_resolution` outside the
    ///   four named values (§4.3 item 5, a security ruling: another party's data
    ///   must not choose which local handler runs).
    pub fn from_entity(entity: &Entity) -> Option<BaseRule> {
        if entity.entity_type != entity_types::TYPE_REVISION_MERGE_RULE {
            return None;
        }
        let mut rule = BaseRule::default();
        let Ok(ciborium::Value::Map(members)) =
            ciborium::from_reader::<ciborium::Value, _>(entity.data.as_slice())
        else {
            return Some(rule);
        };
        for (k, v) in &members {
            match (k.as_text(), v) {
                (Some("rules"), ciborium::Value::Array(entries)) => {
                    rule.entries = entries.iter().filter_map(RuleEntry::read).collect();
                }
                (Some("keep_both_fields"), ciborium::Value::Array(names)) => {
                    rule.keep_both_fields = keep_both_fields_of(names);
                }
                // FOLLOWING Am. 5: validated when read — the wrong type, or a
                // beside path that is no clean relative directory, is absent.
                (Some("keep_both_order"), ciborium::Value::Text(field)) => {
                    rule.keep_both_order = Some(field.clone());
                }
                (Some("keep_both_order_beside"), ciborium::Value::Text(beside)) => {
                    rule.keep_both_order_beside = beside_path_of(beside).map(str::to_string);
                }
                _ => {}
            }
        }
        Some(rule)
    }

    fn entry_for(&self, path: &str) -> Option<&RuleEntry> {
        self.entries
            .iter()
            .find(|e| path_pattern_matches(&e.pattern, path))
    }

    /// §5.1 step 0 for an edit-against-edit path: the first matching entry's
    /// strategy, else the default three-way.
    pub fn strategy_for(&self, path: &str) -> MergeStrategy {
        self.entry_for(path)
            .map(|e| e.strategy.clone())
            .unwrap_or(MergeStrategy::ThreeWay)
    }

    /// §5.1 step 0 for a delete-against-edit path: the first matching entry
    /// decides, and an entry naming none takes §2.3's default, as does a path
    /// no entry matches.
    pub fn deletion_resolution_for(&self, path: &str) -> DeletionResolution {
        self.entry_for(path)
            .and_then(|e| e.deletion_resolution)
            .unwrap_or_default()
    }

    /// H-8's field list; `None` is every field.
    pub fn keep_both_fields(&self) -> Option<&[String]> {
        self.keep_both_fields.as_deref()
    }

    /// FOLLOWING Am. 5's order field.
    pub fn keep_both_order(&self) -> Option<&str> {
        self.keep_both_order.as_deref()
    }

    /// KEPT §3r.1's beside path, already validated.
    pub fn keep_both_order_beside(&self) -> Option<&str> {
        self.keep_both_order_beside.as_deref()
    }

    /// ⛔ **The rule one path is decided by in a merge a person asks for**
    /// (per-file §5): each per-call value outranks the record's, as REVISION
    /// DRAFT 2 §4.3 item 3 orders them, and a value the call does not carry
    /// is the record's for `path` (§2.3's default where there is no record).
    /// One entry matching every path, built for `path` alone.
    pub fn under_call(base: Option<&BaseRule>, call: &PerCallRule, path: &str) -> BaseRule {
        let or = |b: Option<&BaseRule>, f: fn(&BaseRule) -> Option<&str>| {
            b.and_then(f).map(str::to_string)
        };
        BaseRule {
            entries: vec![RuleEntry {
                pattern: "*".to_string(),
                strategy: call.strategy.clone().unwrap_or_else(|| {
                    base.map_or(MergeStrategy::ThreeWay, |b| b.strategy_for(path))
                }),
                deletion_resolution: Some(call.deletion_resolution.unwrap_or_else(|| {
                    base.map_or_else(DeletionResolution::default, |b| {
                        b.deletion_resolution_for(path)
                    })
                })),
            }],
            keep_both_fields: call
                .keep_both_fields
                .clone()
                .or_else(|| base.and_then(|b| b.keep_both_fields.clone())),
            keep_both_order: call
                .keep_both_order
                .clone()
                .or_else(|| or(base, BaseRule::keep_both_order)),
            keep_both_order_beside: call
                .keep_both_order_beside
                .as_deref()
                .and_then(beside_path_of)
                .map(str::to_string)
                .or_else(|| or(base, BaseRule::keep_both_order_beside)),
        }
    }
}

impl RuleEntry {
    fn read(value: &ciborium::Value) -> Option<RuleEntry> {
        let members = value.as_map()?;
        let data = entity_ecf::to_ecf(value);
        if crate::validate_merge_config_for_write(&data).is_some()
            || crate::validate_merge_pattern_for_write(&data).is_some()
        {
            return None;
        }
        let member = |name: &str| {
            members
                .iter()
                .find(|(k, _)| k.as_text() == Some(name))
                .map(|(_, v)| v)
        };
        if member("handler").is_some() {
            return None;
        }
        let pattern = member("pattern")?.as_text()?.to_string();
        let strategy = match member("strategy")?.as_text()? {
            STRATEGY_HANDLER_SENTINEL => return None,
            s => MergeStrategy::parse(s, None)?,
        };
        let deletion_resolution = match member("deletion_resolution") {
            None => None,
            Some(v) => Some(DeletionResolution::parse(v.as_text()?)?),
        };
        Some(RuleEntry {
            pattern,
            strategy,
            deletion_resolution,
        })
    }
}

// crate::dag is not directly used here; merge operates on flat bindings.

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/// Result of merging two snapshots.
#[derive(Debug)]
pub struct MergeResult {
    /// Final merged bindings (relative_path -> entity_hash).
    pub merged_bindings: BTreeMap<String, Hash>,
    /// Paths that should be deleted from the tree.
    pub deletions: Vec<String>,
    /// Conflict descriptions for unresolved paths.
    pub conflicts: Vec<ConflictInfo>,
    /// Additional bindings produced by strategies like KeepBoth (R4).
    pub additional_bindings: Vec<(String, Hash)>,
}

/// Info about a single conflict, used for storage.
#[derive(Debug, Clone)]
pub struct ConflictInfo {
    pub path: String,
    pub base: Option<Hash>,
    pub local: Option<Hash>,
    pub remote: Option<Hash>,
    pub strategy: String,
    /// ⛔ **The version holding `local`, and the one holding the other side** (FOLLOWING Am. 11
    /// §22.3: *"each side keeps its own version"*). Per conflict: under `deterministic` the side
    /// at a path is `low`, so which head is `version_local` is the path's question, never the
    /// merge's. The conflict entity's `caller_side` is read from it.
    pub version_local: Hash,
    pub version_remote: Hash,
    /// The §5.3 merge handler this path's strategy names, when it names one:
    /// the revision handler delegates it before the conflict is recorded
    /// (`RevisionHandler::delegate_to_merge_handlers`).
    pub handler: Option<String>,
}

/// The custom-dispatch sentinel (§2.3, corrected v3.9). `strategy` names the
/// sentinel; the companion `handler` field carries the target path. A bare
/// path in `strategy` is the retracted encoding and is not accepted.
pub const STRATEGY_HANDLER_SENTINEL: &str = "handler";

/// Merge strategy (EXTENSION-REVISION §2.3 built-in table / §5.1 cascade).
///
/// Every value in §2.3's table has a named arm here. That is not a style
/// preference: v3.10 pins that an accepted-but-unresolvable strategy MUST
/// degrade to a conflict entity and MUST NOT be swept into a default arm —
/// a strategy that falls into `default` is indistinguishable from one nobody
/// has heard of, and whether a peer records a divergence or silently picks a
/// side is cross-peer observable.
#[derive(Debug, Clone, PartialEq)]
pub enum MergeStrategy {
    ThreeWay,
    SourceWins,
    TargetWins,
    Manual,
    KeepBoth,
    /// §5.3 custom dispatch — the sentinel plus its companion handler path.
    /// The merge records it as a conflict carrying the path
    /// ([`ConflictInfo::handler`]); the revision handler then delegates it
    /// (`merge-request` → `merge-response`) under the caller's capability. A
    /// handler that cannot be reached, refuses, or answers malformed leaves the
    /// conflict entity for the one path — never a failed merge, never a silent
    /// auto-resolve.
    Handler(String),
    /// Accepted vocabulary this peer cannot resolve. `lww` is the only member
    /// today: v3.10 rules it a spec gap (the comparison basis is unspecified),
    /// keeps it in the vocabulary, and pins that it MUST degrade to a conflict
    /// entity rather than auto-resolve on a guessed basis.
    Unresolvable(String),
}

impl MergeStrategy {
    /// Parse a `strategy` value together with its companion `handler` path
    /// (§2.3). Returns `None` for a value outside the built-in table — the
    /// caller treats that config as absent and continues the cascade.
    pub fn parse(strategy: &str, handler: Option<&str>) -> Option<MergeStrategy> {
        match strategy {
            "three-way" => Some(MergeStrategy::ThreeWay),
            "source-wins" => Some(MergeStrategy::SourceWins),
            "target-wins" => Some(MergeStrategy::TargetWins),
            "manual" => Some(MergeStrategy::Manual),
            "keep-both" => Some(MergeStrategy::KeepBoth),
            "lww" => Some(MergeStrategy::Unresolvable("lww".to_string())),
            STRATEGY_HANDLER_SENTINEL => match handler {
                // The write path rejects the sentinel without a companion
                // path (§2.3); a config persisted through some other route,
                // or a bare `strategy` override, still must not resolve.
                Some(p) if !p.trim().is_empty() => Some(MergeStrategy::Handler(p.to_string())),
                _ => Some(MergeStrategy::Unresolvable(
                    STRATEGY_HANDLER_SENTINEL.to_string(),
                )),
            },
            _ => None,
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            MergeStrategy::ThreeWay => "three-way",
            MergeStrategy::SourceWins => "source-wins",
            MergeStrategy::TargetWins => "target-wins",
            MergeStrategy::Manual => "manual",
            MergeStrategy::KeepBoth => "keep-both",
            MergeStrategy::Handler(_) => STRATEGY_HANDLER_SENTINEL,
            MergeStrategy::Unresolvable(name) => name.as_str(),
        }
    }
}

/// **Whether a merge swapped its two heads** (§4.4.4 `normalize_merge_sides`), read by
/// [`normalize_merge_sides`]. Under `"deterministic"` the merge's `local` head is the lower
/// version hash; under `"caller-perspective"` never. ⚠ **That order decides nothing at a path**
/// (FOLLOWING Am. 11 §22.3): [`merge_snapshots_with_rule`] orders the two sides at each path by
/// their entities, and each conflict names its own versions ([`ConflictInfo::version_local`]).
pub fn sides_swapped(caller_version: Hash, other_version: Hash, merge_order: &str) -> bool {
    merge_order == "deterministic" && other_version < caller_version
}

/// Normalize merge sides for deterministic ordering.
///
/// In "deterministic" mode, the head with the lower hash (by binary comparison)
/// is "local" and the higher is "remote". Since FOLLOWING Am. 11 §22.3 that
/// order decides nothing at a path ([`sides_swapped`]).
pub fn normalize_merge_sides<'a>(
    local: &'a BTreeMap<String, Hash>,
    remote: &'a BTreeMap<String, Hash>,
    local_version: Hash,
    remote_version: Hash,
    merge_order: &str,
) -> (
    &'a BTreeMap<String, Hash>,
    &'a BTreeMap<String, Hash>,
    Hash,
    Hash,
) {
    if sides_swapped(local_version, remote_version, merge_order) {
        (remote, local, remote_version, local_version)
    } else {
        (local, remote, local_version, remote_version)
    }
}

// ---------------------------------------------------------------------------
// Merge snapshots (spec §4.3.4)
// ---------------------------------------------------------------------------

/// Merge two snapshots against a common ancestor.
///
/// `ancestor` is `None` when there is no common ancestor (create/create scenario).
/// `local` and `remote` are the two diverged snapshot bindings.
/// `prefix` is used for conflict storage paths.
/// `strategy_override` overrides per-path config lookup.
///
/// The sides are taken as given (`caller-perspective`): `cherry-pick` and
/// `revert`, whose `local` is the caller's head.
///
/// ⛔ **`Err` when a merge config or an entity whose type selects one cannot
/// be READ** (PLAN-2026-11-18-a step 3, K-41): skipping it selected a
/// different strategy, and the merge resolved paths by a rule nobody set.
#[allow(clippy::too_many_arguments)]
pub async fn merge_snapshots(
    ancestor: Option<&BTreeMap<String, Hash>>,
    local: &BTreeMap<String, Hash>,
    remote: &BTreeMap<String, Hash>,
    _prefix: &str,
    strategy_override: Option<&str>,
    store: &dyn ContentStore,
    location_index: &dyn LocationIndex,
    _local_version: Hash,
    _remote_version: Hash,
    local_peer_id: &str,
) -> Result<MergeResult, StoreError> {
    // The pre-H-7 reading of a bare override, kept for the callers that carry
    // one without validating it (cherry-pick, revert): a value outside the
    // table falls to the cascade, as it always has.
    let rule = PerCallRule {
        strategy: strategy_override.and_then(|s| MergeStrategy::parse(s, None)),
        ..PerCallRule::default()
    };
    merge_snapshots_with_rule(
        ancestor,
        local,
        remote,
        _prefix,
        &rule,
        None,
        store,
        location_index,
        _local_version,
        _remote_version,
        local_peer_id,
        "caller-perspective",
    )
    .await
}

/// [`merge_snapshots`] under a validated [`PerCallRule`] — H-7's two halves,
/// each outranking every step of §5.1 for this merge only — and the merge
/// base's rule record, when it binds one.
///
/// ⛔ **Precedence, as REVISION DRAFT 2 §4.3 item 3 states it once:** the
/// per-call value; else, where `base_rule` is `Some`, that record's first
/// matching entry and otherwise the default (**never** §5.1's per-type or
/// per-path config, which two peers do not share); else, with no record, the
/// peer-local cascade. Only `merge` and the `pull` that wraps it pass a
/// record (Am. 1 §11.2): cherry-pick's and revert's ancestor is no merge base.
///
/// ⛔ **No choice at a path reads a version hash** (FOLLOWING Am. 11 §22.2).
/// Under `merge_order: "deterministic"` the two sides at a path both changed
/// are ordered by their entities (§22.3): `low`, the smaller content hash
/// compared as unsigned bytes, is `local` there — bound at an unresolved
/// conflict, `target-wins`' pick — and `high` is `remote`, `source-wins`'.
/// Under `"caller-perspective"` `local` stays the caller's side. Either way
/// `keep-both`'s fallback is `low`, and an open delete against an edit binds
/// the edit (Am. 12 §23.3) — under `keep-both` with no conflict (Am. 13 §24.4).
#[allow(clippy::too_many_arguments)]
pub async fn merge_snapshots_with_rule(
    ancestor: Option<&BTreeMap<String, Hash>>,
    local: &BTreeMap<String, Hash>,
    remote: &BTreeMap<String, Hash>,
    _prefix: &str,
    rule: &PerCallRule,
    base_rule: Option<&BaseRule>,
    store: &dyn ContentStore,
    location_index: &dyn LocationIndex,
    local_version: Hash,
    remote_version: Hash,
    local_peer_id: &str,
    merge_order: &str,
) -> Result<MergeResult, StoreError> {
    let empty = BTreeMap::new();
    let base = ancestor.unwrap_or(&empty);
    let by_content = merge_order == "deterministic";
    // H-8 item 2: the call's list outranks the record's (§4.3 item 3).
    let keep_both_fields = rule
        .keep_both_fields
        .as_deref()
        .or_else(|| base_rule.and_then(|r| r.keep_both_fields.as_deref()));
    // H-8 item 3 and KEPT §3r.1, each field by the same precedence (FOLLOWING
    // Am. 5): the call's value where it gives one, else the record's.
    let keep_both_order = rule
        .keep_both_order
        .as_deref()
        .or_else(|| base_rule.and_then(|r| r.keep_both_order.as_deref()));
    let keep_both_order_beside = rule
        .keep_both_order_beside
        .as_deref()
        .and_then(beside_path_of)
        .or_else(|| base_rule.and_then(|r| r.keep_both_order_beside.as_deref()));

    // Collect all paths from all three snapshots
    let mut all_paths: Vec<String> = Vec::new();
    for path in base.keys().chain(local.keys()).chain(remote.keys()) {
        if !all_paths.contains(path) {
            all_paths.push(path.clone());
        }
    }
    all_paths.sort();

    let mut merged = BTreeMap::new();
    let mut deletions = Vec::new();
    let mut conflicts = Vec::new();
    let mut additional_bindings: Vec<(String, Hash)> = Vec::new();

    // EXTENSION-REVISION v3.1 §4.4.4 — canonical deletion-marker hash
    // (O(1) equality check; the spec recommends this over content-store
    // lookup). Under v3.1, *absence* preserves from the other side; only
    // an explicit marker is deletion.
    let marker = canonical_deletion_marker_hash();
    let is_marker = |h: &Hash| *h == marker;

    for path in &all_paths {
        let base_hash = base.get(path);
        let local_hash = local.get(path);
        let remote_hash = remote.get(path);

        match (base_hash, local_hash, remote_hash) {
            // Defensive: shouldn't appear in all_paths.
            (None, None, None) => {}

            // Both-absent fallback (v3.1 §4.4.4): preserved-unbound.
            // Cannot arise under post-v3.1 commits (which emit explicit
            // markers); normative for pre-v3.1 trees and non-conforming
            // peers.
            (Some(_), None, None) => {}

            // Same hash on both sides — same real entity OR same marker.
            // Markers are canonical so deletion-vs-deletion is NOT
            // divergent; both branches produce the same merged hash.
            (_, Some(l), Some(r)) if l == r => {
                merged.insert(path.clone(), *l);
            }

            // Local has an opinion, remote does NOT (v3.1: absence = no
            // opinion, not deletion). Preserve from local — whether
            // marker or real entity.
            (_, Some(l), None) => {
                merged.insert(path.clone(), *l);
            }

            // Remote has an opinion, local does NOT. Preserve from remote.
            (_, None, Some(r)) => {
                merged.insert(path.clone(), *r);
            }

            // Both have opinions, l != r — §4.4.4 CLASSIFIES before any
            // rule runs: a side equal to the base has not changed, so the
            // other side's change is taken whatever the strategy. Neither
            // `deletion_resolution` nor a merge strategy ever sees a path
            // only one side changed (K-72: `keep-both` here moved a
            // person's own edit to a `.keep-both-` copy on every pull
            // that met any change on the other side).
            (_, Some(l), Some(r)) if base_hash == Some(l) => {
                // Only remote changed — take remote (may be a deletion).
                merged.insert(path.clone(), *r);
                if is_marker(r) {
                    deletions.push(path.clone());
                }
            }
            (_, Some(l), Some(r)) if base_hash == Some(r) => {
                // Only local changed — keep local (may be a deletion).
                merged.insert(path.clone(), *l);
                if is_marker(l) {
                    deletions.push(path.clone());
                }
            }

            // Both changed differently.
            (_, Some(l), Some(r)) => {
                // ⛔ FOLLOWING Am. 11 §22.3: under `deterministic`, `low` (the
                // smaller content hash) is `local` at this path, and each side
                // keeps its own version and its own head — never the order
                // the two heads' version hashes give, which merges minted.
                let local_low =
                    floor_order_key(store, l).await? <= floor_order_key(store, r).await?;
                let ((l, local, l_ver), (r, remote, r_ver), local_low) = if by_content && !local_low
                {
                    ((r, remote, remote_version), (l, local, local_version), true)
                } else {
                    (
                        (l, local, local_version),
                        (r, remote, remote_version),
                        local_low,
                    )
                };
                let l_marker = is_marker(l);
                let r_marker = is_marker(r);
                if l_marker ^ r_marker {
                    // Marker-vs-entity — `deletion_resolution` (§2.3
                    // Amendment 4): the per-call half first (H-7), else
                    // the cascade.
                    let dr = match (rule.deletion_resolution, base_rule) {
                        (Some(dr), _) => dr,
                        (None, Some(record)) => record.deletion_resolution_for(path),
                        (None, None) => {
                            find_deletion_resolution(path, location_index, store, local_peer_id)
                                .await?
                        }
                    };
                    let entity_side_hash = if l_marker { *r } else { *l };
                    match dr {
                        DeletionResolution::PreserveOnConflict => {
                            // Entity supersedes the marker; delete silently discarded.
                            merged.insert(path.clone(), entity_side_hash);
                        }
                        DeletionResolution::DeletionWins => {
                            // Sticky delete; edit silently discarded.
                            merged.insert(path.clone(), marker);
                            deletions.push(path.clone());
                        }
                        DeletionResolution::ThreeWayFallthrough => {
                            // ⛔ FOLLOWING Am. 13 §24.4: the delete against the
                            // edit goes to the path's strategy, and under
                            // `keep-both` the edit holds the path with nothing
                            // beside it and no conflict. A marker is not
                            // content: never ranked, copied or bound while an
                            // edit of the path is kept.
                            let strategy = strategy_at(
                                path,
                                rule,
                                base_rule,
                                location_index,
                                store,
                                (l, r),
                                local_peer_id,
                            )
                            .await?;
                            if strategy == MergeStrategy::KeepBoth {
                                merged.insert(path.clone(), entity_side_hash);
                                continue;
                            }
                            // ⛔ FOLLOWING Am. 12 §23.3: the conflict stays
                            // open and the EDIT is bound — the document stays
                            // visible (§2.2); `local` is the edit and `remote`
                            // absent. It bound the version order's side.
                            let (edit_ver, marker_ver) = if l_marker {
                                (r_ver, l_ver)
                            } else {
                                (l_ver, r_ver)
                            };
                            conflicts.push(ConflictInfo {
                                path: path.clone(),
                                base: base_hash.copied(),
                                local: Some(entity_side_hash),
                                remote: None,
                                strategy: "three-way-fallthrough".to_string(),
                                version_local: edit_ver,
                                version_remote: marker_ver,
                                handler: None,
                            });
                            merged.insert(path.clone(), entity_side_hash);
                        }
                        DeletionResolution::Deterministic => {
                            // EXTENSION-REVISION v3.3 D2: lower hash
                            // wins under byte-wise lexicographic
                            // comparison. The canonical marker hash
                            // is stable, so the outcome converges
                            // across peers.
                            let winner = if l < r { *l } else { *r };
                            merged.insert(path.clone(), winner);
                            if winner == marker {
                                deletions.push(path.clone());
                            }
                        }
                    }
                } else {
                    // Standard edit-vs-edit divergence — both real entities.
                    let strategy = strategy_at(
                        path,
                        rule,
                        base_rule,
                        location_index,
                        store,
                        (l, r),
                        local_peer_id,
                    )
                    .await?;
                    match strategy {
                        MergeStrategy::SourceWins => {
                            merged.insert(path.clone(), *r);
                        }
                        MergeStrategy::TargetWins => {
                            merged.insert(path.clone(), *l);
                        }
                        MergeStrategy::ThreeWay => {
                            // The one-sided cases were classified above; what
                            // reaches here is a real divergence, which §5.2
                            // merges by field before it is a conflict (B-530).
                            if let Some(h) = three_way_fields(store, base_hash, l, r).await? {
                                merged.insert(path.clone(), h);
                                continue;
                            }
                            conflicts.push(ConflictInfo {
                                path: path.clone(),
                                base: base_hash.copied(),
                                local: Some(*l),
                                remote: Some(*r),
                                strategy: "three-way".to_string(),
                                version_local: l_ver,
                                version_remote: r_ver,
                                handler: None,
                            });
                            merged.insert(path.clone(), *l);
                        }
                        MergeStrategy::KeepBoth => {
                            // H-8 (§3d.3 item 1): field by field first; both
                            // are kept only where a NAMED field conflicts. The
                            // side that keeps the path also wins each
                            // conflicting field (§3p.1).
                            let (first, second) = keep_both_ranked(
                                store,
                                keep_both_order,
                                keep_both_order_beside,
                                (l, local),
                                (r, remote),
                                local_low,
                            )
                            .await?;
                            if let Some(h) = keep_both_fields_merge(
                                store,
                                base_hash,
                                first,
                                second,
                                keep_both_fields,
                            )
                            .await?
                            {
                                merged.insert(path.clone(), h);
                                continue;
                            }
                            // R4: KeepBoth only for edit-vs-edit. The side
                            // ranked first keeps the path; the other gets the
                            // alternate, named from its own hash.
                            merged.insert(path.clone(), *first);
                            let hash_prefix: String = second.digest()[0..4]
                                .iter()
                                .map(|b| format!("{:02x}", b))
                                .collect();
                            additional_bindings.push((keep_both_name(path, &hash_prefix), *second));
                        }
                        // `manual` always conflicts by definition. `lww` is the
                        // v3.10 [MUST]: a strategy this peer accepts but cannot
                        // resolve records the divergence instead of picking a
                        // side. `Handler` is recorded here with its path and
                        // DELEGATED by the async caller (§5.3), which replaces
                        // the conflict with the handler's entity when it
                        // resolves — a pure merge cannot dispatch. Unreachable
                        // or unresolved, it stays a conflict entity for the one
                        // path, never a failed merge or an invented resolution.
                        MergeStrategy::Manual
                        | MergeStrategy::Handler(_)
                        | MergeStrategy::Unresolvable(_) => {
                            conflicts.push(ConflictInfo {
                                path: path.clone(),
                                base: base_hash.copied(),
                                local: Some(*l),
                                remote: Some(*r),
                                strategy: strategy.as_str().to_string(),
                                version_local: l_ver,
                                version_remote: r_ver,
                                handler: match &strategy {
                                    MergeStrategy::Handler(h) => Some(h.clone()),
                                    _ => None,
                                },
                            });
                            merged.insert(path.clone(), *l);
                        }
                    }
                }
            }
        }
    }

    Ok(MergeResult {
        merged_bindings: merged,
        deletions,
        conflicts,
        additional_bindings,
    })
}

/// §5.2's three-way merge **by field**: the entity both sides changed
/// differently, merged key by key against the base's — `l == r` takes `l`, a
/// side equal to the base takes the other, and two different changes to one
/// key leave the path a conflict (`None`). The merged entity is authored and
/// put here, as §5.2's pseudocode puts it, and its hash is what the path binds.
///
/// As REVISION DRAFT 2 Amendment 1 §11.1 (R-7) rules it:
/// - **each key is compared as `(present, value)`**, values by their ECF
///   bytes, and the merged entity binds a key exactly when the chosen side
///   does: a key one side removed and the other left alone is omitted, and a
///   key bound to `null` is not a removed one;
/// - **the three types must be equal**, and the merged entity takes that type;
///   a field means what its type says, and `local` is only the side the hash
///   order put first;
/// - **no field merge** (`None`, a conflict as before) where there is no base,
///   the base binds the deletion marker (a delete then two creates), a body is
///   not held, or any side's `data` is not a map with text keys that re-encodes
///   to its own bytes. The last is byte fidelity: a value is compared, and
///   carried into the merged entity, by its ECF bytes, so only data already in
///   canonical form is merged and nothing is silently re-encoded.
///
/// A dry run passes a store that keeps nothing (`RevisionHandler`'s `Unkept`),
/// so its merged entity is named and never stored (§11.1 item 4).
async fn three_way_fields(
    store: &dyn ContentStore,
    base: Option<&Hash>,
    local: &Hash,
    remote: &Hash,
) -> Result<Option<Hash>, StoreError> {
    match plan_fields(store, base, local, remote).await? {
        Some(plan) if plan.conflicts.is_empty() => plan.author(store, &[]).map(Some),
        _ => Ok(None),
    }
}

/// ⛔ **The strategy at `path`** (§5.1): the per-call half first (H-7), else the base's rule
/// record (step 0), else this peer's cascade. One statement, read by the edit-against-edit arm
/// and by `three-way-fallthrough`'s delete against an edit (FOLLOWING Am. 13 §24.4).
async fn strategy_at(
    path: &str,
    rule: &PerCallRule,
    base_rule: Option<&BaseRule>,
    location_index: &dyn LocationIndex,
    store: &dyn ContentStore,
    (l, r): (&Hash, &Hash),
    local_peer_id: &str,
) -> Result<MergeStrategy, StoreError> {
    Ok(match (&rule.strategy, base_rule) {
        (Some(s), _) => s.clone(),
        (None, Some(record)) => record.strategy_for(path),
        (None, None) => {
            find_merge_strategy(
                path,
                None,
                location_index,
                store,
                Some(l),
                Some(r),
                local_peer_id,
            )
            .await?
        }
    })
}

/// ⛔ **The kept copy's name** (H-8 item 4, KEPT §3d.3): `{stem}.keep-both-{hex8}{ext}`,
/// where `{ext}` is the last segment's final `.`-suffix and `{stem}` the rest of
/// the segment, so the copy keeps its extension (`notes.txt` →
/// `notes.keep-both-{hex8}.txt`). A last segment with no `.`, or whose only `.`
/// is its first character, keeps the form `{path}.keep-both-{hex8}`
/// (`Makefile`, `.profile`). `hex8` is the first four bytes of the digest of the
/// entity that does not keep the path.
pub fn keep_both_name(path: &str, hex8: &str) -> String {
    let (dir, segment) = match path.rfind('/') {
        Some(i) => path.split_at(i + 1),
        None => ("", path),
    };
    match segment.rfind('.') {
        Some(i) if i > 0 => {
            let (stem, ext) = segment.split_at(i);
            format!("{dir}{stem}.keep-both-{hex8}{ext}")
        }
        _ => format!("{path}.keep-both-{hex8}"),
    }
}

/// ⛔ **Which side keeps the path under `keep-both`** (H-8 item 3, KEPT §3p.1):
/// with a `keep_both_order`, the side whose rank is the greater unsigned value
/// in that field. Where either side lacks it, holds a value that is not a
/// `primitive/uint`, or the two are equal, `low` (`local_low`: the entity whose
/// floor-format content hash is the smaller as unsigned bytes, FOLLOWING Am. 11
/// §22.3; it was the smaller VERSION hash, which merges mint). Answers
/// `(first, second)`.
///
/// ⛔ **Where the rank is read** (KEPT §3r.1): with no `beside`, the colliding
/// entity's own `data`; with one, **that side's own head** — the entity bound at
/// the smallest key under `{beside}{entity_hex}/`, `{entity_hex}` the colliding
/// entity's floor-format hash. Each side is read from its own bindings, so both
/// peers merging one pair of heads read the same two declarations.
async fn keep_both_ranked<'h>(
    store: &dyn ContentStore,
    order: Option<&str>,
    beside: Option<&str>,
    local: (&'h Hash, &BTreeMap<String, Hash>),
    remote: (&'h Hash, &BTreeMap<String, Hash>),
    local_low: bool,
) -> Result<(&'h Hash, &'h Hash), StoreError> {
    let by_hash = if local_low {
        (local.0, remote.0)
    } else {
        (remote.0, local.0)
    };
    let Some(field) = order else {
        return Ok(by_hash);
    };
    let (l, r) = (
        side_rank(store, field, beside, local).await?,
        side_rank(store, field, beside, remote).await?,
    );
    Ok(match (l, r) {
        (Some(l), Some(r)) if l > r => (local.0, remote.0),
        (Some(l), Some(r)) if r > l => (remote.0, local.0),
        _ => by_hash,
    })
}

/// ⛔ **§22.3's order key at a path** (FOLLOWING Am. 11): the entity's content hash in the
/// FLOOR format, as unsigned bytes ([`Hash::to_bytes`]), so a side homed at another format is
/// ranked by the hash every kernel derives for it, never by its algorithm code. A non-floor
/// entity that is not held keeps its own bytes: nothing else can be derived for it.
async fn floor_order_key(store: &dyn ContentStore, hash: &Hash) -> Result<Vec<u8>, StoreError> {
    if hash.format_code() == entity_hash::HASH_ALGORITHM_SHA256 {
        return Ok(hash.to_bytes());
    }
    let Some(entity) = store.load(hash).await? else {
        return Ok(hash.to_bytes());
    };
    Ok(Hash::compute_format(
        &entity.entity_type,
        &entity.data,
        entity_hash::HASH_ALGORITHM_SHA256,
    )
    .map_or_else(|_| hash.to_bytes(), |h| h.to_bytes()))
}

/// One side's rank for [`keep_both_ranked`]: `field` of the colliding entity,
/// or — with `beside` — of the entity that side's head binds at the smallest
/// key (compared as bytes) under `{beside}{entity_hex}/`.
async fn side_rank(
    store: &dyn ContentStore,
    field: &str,
    beside: Option<&str>,
    (entity, head): (&Hash, &BTreeMap<String, Hash>),
) -> Result<Option<u128>, StoreError> {
    let Some(beside) = beside else {
        return uint_field(store, entity, field).await;
    };
    let Some(entity_hex) = floor_hex_of(store, entity).await? else {
        return Ok(None);
    };
    let under = format!("{beside}{entity_hex}/");
    let declared = head
        .range::<String, _>(&under..)
        .next()
        .filter(|(key, _)| key.starts_with(&under));
    match declared {
        Some((_, h)) => uint_field(store, h, field).await,
        None => Ok(None),
    }
}

/// The floor-format hash of the entity `hash` names, as a path segment
/// (derive-to-meet, `SPECIFICATION-FORMAT` §8.4.6): `hash` itself where it is
/// already the floor, else recomputed over its `(type, data)`. `None` where the
/// entity is not held.
async fn floor_hex_of(store: &dyn ContentStore, hash: &Hash) -> Result<Option<String>, StoreError> {
    if hash.format_code() == entity_hash::HASH_ALGORITHM_SHA256 {
        return Ok(Some(hash.to_hex()));
    }
    let Some(entity) = store.load(hash).await? else {
        return Ok(None);
    };
    Ok(Hash::compute_format(
        &entity.entity_type,
        &entity.data,
        entity_hash::HASH_ALGORITHM_SHA256,
    )
    .ok()
    .map(|h| h.to_hex()))
}

/// `field` of the entity `hash` names, when its `data` is a map holding a
/// non-negative integer there.
async fn uint_field(
    store: &dyn ContentStore,
    hash: &Hash,
    field: &str,
) -> Result<Option<u128>, StoreError> {
    let Some(entity) = store.load(hash).await? else {
        return Ok(None);
    };
    let Ok(ciborium::Value::Map(members)) =
        ciborium::from_reader::<ciborium::Value, _>(entity.data.as_slice())
    else {
        return Ok(None);
    };
    Ok(members
        .iter()
        .find(|(k, _)| k.as_text() == Some(field))
        .and_then(|(_, v)| v.as_integer())
        .and_then(|i| u128::try_from(i128::from(i)).ok()))
}

/// H-8's `keep-both`, field by field first (`PROPOSAL-A-KEPT-VERSION-KEEPS-EVERY-
/// BYTE-IT-NAMES-AND-A-CONFIG-DELETE-NAMES-ITS-PREFIX` §3d.3 item 1). `Some` is
/// the one entity the path binds; `None` keeps both sides, whole.
///
/// - the field merge as `three-way` runs it ([`plan_fields`]); where it does
///   not apply (no base, a type change, data that is not canonical map), both
///   are kept, as before H-8;
/// - a conflict on a field `named` lists (absent: every field) keeps both;
/// - ⚠ **a conflict only on fields the list does NOT name** takes each such
///   field from `first`, the side that would keep the path
///   ([`keep_both_ranked`]), and every other field as the field merge decided
///   it (KEPT §3p.1, ruled as our `R-10u-1` built it: taking the whole `first`
///   would drop the other side's change to a field only it made).
async fn keep_both_fields_merge(
    store: &dyn ContentStore,
    base: Option<&Hash>,
    first: &Hash,
    second: &Hash,
    named: Option<&[String]>,
) -> Result<Option<Hash>, StoreError> {
    let Some(plan) = plan_fields(store, base, first, second).await? else {
        return Ok(None);
    };
    let names_one = |key: &String| named.is_none_or(|n| n.contains(key));
    if plan.conflicts.iter().any(|(key, _)| names_one(key)) {
        return Ok(None);
    }
    let from_first: Vec<(String, Option<ciborium::Value>)> = plan.conflicts.clone();
    plan.author(store, &from_first).map(Some)
}

/// §5.2's field merge as a plan: each key's value where the rule decides it,
/// and each key it cannot (both sides changed it two ways) with `local`'s
/// value. `None` where the field merge does not apply (see
/// [`three_way_fields`]).
struct FieldPlan {
    entity_type: String,
    /// Key → the value bound, or `None` for a key the chosen side omits.
    decided: Vec<(String, Option<ciborium::Value>)>,
    /// Key → `local`'s value (`None`: absent at `local`), for each conflict.
    conflicts: Vec<(String, Option<ciborium::Value>)>,
}

impl FieldPlan {
    /// The merged entity: every decided key, plus `resolved` (conflicting
    /// keys with the value chosen for each), authored in the home format and
    /// put — §5.2's pseudocode stores it; a dry run's store keeps nothing.
    fn author(
        self,
        store: &dyn ContentStore,
        resolved: &[(String, Option<ciborium::Value>)],
    ) -> Result<Hash, StoreError> {
        let merged = self
            .decided
            .into_iter()
            .chain(resolved.iter().cloned())
            .filter_map(|(k, v)| v.map(|v| (k, v)));
        let data = entity_ecf::to_ecf(&entity_ecf::map_from_iter(merged));
        let entity = Entity::new(&self.entity_type, data)
            .map_err(|e| StoreError::Internal(format!("field-merged entity: {e}")))?;
        store.put(entity)
    }
}

async fn plan_fields(
    store: &dyn ContentStore,
    base: Option<&Hash>,
    local: &Hash,
    remote: &Hash,
) -> Result<Option<FieldPlan>, StoreError> {
    let Some(base) = base else {
        return Ok(None);
    };
    if *base == canonical_deletion_marker_hash() {
        return Ok(None);
    }
    let (Some(a), Some(l), Some(r)) = (
        store.load(base).await?,
        store.load(local).await?,
        store.load(remote).await?,
    ) else {
        return Ok(None);
    };
    if a.entity_type != l.entity_type || l.entity_type != r.entity_type {
        return Ok(None);
    }
    let (Some(af), Some(lf), Some(rf)) = (fields(&a.data), fields(&l.data), fields(&r.data)) else {
        return Ok(None);
    };
    let keys: std::collections::BTreeSet<&String> =
        af.keys().chain(lf.keys()).chain(rf.keys()).collect();
    let bytes = |f: &BTreeMap<String, (Vec<u8>, ciborium::Value)>, k: &String| {
        f.get(k).map(|(b, _)| b.clone())
    };
    let value = |f: &BTreeMap<String, (Vec<u8>, ciborium::Value)>, k: &String| {
        f.get(k).map(|(_, v)| v.clone())
    };
    let mut plan = FieldPlan {
        entity_type: l.entity_type.clone(),
        decided: Vec::new(),
        conflicts: Vec::new(),
    };
    for key in keys {
        let (av, lv, rv) = (bytes(&af, key), bytes(&lf, key), bytes(&rf, key));
        if lv == rv || rv == av {
            plan.decided.push((key.clone(), value(&lf, key)));
        } else if lv == av {
            plan.decided.push((key.clone(), value(&rf, key)));
        } else {
            plan.conflicts.push((key.clone(), value(&lf, key)));
        }
    }
    Ok(Some(plan))
}

/// An entity's `data` as §5.2's fields — each top-level key with its value
/// and that value's ECF bytes — or `None` where the field merge does not
/// apply: not a map, a key that is not text, a key twice, or bytes that are
/// not their own canonical encoding.
pub(crate) fn fields(data: &[u8]) -> Option<BTreeMap<String, (Vec<u8>, ciborium::Value)>> {
    let value: ciborium::Value = ciborium::from_reader(data).ok()?;
    if entity_ecf::to_ecf(&value) != data {
        return None;
    }
    let ciborium::Value::Map(entries) = value else {
        return None;
    };
    let mut out = BTreeMap::new();
    for (k, v) in entries {
        let ciborium::Value::Text(k) = k else {
            return None;
        };
        if out.insert(k, (entity_ecf::to_ecf(&v), v)).is_some() {
            return None;
        }
    }
    Some(out)
}

/// Look up `deletion_resolution` for a path. Currently scans the
/// global merge-config paths at `system/revision/config/merge/path/*`
/// (same convention as `find_merge_strategy`). Default
/// `preserve-on-conflict` if no matching config or no field.
async fn find_deletion_resolution(
    path: &str,
    location_index: &dyn LocationIndex,
    store: &dyn ContentStore,
    local_peer_id: &str,
) -> Result<DeletionResolution, StoreError> {
    Ok(
        find_peer_deletion_resolution(path, location_index, store, local_peer_id)
            .await?
            .unwrap_or_default(),
    )
}

/// [`find_deletion_resolution`] without the default: `None` where no config
/// of this peer names one (per-file §11.5: a peer's own resolution reads
/// only what its configuration says).
pub async fn find_peer_deletion_resolution(
    path: &str,
    location_index: &dyn LocationIndex,
    store: &dyn ContentStore,
    local_peer_id: &str,
) -> Result<Option<DeletionResolution>, StoreError> {
    let path_config_prefix = format!("/{}/system/revision/config/merge/path/", local_peer_id,);
    // §4.4.18's total order. This is the *sibling site* of `find_merge_strategy`
    // below: §4.4.18's pseudocode names Step 2's strategy selection, and the
    // identical selection over the identical config namespace also decides
    // `deletion_resolution`. One routed pointer, two binding sites — a fix at
    // only one leaves half the merge outcome resolved by store enumeration.
    let mut best_match: Option<((u8, usize), String, String, DeletionResolution)> = None;
    for entry in entity_store::scan_all(location_index, &path_config_prefix).await? {
        if let Some(config_entity) = store.load(&entry.hash).await? {
            if let Some((pattern, dr)) = decode_deletion_resolution_config(&config_entity.data) {
                if !path_pattern_matches(&pattern, path) {
                    continue;
                }
                let name = config_name_of(&entry.path);
                let key = pattern_specificity(&pattern);
                let wins = match &best_match {
                    None => true,
                    Some((best_key, best_pattern, best_name, _)) => {
                        more_specific((key, &pattern, name), (*best_key, best_pattern, best_name))
                    }
                };
                if wins {
                    best_match = Some((key, pattern, name.to_string(), dr));
                }
            }
        }
    }
    Ok(best_match.map(|(_, _, _, dr)| dr))
}

fn decode_deletion_resolution_config(data: &[u8]) -> Option<(String, DeletionResolution)> {
    let val: ciborium::Value = ciborium::from_reader(data).ok()?;
    let map = val.as_map()?;
    let mut pattern = None;
    let mut dr = None;
    for (k, v) in map {
        match k.as_text() {
            Some("pattern") => pattern = v.as_text().map(|s| s.to_string()),
            Some("deletion_resolution") => {
                dr = v.as_text().and_then(DeletionResolution::parse);
            }
            _ => {}
        }
    }
    Some((pattern?, dr?))
}

// ---------------------------------------------------------------------------
// Conflict storage
// ---------------------------------------------------------------------------

/// Store a conflict entity at `/{pid}/system/revision/{prefix_hash}/conflicts/{path}`.
///
/// Through the awaited read and write. ⛔ `Err` when the
/// prior conflict could not be read (never a conflict that forgets the one
/// it supersedes) or the bind was refused (never a conflict reported stored
/// that is not there).
///
/// `caller_version` is the head of the peer that ran the operation. The entity records `info`'s
/// two versions as the merge classified the path ([`ConflictInfo::version_local`]) and names the
/// caller's side (§2.2 `caller_side`, `[MUST]`).
pub async fn store_conflict_async(
    store: &dyn ContentStore,
    pipeline: &dyn entity_store::WritePipeline,
    prefix_hash: &str,
    info: &ConflictInfo,
    caller_version: Hash,
    local_peer_id: &str,
) -> Result<Hash, entity_store::StoreError> {
    let conflict_path = conflict_path(local_peer_id, prefix_hash, info);
    let supersedes = pipeline.lookup(&conflict_path).await?;
    let entity = conflict_entity(info, supersedes, caller_version)
        .map_err(entity_store::StoreError::Internal)?;
    let hash = store.put(entity)?;
    let cascade = pipeline
        .set_async(
            &conflict_path,
            hash,
            entity_store::ExecutionContext::default(),
        )
        .await;
    entity_handler::refused_as_store_error(&cascade, &conflict_path)?;
    Ok(hash)
}

fn conflict_path(local_peer_id: &str, prefix_hash: &str, info: &ConflictInfo) -> String {
    format!(
        "/{}/system/revision/{}/conflicts/{}",
        local_peer_id, prefix_hash, info.path
    )
}

/// ⛔ **ONE conflict entity, both forms.**
fn conflict_entity(
    info: &ConflictInfo,
    supersedes: Option<Hash>,
    caller_version: Hash,
) -> Result<Entity, String> {
    // §4.4.4: `version_local`/`version_remote` are the path's ordered sides, as `local`/`remote`
    // are, and `caller_side` says which of them is the caller's (H-9; Am. 11 §22.3: per path).
    let (local_version, remote_version) = (info.version_local, info.version_remote);
    let caller_side = if local_version == caller_version {
        "local"
    } else {
        "remote"
    };
    let mut fields = vec![(
        entity_ecf::text("caller_side"),
        entity_ecf::text(caller_side),
    )];

    if let Some(base) = &info.base {
        fields.push((
            entity_ecf::text("base"),
            entity_ecf::Value::Bytes(base.to_bytes().to_vec()),
        ));
    }
    if let Some(local) = &info.local {
        fields.push((
            entity_ecf::text("local"),
            entity_ecf::Value::Bytes(local.to_bytes().to_vec()),
        ));
    }
    fields.push((entity_ecf::text("path"), entity_ecf::text(&info.path)));
    if let Some(remote) = &info.remote {
        fields.push((
            entity_ecf::text("remote"),
            entity_ecf::Value::Bytes(remote.to_bytes().to_vec()),
        ));
    }
    fields.push((
        entity_ecf::text("strategy"),
        entity_ecf::text(&info.strategy),
    ));
    if let Some(sup) = supersedes {
        fields.push((
            entity_ecf::text("supersedes"),
            entity_ecf::Value::Bytes(sup.to_bytes().to_vec()),
        ));
    }
    fields.push((
        entity_ecf::text("version_local"),
        entity_ecf::Value::Bytes(local_version.to_bytes().to_vec()),
    ));
    fields.push((
        entity_ecf::text("version_remote"),
        entity_ecf::Value::Bytes(remote_version.to_bytes().to_vec()),
    ));

    // Sort by key for ECF determinism
    fields.sort_by(|(a, _), (b, _)| {
        let a_text = if let entity_ecf::Value::Text(s) = a {
            s.as_str()
        } else {
            ""
        };
        let b_text = if let entity_ecf::Value::Text(s) = b {
            s.as_str()
        } else {
            ""
        };
        a_text
            .len()
            .cmp(&b_text.len())
            .then_with(|| a_text.cmp(b_text))
    });

    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(fields));
    let entity = Entity::new("system/revision/conflict", data).map_err(|e| e.to_string())?;
    Ok(entity)
}

// ---------------------------------------------------------------------------
// Strategy resolution (spec §5.1)
// ---------------------------------------------------------------------------

/// Find the merge strategy for a given path.
///
/// Priority (§5.1): override > per-type config > per-path config > default (three-way).
/// Global merge configs (not prefix-scoped) stored at:
///   `system/revision/config/merge/type/{type_name}` (per-type)
///   `system/revision/config/merge/path/{name}` (per-path pattern)
pub async fn find_merge_strategy(
    path: &str,
    override_strategy: Option<&str>,
    location_index: &dyn LocationIndex,
    store: &dyn ContentStore,
    local_hash: Option<&Hash>,
    remote_hash: Option<&Hash>,
    local_peer_id: &str,
) -> Result<MergeStrategy, StoreError> {
    if let Some(s) = override_strategy {
        if let Some(strategy) = MergeStrategy::parse(s, None) {
            return Ok(strategy);
        }
    }

    // Step 1 — per-type config. §5.1: local type first (the existing
    // entity), then the remote type when it differs (the incoming one);
    // either side's config may understand the cross-type merge. The ordering
    // is what makes two peers merging the same pair select the same config.
    let mut types_to_check: Vec<String> = Vec::new();
    for h in [local_hash, remote_hash].into_iter().flatten() {
        // The header names the type and is in memory on every medium; only a
        // body that is not held at all yields none.
        if let Some(header) = store.header(h) {
            if !types_to_check.contains(&header.entity_type) {
                types_to_check.push(header.entity_type);
            }
        }
    }
    // Step 3 — default three-way (§5.2).
    Ok(
        find_peer_merge_strategy(path, &types_to_check, location_index, store, local_peer_id)
            .await?
            .unwrap_or(MergeStrategy::ThreeWay),
    )
}

/// ⛔ **§5.1 steps 1 and 2 alone: this peer's own configuration at `path`**,
/// per-type over `types` in the order given, then per-path. `None` where it
/// names nothing: the default three-way is no configuration, so a peer's own
/// resolution (per-file §9.3) never reads it as one. The first of
/// [`peer_merge_entries`].
pub async fn find_peer_merge_strategy(
    path: &str,
    types_to_check: &[String],
    location_index: &dyn LocationIndex,
    store: &dyn ContentStore,
    local_peer_id: &str,
) -> Result<Option<MergeStrategy>, StoreError> {
    Ok(
        peer_merge_entries(path, types_to_check, location_index, store, local_peer_id)
            .await?
            .into_iter()
            .next(),
    )
}

/// ⛔ **§5.1's *Which configuration*, in its order** (`EXTENSION-REVISION` 4.1
/// §5.1, per-file §23.4): the per-type entry of each of `types_to_check` that
/// has one, in the order given (content order, for a peer's own resolution),
/// then the most specific per-path entry at `path`. **A peer's own resolution
/// tries each until one decides**; the one that exists first is not the one that
/// decides (`REV-OWN-RESOLUTION-WHICH-CONFIG`: a per-type handler that returns
/// none hands the path to the per-path entry). Empty where nothing is
/// configured.
pub async fn peer_merge_entries(
    path: &str,
    types_to_check: &[String],
    location_index: &dyn LocationIndex,
    store: &dyn ContentStore,
    local_peer_id: &str,
) -> Result<Vec<MergeStrategy>, StoreError> {
    let mut entries = Vec::new();
    for type_name in types_to_check {
        let type_config_path = format!(
            "/{}/system/revision/config/merge/type/{}",
            local_peer_id, type_name
        );
        if let Some(config_hash) = location_index.lookup(&type_config_path).await? {
            if let Some(config_entity) = store.load(&config_hash).await? {
                // A type-scoped config is keyed by the type name, so it
                // carries no `pattern` — requiring one here silently skipped
                // step 1 for every canonically-shaped per-type config.
                if let Some(strategy) = decode_merge_config(&config_entity.data).strategy {
                    entries.push(strategy);
                }
            }
        }
    }

    // Step 2 — per-path config: global at system/revision/config/merge/path/
    let path_config_prefix = format!("/{}/system/revision/config/merge/path/", local_peer_id,);
    // §4.4.18's total order — see `pattern_specificity` / `more_specific`.
    // `pattern.len()` was the prior scorer and it is wrong on both the rows
    // §4.4.18 calls load-bearing: it ties `*` against `a` (MERGE-SPEC-ORDER-2)
    // and it ranks `*.lock` above `docs/*` (MERGE-SPEC-ORDER-1), because
    // length is not form.
    let mut best_match: Option<((u8, usize), String, String, MergeStrategy)> = None;
    for entry in entity_store::scan_all(location_index, &path_config_prefix).await? {
        if let Some(config_entity) = store.load(&entry.hash).await? {
            let config = decode_merge_config(&config_entity.data);
            if let (Some(pattern), Some(strategy)) = (config.pattern, config.strategy) {
                if !path_pattern_matches(&pattern, path) {
                    continue;
                }
                let name = config_name_of(&entry.path);
                let key = pattern_specificity(&pattern);
                let wins = match &best_match {
                    None => true,
                    Some((best_key, best_pattern, best_name, _)) => {
                        more_specific((key, &pattern, name), (*best_key, best_pattern, best_name))
                    }
                };
                if wins {
                    best_match = Some((key, pattern, name.to_string(), strategy));
                }
            }
        }
    }
    entries.extend(best_match.map(|(_, _, _, strategy)| strategy));
    Ok(entries)
}

/// The fields of a `system/revision/merge-config` entity this module reads.
/// `pattern` is absent on type-scoped configs (they are keyed by type name);
/// `strategy` is `None` when the value is outside §2.3's built-in table, in
/// which case the caller treats the config as absent and keeps descending
/// the cascade.
struct DecodedMergeConfig {
    pattern: Option<String>,
    strategy: Option<MergeStrategy>,
}

fn decode_merge_config(data: &[u8]) -> DecodedMergeConfig {
    let mut pattern = None;
    let mut strategy_name = None;
    let mut handler = None;

    if let Ok(val) = ciborium::from_reader::<ciborium::Value, _>(data) {
        if let Some(map) = val.as_map() {
            for (k, v) in map {
                match k.as_text() {
                    Some("pattern") => pattern = v.as_text().map(|s| s.to_string()),
                    Some("strategy") => strategy_name = v.as_text().map(|s| s.to_string()),
                    Some("handler") => handler = v.as_text().map(|s| s.to_string()),
                    _ => {}
                }
            }
        }
    }

    let strategy = strategy_name
        .as_deref()
        .and_then(|s| MergeStrategy::parse(s, handler.as_deref()));
    DecodedMergeConfig { pattern, strategy }
}

/// Per-path merge-config matching (§4.4.4 Step 2 pseudocode: `glob_match(
/// config.data.pattern, path)`). Same closed four-form grammar as `exclude` —
/// `entity-core-go` resolves merge configs through its `globMatch` too, so this
/// is the cohort-aligned reading.
///
/// The hand-rolled version this replaces had two defects the grammar removes:
/// it dropped the `/` when stripping `/*` (so `docs/*` matched the sibling
/// `docsy/readme`), and it carried a `/**` form that no longer exists anywhere
/// in the corpus.
fn path_pattern_matches(pattern: &str, path: &str) -> bool {
    crate::engine::glob_match(pattern, path)
}

// ---------------------------------------------------------------------------
// §4.4.18 `pattern_specificity` — the total order, pinned `[v3.12]`
// ---------------------------------------------------------------------------

/// Rank a merge-config `pattern` by §4.4.18's table. Higher is more specific.
///
/// | Rank | Form | Rationale |
/// |---|---|---|
/// | 3 | `<lit>` — **exact** | constrains the whole subject; matches one path |
/// | 2 | `<lit>/*` — **subtree prefix** | anchored at the trie root; longer `lit` outranks shorter |
/// | 1 | `*<lit>` — **trailing literal** | unanchored — matches at any depth; longer `lit` outranks shorter |
/// | 0 | `*` — **match-all** | constrains nothing |
///
/// `literal` is the pattern with its single `*` removed, so the second
/// component orders within a rank. The rank is primary and the length never
/// crosses it: `a` (rank 3, literal length 1) outranks `docs/*` (rank 2,
/// literal length 5).
///
/// **Rank 2 above rank 1 is the one genuinely chosen rung** and §4.4.18
/// records it as a choice: for `docs/a.lock` both `docs/*` and `*.lock` match
/// and neither contains the other. The prefix names a location the operator
/// laid out; the suffix names a file kind that may appear anywhere, so the
/// anchored claim is the narrower one.
///
/// **This is revision-local and MUST NOT be shared with `EXTENSION-HISTORY`
/// §6.2's function of the same name.** That one orders *tree paths* by
/// literal segments then depth; this one orders *merge patterns* by form.
/// §4.4.18 says so in as many words — *"an implementation that shares one
/// function between the two sites is wrong at whichever site it did not come
/// from."* Ours are two private functions in two crates, which is why this
/// paragraph exists rather than a `pub use`.
fn pattern_specificity(pattern: &str) -> (u8, usize) {
    if pattern == "*" {
        return (0, 0);
    }
    if let Some(lit) = pattern.strip_suffix("/*") {
        // The `/` belongs to the literal — it is what blocks the
        // sibling-prefix false positive in `glob_match`, so it is part of
        // what the pattern constrains.
        return (2, lit.len() + 1);
    }
    if let Some(lit) = pattern.strip_prefix('*') {
        return (1, lit.len());
    }
    (3, pattern.len())
}

/// The §4.4.18 total order over `(specificity, pattern, config {name})`.
/// Returns whether `cand` beats `best`.
///
/// **Ties are impossible, and that is the requirement `[MUST]`.** Rank plus
/// literal length is not yet a total order — two configs may legitimately
/// carry the same `pattern` under different `{name}`s. The remaining tie goes
/// to lexicographic byte order on `pattern`, then on `{name}`; both are
/// peer-independent, so every conformant peer selects the same config. The
/// `specificity > best_specificity` comparison this replaces kept whichever
/// config `location_index.list` happened to yield first, and that ordering is
/// unspecified — two peers with identical configs and identical content could
/// resolve the same conflict differently, with nothing failing anywhere.
fn more_specific(cand: ((u8, usize), &str, &str), best: ((u8, usize), &str, &str)) -> bool {
    let (cand_key, cand_pattern, cand_name) = cand;
    let (best_key, best_pattern, best_name) = best;
    match cand_key.cmp(&best_key) {
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Less => false,
        // Both remaining keys run lower-wins, the opposite direction from the
        // rank — spelled out rather than folded into one tuple compare.
        std::cmp::Ordering::Equal => match cand_pattern.cmp(best_pattern) {
            std::cmp::Ordering::Less => true,
            std::cmp::Ordering::Greater => false,
            std::cmp::Ordering::Equal => cand_name < best_name,
        },
    }
}

/// The `{name}` of a `…/system/revision/config/merge/path/{name}` binding.
///
/// Read from the binding path, not the entity: two configs with byte-identical
/// data are one content-addressed entity under two paths, so the name is the
/// only thing that distinguishes them.
fn config_name_of(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or("")
}

#[cfg(test)]
mod tests {
    // Rows build fixtures with the index's synchronous reads and writes
    // (storage primitives the lock names; they stay).
    #![allow(clippy::disallowed_methods)]
    /// The merge waits now (PLAN-2026-11-18-a step 3); a test drives one to
    /// completion and expects no failed read.
    fn run<T>(f: impl std::future::Future<Output = Result<T, entity_store::StoreError>>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(f)
            .expect("no read fails here")
    }
    use super::*;
    use entity_store::{MemoryContentStore, MemoryLocationIndex};

    fn stores() -> (MemoryContentStore, MemoryLocationIndex) {
        (MemoryContentStore::new(), MemoryLocationIndex::new())
    }

    fn put_test_entity(store: &dyn ContentStore, type_str: &str, content: &str) -> Hash {
        let data = entity_ecf::to_ecf(&entity_ecf::text(content));
        let entity = Entity::new(type_str, data).unwrap();
        store.put(entity).unwrap()
    }

    #[test]
    fn test_clean_merge_no_conflicts() {
        let (store, li) = stores();
        let h1 = put_test_entity(&store, "test/type", "file1");
        let h2 = put_test_entity(&store, "test/type", "file2");
        let h3 = put_test_entity(&store, "test/type", "file3");

        let mut base = BTreeMap::new();
        base.insert("a".to_string(), h1);

        let mut local = BTreeMap::new();
        local.insert("a".to_string(), h1); // unchanged
        local.insert("b".to_string(), h2); // local added

        let mut remote = BTreeMap::new();
        remote.insert("a".to_string(), h1); // unchanged
        remote.insert("c".to_string(), h3); // remote added

        let result = run(merge_snapshots(
            Some(&base),
            &local,
            &remote,
            "data/",
            None,
            &store,
            &li,
            Hash::zero(),
            Hash::zero(),
            "test-peer",
        ));

        assert!(result.conflicts.is_empty());
        assert!(result.deletions.is_empty());
        assert_eq!(result.merged_bindings.len(), 3);
        assert_eq!(result.merged_bindings["a"], h1);
        assert_eq!(result.merged_bindings["b"], h2);
        assert_eq!(result.merged_bindings["c"], h3);
    }

    #[test]
    fn test_both_changed_same_value() {
        let (store, li) = stores();
        let h1 = put_test_entity(&store, "test/type", "old");
        let h2 = put_test_entity(&store, "test/type", "new");

        let mut base = BTreeMap::new();
        base.insert("a".to_string(), h1);

        let mut local = BTreeMap::new();
        local.insert("a".to_string(), h2);

        let mut remote = BTreeMap::new();
        remote.insert("a".to_string(), h2);

        let result = run(merge_snapshots(
            Some(&base),
            &local,
            &remote,
            "data/",
            None,
            &store,
            &li,
            Hash::zero(),
            Hash::zero(),
            "test-peer",
        ));

        assert!(result.conflicts.is_empty());
        assert_eq!(result.merged_bindings["a"], h2);
    }

    #[test]
    fn test_three_way_only_remote_changed() {
        let (store, li) = stores();
        let h1 = put_test_entity(&store, "test/type", "original");
        let h2 = put_test_entity(&store, "test/type", "changed");

        let mut base = BTreeMap::new();
        base.insert("a".to_string(), h1);

        let mut local = BTreeMap::new();
        local.insert("a".to_string(), h1); // unchanged

        let mut remote = BTreeMap::new();
        remote.insert("a".to_string(), h2); // changed

        let result = run(merge_snapshots(
            Some(&base),
            &local,
            &remote,
            "data/",
            None,
            &store,
            &li,
            Hash::zero(),
            Hash::zero(),
            "test-peer",
        ));

        assert!(result.conflicts.is_empty());
        assert_eq!(result.merged_bindings["a"], h2); // takes remote
    }

    #[test]
    fn test_conflict_both_changed_differently() {
        let (store, li) = stores();
        let h0 = put_test_entity(&store, "test/type", "base");
        let h1 = put_test_entity(&store, "test/type", "local_change");
        let h2 = put_test_entity(&store, "test/type", "remote_change");

        let mut base = BTreeMap::new();
        base.insert("a".to_string(), h0);

        let mut local = BTreeMap::new();
        local.insert("a".to_string(), h1);

        let mut remote = BTreeMap::new();
        remote.insert("a".to_string(), h2);

        let result = run(merge_snapshots(
            Some(&base),
            &local,
            &remote,
            "data/",
            None,
            &store,
            &li,
            Hash::zero(),
            Hash::zero(),
            "test-peer",
        ));

        assert_eq!(result.conflicts.len(), 1);
        assert_eq!(result.conflicts[0].path, "a");
        // Local stays visible
        assert_eq!(result.merged_bindings["a"], h1);
    }

    /// `REV-DELETE-VS-EDIT-DEFAULT`, the no-record arm (FOLLOWING Am. 8 R18-3).
    #[test]
    fn delete_vs_edit_default_preserve_on_conflict() {
        // EXTENSION-REVISION v3.1 §2.3 Amendment 4: delete-vs-edit
        // (deletion marker on one side, real entity on the other) is
        // governed by `deletion_resolution`. Default `preserve-on-conflict`
        // — the entity supersedes the marker; the delete is silently
        // discarded; no conflict entity written.
        let (store, li) = stores();
        let h0 = put_test_entity(&store, "test/type", "base");
        let h1 = put_test_entity(&store, "test/type", "edited");
        let marker = canonical_deletion_marker_hash();

        let mut base = BTreeMap::new();
        base.insert("a".to_string(), h0);

        // Local bound the deletion marker (= explicit delete); remote edited.
        let mut local = BTreeMap::new();
        local.insert("a".to_string(), marker);
        let mut remote = BTreeMap::new();
        remote.insert("a".to_string(), h1);

        let result = run(merge_snapshots(
            Some(&base),
            &local,
            &remote,
            "data/",
            None,
            &store,
            &li,
            Hash::zero(),
            Hash::zero(),
            "test-peer",
        ));

        // Default preserve-on-conflict: no conflict; remote entity wins.
        assert_eq!(result.conflicts.len(), 0);
        assert_eq!(result.merged_bindings["a"], h1);
    }

    #[test]
    fn absent_side_preserves_other_side_under_v3_1() {
        // EXTENSION-REVISION v3.1 §4.4.4: absence is "no opinion", not
        // deletion. Pre-v3.1, this case would have been classified as
        // edit-vs-delete; under v3.1, the side with an opinion wins
        // without surfacing a conflict.
        let (store, li) = stores();
        let h0 = put_test_entity(&store, "test/type", "base");
        let h1 = put_test_entity(&store, "test/type", "edited");

        let mut base = BTreeMap::new();
        base.insert("a".to_string(), h0);

        let local = BTreeMap::new();
        let mut remote = BTreeMap::new();
        remote.insert("a".to_string(), h1);

        let result = run(merge_snapshots(
            Some(&base),
            &local,
            &remote,
            "data/",
            None,
            &store,
            &li,
            Hash::zero(),
            Hash::zero(),
            "test-peer",
        ));

        assert_eq!(result.conflicts.len(), 0);
        assert_eq!(result.merged_bindings["a"], h1);
    }

    #[test]
    fn test_source_wins_strategy() {
        let (store, li) = stores();
        let h0 = put_test_entity(&store, "test/type", "base");
        let h1 = put_test_entity(&store, "test/type", "local");
        let h2 = put_test_entity(&store, "test/type", "remote");

        let mut base = BTreeMap::new();
        base.insert("a".to_string(), h0);

        let mut local = BTreeMap::new();
        local.insert("a".to_string(), h1);

        let mut remote = BTreeMap::new();
        remote.insert("a".to_string(), h2);

        let result = run(merge_snapshots(
            Some(&base),
            &local,
            &remote,
            "data/",
            Some("source-wins"),
            &store,
            &li,
            Hash::zero(),
            Hash::zero(),
            "test-peer",
        ));

        assert!(result.conflicts.is_empty());
        assert_eq!(result.merged_bindings["a"], h2); // remote wins
    }

    #[test]
    fn test_target_wins_strategy() {
        let (store, li) = stores();
        let h0 = put_test_entity(&store, "test/type", "base");
        let h1 = put_test_entity(&store, "test/type", "local");
        let h2 = put_test_entity(&store, "test/type", "remote");

        let mut base = BTreeMap::new();
        base.insert("a".to_string(), h0);

        let mut local = BTreeMap::new();
        local.insert("a".to_string(), h1);

        let mut remote = BTreeMap::new();
        remote.insert("a".to_string(), h2);

        let result = run(merge_snapshots(
            Some(&base),
            &local,
            &remote,
            "data/",
            Some("target-wins"),
            &store,
            &li,
            Hash::zero(),
            Hash::zero(),
            "test-peer",
        ));

        assert!(result.conflicts.is_empty());
        assert_eq!(result.merged_bindings["a"], h1); // local wins
    }

    #[tokio::test]
    async fn test_conflict_storage_with_supersedes() {
        let (store, li) = stores();
        let pipeline = entity_store::Unhooked::over(std::sync::Arc::new(li));

        let info = ConflictInfo {
            path: "foo/bar".to_string(),
            base: None,
            local: Some(Hash::zero()),
            remote: Some(Hash::zero()),
            strategy: "three-way".to_string(),
            version_local: Hash::zero(),
            version_remote: Hash::zero(),
            handler: None,
        };

        let ph = crate::prefix_hash(&crate::resolve_prefix("data/", "peer1"));
        let h1 = store_conflict_async(&store, pipeline.as_ref(), &ph, &info, Hash::zero(), "peer1")
            .await
            .unwrap();
        assert!(h1 != Hash::zero());

        // Store again — should supersede
        let h2 = store_conflict_async(&store, pipeline.as_ref(), &ph, &info, Hash::zero(), "peer1")
            .await
            .unwrap();
        assert!(h2 != Hash::zero());

        // The second conflict should have a supersedes field pointing to h1
        let entity = store.load(&h2).await.unwrap().unwrap();
        let val: ciborium::Value = ciborium::from_reader(entity.data.as_slice()).unwrap();
        let map = val.as_map().unwrap();
        let has_supersedes = map.iter().any(|(k, _)| k.as_text() == Some("supersedes"));
        assert!(has_supersedes);
    }

    #[test]
    fn test_keep_both_edit_edit() {
        let (store, li) = stores();
        let h0 = put_test_entity(&store, "test/type", "base");
        let h1 = put_test_entity(&store, "test/type", "local_v");
        let h2 = put_test_entity(&store, "test/type", "remote_v");

        let mut base = BTreeMap::new();
        base.insert("a".to_string(), h0);

        let mut local = BTreeMap::new();
        local.insert("a".to_string(), h1);

        let mut remote = BTreeMap::new();
        remote.insert("a".to_string(), h2);

        let result = run(merge_snapshots(
            Some(&base),
            &local,
            &remote,
            "data/",
            Some("keep-both"),
            &store,
            &li,
            Hash::zero(),
            Hash::zero(),
            "test-peer",
        ));

        assert!(result.conflicts.is_empty());
        assert_eq!(result.merged_bindings["a"], h1);
        assert_eq!(result.additional_bindings.len(), 1);
        let (ref keep_path, keep_hash) = result.additional_bindings[0];
        assert!(keep_path.starts_with("a.keep-both-"));
        assert_eq!(keep_hash, h2);
        // Hash prefix is 8 hex chars
        let suffix = keep_path.strip_prefix("a.keep-both-").unwrap();
        assert_eq!(suffix.len(), 8);
    }

    /// ⛔ `REV-DELETE-VS-EDIT-DEFAULT`, the record arm (FOLLOWING Am. 8 R18-3): where the base
    /// binds a rule record and no entry matches, a delete against an edit is
    /// `preserve-on-conflict` — the edit bound, no conflict — and never the peer-local config
    /// (§11.2) or `default_three_way`. Local deleted `a`, remote edited it; the peer holds a
    /// `deletion-wins` config for `a`, which the record arm must not reach.
    ///
    /// Controls: with no record that config decides (the delete wins), and a record entry
    /// matching `a` decides (the record is read). Mutation: a no-match record falling through
    /// to the peer-local cascade → RED.
    #[test]
    fn r18_3_a_record_matching_nothing_decides_a_delete_by_the_default() {
        let (store, li) = stores();
        let config = entity_ecf::to_ecf(&entity_ecf::cbor_map! {
            "pattern" => entity_ecf::text("a"),
            "deletion_resolution" => entity_ecf::text("deletion-wins")
        });
        let config = store
            .put(Entity::new("system/revision/merge-config", config).unwrap())
            .unwrap();
        li.set("/test-peer/system/revision/config/merge/path/a-dw", config);
        let h0 = put_test_entity(&store, "test/type", "base");
        let h1 = put_test_entity(&store, "test/type", "edited");
        let marker = canonical_deletion_marker_hash();
        let base: BTreeMap<String, Hash> = [("a".to_string(), h0)].into();
        let local: BTreeMap<String, Hash> = [("a".to_string(), marker)].into();
        let remote: BTreeMap<String, Hash> = [("a".to_string(), h1)].into();
        let record = |pattern: &str| {
            let data = entity_ecf::to_ecf(&entity_ecf::cbor_map! {
                "rules" => entity_ecf::Value::Array(vec![entity_ecf::cbor_map! {
                    "deletion_resolution" => entity_ecf::text("deletion-wins"),
                    "pattern" => entity_ecf::text(pattern),
                    "strategy" => entity_ecf::text("three-way")
                }])
            });
            BaseRule::from_entity(
                &Entity::new(entity_types::TYPE_REVISION_MERGE_RULE, data).unwrap(),
            )
            .unwrap()
        };
        let merge = |rule: Option<&BaseRule>| {
            run(merge_snapshots_with_rule(
                Some(&base),
                &local,
                &remote,
                "data/",
                &PerCallRule::default(),
                rule,
                &store,
                &li,
                Hash::zero(),
                Hash::zero(),
                "test-peer",
                "caller-perspective",
            ))
        };

        let unmatched = record("other/*");
        let r = merge(Some(&unmatched));
        assert_eq!(r.conflicts.len(), 0, "no conflict entity");
        assert_eq!(
            r.merged_bindings["a"], h1,
            "⛔ R18-3: a record matching nothing decides by preserve-on-conflict"
        );
        assert_eq!(
            merge(None).merged_bindings["a"],
            marker,
            "control: no record, the config"
        );
        let matched = record("a");
        assert_eq!(
            merge(Some(&matched)).merged_bindings["a"],
            marker,
            "control: the record's matching entry decides"
        );
    }

    #[test]
    fn keep_both_does_not_apply_to_delete_vs_edit() {
        // EXTENSION-REVISION v3.1 §2.3: `keep-both` is rejected for
        // `deletion_resolution` (the path falls through to the default
        // `preserve-on-conflict`). Even if the strategy override is
        // `keep-both`, the delete-vs-edit case is governed by
        // deletion_resolution, NOT merge strategy. With default
        // preserve-on-conflict, no conflict and no additional binding.
        let (store, li) = stores();
        let h0 = put_test_entity(&store, "test/type", "base");
        let h1 = put_test_entity(&store, "test/type", "edited");
        let marker = canonical_deletion_marker_hash();

        let mut base = BTreeMap::new();
        base.insert("a".to_string(), h0);

        // Local bound the deletion marker; remote edited.
        let mut local = BTreeMap::new();
        local.insert("a".to_string(), marker);
        let mut remote = BTreeMap::new();
        remote.insert("a".to_string(), h1);

        let result = run(merge_snapshots(
            Some(&base),
            &local,
            &remote,
            "data/",
            Some("keep-both"),
            &store,
            &li,
            Hash::zero(),
            Hash::zero(),
            "test-peer",
        ));

        assert_eq!(result.conflicts.len(), 0);
        assert!(result.additional_bindings.is_empty());
        assert_eq!(result.merged_bindings["a"], h1);
    }

    #[test]
    fn test_merge_config_wildcard_strategy() {
        let (store, li) = stores();

        // Global merge config at system/revision/config/merge/path/{name}
        let cfg_data = entity_ecf::to_ecf(&entity_ecf::cbor_map! {
            "pattern" => entity_ecf::text("*"),
            "strategy" => entity_ecf::text("source-wins")
        });
        let cfg_entity = Entity::new("system/revision/merge-config", cfg_data).unwrap();
        let cfg_hash = store.put(cfg_entity).unwrap();
        li.set("/test-peer/system/revision/config/merge/path/all", cfg_hash);

        let h0 = put_test_entity(&store, "test/type", "base");
        let h1 = put_test_entity(&store, "test/type", "local");
        let h2 = put_test_entity(&store, "test/type", "remote");

        let mut base = BTreeMap::new();
        base.insert("a".to_string(), h0);
        let mut local = BTreeMap::new();
        local.insert("a".to_string(), h1);
        let mut remote = BTreeMap::new();
        remote.insert("a".to_string(), h2);

        // No strategy override — should discover from config
        let result = run(merge_snapshots(
            Some(&base),
            &local,
            &remote,
            "data/",
            None,
            &store,
            &li,
            Hash::zero(),
            Hash::zero(),
            "test-peer",
        ));

        assert!(result.conflicts.is_empty());
        assert_eq!(result.merged_bindings["a"], h2); // source-wins → remote
    }

    #[test]
    fn test_merge_config_path_pattern() {
        let (store, li) = stores();

        // Global merge config for "docs/*" paths
        let cfg_data = entity_ecf::to_ecf(&entity_ecf::cbor_map! {
            "pattern" => entity_ecf::text("docs/*"),
            "strategy" => entity_ecf::text("target-wins")
        });
        let cfg_entity = Entity::new("system/revision/merge-config", cfg_data).unwrap();
        let cfg_hash = store.put(cfg_entity).unwrap();
        li.set(
            "/test-peer/system/revision/config/merge/path/docs-rule",
            cfg_hash,
        );

        let h0 = put_test_entity(&store, "test/type", "base");
        let h1 = put_test_entity(&store, "test/type", "local");
        let h2 = put_test_entity(&store, "test/type", "remote");

        let mut base = BTreeMap::new();
        base.insert("docs/readme".to_string(), h0);
        let mut local = BTreeMap::new();
        local.insert("docs/readme".to_string(), h1);
        let mut remote = BTreeMap::new();
        remote.insert("docs/readme".to_string(), h2);

        let result = run(merge_snapshots(
            Some(&base),
            &local,
            &remote,
            "data/",
            None,
            &store,
            &li,
            Hash::zero(),
            Hash::zero(),
            "test-peer",
        ));

        assert!(result.conflicts.is_empty());
        assert_eq!(result.merged_bindings["docs/readme"], h1); // target-wins → local
    }

    #[test]
    fn test_merge_config_keep_both_via_config() {
        let (store, li) = stores();

        // Global merge config: keep-both for all paths
        let cfg_data = entity_ecf::to_ecf(&entity_ecf::cbor_map! {
            "pattern" => entity_ecf::text("*"),
            "strategy" => entity_ecf::text("keep-both")
        });
        let cfg_entity = Entity::new("system/revision/merge-config", cfg_data).unwrap();
        let cfg_hash = store.put(cfg_entity).unwrap();
        li.set("/test-peer/system/revision/config/merge/path/all", cfg_hash);

        let h0 = put_test_entity(&store, "test/type", "base");
        let h1 = put_test_entity(&store, "test/type", "local_v");
        let h2 = put_test_entity(&store, "test/type", "remote_v");

        let mut base = BTreeMap::new();
        base.insert("shared".to_string(), h0);
        let mut local = BTreeMap::new();
        local.insert("shared".to_string(), h1);
        let mut remote = BTreeMap::new();
        remote.insert("shared".to_string(), h2);

        let result = run(merge_snapshots(
            Some(&base),
            &local,
            &remote,
            "data/",
            None,
            &store,
            &li,
            Hash::zero(),
            Hash::zero(),
            "test-peer",
        ));

        assert!(
            result.conflicts.is_empty(),
            "keep-both via config should resolve edit-vs-edit"
        );
        assert_eq!(result.merged_bindings["shared"], h1);
        assert_eq!(result.additional_bindings.len(), 1);
        assert!(result.additional_bindings[0]
            .0
            .starts_with("shared.keep-both-"));
        assert_eq!(result.additional_bindings[0].1, h2);
    }

    /// K-72 — §4.4.4 classifies before any rule runs: a path only ONE side
    /// changed takes that side's change under EVERY strategy, and no strategy
    /// sees it. The shape an application found: one side edits `edited`, the
    /// other adds `added`, both from one base. Every strategy, both directions,
    /// on both roads to a strategy (the per-call override and the §5.1 config).
    #[test]
    fn a_path_only_one_side_changed_takes_that_change_under_every_strategy() {
        const STRATEGIES: [&str; 7] = [
            "three-way",
            "source-wins",
            "target-wins",
            "keep-both",
            "manual",
            "lww",
            STRATEGY_HANDLER_SENTINEL,
        ];
        for strategy in STRATEGIES {
            for via_config in [false, true] {
                for local_edits in [true, false] {
                    let (store, li) = stores();
                    if via_config {
                        let cfg = entity_ecf::to_ecf(&entity_ecf::cbor_map! {
                            "pattern" => entity_ecf::text("*"),
                            "strategy" => entity_ecf::text(strategy),
                            "handler" => entity_ecf::text("/test-peer/app/merge")
                        });
                        let cfg = Entity::new("system/revision/merge-config", cfg).unwrap();
                        let cfg_hash = store.put(cfg).unwrap();
                        li.set("/test-peer/system/revision/config/merge/path/all", cfg_hash);
                    }
                    let h_base = put_test_entity(&store, "test/type", "round 0");
                    let h_edit = put_test_entity(&store, "test/type", "round 1");
                    let h_added = put_test_entity(&store, "test/type", "added");

                    let base = BTreeMap::from([("edited".to_string(), h_base)]);
                    let editor = BTreeMap::from([("edited".to_string(), h_edit)]);
                    let adder = BTreeMap::from([
                        ("edited".to_string(), h_base),
                        ("added".to_string(), h_added),
                    ]);
                    let (local, remote) = if local_edits {
                        (&editor, &adder)
                    } else {
                        (&adder, &editor)
                    };

                    let result = run(merge_snapshots(
                        Some(&base),
                        local,
                        remote,
                        "data/",
                        if via_config { None } else { Some(strategy) },
                        &store,
                        &li,
                        Hash::zero(),
                        Hash::zero(),
                        "test-peer",
                    ));

                    let at = format!(
                        "strategy {strategy}, {}, {} edited",
                        if via_config { "config" } else { "override" },
                        if local_edits { "local" } else { "remote" },
                    );
                    assert_eq!(result.merged_bindings["edited"], h_edit, "{at}");
                    assert_eq!(result.merged_bindings["added"], h_added, "{at}");
                    assert_eq!(result.merged_bindings.len(), 2, "{at}");
                    assert!(result.conflicts.is_empty(), "{at}: {:?}", result.conflicts);
                    assert!(
                        result.additional_bindings.is_empty(),
                        "{at}: {:?}",
                        result.additional_bindings
                    );
                    assert!(result.deletions.is_empty(), "{at}");
                }
            }
        }
    }

    // -----------------------------------------------------------------
    // §5.1 cascade — step 1 (per-type config) and the v3.10 vocabulary
    // -----------------------------------------------------------------

    /// Drive the same edit-vs-edit divergence every cascade test below uses:
    /// one path, all three sides different, so the strategy arm is what
    /// decides the outcome.
    fn diverge(
        store: &dyn ContentStore,
        li: &dyn LocationIndex,
        local_type: &str,
        remote_type: &str,
    ) -> (MergeResult, Hash, Hash) {
        let h0 = put_test_entity(store, local_type, "base");
        let h1 = put_test_entity(store, local_type, "local");
        let h2 = put_test_entity(store, remote_type, "remote");

        let mut base = BTreeMap::new();
        base.insert("doc".to_string(), h0);
        let mut local = BTreeMap::new();
        local.insert("doc".to_string(), h1);
        let mut remote = BTreeMap::new();
        remote.insert("doc".to_string(), h2);

        let result = run(merge_snapshots(
            Some(&base),
            &local,
            &remote,
            "data/",
            None,
            store,
            li,
            Hash::zero(),
            Hash::zero(),
            "test-peer",
        ));
        (result, h1, h2)
    }

    fn install_config(
        store: &dyn ContentStore,
        li: &dyn LocationIndex,
        tree_path: &str,
        fields: Vec<(&str, &str)>,
    ) {
        let pairs: Vec<(entity_ecf::Value, entity_ecf::Value)> = fields
            .into_iter()
            .map(|(k, v)| (entity_ecf::text(k), entity_ecf::text(v)))
            .collect();
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(pairs));
        let entity = Entity::new("system/revision/merge-config", data).unwrap();
        let hash = store.put(entity).unwrap();
        li.set(tree_path, hash);
    }

    /// CONTROL for the per-type rows: the identical divergence with NO config
    /// conflicts. Without it a per-type PASS cannot be attributed to the
    /// config.
    #[test]
    fn test_cascade_control_no_config_conflicts() {
        let (store, li) = stores();
        let (result, h1, _) = diverge(&store, &li, "test/typed-doc", "test/typed-doc");
        assert_eq!(result.conflicts.len(), 1, "no config → three-way conflict");
        assert_eq!(result.conflicts[0].strategy, "three-way");
        assert_eq!(result.merged_bindings["doc"], h1);
    }

    /// §5.1 step 1. A type-scoped config is keyed by the type name and
    /// carries no `pattern` — the shape every implementation writes. Requiring
    /// `pattern` here skipped step 1 entirely for the canonical shape.
    #[test]
    fn test_per_type_config_without_pattern_is_consulted() {
        let (store, li) = stores();
        install_config(
            &store,
            &li,
            "/test-peer/system/revision/config/merge/type/test/typed-doc",
            vec![("strategy", "source-wins")],
        );
        let (result, _, h2) = diverge(&store, &li, "test/typed-doc", "test/typed-doc");
        assert!(
            result.conflicts.is_empty(),
            "per-type source-wins must resolve the conflict"
        );
        assert_eq!(result.merged_bindings["doc"], h2);
    }

    /// §5.1 cascade order: step 1 (type) outranks step 2 (path).
    #[test]
    fn test_per_type_config_outranks_per_path_config() {
        let (store, li) = stores();
        install_config(
            &store,
            &li,
            "/test-peer/system/revision/config/merge/type/test/typed-doc",
            vec![("strategy", "source-wins")],
        );
        install_config(
            &store,
            &li,
            "/test-peer/system/revision/config/merge/path/all",
            vec![("pattern", "*"), ("strategy", "target-wins")],
        );
        let (result, _, h2) = diverge(&store, &li, "test/typed-doc", "test/typed-doc");
        assert!(result.conflicts.is_empty());
        assert_eq!(
            result.merged_bindings["doc"], h2,
            "type config (source-wins) must outrank the path config (target-wins)"
        );
    }

    /// §5.1: when the types differ, the remote type's config gets its turn
    /// after the local type's — either side's config may understand the merge.
    #[test]
    fn test_per_type_config_falls_through_to_remote_type() {
        let (store, li) = stores();
        install_config(
            &store,
            &li,
            "/test-peer/system/revision/config/merge/type/test/incoming-doc",
            vec![("strategy", "source-wins")],
        );
        let (result, _, h2) = diverge(&store, &li, "test/local-doc", "test/incoming-doc");
        assert!(result.conflicts.is_empty());
        assert_eq!(result.merged_bindings["doc"], h2);
    }

    /// v3.10 [MUST]: the `handler` sentinel this peer cannot dispatch degrades
    /// to a conflict entity — not a silent fall-through to three-way, and not
    /// an invented resolution. The conflict names the strategy that produced
    /// it, which is what distinguishes this from the config being ignored.
    #[test]
    fn test_unreachable_handler_degrades_to_conflict() {
        let (store, li) = stores();
        install_config(
            &store,
            &li,
            "/test-peer/system/revision/config/merge/type/test/typed-doc",
            vec![
                ("strategy", "handler"),
                ("handler", "app/merge/not-installed"),
            ],
        );
        let (result, h1, _) = diverge(&store, &li, "test/typed-doc", "test/typed-doc");
        assert_eq!(result.conflicts.len(), 1);
        assert_eq!(
            result.conflicts[0].strategy, "handler",
            "the conflict must name the configured strategy, not the default arm"
        );
        assert_eq!(result.merged_bindings["doc"], h1);
    }

    /// v3.10 [MUST]: `lww` stays in the vocabulary and MUST degrade to a
    /// conflict entity — the comparison basis it needs is unspecified, so
    /// resolving it on a guessed basis is a per-implementation convergence bug.
    #[test]
    fn test_lww_strategy_degrades_to_conflict() {
        let (store, li) = stores();
        install_config(
            &store,
            &li,
            "/test-peer/system/revision/config/merge/path/all",
            vec![("pattern", "*"), ("strategy", "lww")],
        );
        let (result, h1, _) = diverge(&store, &li, "test/typed-doc", "test/typed-doc");
        assert_eq!(result.conflicts.len(), 1);
        assert_eq!(result.conflicts[0].strategy, "lww");
        assert_eq!(result.merged_bindings["doc"], h1);
    }

    /// §5.1 "Path argument scope": a `pattern: "*"` config matches ALL paths
    /// within any merge, nested keys included — the peer-wide footgun v7.70
    /// A1 names. (Single-segment `*` is what every implementation's stdlib
    /// glob gives by default; this asserts the specified reading.)
    #[test]
    fn test_star_pattern_matches_nested_path() {
        assert!(path_pattern_matches("*", "docs/deep/readme"));
        assert!(path_pattern_matches("*", "top"));
        // §2.4 form 2 crosses `/` at any depth, so the subtree form is
        // `docs/*` — `docs/**` is not in the grammar any more.
        assert!(path_pattern_matches("docs/*", "docs/deep/readme"));
        assert!(!path_pattern_matches("docs/*", "other/readme"));
        // The retained `/` — the sibling-prefix false positive the old
        // hand-rolled matcher had (it stripped `/*` down to `docs`).
        assert!(!path_pattern_matches("docs/*", "docsy/readme"));
    }

    // -----------------------------------------------------------------
    // §4.4.18 merge-matcher vectors (REQUIRED, `[v3.12]`)
    //
    // "This surface is merge-outcome-determining, so it is not validated by
    // prose." Each drives `find_merge_strategy` directly, which is the
    // function §4.4.18 Step 2 describes; the two `SPEC-ORDER` rows and the
    // `SPEC-TIE` row are the ones that need more than one matching config,
    // which is the configuration an operator reaches as soon as they have
    // both a location rule and a file-kind rule.
    // -----------------------------------------------------------------

    /// Bind a path-scoped merge config at `…/config/merge/path/{name}`.
    fn put_path_config(
        store: &dyn ContentStore,
        li: &dyn LocationIndex,
        name: &str,
        pattern: &str,
        strategy: &str,
    ) {
        let data = entity_ecf::to_ecf(&entity_ecf::cbor_map! {
            "pattern" => entity_ecf::text(pattern),
            "strategy" => entity_ecf::text(strategy)
        });
        let hash = store
            .put(Entity::new("system/revision/merge-config", data).unwrap())
            .unwrap();
        li.set(
            &format!("/test-peer/system/revision/config/merge/path/{}", name),
            hash,
        );
    }

    fn strategy_for(li: &dyn LocationIndex, store: &dyn ContentStore, path: &str) -> MergeStrategy {
        run(find_merge_strategy(
            path,
            None,
            li,
            store,
            None,
            None,
            "test-peer",
        ))
    }

    /// `MERGE-PATTERN-SUFFIX-1` — form 3 is a **whole-subject byte suffix**
    /// and reaches any depth. §5.1's own worked example, and it is
    /// unexpressible under §5.4.
    #[test]
    fn merge_pattern_suffix_1() {
        let (store, li) = stores();
        put_path_config(&store, &li, "lockfiles", "*.lock", "source-wins");
        assert_eq!(
            strategy_for(&li, &store, "deep/nested/a.lock"),
            MergeStrategy::SourceWins
        );
    }

    /// `MERGE-PATTERN-SUBTREE-1` — form 2 crosses `/` at depth, and the
    /// retained `/` blocks the sibling-prefix false positive.
    #[test]
    fn merge_pattern_subtree_1() {
        let (store, li) = stores();
        put_path_config(&store, &li, "docs-rule", "docs/*", "target-wins");
        assert_eq!(
            strategy_for(&li, &store, "docs/deep/nested/x"),
            MergeStrategy::TargetWins
        );
        // `docsy/x` is NOT matched — falls through to the §5.2 default.
        assert_eq!(
            strategy_for(&li, &store, "docsy/x"),
            MergeStrategy::ThreeWay
        );
    }

    /// `MERGE-SPEC-ORDER-1` — **the row that fails on a first-match-wins
    /// implementation.** `docs/*` (rank 2, anchored subtree) outranks
    /// `*.lock` (rank 1, floating suffix) at `docs/a.lock`, where both match
    /// and neither contains the other.
    ///
    /// Also the row that fails on the `pattern.len()` scorer this replaced:
    /// `*.lock` is 6 bytes and `docs/*` is 6, so length alone ties and the
    /// store's enumeration decided.
    #[test]
    fn merge_spec_order_1_anchored_prefix_outranks_floating_suffix() {
        for (label, order) in [
            ("docs first", ["docs-rule", "lock-rule"]),
            ("lock first", ["lock-rule", "docs-rule"]),
        ] {
            let (store, li) = stores();
            for name in order {
                match name {
                    "docs-rule" => put_path_config(&store, &li, name, "docs/*", "target-wins"),
                    _ => put_path_config(&store, &li, name, "*.lock", "source-wins"),
                }
            }
            assert_eq!(
                strategy_for(&li, &store, "docs/a.lock"),
                MergeStrategy::TargetWins,
                "insertion order: {label}"
            );
        }
    }

    /// `MERGE-SPEC-ORDER-2` — exact (rank 3) outranks match-all (rank 0)
    /// **regardless of enumeration order**. The pattern strings are
    /// deliberately one character each: any scorer that ranks by total
    /// pattern length rather than by form ties here, and a tie is resolved by
    /// store enumeration order.
    #[test]
    fn merge_spec_order_2_exact_outranks_match_all() {
        for (label, order) in [
            ("star first", ["z-star", "a-exact"]),
            ("exact first", ["a-exact", "z-star"]),
        ] {
            let (store, li) = stores();
            for name in order {
                match name {
                    "z-star" => put_path_config(&store, &li, name, "*", "source-wins"),
                    _ => put_path_config(&store, &li, name, "a", "target-wins"),
                }
            }
            assert_eq!(
                strategy_for(&li, &store, "a"),
                MergeStrategy::TargetWins,
                "insertion order: {label}"
            );
        }
    }

    /// A `LocationIndex` that hands `list` back **reversed**.
    ///
    /// `MemoryLocationIndex` is `BTreeMap`-backed, so its `list` is sorted by
    /// path — and within one config prefix, path order *is* `{name}` order,
    /// which happens to coincide with key 4. Against that store a
    /// keep-whichever-came-first implementation passes `MERGE-SPEC-TIE-1` by
    /// luck, in **both** insertion orders: re-inserting in the other order
    /// does not change what the store enumerates. §4.4.18's point is that
    /// `list_entities` ordering is *unspecified*, so the vector has to vary
    /// enumeration, not insertion. This double is that variation, and it is
    /// what makes the row fail against rank-only comparison.
    struct ReverseListIndex(MemoryLocationIndex);

    impl LocationIndex for ReverseListIndex {
        fn set(&self, path: &str, hash: Hash) {
            self.0.set(path, hash)
        }
        fn get(&self, path: &str) -> Option<Hash> {
            self.0.get(path)
        }
        fn has(&self, path: &str) -> bool {
            self.0.has(path)
        }
        fn remove(&self, path: &str) -> Option<Hash> {
            self.0.remove(path)
        }
        fn len_prefix(&self, prefix: &str) -> usize {
            self.0.len_prefix(prefix)
        }
        fn list(&self, prefix: &str) -> Vec<entity_store::LocationEntry> {
            let mut entries = self.0.list(prefix);
            entries.reverse();
            entries
        }
    }

    /// `MERGE-SPEC-TIE-1` — **the row that catches a peer that kept
    /// rank-only comparison.** Two configs, the *same* `pattern`, different
    /// `{name}`; lexicographic `{name}` breaks the tie, so the result does
    /// not depend on enumeration order.
    ///
    /// Run against both a forward- and a reverse-enumerating store, because
    /// the sorted store alone cannot discriminate (see [`ReverseListIndex`]).
    #[test]
    fn merge_spec_tie_1_same_pattern_resolves_by_config_name() {
        for (label, reverse) in [("sorted store", false), ("reversed store", true)] {
            let store = MemoryContentStore::new();
            let li: Box<dyn LocationIndex> = if reverse {
                Box::new(ReverseListIndex(MemoryLocationIndex::new()))
            } else {
                Box::new(MemoryLocationIndex::new())
            };
            put_path_config(&store, li.as_ref(), "z-cfg", "docs/*", "source-wins");
            put_path_config(&store, li.as_ref(), "a-cfg", "docs/*", "target-wins");
            assert_eq!(
                strategy_for(li.as_ref(), &store, "docs/readme"),
                MergeStrategy::TargetWins,
                "enumeration: {label}"
            );
        }
    }

    /// §4.4.18's **key 3 — lexicographic byte order on `pattern`— is
    /// unreachable, and we say so at the code rather than leave an
    /// unexercised branch reading as covered.**
    ///
    /// Key 3 only runs when two *distinct* patterns tie on rank and literal
    /// length **and both match the same subject**. Under §2.4's four forms no
    /// such pair exists: rank 3 is exact (two exacts matching one subject are
    /// the same string), rank 2 patterns of equal literal length are distinct
    /// prefixes and therefore disjoint, rank 1 likewise for suffixes, and
    /// rank 0 has exactly one member (`*`). So the only reachable tie is the
    /// same-pattern one, which key 4 (`{name}`) decides — which is exactly
    /// the case `MERGE-SPEC-TIE-1` describes.
    ///
    /// Proven by enumeration over the forms rather than asserted: for each
    /// rank, a same-length distinct pair, shown to have no common subject.
    #[test]
    fn merge_spec_key_3_pattern_order_is_unreachable_by_construction() {
        // Rank 2 — equal literal length, distinct prefixes.
        for subject in ["docs/x", "abcd/x", "docs/abcd/x", "x"] {
            assert!(
                !(path_pattern_matches("docs/*", subject)
                    && path_pattern_matches("abcd/*", subject)),
                "no subject may match both rank-2 patterns: {subject}"
            );
        }
        // Rank 1 — equal literal length, distinct suffixes.
        for subject in ["a.lock", "a.mock", "a.lock.mock", "x"] {
            assert!(
                !(path_pattern_matches("*.lock", subject)
                    && path_pattern_matches("*.mock", subject)),
                "no subject may match both rank-1 patterns: {subject}"
            );
        }
        // Rank 3 — two exacts matching one subject are the same pattern, so
        // the tie is key 4's, not key 3's.
        assert!(path_pattern_matches("docs/a", "docs/a"));
        assert!(!path_pattern_matches("docs/b", "docs/a"));
        // Rank 0 has one member.
        assert_eq!(pattern_specificity("*"), (0, 0));
    }

    /// The sibling site: `deletion_resolution` selection reads the same
    /// namespace with the same order, and §4.4.18's pseudocode names only the
    /// strategy half. A fix at one site and not the other leaves half the
    /// merge outcome resolved by store enumeration.
    ///
    /// Uses `MERGE-SPEC-ORDER-2`'s one-character pair for the same reason
    /// that row does — `*` and `a` tie under any length-based scorer — and
    /// runs it against a reverse-enumerating store so a keep-whichever-came-
    /// first implementation cannot pass on the sorted store's luck.
    #[test]
    fn merge_spec_order_binds_deletion_resolution_too() {
        let put_dr = |store: &dyn ContentStore,
                      li: &dyn LocationIndex,
                      name: &str,
                      pattern: &str,
                      dr: &str| {
            let data = entity_ecf::to_ecf(&entity_ecf::cbor_map! {
                "pattern" => entity_ecf::text(pattern),
                "deletion_resolution" => entity_ecf::text(dr)
            });
            let hash = store
                .put(Entity::new("system/revision/merge-config", data).unwrap())
                .unwrap();
            li.set(
                &format!("/test-peer/system/revision/config/merge/path/{}", name),
                hash,
            );
        };

        for (label, reverse) in [("sorted store", false), ("reversed store", true)] {
            let store = MemoryContentStore::new();
            let li: Box<dyn LocationIndex> = if reverse {
                Box::new(ReverseListIndex(MemoryLocationIndex::new()))
            } else {
                Box::new(MemoryLocationIndex::new())
            };
            // `*` is rank 0 and `a` is rank 3; both match the path `a`, and
            // both are one byte, so only the rank separates them.
            put_dr(&store, li.as_ref(), "z-star", "*", "deletion-wins");
            put_dr(&store, li.as_ref(), "a-exact", "a", "preserve-on-conflict");
            assert_eq!(
                run(find_deletion_resolution(
                    "a",
                    li.as_ref(),
                    &store,
                    "test-peer"
                )),
                DeletionResolution::PreserveOnConflict,
                "enumeration: {label}"
            );
        }
    }

    /// The rank table itself, since every vector above depends on it and
    /// each row is one comparison.
    #[test]
    fn merge_pattern_specificity_rank_table() {
        assert_eq!(pattern_specificity("*"), (0, 0));
        assert_eq!(pattern_specificity("*.lock"), (1, 5));
        assert_eq!(pattern_specificity("docs/*"), (2, 5));
        assert_eq!(pattern_specificity("docs/readme"), (3, 11));
        // Rank is primary: a one-byte exact outranks a long prefix.
        assert!(pattern_specificity("a") > pattern_specificity("very/long/prefix/*"));
        // Within a rank, the longer literal wins.
        assert!(pattern_specificity("docs/deep/*") > pattern_specificity("docs/*"));
        assert!(pattern_specificity("*.lockfile") > pattern_specificity("*.lock"));
    }
}
