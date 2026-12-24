//! Three-way merge framework — path-by-path merge with configurable strategies.
//!
//! Implements spec §4.3.4 merge algorithm and §5 merge strategy framework.

use std::collections::BTreeMap;

use entity_entity::Entity;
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

// ---------------------------------------------------------------------------
// Merge snapshots (spec §4.3.4)
// ---------------------------------------------------------------------------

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

/// This peer's `deletion_resolution` at `path`: `None` where no config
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

// ---------------------------------------------------------------------------
// Strategy resolution (spec §5.1)
// ---------------------------------------------------------------------------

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
    use entity_hash::Hash;
    use entity_store::{MemoryContentStore, MemoryLocationIndex};

    fn stores() -> (MemoryContentStore, MemoryLocationIndex) {
        (MemoryContentStore::new(), MemoryLocationIndex::new())
    }

    // -----------------------------------------------------------------
    // §5.1 cascade — step 1 (per-type config) and the v3.10 vocabulary
    // -----------------------------------------------------------------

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

    /// The per-path entry this peer's own resolution reads at `path` (§5.1 step 2), or
    /// three-way where none names it.
    fn strategy_for(li: &dyn LocationIndex, store: &dyn ContentStore, path: &str) -> MergeStrategy {
        run(peer_merge_entries(path, &[], li, store, "test-peer"))
            .pop()
            .unwrap_or(MergeStrategy::ThreeWay)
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
                run(find_peer_deletion_resolution(
                    "a",
                    li.as_ref(),
                    &store,
                    "test-peer"
                )),
                Some(DeletionResolution::PreserveOnConflict),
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
