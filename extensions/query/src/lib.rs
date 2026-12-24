//! Query extension — secondary indexes and find/count operations.
//!
//! Implements EXTENSION-QUERY.md Level 1:
//! - Type index, reverse hash index, path link index
//! - Query handler at `system/query` with `find` and `count` operations
//! - Capability-filtered results, cursor-based pagination

pub mod cursor;
pub mod index;
pub mod indexing;
mod pending;
#[cfg(feature = "sqlite")]
pub mod sqlite_index;
pub mod walker;

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;

use entity_capability::GrantEntry;
use entity_ecf::Value;
use entity_entity::Entity;
use entity_handler::{
    authorizing_entry, Authorizing, EntryJudgement, Handler, HandlerContext, HandlerError,
    HandlerResult, STATUS_BAD_REQUEST, STATUS_FORBIDDEN, STATUS_NOT_SUPPORTED,
};
use entity_hash::Hash;
use entity_store::{ContentStore, LocationIndex};

/// Default limit when not specified in expression (spec §8).
const DEFAULT_QUERY_LIMIT: u64 = 100;
/// Maximum limit value (spec §8).
const MAX_QUERY_LIMIT: u64 = 10_000;

// Re-exports
pub use index::{QueryIndexStore, QueryIndexes};
pub use indexing::{rebuild, QueryIndexHook, QUERY_INDEX_CONSUMER};
#[cfg(feature = "sqlite")]
pub use sqlite_index::SqliteQueryIndexes;

// ---------------------------------------------------------------------------
// Query expression (parsed from params)
// ---------------------------------------------------------------------------

struct QueryExpression {
    type_filter: Option<String>,
    ref_filter: Option<Hash>,
    path_filter: Option<String>,
    path_prefix: Option<String>,
    limit: Option<u64>,
    cursor: Option<String>,
    include_entities: bool,
    /// `expression.scope` (companion DRAFT 3 §1.1). A value that is not text is kept as `""`, so
    /// step 1 answers it `400 invalid_scope` rather than reading it as absent.
    scope: Option<String>,
}

/// A single query match result.
#[derive(Debug, Clone)]
struct QueryMatch {
    path: String,
    hash: Hash,
    entity_type: String,
}

// ---------------------------------------------------------------------------
// Constraints decoded from matching grant
// ---------------------------------------------------------------------------

struct QueryConstraints {
    /// The scope the QUERY ASKED (`expression.scope`, else `"tree"`), set once step 1 selected
    /// the entry. Never read from the entry: an entry's terms admit or refuse a scope, they do not
    /// choose it (core `-P` DRAFT 4 §5.2; companion §1.6).
    scope: String,
    /// `allowances.scope == "content_store"` on this entry.
    allows_content_store: bool,
    max_results: Option<u64>,
    type_scope_include: Option<Vec<String>>,
    type_scope_exclude: Option<Vec<String>>,
    /// `allowances.content_store_types` (companion DRAFT 3 §1.2, §5.5.1): the types a content-store
    /// query may return **without a path**, as `(include, exclude)`. `None` when absent or when its
    /// value is not an id-scope this handler reads whole (see [`parse_content_store_types`]).
    content_store_types: Option<(Vec<String>, Vec<String>)>,
}

impl Default for QueryConstraints {
    fn default() -> Self {
        Self {
            scope: "tree".to_string(),
            allows_content_store: false,
            max_results: None,
            type_scope_include: None,
            type_scope_exclude: None,
            content_store_types: None,
        }
    }
}

/// `allowances.content_store_types`, an id-scope `{include, exclude}`, read whole or not at all.
///
/// ⛔ **Unreadable reads as ABSENT, which is the fail-closed direction for an allowance** (core `-P`
/// DRAFT 4 §1a: an `allowances` key absent admits nothing it would refuse present). A field this
/// handler does not know might narrow what the allowance opens, so the allowance is not honoured at
/// all and a content-store query is refused `content_store_requires_types`. The rest of the entry
/// still grants what it grants. (go makes the whole entry unreadable; both fail closed.)
fn parse_content_store_types(value: &ciborium::Value) -> Option<(Vec<String>, Vec<String>)> {
    let map = value.as_map()?;
    let mut include = None;
    let mut exclude = Vec::new();
    for (k, v) in map {
        let strings = || -> Option<Vec<String>> {
            v.as_array()?
                .iter()
                .map(|e| e.as_text().map(String::from))
                .collect()
        };
        match k.as_text() {
            Some("include") => include = Some(strings()?),
            Some("exclude") => exclude = strings()?,
            _ => return None,
        }
    }
    Some((include?, exclude))
}

/// ⛔ **§5.2 step 1: the authorizing entry** (companion DRAFT 3 §1.2–§1.3, core `-P` DRAFT 4
/// §5.2). The query asks for its scope, its types and (for `find`) its count; each passing entry is
/// judged on all three, and [`authorizing_entry`] picks: the first that admits as asked, else the
/// first a narrowing term bounds (types when none are named, the count), else the FIRST entry's
/// refusal in §5.5's order. The selected entry's terms then apply whole (steps 6a, 6b, 8).
fn authorizing_constraints(
    ctx: &HandlerContext,
    expr: &QueryExpression,
    count_asked: bool,
) -> Result<QueryConstraints, Box<HandlerResult>> {
    let scope = expr.scope.as_deref().unwrap_or("tree");
    if scope != "tree" && scope != "content_store" {
        return Err(Box::new(HandlerResult::error(
            STATUS_BAD_REQUEST,
            make_error_entity("invalid_scope", "scope is \"tree\" or \"content_store\""),
        )));
    }
    // ⛔ `A-P-1` (built at go, `-14-f`): the count asked is read at most at `MAX_QUERY_LIMIT`, as
    // each entry's `max_results` is (§1a). Above it no entry admits the ask and order picks the
    // narrowest; capped, the entry granting the maximum admits it. No limit moves (step 8 is
    // `min(limit, cap)`, every cap at most the maximum), only the entry selected.
    let asked_count = expr
        .limit
        .unwrap_or(DEFAULT_QUERY_LIMIT)
        .min(MAX_QUERY_LIMIT);
    let judged = authorizing_entry(ctx.passing(), |entry| {
        let c = parse_constraints(entry);
        let admits_scope =
            scope == "tree" || (c.allows_content_store && c.content_store_types.is_some());
        if !admits_scope {
            let code = if c.allows_content_store {
                "content_store_requires_types"
            } else {
                "scope_not_authorized"
            };
            return EntryJudgement::Refuses(code);
        }
        let admits_types = c.admits_types(scope, expr.type_filter.as_deref());
        if !admits_types && expr.type_filter.is_some() {
            return EntryJudgement::Refuses("type_not_authorized");
        }
        if !admits_types || (count_asked && asked_count > c.cap()) {
            return EntryJudgement::AdmitsNarrowing;
        }
        EntryJudgement::AdmitsAsAsked
    });
    let mut constraints = match judged {
        Some(Authorizing::AsAsked(e) | Authorizing::Narrowing(e)) => parse_constraints(e),
        Some(Authorizing::Refused(code)) => {
            return Err(Box::new(HandlerResult::error(
                STATUS_FORBIDDEN,
                make_error_entity(code, refusal_message(code)),
            )))
        }
        // No entry: the peer's own act, or a context no dispatcher built. It holds no allowance,
        // so it asks the tree and nothing narrows it.
        None if scope == "tree" => QueryConstraints::default(),
        None => {
            return Err(Box::new(HandlerResult::error(
                STATUS_FORBIDDEN,
                make_error_entity(
                    "scope_not_authorized",
                    refusal_message("scope_not_authorized"),
                ),
            )))
        }
    };
    constraints.scope = scope.to_string();
    Ok(constraints)
}

fn refusal_message(code: &str) -> &'static str {
    match code {
        "scope_not_authorized" => {
            "a content-store query needs an entry carrying allowances.scope \"content_store\""
        }
        "content_store_requires_types" => {
            "a content-store query needs allowances.content_store_types on the grant entry"
        }
        _ => "type_filter is not covered by the grant entry's type scope",
    }
}

/// `filter` (a type, `prefix/*` or `*`; absent = `*`) is covered by an id-scope when its include
/// matches the filter's text and no exclude matches it or falls inside the filter's glob — a named
/// glob that the scope covers only in part is not covered (companion §1.2, `Q-P-9`).
fn covers_filter(filter: Option<&str>, include: &[String], exclude: &[String]) -> bool {
    let filter = filter.unwrap_or("*");
    entity_capability::matches_id_scope(filter, include, &[])
        && !exclude.iter().any(|ex| {
            entity_capability::matches_id_scope(filter, std::slice::from_ref(ex), &[])
                || pending::type_matches(filter, ex)
        })
}

impl QueryConstraints {
    /// `max_results` as step 8 reads it: `MAX_QUERY_LIMIT` when absent or larger (core `-P` §1a).
    fn cap(&self) -> u64 {
        std::cmp::min(self.max_results.unwrap_or(MAX_QUERY_LIMIT), MAX_QUERY_LIMIT)
    }

    /// The `types` row: `type_scope` covers what the filter matches; for a content-store query,
    /// `content_store_types` must too (Amendment 1, `Q-P-10`).
    fn admits_types(&self, scope: &str, filter: Option<&str>) -> bool {
        if let Some(include) = &self.type_scope_include {
            let exclude = self.type_scope_exclude.as_deref().unwrap_or(&[]);
            if !covers_filter(filter, include, exclude) {
                return false;
            }
        }
        if scope == "content_store" {
            match &self.content_store_types {
                Some((include, exclude)) => return covers_filter(filter, include, exclude),
                None => return false,
            }
        }
        true
    }
}

fn parse_constraints(grant: &GrantEntry) -> QueryConstraints {
    let mut result = QueryConstraints::default();

    // `allowances.scope` admits a content-store query; it never makes one (companion §1.6).
    if let Some(ref allowances) = grant.allowances {
        if let Some(scope_val) = allowances.get("scope") {
            result.allows_content_store = scope_val.as_text() == Some("content_store");
        }
        if let Some(types) = allowances.get("content_store_types") {
            result.content_store_types = parse_content_store_types(types);
        }
    }

    // Read max_results and type_scope from constraints (narrowing fields)
    if let Some(ref constraints) = grant.constraints {
        if let Some(max_val) = constraints.get("max_results") {
            if let Some(ciborium::Value::Integer(i)) = Some(max_val) {
                let n: i128 = (*i).into();
                if n > 0 {
                    result.max_results = Some(n as u64);
                }
            }
        }
        if let Some(type_scope_val) = constraints.get("type_scope") {
            if let Some(scope_map) = type_scope_val.as_map() {
                for (sk, sv) in scope_map {
                    match sk.as_text() {
                        Some("include") => {
                            if let Some(arr) = sv.as_array() {
                                result.type_scope_include = Some(
                                    arr.iter()
                                        .filter_map(|v| v.as_text().map(String::from))
                                        .collect(),
                                );
                            }
                        }
                        Some("exclude") => {
                            if let Some(arr) = sv.as_array() {
                                result.type_scope_exclude = Some(
                                    arr.iter()
                                        .filter_map(|v| v.as_text().map(String::from))
                                        .collect(),
                                );
                            }
                        }
                        // ⚠ **Unreachable under S-13 rev 6, and kept as the
                        // fail-closed floor rather than removed.** An entry
                        // carrying an unknown field inside `type_scope` is
                        // skipped by `constraint_value_understood` above, so
                        // this reader never sees one. If a future path reaches
                        // here without that gate, dropping the field silently
                        // is the fail-open the item closes — so it is logged.
                        other => {
                            tracing::warn!(
                                field = ?other,
                                "S-13: an unknown field inside `type_scope` reached the \
                                 reader — the readability gate did not run on this path"
                            );
                        }
                    }
                }
            }
        }
    }

    result
}

// ---------------------------------------------------------------------------
// QueryHandler
// ---------------------------------------------------------------------------

pub struct QueryHandler {
    indexes: Arc<dyn QueryIndexStore>,
    content_store: Arc<dyn ContentStore>,
    #[allow(dead_code)]
    location_index: Arc<dyn LocationIndex>,
    local_peer_id: String,
    qualified_pattern: String,
}

impl QueryHandler {
    pub fn new(
        indexes: Arc<dyn QueryIndexStore>,
        content_store: Arc<dyn ContentStore>,
        location_index: Arc<dyn LocationIndex>,
        local_peer_id: String,
    ) -> Self {
        let qualified_pattern = format!("/{}/system/query", local_peer_id);
        Self {
            indexes,
            content_store,
            location_index,
            local_peer_id,
            qualified_pattern,
        }
    }

    async fn handle_find(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        let expr = parse_expression(&ctx.params)?;
        let constraints = match authorizing_constraints(ctx, &expr, true) {
            Ok(c) => c,
            Err(refusal) => return Ok(*refusal),
        };

        // Validate: empty query → 400
        if expr.type_filter.is_none()
            && expr.ref_filter.is_none()
            && expr.path_filter.is_none()
            && expr.path_prefix.is_none()
        {
            return Ok(HandlerResult::error(
                STATUS_BAD_REQUEST,
                make_error_entity("empty_query", "at least one filter is required"),
            ));
        }

        // Execute index lookups and intersect
        let candidates = self.execute_query(&expr);

        // Capability filter
        let filtered = self.filter_by_capability(candidates, &constraints, ctx);

        // Sort by path ascending
        let mut sorted = filtered;
        sorted.sort_by(|a, b| a.path.cmp(&b.path));

        // Effective limit (§5.2 step 8). ⛔ A present `max_results` above `MAX_QUERY_LIMIT` reads as
        // `MAX_QUERY_LIMIT` (core `-P` DRAFT 4 §1a; companion DRAFT 3 §1.3): absent already meant
        // it, so a present larger value let a delegate that ADDED the key exceed its holder.
        let cap = constraints.cap();
        let effective_limit = std::cmp::min(expr.limit.unwrap_or(DEFAULT_QUERY_LIMIT), cap);

        // Pagination
        let total = sorted.len() as u64;
        let start = if let Some(ref cursor_str) = expr.cursor {
            let last_path = cursor::decode_cursor(cursor_str)?;
            sorted
                .iter()
                .position(|m| m.path > last_path)
                .unwrap_or(sorted.len())
        } else {
            0
        };

        let page: Vec<&QueryMatch> = sorted
            .iter()
            .skip(start)
            .take(effective_limit as usize)
            .collect();

        let has_more = start + page.len() < sorted.len();
        let next_cursor = if has_more {
            page.last().map(|m| cursor::encode_cursor(&m.path))
        } else {
            None
        };

        // Build result entity
        let matches: Vec<Value> = page
            .iter()
            .map(|m| {
                Value::Map(vec![
                    (
                        entity_ecf::text("hash"),
                        Value::Bytes(m.hash.to_bytes().to_vec()),
                    ),
                    (entity_ecf::text("path"), entity_ecf::text(&m.path)),
                    (entity_ecf::text("type"), entity_ecf::text(&m.entity_type)),
                ])
            })
            .collect();

        let mut result_entries = vec![
            (entity_ecf::text("has_more"), entity_ecf::bool_val(has_more)),
            (entity_ecf::text("matches"), Value::Array(matches)),
            (entity_ecf::text("total"), entity_ecf::integer(total as i64)),
        ];
        if let Some(ref cursor_val) = next_cursor {
            result_entries.push((entity_ecf::text("cursor"), entity_ecf::text(cursor_val)));
        }

        let result_data = entity_ecf::to_ecf(&Value::Map(result_entries));
        let result_entity = Entity::new("system/query/result", result_data)
            .map_err(|e| HandlerError::Internal(e.to_string()))?;

        if expr.include_entities {
            let mut included = HashMap::new();
            // `load`, not `get`: a large body need not be in memory, and a
            // synchronous `get` of one is `None`, silently left out (`B-153`).
            for m in &page {
                match self.content_store.load(&m.hash).await {
                    Ok(Some(entity)) => {
                        included.insert(m.hash, entity);
                    }
                    Ok(None) => {}
                    // ⛔ K-41: a page is not returned short with nothing said —
                    // a match held and unreadable is core §3.3's `storage_error`.
                    Err(e) => {
                        return Ok(HandlerResult::error(
                            entity_handler::STATUS_INTERNAL_ERROR,
                            make_error_entity(
                                "storage_error",
                                &format!("{} is held and could not be read: {e}", m.hash),
                            ),
                        ))
                    }
                }
            }
            Ok(HandlerResult::ok(build_envelope_result(
                result_entity,
                included,
            )))
        } else {
            Ok(HandlerResult::ok(result_entity))
        }
    }

    fn handle_count(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        let expr = parse_expression(&ctx.params)?;
        // `count` asks no count (companion §1.2): `max_results` neither admits nor narrows it.
        let constraints = match authorizing_constraints(ctx, &expr, false) {
            Ok(c) => c,
            Err(refusal) => return Ok(*refusal),
        };

        if expr.type_filter.is_none()
            && expr.ref_filter.is_none()
            && expr.path_filter.is_none()
            && expr.path_prefix.is_none()
        {
            return Ok(HandlerResult::error(
                STATUS_BAD_REQUEST,
                make_error_entity("empty_query", "at least one filter is required"),
            ));
        }

        let candidates = self.execute_query(&expr);
        let filtered = self.filter_by_capability(candidates, &constraints, ctx);
        let count = filtered.len() as i64;

        let result_data = entity_ecf::to_ecf(&entity_ecf::integer(count));
        let result_entity = Entity::new("primitive/uint", result_data)
            .map_err(|e| HandlerError::Internal(e.to_string()))?;

        Ok(HandlerResult::ok(result_entity))
    }

    fn execute_query(&self, expr: &QueryExpression) -> Vec<QueryMatch> {
        let mut result_sets: Vec<Vec<QueryMatch>> = Vec::new();

        // Type index lookup
        if let Some(ref type_filter) = expr.type_filter {
            let type_entries = self.indexes.query_type_index(type_filter);
            result_sets.push(
                type_entries
                    .into_iter()
                    .map(|e| {
                        // The type from the header: no body read, and right for a
                        // large body that is not in memory (`get` answered "").
                        let entity_type = self
                            .content_store
                            .header(&e.hash)
                            .map(|h| h.entity_type)
                            .unwrap_or_default();
                        QueryMatch {
                            path: e.path,
                            hash: e.hash,
                            entity_type,
                        }
                    })
                    .collect(),
            );
        }

        // Reverse hash index lookup
        if let Some(ref ref_hash) = expr.ref_filter {
            let ref_entries = self.indexes.query_reverse_index(ref_hash);
            result_sets.push(
                ref_entries
                    .into_iter()
                    .map(|e| {
                        let hash = self
                            .indexes
                            .query_type_index(&e.source_type)
                            .into_iter()
                            .find(|t| t.path == e.source_path)
                            .map(|t| t.hash)
                            .unwrap_or(Hash::zero());
                        QueryMatch {
                            path: e.source_path,
                            hash,
                            entity_type: e.source_type,
                        }
                    })
                    .collect(),
            );
        }

        // Path link index lookup
        if let Some(ref path_filter) = expr.path_filter {
            let link_entries = self.indexes.query_path_link_index(path_filter);
            result_sets.push(
                link_entries
                    .into_iter()
                    .map(|e| {
                        let hash = self
                            .indexes
                            .query_type_index(&e.source_type)
                            .into_iter()
                            .find(|t| t.path == e.source_path)
                            .map(|t| t.hash)
                            .unwrap_or(Hash::zero());
                        QueryMatch {
                            path: e.source_path,
                            hash,
                            entity_type: e.source_type,
                        }
                    })
                    .collect(),
            );
        }

        // If no index was queried but path_prefix is present, scan type index
        if result_sets.is_empty() {
            if let Some(ref _prefix) = expr.path_prefix {
                let all = self.indexes.query_type_index("*");
                result_sets.push(
                    all.into_iter()
                        .map(|e| {
                            let entity_type = self
                                .content_store
                                .header(&e.hash)
                                .map(|h| h.entity_type)
                                .unwrap_or_default();
                            QueryMatch {
                                path: e.path,
                                hash: e.hash,
                                entity_type,
                            }
                        })
                        .collect(),
                );
            }
        }

        // Intersect result sets
        let mut candidates = match result_sets.len() {
            0 => return Vec::new(),
            1 => result_sets.into_iter().next().unwrap(),
            _ => {
                let mut iter = result_sets.into_iter();
                let first = iter.next().unwrap();
                let first_paths: std::collections::HashSet<String> =
                    first.iter().map(|m| m.path.clone()).collect();
                let mut intersection = first;

                for set in iter {
                    let paths: std::collections::HashSet<String> =
                        set.iter().map(|m| m.path.clone()).collect();
                    let common: std::collections::HashSet<&String> =
                        first_paths.intersection(&paths).collect();
                    intersection.retain(|m| common.contains(&m.path));
                }
                intersection
            }
        };

        // Apply path_prefix filter.
        // Paths in the index are peer-qualified ({peer_id}/path). The expression's
        // path_prefix is a bare path. We qualify it so it matches indexed paths.
        if let Some(ref prefix) = expr.path_prefix {
            let qualified_prefix =
                entity_entity::EntityUri::qualify_path(prefix, &self.local_peer_id);
            candidates.retain(|m| m.path.starts_with(&qualified_prefix));
        }

        candidates
    }

    /// `EXTENSION-QUERY` §5.2 steps **6a** (type scope) and **6b** (per-result
    /// path permission), and the two steps do not share an authority.
    ///
    /// ⛔ **6b is `check_path_permission`, and the reason is the sentence §5.5.2
    /// uses to describe it: *"capability filtering uses `check_path_permission`
    /// per result — same pattern as tree listing."*** `find` is the widest
    /// enumerating consumer in the corpus: the dispatch check saw a handler, an
    /// operation and — only if the EXECUTE carried a `resource` — a target
    /// *string*; what leaves this function is a **set** drawn straight off the
    /// indexes. That is `CP-12a`/`F71`'s class, and §6.3's listing MUST is the
    /// same rule one handler over.
    ///
    /// This ran a hand-rolled predicate instead, and it was wrong in three
    /// independent ways:
    ///
    /// 1. **Resources only, so the dimensions came apart.** It looped *every*
    ///    grant asking only about `resources`, so a path covered by grant B was
    ///    admitted for a query authorized by grant A — a cap holding
    ///    `{handlers:[system/inbox], resources:[/{p}/secret/*]}` beside a narrow
    ///    query grant enumerated `/{p}/secret/*`. §5.2 answers all dimensions
    ///    **from one grant entry**; splitting them across entries is the same
    ///    defect `F67` was, reached from a filter instead of a bypass.
    /// 2. **The wrong PR-8 frame.** Grant patterns canonicalized against
    ///    `local_peer_id`, so a foreign-granted bare `*` in `resources` landed in
    ///    *our* namespace — the V1' escalation, and this is a path with no
    ///    dispatch-level resource check behind it whenever `resource` is absent.
    /// 3. **`content_store` scope skipped the path check entirely.** §5.5.2's own
    ///    table says the filter is *"applied to entities with paths"* there;
    ///    only **pathless** results are authorized by `type_scope` alone.
    ///
    /// **The authority for 6b is §6.8 ROW 1, and the row is decided here
    /// because every result this filter emits is one the caller asked for and
    /// whose path reaches them** (`0.8.3.1`; ceiling `0.8.3.2`). §6.3's
    /// listing-filter paragraph says so for the general case — *"when ANY
    /// handler returns a multi-entry result whose entries are tree paths …
    /// the authority is §6.8 row 1 … and the check is therefore
    /// `check_caller_path`, never one `check_path_permission` call"* — and
    /// §5.5.2 points `find` at that paragraph by name.
    ///
    /// So the discriminator is the **principal**, not the door:
    ///
    /// - peer-root → no check (§6.8 row 3);
    /// - a principal is present → row 1, `check_caller_path`: the principal's
    ///   capability **and** this handler's serve bound, both MUST pass;
    /// - no principal → the enumeration serves nobody, which is row 2 — the
    ///   executing handler's own grant, and only that.
    ///
    /// ⚠ **This replaced an `is_external` gate, and the change is the same one
    /// `TreeHandler::authorize_path` made.** `is_external` was correct while
    /// the only principal this tree could name was the wire caller's verified
    /// capability; it names a strictly smaller set than *"an access that
    /// exercises a principal's authority"* now that a standing capability can
    /// arm one. Leaving it here would have been the half-swept state — a rule
    /// promoted at one site and not swept at its restatements — and §6.3's
    /// listing filter is explicitly a rule about **any** enumerating handler.
    ///
    /// The frame stays the literal `system/tree`: what is authorized is a tree
    /// read, and that is true of the ceiling half as much as the principal
    /// half.
    ///
    /// **6a is not gated, and that is deliberate.** `type_scope` is a
    /// *constraint* carried by `ctx.matching_grant` — the grant that authorized
    /// **this** dispatch, whichever kind it is — so it binds an internal caller
    /// exactly as it binds a wire caller. It is also an **id-scope** of type
    /// names (§5.5.1: `{type_ref: "system/capability/id-scope"}`), so it matches
    /// literally with the two id wildcards and takes no `local_peer_id`:
    /// `matches_scope` was canonicalizing a *type name* as though it were a
    /// path, which made a `*/`-leading pattern NEVER_MATCH and diverged from
    /// both sibling seats (go's `matchesScope` and py's `_type_authorized_by_scope`
    /// both match the raw name).
    fn filter_by_capability(
        &self,
        candidates: Vec<QueryMatch>,
        constraints: &QueryConstraints,
        ctx: &HandlerContext,
    ) -> Vec<QueryMatch> {
        // Step 6b's row, decided once for this dispatch because every
        // candidate below is the same KIND of access — see the doc comment.
        // PR-8's granter frame is resolved inside `check_caller_path`, and it
        // fails CLOSED there (§1.11): a frame we cannot compute is not one we
        // may guess at, and §5.5.3 requires an out-of-scope entity to be
        // indistinguishable from a non-existent one, so the answer is a
        // dropped result rather than an error.
        let serves_a_principal = ctx.principal_capability.is_some();

        candidates
            .into_iter()
            .filter(|candidate| {
                // 6a — type scope (id-scope, literal; see the doc comment).
                if let Some(ref type_include) = constraints.type_scope_include {
                    let type_exclude = constraints.type_scope_exclude.as_deref().unwrap_or(&[]);
                    if !entity_capability::matches_id_scope(
                        &candidate.entity_type,
                        type_include,
                        type_exclude,
                    ) {
                        return false;
                    }
                }

                // 6b — per-result path permission (§6.3).
                if candidate.path.is_empty() {
                    // Pathless: reachable only under the `content_store`
                    // allowance, and only for a type the entry's
                    // `allowances.content_store_types` covers (companion
                    // DRAFT 3 §1.3, step 6a). Under tree scope every result
                    // MUST have a path, so a pathless one is dropped.
                    return constraints.scope == "content_store"
                        && constraints.content_store_types.as_ref().is_some_and(
                            |(include, exclude)| {
                                entity_capability::matches_id_scope(
                                    &candidate.entity_type,
                                    include,
                                    exclude,
                                )
                            },
                        );
                }
                // §6.8 row 3 — the peer acting as tree owner takes no check.
                if ctx.peer_root {
                    return true;
                }
                // ⛔ **The frame is the handler that OWNS the operation, never
                // the handler running the check `[MUST]` (§6.3, 0.8.2.23 —
                // K4/K5).** This line passed `ctx.pattern`, which is
                // `system/query`: the running handler. What is being authorized
                // is a **tree read** — `get` on a tree path — so the authority
                // being spent is `system/tree`, and whether the caller reaches
                // it through the query surface is their route, not a second
                // grant they must separately hold.
                //
                // The frame runs UPSTREAM of every dimension, so a wrong one is
                // indistinguishable from a broken matcher, and it was wrong in
                // **both** directions here:
                //
                // - it **refused** a conformant caller — a capability split
                //   `{system/query: find}` + `{system/tree: get}` had the `get`
                //   grant discarded unread, because no grant naming
                //   `system/tree` survives a `handlers` test against
                //   `system/query`, and the surviving `{system/query: find}`
                //   grant then fails `operations` on `get`. Every result was
                //   dropped.
                // - it **admitted** one it should not — a caller holding
                //   `{handlers:[system/query], operations:[find, get],
                //   resources:[/{p}/*]}` was authorized for tree reads through
                //   this surface while holding no tree grant at all.
                //
                // `system/tree` is the literal every worked example in the
                // corpus passes (`EXTENSION-QUERY` §5.5 step 6b's own
                // pseudocode, `EXTENSION-HISTORY` §4.2, `EXTENSION-COMPUTE`
                // §7.2, `EXTENSION-SUBSCRIPTION` §2.3) and the literal core-go
                // passes at the same site (`ext/query/handler.go:605`). The
                // other frame-bearing sites in this tree were already correct:
                // `core/tree` passes `ctx.pattern` and is conformant because
                // there owner **is** runner — which §6.3 names explicitly, so a
                // literal here and `ctx.pattern` there are the same rule, not
                // two.
                let verdict = if serves_a_principal {
                    ctx.check_caller_path(
                        "get",
                        &candidate.path,
                        "system/tree",
                        &self.local_peer_id,
                    )
                } else {
                    ctx.check_own_behalf_path(
                        "get",
                        &candidate.path,
                        "system/tree",
                        &self.local_peer_id,
                    )
                };
                verdict.is_ok()
            })
            .collect()
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
impl Handler for QueryHandler {
    async fn handle(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        match ctx.operation.as_str() {
            "find" => self.handle_find(ctx).await,
            "count" => self.handle_count(ctx),
            _ => Ok(HandlerResult::error(
                STATUS_NOT_SUPPORTED,
                make_error_entity(
                    "unsupported_operation",
                    &format!("unknown operation: {}", ctx.operation),
                ),
            )),
        }
    }

    fn pattern(&self) -> &str {
        &self.qualified_pattern
    }

    fn name(&self) -> &str {
        "query"
    }

    fn operations(&self) -> &[&str] {
        &["find", "count"]
    }

    /// ⛔ **The serve bound for step 6b's per-entry filter, which was the
    /// DEFAULT until revision 14** (S-15; one of the three handlers go's
    /// `-10-12-a` §2.3 names as having taken its gate down).
    ///
    /// Frame `system/tree`, operation `get` — what step 6b passes to
    /// `check_caller_path` for every candidate path, which is the filter §6.3's
    /// listing MUST requires.
    fn max_scope(&self) -> Option<Vec<entity_capability::GrantEntry>> {
        Some(entity_capability::serve_bound_scope(
            &["system/tree"],
            &["get"],
        ))
    }

    /// S-13: this handler enforces both of these, and has since QUERY §5.5 —
    /// so under S-13 it has to say so, or every grant carrying one becomes
    /// unusable here. `max_results` bounds a result set; `type_scope` narrows
    /// which types a query may reach.
    fn constraint_keys(&self) -> &[&str] {
        &["max_results", "type_scope"]
    }

    /// ⛔ **S-13 rev 6 — fail-closed INSIDE `type_scope` `[MUST]`.**
    ///
    /// `type_scope`'s value is an **id-scope**, so it is a container and the
    /// rule is keyed on containers: a field inside it this handler does not
    /// enforce makes the entry unreadable here, exactly as an undeclared key
    /// does. This handler reads `include` and `exclude`
    /// (`query_constraints_from_grant`) and nothing else — and it used to
    /// **silently drop** anything else (`_ => {}`), which is the fail-open
    /// arch measured *"at every seat that checked only the outer keys."*
    ///
    /// `max_results` is a scalar and so has no fields to not-understand; it is
    /// accepted whatever its type, because a malformed value is a decode
    /// question and not a readability one (the reader above already ignores a
    /// non-integer).
    fn constraint_value_understood(&self, key: &str, value: &ciborium::Value) -> bool {
        if key != "type_scope" {
            return true;
        }
        let Some(map) = value.as_map() else {
            // Not an id-scope at all. A value whose SHAPE this handler cannot
            // read is one whose fields it certainly cannot enforce.
            return false;
        };
        map.iter()
            .all(|(k, _)| matches!(k.as_text(), Some("include") | Some("exclude")))
    }
}

// ---------------------------------------------------------------------------
// Expression parsing
// ---------------------------------------------------------------------------

fn parse_expression(params: &Entity) -> Result<QueryExpression, HandlerError> {
    let value: ciborium::Value = ciborium::from_reader(params.data.as_slice())
        .map_err(|e| HandlerError::InvalidParams(format!("invalid expression: {e}")))?;

    let map = value
        .as_map()
        .ok_or_else(|| HandlerError::InvalidParams("expression must be a map".into()))?;

    let mut expr = QueryExpression {
        type_filter: None,
        ref_filter: None,
        path_filter: None,
        path_prefix: None,
        limit: None,
        cursor: None,
        include_entities: false,
        scope: None,
    };

    for (k, v) in map {
        match k.as_text() {
            Some("type_filter") => {
                expr.type_filter = v.as_text().map(String::from);
            }
            Some("ref_filter") => {
                if let Some(bytes) = v.as_bytes() {
                    expr.ref_filter = Hash::from_bytes(bytes).ok();
                }
            }
            Some("path_filter") => {
                expr.path_filter = v.as_text().map(String::from);
            }
            Some("path_prefix") => {
                expr.path_prefix = v.as_text().map(String::from);
            }
            Some("limit") => {
                if let Some(ciborium::Value::Integer(i)) = Some(v) {
                    let n: i128 = (*i).into();
                    if n > 0 {
                        expr.limit = Some(n as u64);
                    }
                }
            }
            Some("cursor") => {
                expr.cursor = v.as_text().map(String::from);
            }
            Some("include_entities") => {
                expr.include_entities = v.as_bool().unwrap_or(false);
            }
            Some("scope") => {
                expr.scope = Some(v.as_text().unwrap_or_default().to_string());
            }
            // Silently ignore Level 2 fields (field_filters, order_by, descending)
            _ => {}
        }
    }

    // Validate: field_filters requires type_filter (Level 2, but validate anyway)
    // (silently ignored at Level 1 per spec §5.2)

    Ok(expr)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn make_error_entity(code: &str, message: &str) -> Entity {
    let data = entity_ecf::to_ecf(&entity_ecf::cbor_map! {
        "code" => entity_ecf::text(code),
        "message" => entity_ecf::text(message)
    });
    Entity::new(entity_types::TYPE_ERROR, data).unwrap()
}

fn entity_to_inline(entity: &Entity) -> Value {
    let data_value: Value = ciborium::from_reader(entity.data.as_slice()).unwrap_or(Value::Null);
    Value::Map(vec![
        (
            entity_ecf::text("content_hash"),
            Value::Bytes(entity.content_hash.to_bytes().to_vec()),
        ),
        (entity_ecf::text("data"), data_value),
        (
            entity_ecf::text("type"),
            entity_ecf::text(&entity.entity_type),
        ),
    ])
}

fn build_envelope_result(root: Entity, included: HashMap<Hash, Entity>) -> Entity {
    let included_entries: Vec<_> = included
        .iter()
        .map(|(hash, entity)| {
            (
                Value::Bytes(hash.to_bytes().to_vec()),
                entity_to_inline(entity),
            )
        })
        .collect();

    let mut envelope_fields = vec![(entity_ecf::text("root"), entity_to_inline(&root))];
    if !included_entries.is_empty() {
        envelope_fields.push((entity_ecf::text("included"), Value::Map(included_entries)));
    }

    let data = entity_ecf::to_ecf(&Value::Map(envelope_fields));
    Entity::new(entity_types::TYPE_ENVELOPE, data)
        .expect("envelope entity creation should not fail")
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    // Rows build fixtures with the index's synchronous `set` (a storage
    // primitive the lock names; it stays).
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use entity_handler::STATUS_OK;
    use entity_store::{MemoryContentStore, MemoryLocationIndex};

    fn setup() -> (
        Arc<QueryIndexes>,
        Arc<MemoryContentStore>,
        Arc<MemoryLocationIndex>,
        QueryHandler,
    ) {
        let content_store = Arc::new(MemoryContentStore::new());
        let location_index = Arc::new(MemoryLocationIndex::new());
        let indexes = Arc::new(QueryIndexes::new());
        let handler = QueryHandler::new(
            indexes.clone(),
            content_store.clone() as Arc<dyn ContentStore>,
            location_index.clone() as Arc<dyn LocationIndex>,
            "2K4vhuW4MkJ9paPeiZZzzWUPTV88KAAMk9JyXQLH5fuWVe".to_string(),
        );
        (indexes, content_store, location_index, handler)
    }

    fn put_entity(
        cs: &Arc<MemoryContentStore>,
        li: &Arc<MemoryLocationIndex>,
        indexes: &Arc<QueryIndexes>,
        path: &str,
        entity_type: &str,
        data_val: &str,
    ) -> Hash {
        let entity =
            Entity::new(entity_type, entity_ecf::to_ecf(&entity_ecf::text(data_val))).unwrap();
        let hash = cs.put(entity.clone()).unwrap();
        li.set(path, hash);
        indexes.add_entries_for_entity(path, &entity);
        hash
    }

    /// The `code` of an error result: the status alone cannot tell two `403`s apart.
    fn error_code(result: &HandlerResult) -> String {
        let v: Value = ciborium::from_reader(result.result.data.as_slice()).unwrap();
        v.as_map()
            .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("code")))
            .and_then(|(_, c)| c.as_text())
            .unwrap_or_default()
            .to_string()
    }

    fn make_find_ctx(expr_data: Value) -> HandlerContext {
        let params =
            Entity::new("system/query/expression", entity_ecf::to_ecf(&expr_data)).unwrap();
        HandlerContext {
            open_connection_only: false,
            handler_grant: None,
            caller_capability: None,
            // §6.8 row 3: a bare fixture is the PEER invoking the handler
            // directly — no caller, no capability — which takes no Level-2
            // check. This is what step 6b's old `is_external` gate gave these
            // fixtures implicitly. A fixture that wants row 1 uses
            // `external_find_ctx`.
            principal_capability: None,
            serve_bound: None,
            peer_root: true,
            execute: params.clone(),
            params,
            pattern: "2K4vhuW4MkJ9paPeiZZzzWUPTV88KAAMk9JyXQLH5fuWVe/system/query".to_string(),
            suffix: String::new(),
            resource_target: None,
            author: None,
            request_id: "test".to_string(),
            operation: "find".to_string(),
            execute_fn: None,
            included: HashMap::new(),
            matching_grant: None,
            passing_grants: Vec::new(),
            capability_hash: None,
            handler_grant_hash: None,
            dispatching_grant: None,
            bounds: None,
            is_external: false,
            reactive_trigger: false,
            session_peer_id: None,
            admit_carried: None,
        }
    }

    #[tokio::test]
    async fn test_find_by_type() {
        let (indexes, cs, li, handler) = setup();
        put_entity(&cs, &li, &indexes, "users/alice", "app/user", "alice");
        put_entity(&cs, &li, &indexes, "users/bob", "app/user", "bob");
        put_entity(&cs, &li, &indexes, "orders/o1", "app/order", "order1");

        let ctx = make_find_ctx(entity_ecf::cbor_map! {
            "type_filter" => entity_ecf::text("app/user")
        });
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);

        let result_val: ciborium::Value =
            ciborium::from_reader(result.result.data.as_slice()).unwrap();
        let map = result_val.as_map().unwrap();
        let total = map
            .iter()
            .find(|(k, _)| k.as_text() == Some("total"))
            .unwrap()
            .1
            .as_integer()
            .unwrap();
        let total_val: i128 = total.into();
        assert_eq!(total_val, 2);
    }

    #[tokio::test]
    async fn test_find_with_path_prefix() {
        let (indexes, cs, li, handler) = setup();
        put_entity(
            &cs,
            &li,
            &indexes,
            "/2K4vhuW4MkJ9paPeiZZzzWUPTV88KAAMk9JyXQLH5fuWVe/app/users/alice",
            "app/user",
            "alice",
        );
        put_entity(
            &cs,
            &li,
            &indexes,
            "/2K4vhuW4MkJ9paPeiZZzzWUPTV88KAAMk9JyXQLH5fuWVe/app/users/bob",
            "app/user",
            "bob",
        );
        put_entity(
            &cs,
            &li,
            &indexes,
            "/2K4vhuW4MkJ9paPeiZZzzWUPTV88KAAMk9JyXQLH5fuWVe/other/users/carol",
            "app/user",
            "carol",
        );

        let ctx = make_find_ctx(entity_ecf::cbor_map! {
            "type_filter" => entity_ecf::text("app/user"),
            "path_prefix" => entity_ecf::text("app/users/")
        });
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);

        let result_val: ciborium::Value =
            ciborium::from_reader(result.result.data.as_slice()).unwrap();
        let map = result_val.as_map().unwrap();
        let total: i128 = map
            .iter()
            .find(|(k, _)| k.as_text() == Some("total"))
            .unwrap()
            .1
            .as_integer()
            .unwrap()
            .into();
        assert_eq!(total, 2);
    }

    #[tokio::test]
    async fn test_find_by_ref() {
        let (indexes, cs, li, handler) = setup();
        let target = Hash::compute("target", b"target_data");
        let ref_entity = Entity::new(
            "app/reference",
            entity_ecf::to_ecf(&entity_ecf::cbor_map! {
                "target" => Value::Bytes(target.to_bytes().to_vec())
            }),
        )
        .unwrap();
        let ref_hash = cs.put(ref_entity.clone()).unwrap();
        li.set("refs/r1", ref_hash);
        indexes.add_entries_for_entity("refs/r1", &ref_entity);

        let ctx = make_find_ctx(entity_ecf::cbor_map! {
            "ref_filter" => Value::Bytes(target.to_bytes().to_vec())
        });
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);

        let result_val: ciborium::Value =
            ciborium::from_reader(result.result.data.as_slice()).unwrap();
        let map = result_val.as_map().unwrap();
        let total: i128 = map
            .iter()
            .find(|(k, _)| k.as_text() == Some("total"))
            .unwrap()
            .1
            .as_integer()
            .unwrap()
            .into();
        assert_eq!(total, 1);
    }

    #[tokio::test]
    async fn test_count() {
        let (indexes, cs, li, handler) = setup();
        put_entity(&cs, &li, &indexes, "users/alice", "app/user", "alice");
        put_entity(&cs, &li, &indexes, "users/bob", "app/user", "bob");

        let params = Entity::new(
            "system/query/expression",
            entity_ecf::to_ecf(&entity_ecf::cbor_map! {
                "type_filter" => entity_ecf::text("app/user")
            }),
        )
        .unwrap();
        let mut ctx = make_find_ctx(entity_ecf::cbor_map! {
            "type_filter" => entity_ecf::text("app/user")
        });
        ctx.operation = "count".to_string();
        ctx.params = params;
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);

        let count: ciborium::Value = ciborium::from_reader(result.result.data.as_slice()).unwrap();
        let n: i128 = count.as_integer().unwrap().into();
        assert_eq!(n, 2);
    }

    #[tokio::test]
    async fn test_empty_query_rejected() {
        let (_indexes, _cs, _li, handler) = setup();
        let ctx = make_find_ctx(entity_ecf::cbor_map! {});
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_BAD_REQUEST);
    }

    #[tokio::test]
    async fn test_pagination() {
        let (indexes, cs, li, handler) = setup();
        for i in 0..5 {
            put_entity(
                &cs,
                &li,
                &indexes,
                &format!("users/user_{:02}", i),
                "app/user",
                &format!("user_{}", i),
            );
        }

        // Page 1: limit 2
        let ctx = make_find_ctx(entity_ecf::cbor_map! {
            "type_filter" => entity_ecf::text("app/user"),
            "limit" => entity_ecf::integer(2)
        });
        let result = handler.handle(&ctx).await.unwrap();
        let val: ciborium::Value = ciborium::from_reader(result.result.data.as_slice()).unwrap();
        let map = val.as_map().unwrap();
        let has_more = map
            .iter()
            .find(|(k, _)| k.as_text() == Some("has_more"))
            .unwrap()
            .1
            .as_bool()
            .unwrap();
        assert!(has_more);
        let cursor_val = map
            .iter()
            .find(|(k, _)| k.as_text() == Some("cursor"))
            .unwrap()
            .1
            .as_text()
            .unwrap();
        let matches = map
            .iter()
            .find(|(k, _)| k.as_text() == Some("matches"))
            .unwrap()
            .1
            .as_array()
            .unwrap();
        assert_eq!(matches.len(), 2);

        // Page 2: use cursor
        let ctx2 = make_find_ctx(entity_ecf::cbor_map! {
            "type_filter" => entity_ecf::text("app/user"),
            "limit" => entity_ecf::integer(2),
            "cursor" => entity_ecf::text(cursor_val)
        });
        let result2 = handler.handle(&ctx2).await.unwrap();
        let val2: ciborium::Value = ciborium::from_reader(result2.result.data.as_slice()).unwrap();
        let map2 = val2.as_map().unwrap();
        let matches2 = map2
            .iter()
            .find(|(k, _)| k.as_text() == Some("matches"))
            .unwrap()
            .1
            .as_array()
            .unwrap();
        assert_eq!(matches2.len(), 2);
        let has_more2 = map2
            .iter()
            .find(|(k, _)| k.as_text() == Some("has_more"))
            .unwrap()
            .1
            .as_bool()
            .unwrap();
        assert!(has_more2);

        // Page 3: last page
        let cursor_val2 = map2
            .iter()
            .find(|(k, _)| k.as_text() == Some("cursor"))
            .unwrap()
            .1
            .as_text()
            .unwrap();
        let ctx3 = make_find_ctx(entity_ecf::cbor_map! {
            "type_filter" => entity_ecf::text("app/user"),
            "limit" => entity_ecf::integer(2),
            "cursor" => entity_ecf::text(cursor_val2)
        });
        let result3 = handler.handle(&ctx3).await.unwrap();
        let val3: ciborium::Value = ciborium::from_reader(result3.result.data.as_slice()).unwrap();
        let map3 = val3.as_map().unwrap();
        let matches3 = map3
            .iter()
            .find(|(k, _)| k.as_text() == Some("matches"))
            .unwrap()
            .1
            .as_array()
            .unwrap();
        assert_eq!(matches3.len(), 1);
        let has_more3 = map3
            .iter()
            .find(|(k, _)| k.as_text() == Some("has_more"))
            .unwrap()
            .1
            .as_bool()
            .unwrap();
        assert!(!has_more3);
    }

    #[tokio::test]
    async fn test_include_entities() {
        let (indexes, cs, li, handler) = setup();
        put_entity(&cs, &li, &indexes, "users/alice", "app/user", "alice");

        let ctx = make_find_ctx(entity_ecf::cbor_map! {
            "type_filter" => entity_ecf::text("app/user"),
            "include_entities" => entity_ecf::bool_val(true)
        });
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);
        assert_eq!(result.result.entity_type, entity_types::TYPE_ENVELOPE);
        let val: ciborium::Value = ciborium::from_reader(result.result.data.as_slice()).unwrap();
        let map = val.as_map().unwrap();
        let has_included = map.iter().any(|(k, _)| k.as_text() == Some("included"));
        assert!(has_included, "envelope should contain included entities");
    }

    /// ⛔ K-41: a match the store holds and cannot read is core §3.3's
    /// `500 storage_error`. It was left out of `included` with the page still
    /// `200`, its `total` still counting it — a page returned short, nothing said.
    #[tokio::test]
    async fn a_match_held_and_unreadable_is_storage_error_not_a_short_page() {
        let cold = Arc::new(entity_store::testing::ColdBodiesStore::new());
        let li = Arc::new(MemoryLocationIndex::new());
        let indexes = Arc::new(QueryIndexes::new());
        let handler = QueryHandler::new(
            indexes.clone(),
            cold.clone() as Arc<dyn ContentStore>,
            li.clone() as Arc<dyn LocationIndex>,
            "2K4vhuW4MkJ9paPeiZZzzWUPTV88KAAMk9JyXQLH5fuWVe".to_string(),
        );
        let doc = Entity::new(
            "app/doc",
            entity_ecf::to_ecf(&entity_ecf::text("unreadable")),
        )
        .unwrap();
        let hash = cold.put(doc.clone()).unwrap();
        li.set(
            "/2K4vhuW4MkJ9paPeiZZzzWUPTV88KAAMk9JyXQLH5fuWVe/docs/bad",
            hash,
        );
        indexes.add_entries_for_entity(
            "/2K4vhuW4MkJ9paPeiZZzzWUPTV88KAAMk9JyXQLH5fuWVe/docs/bad",
            &doc,
        );
        cold.make_unreadable(hash);

        let ctx = make_find_ctx(entity_ecf::cbor_map! {
            "type_filter" => entity_ecf::text("app/doc"),
            "include_entities" => entity_ecf::bool_val(true)
        });
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(
            (
                result.status,
                entity_handler::decode_error_entity(&result.result).and_then(|(c, _)| c)
            ),
            (
                entity_handler::STATUS_INTERNAL_ERROR,
                Some("storage_error".to_string())
            ),
            "a held, unreadable match was answered as a short page"
        );
    }

    /// A large body need not be in memory (`B-153`): a match still carries its
    /// type (it came back `""` from a `get`), and `include_entities` still
    /// includes it (it was silently left out). Over `ColdBodiesStore`, where a
    /// synchronous `get` of a large body is `None`.
    #[tokio::test]
    async fn a_large_body_not_in_memory_is_typed_and_included() {
        let cold = Arc::new(entity_store::testing::ColdBodiesStore::new());
        let li = Arc::new(MemoryLocationIndex::new());
        let indexes = Arc::new(QueryIndexes::new());
        let handler = QueryHandler::new(
            indexes.clone(),
            cold.clone() as Arc<dyn ContentStore>,
            li.clone() as Arc<dyn LocationIndex>,
            "2K4vhuW4MkJ9paPeiZZzzWUPTV88KAAMk9JyXQLH5fuWVe".to_string(),
        );
        let large = Entity::new(
            "app/doc",
            entity_ecf::to_ecf(&entity_ecf::bytes(vec![7; 128 * 1024])),
        )
        .unwrap();
        let hash = cold.put(large.clone()).unwrap();
        cold.make_cold(hash);
        li.set(
            "/2K4vhuW4MkJ9paPeiZZzzWUPTV88KAAMk9JyXQLH5fuWVe/docs/big",
            hash,
        );
        indexes.add_entries_for_entity(
            "/2K4vhuW4MkJ9paPeiZZzzWUPTV88KAAMk9JyXQLH5fuWVe/docs/big",
            &large,
        );
        let loads = cold.loads();

        let ctx = make_find_ctx(entity_ecf::cbor_map! {
            "type_filter" => entity_ecf::text("app/doc"),
            "include_entities" => entity_ecf::bool_val(true)
        });
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);
        let envelope: Value = ciborium::from_reader(result.result.data.as_slice()).unwrap();
        let field = |v: &Value, k: &str| {
            v.as_map()
                .unwrap()
                .iter()
                .find(|(key, _)| key.as_text() == Some(k))
                .map(|(_, v)| v.clone())
        };
        let included = field(&envelope, "included").expect("the large body is included");
        assert_eq!(included.as_map().unwrap().len(), 1);
        let root = field(&field(&envelope, "root").unwrap(), "data").unwrap();
        let matches = field(&root, "matches").unwrap();
        let first = &matches.as_array().unwrap()[0];
        assert_eq!(field(first, "type").unwrap().as_text(), Some("app/doc"));
        assert!(
            cold.loads() > loads,
            "the double keeps it out of memory: the body was read from 'disk'"
        );
    }

    #[tokio::test]
    async fn test_glob_type_filter() {
        let (indexes, cs, li, handler) = setup();
        put_entity(&cs, &li, &indexes, "users/alice", "app/user", "alice");
        put_entity(&cs, &li, &indexes, "orders/o1", "app/order", "order1");
        put_entity(&cs, &li, &indexes, "system/cfg", "system/config", "cfg");

        let ctx = make_find_ctx(entity_ecf::cbor_map! {
            "type_filter" => entity_ecf::text("app/*")
        });
        let result = handler.handle(&ctx).await.unwrap();
        let val: ciborium::Value = ciborium::from_reader(result.result.data.as_slice()).unwrap();
        let map = val.as_map().unwrap();
        let total: i128 = map
            .iter()
            .find(|(k, _)| k.as_text() == Some("total"))
            .unwrap()
            .1
            .as_integer()
            .unwrap()
            .into();
        assert_eq!(total, 2);
    }

    // --- Capability constraint tests ---

    #[tokio::test]
    async fn test_query_type_scope_filtering() {
        let (indexes, cs, li, handler) = setup();
        put_entity(&cs, &li, &indexes, "users/alice", "app/user", "alice");
        put_entity(&cs, &li, &indexes, "orders/o1", "app/order", "order1");

        // Grant with type_scope only allowing "app/user"
        let grant = entity_capability::GrantEntry {
            readable: true,
            handlers: entity_capability::PathScope::new(vec!["*".into()]),
            resources: entity_capability::PathScope::new(vec!["*".into()]),
            operations: entity_capability::IdScope::new(vec!["*".into()]),
            peers: None,
            constraints: Some(std::collections::BTreeMap::from([(
                "type_scope".to_string(),
                ciborium::Value::Map(vec![(
                    ciborium::Value::Text("include".into()),
                    ciborium::Value::Array(vec![ciborium::Value::Text("app/user".into())]),
                )]),
            )])),
            allowances: None,
        };
        let cap = entity_capability::CapabilityToken {
            minted_under: None,
            grants: vec![grant.clone()],
            granter: entity_capability::Granter::Single(entity_hash::Hash::zero()),
            grantee: entity_hash::Hash::zero(),
            parent: None,
            created_at: 0,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        };

        // Query for exact type "app/user" — allowed by type_scope
        let mut ctx = make_find_ctx(entity_ecf::cbor_map! {
            "type_filter" => entity_ecf::text("app/user")
        });
        ctx.matching_grant = Some(grant.clone());
        ctx.caller_capability = Some(cap.clone());

        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);
        let val: ciborium::Value = ciborium::from_reader(result.result.data.as_slice()).unwrap();
        let map = val.as_map().unwrap();
        let total: i128 = map
            .iter()
            .find(|(k, _)| k.as_text() == Some("total"))
            .unwrap()
            .1
            .as_integer()
            .unwrap()
            .into();
        assert_eq!(total, 1); // only alice (app/user)

        // Query for "app/order" — blocked by type_scope (not in include list)
        let mut ctx2 = make_find_ctx(entity_ecf::cbor_map! {
            "type_filter" => entity_ecf::text("app/order")
        });
        ctx2.matching_grant = Some(grant.clone());
        ctx2.caller_capability = Some(cap.clone());
        let result2 = handler.handle(&ctx2).await.unwrap();
        assert_eq!(result2.status, STATUS_FORBIDDEN);

        // Query with glob "app/*" — rejected because glob is wider than type_scope
        let mut ctx3 = make_find_ctx(entity_ecf::cbor_map! {
            "type_filter" => entity_ecf::text("app/*")
        });
        ctx3.matching_grant = Some(grant);
        ctx3.caller_capability = Some(cap);
        let result3 = handler.handle(&ctx3).await.unwrap();
        assert_eq!(result3.status, STATUS_FORBIDDEN);
    }

    /// The local peer's own `system/peer` entity, for the cap's PR-8 granter
    /// frame. `filter_by_capability` fails CLOSED when it cannot resolve the
    /// granter, and a fixture whose granter is `Hash::zero()` against an empty
    /// `included` map is exactly that case — on the wire §5.2 has already
    /// resolved the same granter out of `envelope.included` and refused the
    /// dispatch if it could not, so a handler never sees an unresolvable one.
    fn granter_in_included() -> (entity_hash::Hash, Entity) {
        let kp = entity_crypto::Keypair::from_seed([7u8; 32]);
        let ent = entity_crypto::peer_entity_from_components(&kp.public_key_bytes())
            .expect("peer entity");
        (ent.content_hash, ent)
    }

    fn external_find_ctx(
        expr_data: Value,
        grants: Vec<entity_capability::GrantEntry>,
    ) -> HandlerContext {
        let (granter_hash, granter_entity) = granter_in_included();
        let mut ctx = make_find_ctx(expr_data);
        ctx.caller_capability = Some(entity_capability::CapabilityToken {
            minted_under: None,
            grants,
            granter: entity_capability::Granter::Single(granter_hash),
            grantee: entity_hash::Hash::zero(),
            parent: None,
            created_at: 0,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        });
        ctx.included.insert(granter_hash, granter_entity);
        // §6.8 row 1's PRINCIPAL is the caller's verified capability, which is
        // what `caller_capability` is on an inbound wire EXECUTE and nowhere
        // else — so the fixture sets the principal field too, and clears the
        // peer-root row. The serve bound is the own-grant default (`/*/*`), so
        // the ceiling admits everything and every row below measures the
        // PRINCIPAL half, which is what they are for.
        let own = entity_capability::CapabilityToken {
            minted_under: None,
            grants: entity_capability::unrestricted_handler_scope(),
            granter: entity_capability::Granter::Single(entity_hash::Hash::zero()),
            grantee: entity_hash::Hash::zero(),
            parent: None,
            created_at: 0,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        };
        ctx.principal_capability = ctx.caller_capability.clone();
        ctx.serve_bound = Some(entity_capability::ServeBound::for_handler(None, &own));
        ctx.handler_grant = Some(own);
        ctx.peer_root = false;
        ctx.is_external = true;
        ctx
    }

    fn match_paths(result: &HandlerResult) -> Vec<String> {
        let val: ciborium::Value = ciborium::from_reader(result.result.data.as_slice()).unwrap();
        let map = val.as_map().unwrap();
        map.iter()
            .find(|(k, _)| k.as_text() == Some("matches"))
            .map(|(_, v)| {
                v.as_array()
                    .unwrap()
                    .iter()
                    .map(|m| {
                        m.as_map()
                            .unwrap()
                            .iter()
                            .find(|(k, _)| k.as_text() == Some("path"))
                            .unwrap()
                            .1
                            .as_text()
                            .unwrap()
                            .to_string()
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// ⛔ **`EXTENSION-QUERY` §5.2 step 6b: every result is filtered with
    /// `check_path_permission`, which answers all dimensions from ONE grant
    /// entry — not with a resources-only scan across every grant the cap
    /// holds.**
    ///
    /// `find` is the widest enumerating consumer in the corpus, and the
    /// dimensions coming apart is what made it wide. The discriminating cap
    /// holds two grants that cross:
    ///
    /// | grant | handlers | operations | resources |
    /// |---|---|---|---|
    /// | G1 | `*` | `find` | `/{p}/users/*` |
    /// | G2 | `system/inbox` | `receive` | `/{p}/secret/*` |
    ///
    /// G2 authorizes nothing about a query — wrong handler, wrong operation —
    /// and its `resources` is the only thing the old filter looked at, so
    /// `/{p}/secret/*` was enumerated by a query G1 authorized. That is `F67`'s
    /// shape arrived at from a filter instead of a bypass: **an outcome
    /// reachable from more than one authority source, measured as their union.**
    ///
    /// Note which rows the previous test set could not separate: with a single
    /// broad grant, "any grant's resources" and "the matching grant's
    /// resources" give the same answer. The sources have to DISAGREE.
    ///
    /// **Mutation-verified:** restoring the `for grant in &cap.grants { if
    /// matches_scope(path, grant.resources…) { return true } }` loop puts
    /// `secret/s` back in the result — `["secret/s", "users/alice"]` against the
    /// expected `["users/alice"]` — with the control row green.
    #[tokio::test]
    async fn a_query_result_is_filtered_by_one_grant_not_the_union_of_all_grants() {
        let (indexes, cs, li, handler) = setup();
        put_entity(&cs, &li, &indexes, "users/alice", "app/user", "alice");
        put_entity(&cs, &li, &indexes, "secret/s", "app/user", "secret");

        let g1 = entity_capability::GrantEntry {
            readable: true,
            handlers: entity_capability::PathScope::new(vec!["*".into()]),
            resources: entity_capability::PathScope::new(vec![
                "/2K4vhuW4MkJ9paPeiZZzzWUPTV88KAAMk9JyXQLH5fuWVe/users/*".into(),
            ]),
            operations: entity_capability::IdScope::new(vec!["find".into(), "get".into()]),
            peers: None,
            constraints: None,
            allowances: None,
        };
        let g2 = entity_capability::GrantEntry {
            readable: true,
            handlers: entity_capability::PathScope::new(vec!["system/inbox".into()]),
            resources: entity_capability::PathScope::new(vec![
                "/2K4vhuW4MkJ9paPeiZZzzWUPTV88KAAMk9JyXQLH5fuWVe/secret/*".into(),
            ]),
            operations: entity_capability::IdScope::new(vec!["receive".into()]),
            peers: None,
            constraints: None,
            allowances: None,
        };

        let ctx = external_find_ctx(
            entity_ecf::cbor_map! { "type_filter" => entity_ecf::text("app/user") },
            vec![g1.clone(), g2],
        );
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);
        assert_eq!(
            match_paths(&result),
            vec!["users/alice".to_string()],
            "§5.2 step 6b: only the path G1 covers — G2 authorizes no query"
        );

        // CONTROL: G1 alone still returns its own path. Without this the row
        // above passes against a filter that drops everything.
        let ctx = external_find_ctx(
            entity_ecf::cbor_map! { "type_filter" => entity_ecf::text("app/user") },
            vec![g1],
        );
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(
            match_paths(&result),
            vec!["users/alice".to_string()],
            "CONTROL: the in-grant path IS returned"
        );
    }

    /// The payoff of routing step 6b through `check_path_permission`: the
    /// `resources.exclude` arm and `0.8.2.21`'s **H1** arm arrive for free,
    /// because there is one implementation of the rule rather than a copy here.
    ///
    /// Row 1 is `CP-12a`'s class at `find` — the grant covers `users/*` and
    /// excludes one child; the query enumerates the subtree and must omit it.
    /// Row 2 is H1: an **unmatchable** exclude (`*/secret`, the plausible
    /// misspelling of `/*/secret`) excludes EVERYTHING, so the result is empty
    /// rather than silently unfiltered. Row 3 is the control the H1 vector
    /// demands — a well-formed exclude that still ALLOWS its sibling — because
    /// every row here is a denial and a filter that returns nothing passes both
    /// of the first two.
    ///
    /// ⚠ **Recorded because an unreachable-by-construction row looks identical
    /// to a toothless one from outside: this test stays GREEN under the
    /// union-scan mutation** that reddens its neighbour. With a single grant,
    /// *"any grant's resources"* and *"the matching grant, all dimensions"*
    /// return the same answer — which is exactly why the neighbour needs two
    /// grants that disagree. These rows are a **containment** pin: they fail if
    /// step 6b ever stops going through `check_path_permission` and starts
    /// re-implementing the exclude arms locally, which is the drift the one-call
    /// shape exists to prevent. The arms themselves have their teeth in
    /// `core/capability`.
    #[tokio::test]
    async fn the_query_filter_inherits_the_exclude_arms_including_h1() {
        let (indexes, cs, li, handler) = setup();
        put_entity(&cs, &li, &indexes, "users/alice", "app/user", "alice");
        put_entity(&cs, &li, &indexes, "users/secret", "app/user", "secret");

        let grant_with_exclude = |exclude: Vec<String>| entity_capability::GrantEntry {
            readable: true,
            handlers: entity_capability::PathScope::new(vec!["*".into()]),
            resources: entity_capability::PathScope::with_exclude(
                vec!["/2K4vhuW4MkJ9paPeiZZzzWUPTV88KAAMk9JyXQLH5fuWVe/users/*".into()],
                exclude,
            ),
            operations: entity_capability::IdScope::new(vec!["find".into(), "get".into()]),
            peers: None,
            constraints: None,
            allowances: None,
        };

        let rows: Vec<(&str, Vec<String>, Vec<String>)> = vec![
            (
                "a well-formed exclude omits its own child (CP-12a at find)",
                vec!["/2K4vhuW4MkJ9paPeiZZzzWUPTV88KAAMk9JyXQLH5fuWVe/users/secret".into()],
                vec!["users/alice".into()],
            ),
            (
                "an UNMATCHABLE exclude excludes everything (H1)",
                vec!["*/secret".into()],
                vec![],
            ),
            (
                "CONTROL: a well-formed exclude that matches nothing here still ALLOWS",
                vec!["/2K4vhuW4MkJ9paPeiZZzzWUPTV88KAAMk9JyXQLH5fuWVe/users/nobody".into()],
                vec!["users/alice".into(), "users/secret".into()],
            ),
        ];

        let mut mismatches: Vec<String> = Vec::new();
        for (label, exclude, expected) in rows {
            let ctx = external_find_ctx(
                entity_ecf::cbor_map! { "type_filter" => entity_ecf::text("app/user") },
                vec![grant_with_exclude(exclude)],
            );
            let result = handler.handle(&ctx).await.unwrap();
            let got = match_paths(&result);
            if got != expected {
                mismatches.push(format!(
                    "[{}]: got {:?}, expected {:?}",
                    label, got, expected
                ));
            }
        }
        assert!(
            mismatches.is_empty(),
            "§5.2 step 6b + 0.8.2.21 H1:\n  {}",
            mismatches.join("\n  ")
        );
    }

    /// ⛔ **§6.3's handler FRAME (0.8.2.23 — K4/K5): `handler_pattern` is the
    /// handler that OWNS the operation, never the handler running the check.**
    ///
    /// Step 6b authorizes a **tree read**, so the frame is `system/tree`. This
    /// line passed `ctx.pattern` — `system/query`, the running handler — and the
    /// frame is tested UPSTREAM of every other dimension, so a wrong one is
    /// indistinguishable from a broken matcher. Both directions are driven here
    /// because it was wrong in both:
    ///
    /// - **row 1 — the wrong frame REFUSED a conformant caller.** A capability
    ///   split across `{system/query: find}` + `{system/tree: get}` is the exact
    ///   shape §6.3's own note measured: the `get` grant is discarded unread
    ///   (its `handlers` names `system/tree`, which no `system/query` frame
    ///   matches), and the surviving query grant then fails `operations` on
    ///   `get`. Every result dropped, with no dimension to attribute it to.
    /// - **row 2 — the wrong frame ADMITTED one it should not.** A caller whose
    ///   only grant names `system/query` — holding no tree grant at all — was
    ///   authorized for tree reads through this surface.
    ///
    /// **Why the pre-existing rows could not see it:** every other capability
    /// test in this module grants `handlers: ["*"]`, which covers `system/query`
    /// and `system/tree` alike. The two frames only disagree when the grant
    /// **names** a handler, which is why both rows below spell one out.
    ///
    /// **Mutation-verified, three mutations RUN, and the two rows are disjoint:**
    ///
    /// | mutation | row 1 | row 2 |
    /// |---|---|---|
    /// | `&ctx.pattern` (the defect) | RED — `[]` vs `["users/alice"]` | RED — `["users/alice"]` vs `[]` |
    /// | `"*"` (§6.3's forbidden permissive default) | RED — `[]` vs `["users/alice"]` | green |
    /// | — (the fix) | green | green |
    ///
    /// The defect's two rows redden in **opposite directions**, which is what
    /// says the fix discriminates rather than widens — a frame that merely
    /// widened would redden row 2 alone.
    ///
    /// ⚠ The `"*"` row is recorded because the prediction written here before it
    /// was run said the opposite (*"passes row 1 and fails row 2"*). It is wrong
    /// for a reason worth keeping: `"*"` is not a permissive frame at this
    /// matcher at all — `canonicalize("*")` is `/{local}/*`, and `matches_scope`
    /// compares it as a **value** against each grant's include patterns, so it
    /// matches a grant whose `handlers` is `*` and NO grant that names a handler.
    /// It fails closed here, not open. §6.3's "MUST NOT treat an absent or empty
    /// `handler_pattern` as match-all" is therefore a rule about a matcher that
    /// special-cases the value, which this one does not — stated so the next
    /// reader does not add a special case in order to have something to forbid.
    ///
    /// The rows are collected rather than asserted inline for the same reason a
    /// multi-row mutation is scoped: an inline row 1 short-circuits and reports
    /// nothing about row 2.
    #[tokio::test]
    async fn the_tree_read_filter_is_framed_by_the_owning_handler_not_the_running_one() {
        let (indexes, cs, li, handler) = setup();
        put_entity(&cs, &li, &indexes, "users/alice", "app/user", "alice");

        // The frame the running handler would supply, in the canonical form the
        // dispatcher resolves it to. Spelled absolutely so the two candidate
        // frames differ only in their last segment.
        const RUNNING: &str = "/2K4vhuW4MkJ9paPeiZZzzWUPTV88KAAMk9JyXQLH5fuWVe/system/query";

        let grant = |handlers: &str, ops: Vec<&str>| entity_capability::GrantEntry {
            readable: true,
            handlers: entity_capability::PathScope::new(vec![handlers.into()]),
            resources: entity_capability::PathScope::new(vec![
                "/2K4vhuW4MkJ9paPeiZZzzWUPTV88KAAMk9JyXQLH5fuWVe/users/*".into(),
            ]),
            operations: entity_capability::IdScope::new(
                ops.into_iter().map(String::from).collect(),
            ),
            peers: None,
            constraints: None,
            allowances: None,
        };

        let drive = |grants: Vec<entity_capability::GrantEntry>| {
            let mut ctx = external_find_ctx(
                entity_ecf::cbor_map! { "type_filter" => entity_ecf::text("app/user") },
                grants,
            );
            ctx.pattern = RUNNING.to_string();
            ctx
        };

        // Both rows are collected rather than asserted in place: a multi-row
        // test short-circuits at its first failing assertion, and these two
        // redden in OPPOSITE directions under the same mutation. Asserting
        // inline would make the run report row 1 and stay silent about row 2,
        // which is the half that says the fix discriminates rather than widens.
        let rows: Vec<(&str, Vec<entity_capability::GrantEntry>, Vec<String>)> = vec![
            (
                // The caller holds the tree read in a SEPARATE grant, which is
                // the conformant way to hold it. Only the owning-handler frame
                // reaches it.
                "row 1 — `{system/query: find}` + `{system/tree: get}` is a conformant \
                 split and the `system/tree` grant MUST be the one consulted; under \
                 the running-handler frame it is discarded unread",
                vec![
                    grant(RUNNING, vec!["find"]),
                    grant("system/tree", vec!["get"]),
                ],
                vec!["users/alice".to_string()],
            ),
            (
                // The caller holds NO tree grant. The running-handler frame lets
                // a query-only grant authorize a tree read; the owning frame refuses.
                "row 2 — a grant naming only `system/query` authorizes no tree read, \
                 however wide its `resources`; under the running-handler frame it did",
                vec![grant(RUNNING, vec!["find", "get"])],
                Vec::new(),
            ),
        ];

        let mut mismatches: Vec<String> = Vec::new();
        for (label, grants, expected) in rows {
            let result = handler.handle(&drive(grants)).await.unwrap();
            let got = match_paths(&result);
            if got != expected {
                mismatches.push(format!("[{label}]: got {got:?}, expected {expected:?}"));
            }
        }
        assert!(
            mismatches.is_empty(),
            "§6.3 handler frame (0.8.2.23):\n  {}",
            mismatches.join("\n  ")
        );
    }

    #[tokio::test]
    async fn test_query_max_results_constraint() {
        let (indexes, cs, li, handler) = setup();
        for i in 0..10 {
            put_entity(
                &cs,
                &li,
                &indexes,
                &format!("users/u{:02}", i),
                "app/user",
                &format!("user{}", i),
            );
        }

        // Grant with max_results: 3
        let grant = entity_capability::GrantEntry {
            readable: true,
            handlers: entity_capability::PathScope::new(vec!["*".into()]),
            resources: entity_capability::PathScope::new(vec!["*".into()]),
            operations: entity_capability::IdScope::new(vec!["*".into()]),
            peers: None,
            constraints: Some(std::collections::BTreeMap::from([(
                "max_results".to_string(),
                ciborium::Value::Integer(3.into()),
            )])),
            allowances: None,
        };

        let mut ctx = make_find_ctx(entity_ecf::cbor_map! {
            "type_filter" => entity_ecf::text("app/user")
        });
        ctx.matching_grant = Some(grant);

        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);
        let val: ciborium::Value = ciborium::from_reader(result.result.data.as_slice()).unwrap();
        let map = val.as_map().unwrap();
        let matches = map
            .iter()
            .find(|(k, _)| k.as_text() == Some("matches"))
            .unwrap()
            .1
            .as_array()
            .unwrap();
        assert_eq!(matches.len(), 3); // limited by max_results
        let has_more = map
            .iter()
            .find(|(k, _)| k.as_text() == Some("has_more"))
            .unwrap()
            .1
            .as_bool()
            .unwrap();
        assert!(has_more);
    }

    /// A content-store entry whose `content_store_types` is absent, or is not an id-scope read
    /// whole, is refused `403 content_store_requires_types`, with or without a `type_scope`
    /// (companion DRAFT 3 §1.2; B-566). The `type_scope` arm is `Q-P-7`'s delegate entry.
    #[tokio::test]
    async fn a_content_store_entry_needs_content_store_types_whatever_its_type_scope() {
        let (_indexes, _cs, _li, handler) = setup();
        let entry = |types: Option<Value>, type_scope: bool| {
            let mut allowances = std::collections::BTreeMap::from([(
                "scope".to_string(),
                Value::Text("content_store".into()),
            )]);
            if let Some(t) = types {
                allowances.insert("content_store_types".to_string(), t);
            }
            entity_capability::GrantEntry {
                readable: true,
                handlers: entity_capability::PathScope::new(vec!["*".into()]),
                resources: entity_capability::PathScope::new(vec!["*".into()]),
                operations: entity_capability::IdScope::new(vec!["*".into()]),
                peers: None,
                constraints: type_scope.then(|| {
                    std::collections::BTreeMap::from([(
                        "type_scope".to_string(),
                        entity_ecf::cbor_map! {
                            "include" => Value::Array(vec![entity_ecf::text("*")])
                        },
                    )])
                }),
                allowances: Some(allowances),
            }
        };
        let star =
            || entity_ecf::cbor_map! { "include" => Value::Array(vec![entity_ecf::text("*")]) };
        let refused = [
            ("absent", entry(None, false)),
            ("absent, type_scope added", entry(None, true)),
            (
                "an unknown field",
                entry(
                    Some(entity_ecf::cbor_map! {
                        "include" => Value::Array(vec![entity_ecf::text("*")]),
                        "unless" => entity_ecf::text("app/secret")
                    }),
                    false,
                ),
            ),
            ("not an id-scope", entry(Some(entity_ecf::text("*")), false)),
        ];
        for (why, grant) in refused {
            let mut ctx = make_find_ctx(entity_ecf::cbor_map! {
                "type_filter" => entity_ecf::text("app/user"),
                "scope" => entity_ecf::text("content_store")
            });
            ctx.matching_grant = Some(grant.clone());
            let result = handler.handle(&ctx).await.unwrap();
            assert_eq!(result.status, STATUS_FORBIDDEN, "{why}");
            assert_eq!(error_code(&result), "content_store_requires_types", "{why}");
            // Companion §1.6: the entry admits or refuses a scope, it never chooses one. The same
            // entry under a query naming no scope is a tree query, and is answered.
            let mut ctx = make_find_ctx(entity_ecf::cbor_map! {
                "type_filter" => entity_ecf::text("app/user")
            });
            ctx.matching_grant = Some(grant);
            assert_eq!(
                handler.handle(&ctx).await.unwrap().status,
                STATUS_OK,
                "{why}, tree"
            );
        }

        let mut ctx = make_find_ctx(entity_ecf::cbor_map! {
            "type_filter" => entity_ecf::text("app/user"),
            "scope" => entity_ecf::text("content_store")
        });
        ctx.matching_grant = Some(entry(Some(star()), false));
        assert_eq!(handler.handle(&ctx).await.unwrap().status, STATUS_OK);
    }

    fn matched_types(result: &HandlerResult) -> Vec<(String, String)> {
        let v: Value = ciborium::from_reader(result.result.data.as_slice()).unwrap();
        let map = v.as_map().unwrap();
        let matches = map
            .iter()
            .find(|(k, _)| k.as_text() == Some("matches"))
            .unwrap()
            .1
            .as_array()
            .unwrap();
        matches
            .iter()
            .map(|m| {
                let f = |name: &str| {
                    m.as_map()
                        .unwrap()
                        .iter()
                        .find(|(k, _)| k.as_text() == Some(name))
                        .and_then(|(_, v)| v.as_text())
                        .unwrap()
                        .to_string()
                };
                (f("path"), f("type"))
            })
            .collect()
    }

    /// A pathless result comes back only for a type `allowances.content_store_types` covers
    /// (companion DRAFT 3 §1.3 step 6a), whatever `type_scope` says: no `type_scope` here at all.
    /// ⚠ **Re-taken for Amendment 1 (`Q-P-10`)**: a NAMED glob the allowance covers only in part is
    /// refused, no longer filtered — the caller named the types it asks for.
    #[tokio::test]
    async fn a_pathless_result_needs_its_type_in_content_store_types() {
        let (indexes, cs, _li, handler) = setup();
        for t in ["app/user", "app/secret"] {
            let e = Entity::new(t, entity_ecf::to_ecf(&entity_ecf::text(t))).unwrap();
            cs.put(e.clone()).unwrap();
            indexes.add_entries_for_entity("", &e);
        }
        let grant = entity_capability::GrantEntry {
            readable: true,
            handlers: entity_capability::PathScope::new(vec!["*".into()]),
            resources: entity_capability::PathScope::new(vec!["*".into()]),
            operations: entity_capability::IdScope::new(vec!["*".into()]),
            peers: None,
            constraints: None,
            allowances: Some(std::collections::BTreeMap::from([
                ("scope".to_string(), Value::Text("content_store".into())),
                (
                    "content_store_types".to_string(),
                    entity_ecf::cbor_map! {
                        "include" => Value::Array(vec![entity_ecf::text("app/*")]),
                        "exclude" => Value::Array(vec![entity_ecf::text("app/secret")])
                    },
                ),
            ])),
        };
        let find = |filter: &str, scope: Option<&str>| {
            let mut ctx = make_find_ctx(match scope {
                Some(s) => entity_ecf::cbor_map! {
                    "type_filter" => entity_ecf::text(filter),
                    "scope" => entity_ecf::text(s)
                },
                None => entity_ecf::cbor_map! { "type_filter" => entity_ecf::text(filter) },
            });
            ctx.matching_grant = Some(grant.clone());
            ctx
        };
        let result = handler
            .handle(&find("app/user", Some("content_store")))
            .await
            .unwrap();
        assert_eq!(result.status, STATUS_OK);
        assert_eq!(
            matched_types(&result),
            vec![(String::new(), "app/user".to_string())],
            "the covered type's pathless result is returned"
        );
        for refused in ["app/secret", "app/*"] {
            let result = handler
                .handle(&find(refused, Some("content_store")))
                .await
                .unwrap();
            assert_eq!(
                (result.status, error_code(&result).as_str()),
                (STATUS_FORBIDDEN, "type_not_authorized"),
                "{refused}: a named type the allowance does not cover whole is refused"
            );
        }
        // §1.6: a query naming no scope is a tree query; a pathless result is never in it.
        let result = handler.handle(&find("app/user", None)).await.unwrap();
        assert_eq!(result.status, STATUS_OK);
        assert!(
            matched_types(&result).is_empty(),
            "tree scope: no pathless result"
        );
    }

    // -----------------------------------------------------------------------
    // core `-P` DRAFT 4 §5.2 + companion DRAFT 3 §1: a grant grants what each of its entries
    // grants. Every row hands the handler SEVERAL passing entries (`passing_grants`, as dispatch
    // does), and a row asserting order-independence runs both orders.
    // -----------------------------------------------------------------------

    const PEER: &str = "2K4vhuW4MkJ9paPeiZZzzWUPTV88KAAMk9JyXQLH5fuWVe";

    fn qentry(constraints: Vec<(&str, Value)>, allowances: Vec<(&str, Value)>) -> GrantEntry {
        let map = |kv: Vec<(&str, Value)>| {
            (!kv.is_empty()).then(|| {
                kv.into_iter()
                    .map(|(k, v)| (k.to_string(), v))
                    .collect::<std::collections::BTreeMap<_, _>>()
            })
        };
        GrantEntry {
            readable: true,
            handlers: entity_capability::PathScope::new(vec!["*".into()]),
            resources: entity_capability::PathScope::new(vec!["/*/*".into()]),
            operations: entity_capability::IdScope::new(vec!["*".into()]),
            peers: None,
            constraints: map(constraints),
            allowances: map(allowances),
        }
    }

    fn ids(include: &[&str], exclude: &[&str]) -> Value {
        let arr = |v: &[&str]| Value::Array(v.iter().map(|t| entity_ecf::text(*t)).collect());
        if exclude.is_empty() {
            entity_ecf::cbor_map! { "include" => arr(include) }
        } else {
            entity_ecf::cbor_map! { "include" => arr(include), "exclude" => arr(exclude) }
        }
    }

    fn content_store(types: &[&str]) -> Vec<(&'static str, Value)> {
        vec![
            ("scope", entity_ecf::text("content_store")),
            ("content_store_types", ids(types, &[])),
        ]
    }

    /// `n` tree-bound entities of `ty` under `/{PEER}/d/{ty}/`.
    fn seed(
        cs: &Arc<MemoryContentStore>,
        li: &Arc<MemoryLocationIndex>,
        ix: &Arc<QueryIndexes>,
        ty: &str,
        n: usize,
    ) {
        for i in 0..n {
            let path = format!("/{PEER}/d/{ty}/{i}");
            put_entity(cs, li, ix, &path, ty, &format!("{ty}-{i}"));
        }
    }

    fn pathless(cs: &Arc<MemoryContentStore>, ix: &Arc<QueryIndexes>, ty: &str) {
        let e = Entity::new(ty, entity_ecf::to_ecf(&entity_ecf::text(ty))).unwrap();
        cs.put(e.clone()).unwrap();
        ix.add_entries_for_entity("", &e);
    }

    async fn run(handler: &QueryHandler, expr: Value, passing: Vec<GrantEntry>) -> HandlerResult {
        let mut ctx = make_find_ctx(expr);
        ctx.passing_grants = passing;
        handler.handle(&ctx).await.unwrap()
    }

    fn types_of(result: &HandlerResult) -> std::collections::BTreeSet<String> {
        matched_types(result).into_iter().map(|(_, t)| t).collect()
    }

    fn by_prefix(limit: Option<i64>) -> Value {
        match limit {
            Some(n) => entity_ecf::cbor_map! {
                "path_prefix" => entity_ecf::text("d/"), "limit" => entity_ecf::integer(n)
            },
            None => entity_ecf::cbor_map! { "path_prefix" => entity_ecf::text("d/") },
        }
    }

    /// `Q-P-1` / `-P` P-5: a query naming no types asks every type, so an entry that narrows the
    /// types does not hide a later one that admits them all.
    #[tokio::test]
    async fn q_p_1_a_query_naming_no_types_reaches_the_entry_that_admits_every_type() {
        let (ix, cs, li, handler) = setup();
        seed(&cs, &li, &ix, "app/user", 1);
        seed(&cs, &li, &ix, "app/note", 1);
        let narrow = qentry(vec![("type_scope", ids(&["app/user"], &[]))], vec![]);
        let open = qentry(vec![], vec![]);
        for passing in [
            vec![narrow.clone(), open.clone()],
            vec![open, narrow.clone()],
        ] {
            let r = run(&handler, by_prefix(None), passing).await;
            assert_eq!(
                types_of(&r),
                ["app/note", "app/user"].map(String::from).into()
            );
        }
        // CONTROL: the open entry removed → the first narrows.
        let r = run(&handler, by_prefix(None), vec![narrow]).await;
        assert_eq!(types_of(&r), ["app/user"].map(String::from).into());
    }

    /// ⛔ **`Q-P-11`**, `A-P-1` (our reading, built at go `-14-f`; ruled, companion DRAFT 3 Am. 2): a `limit` above `MAX_QUERY_LIMIT` is asked at
    /// the maximum, so the entry granting the maximum admits it in either order; uncapped, no entry
    /// admitted it and the first, narrowest, answered.
    ///
    /// Mutation: `asked_count`'s `.min(MAX_QUERY_LIMIT)` removed → RED (small first: 10).
    #[tokio::test]
    async fn a_p_1_a_limit_above_the_maximum_reaches_the_entry_that_admits_the_maximum() {
        let (ix, cs, li, handler) = setup();
        seed(&cs, &li, &ix, "app/user", 60);
        let ten = qentry(vec![("max_results", entity_ecf::integer(10))], vec![]);
        let open = qentry(vec![], vec![]);
        for passing in [vec![ten.clone(), open.clone()], vec![open, ten.clone()]] {
            let r = run(&handler, by_prefix(Some(50_000)), passing).await;
            assert_eq!(matched_types(&r).len(), 60);
        }
        let r = run(&handler, by_prefix(Some(50_000)), vec![ten]).await;
        assert_eq!(
            matched_types(&r).len(),
            10,
            "CONTROL: the small entry alone"
        );
    }

    /// `Q-P-2` / `-P` P-6: the count reaches the entry that admits it as asked.
    #[tokio::test]
    async fn q_p_2_a_count_reaches_the_entry_that_admits_it() {
        let (ix, cs, li, handler) = setup();
        seed(&cs, &li, &ix, "app/user", 60);
        let ten = qentry(vec![("max_results", entity_ecf::integer(10))], vec![]);
        let thousand = qentry(vec![("max_results", entity_ecf::integer(1000))], vec![]);
        for passing in [
            vec![ten.clone(), thousand.clone()],
            vec![thousand, ten.clone()],
        ] {
            let r = run(&handler, by_prefix(Some(50)), passing).await;
            assert_eq!(matched_types(&r).len(), 50);
        }
        let r = run(&handler, by_prefix(Some(50)), vec![ten]).await;
        assert_eq!(
            matched_types(&r).len(),
            10,
            "CONTROL: the first entry alone clamps"
        );
    }

    /// `Q-P-3` / `-P` P-4, and `Q-P-6` / P-8: the authorizing entry's terms apply whole, never one
    /// entry's `type_scope` and another's `max_results`. Named types: order cannot change the
    /// answer. No types named: order decides which entry narrows, and both answers are the rule.
    #[tokio::test]
    async fn q_p_3_and_6_one_entrys_terms_whole_and_order_only_picks_the_narrowing_entry() {
        let (ix, cs, li, handler) = setup();
        seed(&cs, &li, &ix, "app/secret", 3);
        seed(&cs, &li, &ix, "app/user", 3);
        let secret = qentry(
            vec![
                ("max_results", entity_ecf::integer(1)),
                ("type_scope", ids(&["app/secret"], &[])),
            ],
            vec![],
        );
        let user = qentry(
            vec![
                ("max_results", entity_ecf::integer(1000)),
                ("type_scope", ids(&["app/user"], &[])),
            ],
            vec![],
        );
        let named = entity_ecf::cbor_map! {
            "type_filter" => entity_ecf::text("app/secret"), "limit" => entity_ecf::integer(500)
        };
        for passing in [
            vec![secret.clone(), user.clone()],
            vec![user.clone(), secret.clone()],
        ] {
            let r = run(&handler, named.clone(), passing).await;
            assert_eq!(
                matched_types(&r),
                vec![(format!("/{PEER}/d/app/secret/0"), "app/secret".into())],
                "Q-P-3: at most 1, every one app/secret, in either order"
            );
        }
        // Q-P-6: no type named — the first entry admits everything else and narrows.
        let r = run(
            &handler,
            by_prefix(Some(500)),
            vec![secret.clone(), user.clone()],
        )
        .await;
        assert_eq!(matched_types(&r).len(), 1);
        assert_eq!(types_of(&r), ["app/secret"].map(String::from).into());
        let r = run(&handler, by_prefix(Some(500)), vec![user, secret]).await;
        assert_eq!(matched_types(&r).len(), 3);
        assert_eq!(types_of(&r), ["app/user"].map(String::from).into());
    }

    /// `Q-P-4`: a content-store query is admitted by whichever entry carries both allowances.
    #[tokio::test]
    async fn q_p_4_a_content_store_query_reaches_the_entry_that_opens_it() {
        let (ix, cs, _li, handler) = setup();
        pathless(&cs, &ix, "app/user");
        let plain = qentry(vec![], vec![]);
        let cs_entry = qentry(vec![], content_store(&["*"]));
        let expr = entity_ecf::cbor_map! {
            "type_filter" => entity_ecf::text("app/user"),
            "scope" => entity_ecf::text("content_store")
        };
        for passing in [
            vec![plain.clone(), cs_entry.clone()],
            vec![cs_entry.clone(), plain],
        ] {
            let r = run(&handler, expr.clone(), passing).await;
            assert_eq!(r.status, STATUS_OK);
            assert_eq!(matched_types(&r), vec![(String::new(), "app/user".into())]);
        }
        // A query naming no scope against the content-store entry alone: tree results only.
        let expr = entity_ecf::cbor_map! { "type_filter" => entity_ecf::text("app/user") };
        let r = run(&handler, expr, vec![cs_entry]).await;
        assert_eq!(r.status, STATUS_OK);
        assert!(matched_types(&r).is_empty());
    }

    /// `Q-P-5`: the scope is the request's. Unlisted → `400 invalid_scope`; no entry opening the
    /// content store → `403 scope_not_authorized`. The pair, not the status (two 403s, two 400s).
    #[tokio::test]
    async fn q_p_5_the_scope_is_named_by_the_query_and_refused_by_the_entry() {
        let (_ix, _cs, _li, handler) = setup();
        let find = |scope: Value| {
            entity_ecf::cbor_map! { "type_filter" => entity_ecf::text("app/user"), "scope" => scope }
        };
        let r = run(
            &handler,
            find(entity_ecf::text("content_store")),
            vec![qentry(vec![], vec![])],
        )
        .await;
        assert_eq!(
            (r.status, error_code(&r).as_str()),
            (STATUS_FORBIDDEN, "scope_not_authorized")
        );
        for bad in [entity_ecf::text("disk"), entity_ecf::integer(1)] {
            let r = run(&handler, find(bad), vec![qentry(vec![], vec![])]).await;
            assert_eq!(
                (r.status, error_code(&r).as_str()),
                (STATUS_BAD_REQUEST, "invalid_scope")
            );
        }
        // A content-store entry missing its types: the first entry's answer, in §5.5's order.
        let half = qentry(vec![], vec![("scope", entity_ecf::text("content_store"))]);
        let r = run(
            &handler,
            find(entity_ecf::text("content_store")),
            vec![half, qentry(vec![], vec![])],
        )
        .await;
        assert_eq!(
            (r.status, error_code(&r).as_str()),
            (STATUS_FORBIDDEN, "content_store_requires_types"),
            "the FIRST passing entry's refusal, not the second's scope_not_authorized"
        );
    }

    /// `Q-P-9`: a named glob that `type_scope` covers only in part is refused; naming none is
    /// admitted and filtered; `count` asks no count.
    #[tokio::test]
    async fn q_p_9_a_named_glob_covered_in_part_is_refused_and_count_asks_no_count() {
        let (ix, cs, li, handler) = setup();
        seed(&cs, &li, &ix, "app/user", 1);
        seed(&cs, &li, &ix, "app/secret", 1);
        let entry = qentry(
            vec![("type_scope", ids(&["app/*"], &["app/secret"]))],
            vec![],
        );
        let r = run(
            &handler,
            entity_ecf::cbor_map! { "type_filter" => entity_ecf::text("app/*") },
            vec![entry.clone()],
        )
        .await;
        assert_eq!(
            (r.status, error_code(&r).as_str()),
            (STATUS_FORBIDDEN, "type_not_authorized")
        );
        let r = run(&handler, by_prefix(None), vec![entry]).await;
        assert_eq!(types_of(&r), ["app/user"].map(String::from).into());

        seed(&cs, &li, &ix, "app/note", 3);
        let mut ctx = make_find_ctx(entity_ecf::cbor_map! {
            "type_filter" => entity_ecf::text("app/note"), "limit" => entity_ecf::integer(5)
        });
        ctx.operation = "count".to_string();
        ctx.passing_grants = vec![qentry(
            vec![("max_results", entity_ecf::integer(1))],
            vec![],
        )];
        let r = handler.handle(&ctx).await.unwrap();
        let n: Value = ciborium::from_reader(r.result.data.as_slice()).unwrap();
        let n: i128 = n.as_integer().unwrap().into();
        assert_eq!(
            n, 3,
            "count returns the number; max_results does not cap it"
        );
    }

    /// `Q-P-10` (Amendment 1): a content-store query's named types are admitted by
    /// `content_store_types` too, so an entry that omits them does not answer for one that covers
    /// them — whatever the order.
    #[tokio::test]
    async fn q_p_10_content_store_types_admit_the_named_types_in_either_order() {
        let (ix, cs, _li, handler) = setup();
        pathless(&cs, &ix, "app/secret");
        let users = qentry(vec![], content_store(&["app/user"]));
        let all = qentry(vec![], content_store(&["*"]));
        let expr = |filter: &str| {
            entity_ecf::cbor_map! {
                "type_filter" => entity_ecf::text(filter),
                "scope" => entity_ecf::text("content_store")
            }
        };
        for passing in [vec![users.clone(), all.clone()], vec![all, users.clone()]] {
            let r = run(&handler, expr("app/secret"), passing).await;
            assert_eq!(
                matched_types(&r),
                vec![(String::new(), "app/secret".into())]
            );
        }
        for filter in ["app/secret", "app/*"] {
            let r = run(&handler, expr(filter), vec![users.clone()]).await;
            assert_eq!(
                (r.status, error_code(&r).as_str()),
                (STATUS_FORBIDDEN, "type_not_authorized"),
                "CONTROL {filter}: the first entry alone refuses"
            );
        }
    }

    /// `P-11` (core `-P` DRAFT 4 Amendment 1; arch `-14-p`): an `allowances` value QUERY cannot
    /// read is ABSENT for its key, and the entry's other terms stand. Under
    /// `{allowances: {scope: "content_store", content_store_types: {include: ["*"], frobnicate: 1}}}`
    /// a content-store `find` → `403 content_store_requires_types`; a `find` naming no scope is
    /// admitted with its tree results. Control: the same unknown field inside `constraints.type_scope`
    /// makes the entry unreadable for QUERY — admission's check (under QUERY's own declaration)
    /// passes it for neither `find`.
    #[tokio::test]
    async fn p_11_an_unreadable_allowance_is_absent_and_an_unreadable_constraint_is_not() {
        let (ix, cs, li, handler) = setup();
        seed(&cs, &li, &ix, "app/user", 1);
        pathless(&cs, &ix, "app/user");
        let odd = entity_ecf::cbor_map! {
            "include" => Value::Array(vec![entity_ecf::text("*")]),
            "frobnicate" => entity_ecf::integer(1)
        };
        let entry = qentry(
            vec![],
            vec![
                ("scope", entity_ecf::text("content_store")),
                ("content_store_types", odd.clone()),
            ],
        );
        let named = entity_ecf::cbor_map! {
            "type_filter" => entity_ecf::text("app/user"),
            "scope" => entity_ecf::text("content_store")
        };
        let r = run(&handler, named, vec![entry.clone()]).await;
        assert_eq!(
            (r.status, error_code(&r).as_str()),
            (STATUS_FORBIDDEN, "content_store_requires_types"),
            "the unreadable content_store_types was read"
        );
        let tree = entity_ecf::cbor_map! { "type_filter" => entity_ecf::text("app/user") };
        let r = run(&handler, tree, vec![entry]).await;
        assert_eq!(r.status, STATUS_OK, "{:?}", error_code(&r));
        assert_eq!(
            matched_types(&r),
            vec![(format!("/{PEER}/d/app/user/0"), "app/user".into())],
            "the entry's other terms stand: the tree query is answered"
        );

        let keys: Vec<String> = handler
            .constraint_keys()
            .iter()
            .map(|k| k.to_string())
            .collect();
        let understood = |k: &str, v: &Value| handler.constraint_value_understood(k, v);
        let passes = |entry: GrantEntry| {
            let token = entity_capability::CapabilityToken {
                minted_under: None,
                grants: vec![entry],
                granter: entity_capability::Granter::Single(entity_hash::Hash::compute("x", b"")),
                grantee: entity_hash::Hash::compute("x", b""),
                parent: None,
                created_at: 0,
                expires_at: None,
                not_before: None,
                delegation_caveats: None,
                nonce: None,
            };
            !entity_capability::check_permission_passing(
                "find",
                &format!("/{PEER}/system/query"),
                PEER,
                None,
                &token,
                PEER,
                PEER,
                entity_capability::ConstraintDeclaration::new(&keys, &understood),
            )
            .is_empty()
        };
        assert!(
            passes(qentry(vec![("type_scope", ids(&["*"], &[]))], vec![])),
            "control premise: a readable type_scope passes"
        );
        assert!(
            !passes(qentry(vec![("type_scope", odd)], vec![])),
            "an unreadable constraint left the entry readable for QUERY"
        );
    }

    /// `Q-P-8` (core `-P` DRAFT 4 §1a): a `max_results` above `MAX_QUERY_LIMIT` reads as it.
    /// Landed QUERY answered the 50,000 asked.
    #[tokio::test]
    async fn q_p_8_a_max_results_above_the_maximum_reads_as_the_maximum() {
        let (indexes, cs, li, handler) = setup();
        let n = MAX_QUERY_LIMIT as usize + 50;
        for i in 0..n {
            let e = Entity::new(
                "app/user",
                entity_ecf::to_ecf(&entity_ecf::integer(i as i64)),
            )
            .unwrap();
            let path = format!("users/{i:06}");
            let h = cs.put(e.clone()).unwrap();
            li.set(&path, h);
            indexes.add_entries_for_entity(&path, &e);
        }
        let mut ctx = make_find_ctx(entity_ecf::cbor_map! {
            "type_filter" => entity_ecf::text("app/user"),
            "limit" => entity_ecf::integer(50_000)
        });
        ctx.peer_root = true;
        ctx.matching_grant = Some(entity_capability::GrantEntry {
            readable: true,
            handlers: entity_capability::PathScope::new(vec!["*".into()]),
            resources: entity_capability::PathScope::new(vec!["*".into()]),
            operations: entity_capability::IdScope::new(vec!["*".into()]),
            peers: None,
            constraints: Some(std::collections::BTreeMap::from([(
                "max_results".to_string(),
                entity_ecf::integer(1_000_000),
            )])),
            allowances: None,
        });
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);
        assert_eq!(matched_types(&result).len(), MAX_QUERY_LIMIT as usize);
    }

    // --- Multi-filter intersection tests ---

    #[tokio::test]
    async fn test_find_type_and_ref_intersection() {
        let (indexes, cs, li, handler) = setup();
        let target = entity_hash::Hash::compute("target", b"target_data");

        // Entity A: app/user, references target
        let e_a = Entity::new(
            "app/user",
            entity_ecf::to_ecf(&entity_ecf::cbor_map! {
                "name" => entity_ecf::text("alice"),
                "ref" => Value::Bytes(target.to_bytes().to_vec())
            }),
        )
        .unwrap();
        let h_a = cs.put(e_a.clone()).unwrap();
        li.set("users/alice", h_a);
        indexes.add_entries_for_entity("users/alice", &e_a);

        // Entity B: app/order, also references target
        let e_b = Entity::new(
            "app/order",
            entity_ecf::to_ecf(&entity_ecf::cbor_map! {
                "id" => entity_ecf::text("o1"),
                "user_ref" => Value::Bytes(target.to_bytes().to_vec())
            }),
        )
        .unwrap();
        let h_b = cs.put(e_b.clone()).unwrap();
        li.set("orders/o1", h_b);
        indexes.add_entries_for_entity("orders/o1", &e_b);

        // Query: type=app/user AND ref_filter=target → should only return alice
        let ctx = make_find_ctx(entity_ecf::cbor_map! {
            "type_filter" => entity_ecf::text("app/user"),
            "ref_filter" => Value::Bytes(target.to_bytes().to_vec())
        });
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);
        let val: ciborium::Value = ciborium::from_reader(result.result.data.as_slice()).unwrap();
        let map = val.as_map().unwrap();
        let total: i128 = map
            .iter()
            .find(|(k, _)| k.as_text() == Some("total"))
            .unwrap()
            .1
            .as_integer()
            .unwrap()
            .into();
        assert_eq!(total, 1);
    }

    #[tokio::test]
    async fn test_find_type_and_path_prefix_intersection() {
        let (indexes, cs, li, handler) = setup();
        put_entity(
            &cs,
            &li,
            &indexes,
            "/2K4vhuW4MkJ9paPeiZZzzWUPTV88KAAMk9JyXQLH5fuWVe/team/eng/alice",
            "app/user",
            "alice",
        );
        put_entity(
            &cs,
            &li,
            &indexes,
            "/2K4vhuW4MkJ9paPeiZZzzWUPTV88KAAMk9JyXQLH5fuWVe/team/sales/bob",
            "app/user",
            "bob",
        );
        put_entity(
            &cs,
            &li,
            &indexes,
            "/2K4vhuW4MkJ9paPeiZZzzWUPTV88KAAMk9JyXQLH5fuWVe/team/eng/carol",
            "app/user",
            "carol",
        );

        // Query: type=app/user AND path_prefix=team/eng/
        let ctx = make_find_ctx(entity_ecf::cbor_map! {
            "type_filter" => entity_ecf::text("app/user"),
            "path_prefix" => entity_ecf::text("team/eng/")
        });
        let result = handler.handle(&ctx).await.unwrap();
        let val: ciborium::Value = ciborium::from_reader(result.result.data.as_slice()).unwrap();
        let map = val.as_map().unwrap();
        let total: i128 = map
            .iter()
            .find(|(k, _)| k.as_text() == Some("total"))
            .unwrap()
            .1
            .as_integer()
            .unwrap()
            .into();
        assert_eq!(total, 2); // alice and carol, not bob
    }

    // --- Edge cases ---

    #[tokio::test]
    async fn test_find_no_results() {
        let (_indexes, _cs, _li, handler) = setup();
        let ctx = make_find_ctx(entity_ecf::cbor_map! {
            "type_filter" => entity_ecf::text("app/nonexistent")
        });
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);
        let val: ciborium::Value = ciborium::from_reader(result.result.data.as_slice()).unwrap();
        let map = val.as_map().unwrap();
        let total: i128 = map
            .iter()
            .find(|(k, _)| k.as_text() == Some("total"))
            .unwrap()
            .1
            .as_integer()
            .unwrap()
            .into();
        assert_eq!(total, 0);
        let has_more = map
            .iter()
            .find(|(k, _)| k.as_text() == Some("has_more"))
            .unwrap()
            .1
            .as_bool()
            .unwrap();
        assert!(!has_more);
    }

    #[tokio::test]
    async fn test_unknown_operation() {
        let (_indexes, _cs, _li, handler) = setup();
        let mut ctx = make_find_ctx(entity_ecf::cbor_map! {
            "type_filter" => entity_ecf::text("app/user")
        });
        ctx.operation = "delete_all".to_string();
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_NOT_SUPPORTED);
        // §3.3's 501 row (0.8.2.7): the unit of conformance is the code SLOT,
        // so the pair is pinned, not just the status. Asserting the status
        // alone is what let five synonyms share this slot.
        assert!(
            result
                .result
                .data
                .windows(21)
                .any(|w| w == b"unsupported_operation"),
            "the 501 slot carries exactly one spelling"
        );
    }
}

// ---------------------------------------------------------------------------
// SQLite backend handler tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[cfg(feature = "sqlite")]
mod sqlite_handler_tests {
    // Rows build fixtures with the synchronous writes until step 5 deletes them.
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use entity_handler::STATUS_OK;
    use entity_store::sqlite::SqliteStore;

    #[allow(clippy::type_complexity)] // test fixture tuple; naming it adds nothing
    fn setup_sqlite() -> (
        Arc<dyn QueryIndexStore>,
        Arc<dyn ContentStore>,
        Arc<dyn LocationIndex>,
        QueryHandler,
    ) {
        let store = SqliteStore::open_in_memory().unwrap();
        let content_store: Arc<dyn ContentStore> = Arc::new(store.content_store());
        let location_index: Arc<dyn LocationIndex> = Arc::new(store.location_index());
        let indexes: Arc<dyn QueryIndexStore> =
            Arc::new(crate::sqlite_index::SqliteQueryIndexes::new(&store).unwrap());
        let handler = QueryHandler::new(
            indexes.clone(),
            content_store.clone(),
            location_index.clone(),
            "2K4vhuW4MkJ9paPeiZZzzWUPTV88KAAMk9JyXQLH5fuWVe".to_string(),
        );
        (indexes, content_store, location_index, handler)
    }

    fn put_entity_sqlite(
        cs: &Arc<dyn ContentStore>,
        li: &Arc<dyn LocationIndex>,
        indexes: &Arc<dyn QueryIndexStore>,
        path: &str,
        entity_type: &str,
        data_val: &str,
    ) {
        let entity =
            Entity::new(entity_type, entity_ecf::to_ecf(&entity_ecf::text(data_val))).unwrap();
        let hash = cs.put(entity.clone()).unwrap();
        li.set(path, hash);
        indexes.add_entries_for_entity(path, &entity);
    }

    fn make_find_ctx(expr_data: Value) -> HandlerContext {
        let params =
            Entity::new("system/query/expression", entity_ecf::to_ecf(&expr_data)).unwrap();
        HandlerContext {
            open_connection_only: false,
            handler_grant: None,
            caller_capability: None,
            // §6.8 row 3: a bare fixture is the PEER invoking the handler
            // directly — no caller, no capability — which takes no Level-2
            // check. This is what step 6b's old `is_external` gate gave these
            // fixtures implicitly. A fixture that wants row 1 uses
            // `external_find_ctx`.
            principal_capability: None,
            serve_bound: None,
            peer_root: true,
            execute: params.clone(),
            params,
            pattern: "2K4vhuW4MkJ9paPeiZZzzWUPTV88KAAMk9JyXQLH5fuWVe/system/query".to_string(),
            suffix: String::new(),
            resource_target: None,
            author: None,
            request_id: "test".to_string(),
            operation: "find".to_string(),
            execute_fn: None,
            included: HashMap::new(),
            matching_grant: None,
            passing_grants: Vec::new(),
            capability_hash: None,
            handler_grant_hash: None,
            dispatching_grant: None,
            bounds: None,
            is_external: false,
            reactive_trigger: false,
            session_peer_id: None,
            admit_carried: None,
        }
    }

    fn extract_total(result: &HandlerResult) -> i128 {
        let val: ciborium::Value = ciborium::from_reader(result.result.data.as_slice()).unwrap();
        let map = val.as_map().unwrap();
        map.iter()
            .find(|(k, _)| k.as_text() == Some("total"))
            .unwrap()
            .1
            .as_integer()
            .unwrap()
            .into()
    }

    #[tokio::test]
    async fn test_sqlite_find_by_type() {
        let (indexes, cs, li, handler) = setup_sqlite();
        put_entity_sqlite(&cs, &li, &indexes, "users/alice", "app/user", "alice");
        put_entity_sqlite(&cs, &li, &indexes, "users/bob", "app/user", "bob");
        put_entity_sqlite(&cs, &li, &indexes, "orders/o1", "app/order", "order1");

        let ctx = make_find_ctx(entity_ecf::cbor_map! {
            "type_filter" => entity_ecf::text("app/user")
        });
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);
        assert_eq!(extract_total(&result), 2);
    }

    #[tokio::test]
    async fn test_sqlite_find_glob() {
        let (indexes, cs, li, handler) = setup_sqlite();
        put_entity_sqlite(&cs, &li, &indexes, "users/alice", "app/user", "alice");
        put_entity_sqlite(&cs, &li, &indexes, "orders/o1", "app/order", "order1");
        put_entity_sqlite(&cs, &li, &indexes, "cfg/x", "system/config", "x");

        let ctx = make_find_ctx(entity_ecf::cbor_map! {
            "type_filter" => entity_ecf::text("app/*")
        });
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);
        assert_eq!(extract_total(&result), 2);
    }

    #[tokio::test]
    async fn test_sqlite_count() {
        let (indexes, cs, li, handler) = setup_sqlite();
        put_entity_sqlite(&cs, &li, &indexes, "users/a", "app/user", "a");
        put_entity_sqlite(&cs, &li, &indexes, "users/b", "app/user", "b");
        put_entity_sqlite(&cs, &li, &indexes, "users/c", "app/user", "c");

        let mut ctx = make_find_ctx(entity_ecf::cbor_map! {
            "type_filter" => entity_ecf::text("app/user")
        });
        ctx.operation = "count".to_string();
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);
        let count: ciborium::Value = ciborium::from_reader(result.result.data.as_slice()).unwrap();
        let n: i128 = count.as_integer().unwrap().into();
        assert_eq!(n, 3);
    }

    #[tokio::test]
    async fn test_sqlite_pagination() {
        let (indexes, cs, li, handler) = setup_sqlite();
        for i in 0..5 {
            put_entity_sqlite(
                &cs,
                &li,
                &indexes,
                &format!("u/u{:02}", i),
                "app/user",
                &format!("u{}", i),
            );
        }

        let ctx = make_find_ctx(entity_ecf::cbor_map! {
            "type_filter" => entity_ecf::text("app/user"),
            "limit" => entity_ecf::integer(2)
        });
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);
        let val: ciborium::Value = ciborium::from_reader(result.result.data.as_slice()).unwrap();
        let map = val.as_map().unwrap();
        let matches = map
            .iter()
            .find(|(k, _)| k.as_text() == Some("matches"))
            .unwrap()
            .1
            .as_array()
            .unwrap();
        assert_eq!(matches.len(), 2);
        let has_more = map
            .iter()
            .find(|(k, _)| k.as_text() == Some("has_more"))
            .unwrap()
            .1
            .as_bool()
            .unwrap();
        assert!(has_more);
        assert_eq!(extract_total(&result), 5);
    }

    #[tokio::test]
    async fn test_sqlite_find_by_ref() {
        let (indexes, cs, li, handler) = setup_sqlite();
        let target = entity_hash::Hash::compute("target", b"target_data");
        let entity = Entity::new(
            "app/reference",
            entity_ecf::to_ecf(&entity_ecf::cbor_map! {
                "target" => Value::Bytes(target.to_bytes().to_vec())
            }),
        )
        .unwrap();
        let hash = cs.put(entity.clone()).unwrap();
        li.set("refs/r1", hash);
        indexes.add_entries_for_entity("refs/r1", &entity);

        let ctx = make_find_ctx(entity_ecf::cbor_map! {
            "ref_filter" => Value::Bytes(target.to_bytes().to_vec())
        });
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);
        assert_eq!(extract_total(&result), 1);
    }

    #[tokio::test]
    async fn test_sqlite_include_entities() {
        let (indexes, cs, li, handler) = setup_sqlite();
        put_entity_sqlite(&cs, &li, &indexes, "users/alice", "app/user", "alice");

        let ctx = make_find_ctx(entity_ecf::cbor_map! {
            "type_filter" => entity_ecf::text("app/user"),
            "include_entities" => entity_ecf::bool_val(true)
        });
        let result = handler.handle(&ctx).await.unwrap();
        assert_eq!(result.status, STATUS_OK);
        assert_eq!(result.result.entity_type, entity_types::TYPE_ENVELOPE);
        let val: ciborium::Value = ciborium::from_reader(result.result.data.as_slice()).unwrap();
        let map = val.as_map().unwrap();
        let has_included = map.iter().any(|(k, _)| k.as_text() == Some("included"));
        assert!(has_included, "envelope should contain included entities");
    }
}
