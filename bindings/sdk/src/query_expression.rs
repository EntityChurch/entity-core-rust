//! ⭐ **A `system/query/expression`, built in one place** (`-09-h` step 4 C1). The shell's `query`
//! and `count`, the browser's query console and every host that asks `system/query` build the
//! same value; this is its one encoder, over the published descriptor's members.
//!
//! ⛔ **One value, one encoding**: a member not set is **absent**, never an empty string, `null`
//! or `false`. A text member set to `""` is not set: an empty `type_filter` is no filter, and
//! sending it would ask for entities of the type `""`. `include_entities` is written only when
//! true.
//!
//! The descriptor's `field_filters`, `order_by` and `descending` have no setter yet; adding one is
//! additive (the fields are private).

use entity_ecf::{text, Value};
use entity_entity::Entity;

use crate::SdkError;
use entity_hash::Hash;

/// The entity type a query expression is sent as.
pub const TYPE_QUERY_EXPRESSION: &str = "system/query/expression";

/// A query for `system/query`'s `find` and `count`. Build with the setters, send
/// [`to_entity`](Self::to_entity).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QueryExpression {
    type_filter: Option<String>,
    path_prefix: Option<String>,
    path_filter: Option<String>,
    ref_filter: Option<Hash>,
    limit: Option<u64>,
    cursor: Option<String>,
    include_entities: bool,
}

/// `None` for an empty string: an empty text member is not set.
fn non_empty(s: impl Into<String>) -> Option<String> {
    Some(s.into()).filter(|s| !s.is_empty())
}

impl QueryExpression {
    /// Matches everything the caller may read.
    pub fn new() -> Self {
        Self::default()
    }

    /// Entities of this type. `""` sets nothing.
    #[must_use]
    pub fn type_filter(mut self, entity_type: impl Into<String>) -> Self {
        self.type_filter = non_empty(entity_type);
        self
    }

    /// Paths under this prefix. `""` sets nothing.
    #[must_use]
    pub fn path_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.path_prefix = non_empty(prefix);
        self
    }

    /// Paths matching this pattern. `""` sets nothing.
    #[must_use]
    pub fn path_filter(mut self, pattern: impl Into<String>) -> Self {
        self.path_filter = non_empty(pattern);
        self
    }

    /// Entities that reference this hash (a `system/hash`: algorithm byte and digest).
    #[must_use]
    pub fn ref_filter(mut self, hash: Hash) -> Self {
        self.ref_filter = Some(hash);
        self
    }

    /// At most this many matches on a page, as sent; the handler's own ceiling still applies.
    #[must_use]
    pub fn limit(mut self, limit: u64) -> Self {
        self.limit = Some(limit);
        self
    }

    /// The next page: the `cursor` a previous answer returned. `""` sets nothing.
    #[must_use]
    pub fn cursor(mut self, cursor: impl Into<String>) -> Self {
        self.cursor = non_empty(cursor);
        self
    }

    /// Carry the matched entities in the answer, not only their paths and hashes.
    #[must_use]
    pub fn include_entities(mut self, include: bool) -> Self {
        self.include_entities = include;
        self
    }

    /// The `system/query/expression` entity. ECF sorts the members; each unset one is absent.
    pub fn to_entity(&self) -> Result<Entity, SdkError> {
        let mut m: Vec<(Value, Value)> = Vec::new();
        let mut put_text = |k: &str, v: &Option<String>| {
            if let Some(v) = v {
                m.push((text(k), text(v)));
            }
        };
        put_text("type_filter", &self.type_filter);
        put_text("path_prefix", &self.path_prefix);
        put_text("path_filter", &self.path_filter);
        put_text("cursor", &self.cursor);
        if let Some(h) = self.ref_filter {
            m.push((text("ref_filter"), Value::Bytes(h.to_bytes())));
        }
        if let Some(n) = self.limit {
            m.push((text("limit"), Value::Integer(n.into())));
        }
        if self.include_entities {
            m.push((text("include_entities"), Value::Bool(true)));
        }
        Entity::new(TYPE_QUERY_EXPRESSION, entity_ecf::to_ecf(&Value::Map(m)))
            .map_err(|e| SdkError::HandlerError(format!("query expression: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn members(e: &Entity) -> Vec<String> {
        let v: Value = ciborium::from_reader(e.data.as_slice()).unwrap();
        v.as_map()
            .unwrap()
            .iter()
            .map(|(k, _)| k.as_text().unwrap().to_string())
            .collect()
    }

    #[test]
    fn an_empty_expression_is_an_empty_map_of_the_expression_type() {
        let e = QueryExpression::new().to_entity().unwrap();
        assert_eq!(e.entity_type, TYPE_QUERY_EXPRESSION);
        assert_eq!(e.data, entity_ecf::to_ecf(&Value::Map(vec![])));
    }

    /// ⛔ An empty text member and `include_entities(false)` are absent, never `""` or `false`.
    #[test]
    fn an_unset_member_is_absent_never_empty() {
        let e = QueryExpression::new()
            .type_filter("")
            .path_prefix("")
            .path_filter("")
            .cursor("")
            .include_entities(false)
            .to_entity()
            .unwrap();
        assert!(members(&e).is_empty(), "{:?}", members(&e));
    }

    #[test]
    fn every_set_member_is_written_under_its_descriptor_name() {
        let h = Entity::new("app/x", entity_ecf::to_ecf(&text("x")))
            .unwrap()
            .content_hash;
        let e = QueryExpression::new()
            .type_filter("app/note")
            .path_prefix("/p/app/")
            .path_filter("/p/app/*")
            .ref_filter(h)
            .limit(10)
            .cursor("c1")
            .include_entities(true)
            .to_entity()
            .unwrap();
        let mut got = members(&e);
        got.sort();
        assert_eq!(
            got,
            [
                "cursor",
                "include_entities",
                "limit",
                "path_filter",
                "path_prefix",
                "ref_filter",
                "type_filter"
            ]
        );
        let v: Value = ciborium::from_reader(e.data.as_slice()).unwrap();
        let rf = v
            .as_map()
            .unwrap()
            .iter()
            .find(|(k, _)| k.as_text() == Some("ref_filter"))
            .map(|(_, v)| v.as_bytes().unwrap().clone())
            .unwrap();
        assert_eq!(rf.len(), 33, "a system/hash is a 33-byte bstr");
        assert_eq!(rf, h.to_bytes());
    }
}
