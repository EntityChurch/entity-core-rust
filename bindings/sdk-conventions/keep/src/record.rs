//! **The keep declaration** (keeping §8.3): `app/keep/declaration` at
//! `/{keeper}/keeps/{kind}/{subject}/{from}`. Which of them `keep` wrote is not in the tree: it is the
//! keeper's mark ([`crate::marks`], §9.4).

use entity_ecf::{bytes as ecf_bytes, text, to_ecf, uinteger, Value};
use entity_entity::Entity;
use entity_hash::Hash;

/// The declaration's type.
pub const DECLARATION_TYPE: &str = "app/keep/declaration";

/// The root every declaration is bound under: `/{keeper}/keeps/`.
pub fn keeps_prefix(keeper: &str) -> String {
    format!("/{keeper}/keeps/")
}

/// Every declaration of `kind`: `/{keeper}/keeps/{kind}/`.
pub fn kind_prefix(keeper: &str, kind: &str) -> String {
    format!("/{keeper}/keeps/{kind}/")
}

/// Where the declaration of `(kind, subject, from)` is bound. Derived from its own three keys, so
/// asking twice binds one path and any host reconstructs it (§8.3).
pub fn declaration_path(keeper: &str, kind: &str, subject: &str, from: &str) -> String {
    format!("/{keeper}/keeps/{kind}/{subject}/{from}")
}

/// ⛔ **One path segment, as §8.3 binds it**: never empty, never `.` or `..`, no `/`. A kind is also
/// kebab-case (`[a-z0-9-]`).
pub fn valid_segment(s: &str) -> bool {
    !s.is_empty() && s != "." && s != ".." && !s.contains('/')
}

/// A kind's name: kebab-case, one segment.
pub fn valid_kind(s: &str) -> bool {
    valid_segment(s)
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// **What a keeper keeps, from whom, under whose authority** (§8.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Declaration {
    pub kind: String,
    pub subject: String,
    pub from: String,
    /// The capability armed at the call (§8.4): the caller's, or for the keeper's own act a root
    /// capability the keeper issued itself over the pass (§9.3).
    pub authority: Hash,
    /// How the subject was reached, as typed or scanned. Display only.
    pub via: Option<String>,
    /// ms since epoch, the declaring host's clock. Shown, and orders nothing.
    pub since: u64,
}

impl Declaration {
    /// The entity, with its keys in ECF order (by length, then bytes).
    pub fn to_entity(&self) -> Result<Entity, String> {
        let mut m = Vec::with_capacity(6);
        if let Some(via) = &self.via {
            m.push((text("via"), text(via.clone())));
        }
        m.push((text("from"), text(self.from.clone())));
        m.push((text("kind"), text(self.kind.clone())));
        m.push((text("since"), uinteger(self.since)));
        m.push((text("subject"), text(self.subject.clone())));
        m.push((text("authority"), ecf_bytes(self.authority.to_bytes())));
        Entity::new(DECLARATION_TYPE, to_ecf(&Value::Map(m)))
            .map_err(|e| format!("declaration: {e}"))
    }

    /// Read a declaration. Its keys are checked here; that they equal the path's is [`Self::at`]'s.
    pub fn from_entity(e: &Entity) -> Result<Declaration, String> {
        if e.entity_type != DECLARATION_TYPE {
            return Err(format!(
                "expected {DECLARATION_TYPE}, got {}",
                e.entity_type
            ));
        }
        let value: Value =
            ciborium::from_reader(e.data.as_slice()).map_err(|e| format!("cbor: {e}"))?;
        let map = match &value {
            Value::Map(m) => m,
            _ => return Err("a declaration is a map".into()),
        };
        let field = |k: &str| {
            map.iter()
                .find(|(key, _)| matches!(key, Value::Text(t) if t == k))
                .map(|(_, v)| v)
        };
        let txt = |k: &str| match field(k) {
            Some(Value::Text(t)) => Ok(t.clone()),
            _ => Err(format!("a declaration has no `{k}`")),
        };
        let authority = match field("authority") {
            Some(Value::Bytes(b)) => {
                Hash::from_bytes(b).map_err(|e| format!("authority: {e:?}"))?
            }
            _ => return Err("a declaration has no `authority`".into()),
        };
        let since = match field("since") {
            Some(Value::Integer(i)) => {
                u64::try_from(*i).map_err(|_| "since is not a uint".to_string())?
            }
            _ => return Err("a declaration has no `since`".into()),
        };
        let via = match field("via") {
            Some(Value::Text(t)) => Some(t.clone()),
            _ => None,
        };
        let d = Declaration {
            kind: txt("kind")?,
            subject: txt("subject")?,
            from: txt("from")?,
            authority,
            via,
            since,
        };
        if !valid_kind(&d.kind) || !valid_segment(&d.subject) || !valid_segment(&d.from) {
            return Err("a declaration's kind, subject or from is not one path segment".into());
        }
        Ok(d)
    }

    /// ⛔ **The declaration bound at `path`, only when its three keys are the path's** (§8.3). A record
    /// whose data and path disagree is not a keep (`KEEP-ONE-6`).
    pub fn at(keeper: &str, path: &str, e: &Entity) -> Result<Declaration, String> {
        let d = Self::from_entity(e)?;
        if declaration_path(keeper, &d.kind, &d.subject, &d.from) != path {
            return Err(format!(
                "the declaration at {path} names another kind, subject or source"
            ));
        }
        Ok(d)
    }

    /// Where this declaration is bound on `keeper`.
    pub fn path(&self, keeper: &str) -> String {
        declaration_path(keeper, &self.kind, &self.subject, &self.from)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d() -> Declaration {
        Declaration {
            kind: "repository".into(),
            subject: "entity-browser-rust".into(),
            from: "2KPublisher".into(),
            authority: Hash::compute("test/authority", b"authority"),
            via: Some("entitychurch.org".into()),
            since: 1_766_000_000_000,
        }
    }

    #[test]
    fn a_declaration_reads_back_as_written() {
        let e = d().to_entity().unwrap();
        assert_eq!(Declaration::from_entity(&e).unwrap(), d());
        let none = Declaration { via: None, ..d() };
        assert_eq!(
            Declaration::from_entity(&none.to_entity().unwrap()).unwrap(),
            none
        );
    }

    #[test]
    fn a_declaration_whose_keys_are_not_its_paths_is_not_a_keep() {
        let e = d().to_entity().unwrap();
        let right = d().path("K");
        assert!(Declaration::at("K", &right, &e).is_ok());
        let wrong = declaration_path("K", "repository", "another", "2KPublisher");
        assert!(Declaration::at("K", &wrong, &e).is_err());
        assert!(Declaration::at("L", &right, &e).is_err());
    }

    #[test]
    fn a_kind_is_one_kebab_case_segment() {
        assert!(valid_kind("repository"));
        assert!(valid_kind("app-catalog"));
        assert!(!valid_kind("Repository"));
        assert!(!valid_kind("a/b"));
        assert!(!valid_kind(""));
        assert!(!valid_segment(".."));
    }
}
