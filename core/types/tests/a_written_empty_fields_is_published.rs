//! ⛔ **A type's `fields` member is published exactly as its home writes it**
//! (core §9.5, `-C` Am. 5 row 57). A home that writes `fields: {}` publishes
//! `{}`; one that writes no `fields` publishes none. Absent and `{}` are two
//! content hashes, and `ENTITY-CBOR-ENCODING` §4.1 Rule 6 forbids dropping a
//! written `{}`.
//!
//! The encoder used to write `fields` only when non-empty, so both homes that
//! write `{}` were published without it — the same defect arch ruled at go. A
//! census that compares decoded shapes cannot see it; only the bytes (or the
//! hash) can, which is what these rows assert.
//!
//! ⭐ **The set is CLOSED**: every core type with no fields is enumerated, and
//! exactly these two write `{}`. A new zero-field type has to say which it is.

use entity_types::core_types::all_core_types;

/// The homes that write `fields: {}`: NTS §4.9 and CONTINUATION §2.6.
const WRITES_EMPTY_FIELDS: [&str; 2] = [
    "system/deletion-marker",
    "system/continuation/abandon-request",
];

fn published_fields(name: &str) -> Option<entity_ecf::Value> {
    let def = all_core_types()
        .into_iter()
        .find(|d| d.name == name)
        .unwrap_or_else(|| panic!("{name} is not a core type"));
    let entity = def.to_entity().expect("type definition encodes");
    let value: entity_ecf::Value =
        ciborium::from_reader(entity.data.as_slice()).expect("published data decodes");
    let entity_ecf::Value::Map(entries) = value else {
        panic!("{name}: published data is not a map");
    };
    entries
        .into_iter()
        .find(|(k, _)| *k == entity_ecf::text("fields"))
        .map(|(_, v)| v)
}

#[test]
fn a_home_that_writes_empty_fields_publishes_them() {
    for name in WRITES_EMPTY_FIELDS {
        assert_eq!(
            published_fields(name),
            Some(entity_ecf::Value::Map(Vec::new())),
            "{name}'s home writes `fields: {{}}`; the published type must carry it",
        );
    }
}

#[test]
fn a_home_that_writes_no_fields_publishes_none() {
    let mut empty = Vec::new();
    for def in all_core_types() {
        if !def.fields.is_empty() {
            continue;
        }
        empty.push(def.name.clone());
        if WRITES_EMPTY_FIELDS.contains(&def.name.as_str()) {
            continue;
        }
        assert_eq!(
            published_fields(&def.name),
            None,
            "{} writes no `fields`; publishing `{{}}` changes its hash",
            def.name,
        );
    }
    for name in WRITES_EMPTY_FIELDS {
        assert!(
            empty.iter().any(|n| n == name),
            "{name} is expected to have no fields",
        );
    }
}
