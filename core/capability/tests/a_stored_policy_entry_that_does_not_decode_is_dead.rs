//! ⛔ **-F Amendment 3 F12: what is bound at a policy path and does not decode
//! as a policy entry is DEAD** (`entity_capability::read_stored_policy_entry`,
//! the one reading both readers of a policy path call).
//!
//! The readers' own rows drive the consequence (`f12_*` at the handshake and at
//! `request`); this file pins the classification, one input per way an entry
//! can fail to decode, and the two `null`s that are absent rather than
//! undecodable (§1.3).

use entity_capability::{
    encode_grant_entry, read_stored_policy_entry, GrantEntry, IdScope, PathScope,
    PolicyEntryReading, StoredPolicyEntry,
};
use entity_ecf::{text, Value};
use entity_entity::Entity;
use entity_hash::Hash;
use entity_types::TYPE_CAP_POLICY_ENTRY;

fn grant() -> GrantEntry {
    GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec!["/*/*".into()]),
        operations: IdScope::new(vec!["get".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }
}

fn grants() -> (Value, Value) {
    (
        text("grants"),
        Value::Array(vec![encode_grant_entry(&grant()).unwrap()]),
    )
}

fn entry(fields: Vec<(Value, Value)>) -> Entity {
    Entity::new(
        TYPE_CAP_POLICY_ENTRY,
        entity_ecf::to_ecf(&Value::Map(fields)),
    )
    .unwrap()
}

fn uint(n: u64) -> Value {
    Value::Integer(n.into())
}

#[test]
fn every_way_an_entry_fails_to_decode_is_dead() {
    let ttl = (text("ttl_ms"), uint(60_000));
    let cases: Vec<(&str, Entity, Option<u64>)> = vec![
        (
            "another type",
            Entity::new("app/other", entry(vec![grants()]).data).unwrap(),
            None,
        ),
        (
            "data that is not CBOR",
            Entity::new(TYPE_CAP_POLICY_ENTRY, vec![0xff, 0x00]).unwrap(),
            None,
        ),
        (
            "data that is not a map",
            Entity::new(TYPE_CAP_POLICY_ENTRY, entity_ecf::to_ecf(&text("x"))).unwrap(),
            None,
        ),
        ("no `grants`", entry(vec![ttl.clone()]), Some(60_000)),
        (
            "`grants: null` (a required field)",
            entry(vec![(text("grants"), Value::Null), ttl.clone()]),
            Some(60_000),
        ),
        (
            "`grants` not an array",
            entry(vec![(text("grants"), text("all"))]),
            None,
        ),
        (
            "a `grants` element that is not a grant",
            entry(vec![(text("grants"), Value::Array(vec![uint(7)]))]),
            None,
        ),
        (
            "`ttl_ms` not a uint",
            entry(vec![grants(), (text("ttl_ms"), text("1h"))]),
            None,
        ),
        (
            "`expires_at` not a uint",
            entry(vec![
                grants(),
                (text("expires_at"), text("soon")),
                ttl.clone(),
            ]),
            Some(60_000),
        ),
        (
            "`minted_under` a text string",
            entry(vec![
                grants(),
                (text("minted_under"), text("not a hash")),
                ttl,
            ]),
            Some(60_000),
        ),
        (
            "`minted_under` bytes that are not a system/hash",
            entry(vec![
                grants(),
                (text("minted_under"), Value::Bytes(vec![1, 2, 3])),
            ]),
            None,
        ),
    ];
    for (what, entity, ttl_ms) in cases {
        assert_eq!(
            read_stored_policy_entry(&entity),
            PolicyEntryReading::Undecodable { ttl_ms },
            "{what} does not decode as a policy entry: dead, keeping only a `ttl_ms` \
             that still reads"
        );
    }
}

#[test]
fn a_null_optional_field_is_absent_and_the_entry_decodes() {
    let link = Hash::compute("system/capability/token", b"T");
    assert_eq!(
        read_stored_policy_entry(&entry(vec![
            grants(),
            (text("minted_under"), Value::Null),
            (text("ttl_ms"), Value::Null),
            (text("expires_at"), Value::Null),
        ])),
        PolicyEntryReading::Entry(StoredPolicyEntry {
            grants: vec![grant()],
            ttl_ms: None,
            expires_at: None,
            minted_under: None,
        }),
        "`null` on an optional field is absent (§1.3), never undecodable"
    );
    assert_eq!(
        read_stored_policy_entry(&entry(vec![
            grants(),
            (text("minted_under"), Value::Bytes(link.to_bytes().to_vec())),
            (text("ttl_ms"), uint(0)),
            (text("expires_at"), uint(9)),
        ])),
        PolicyEntryReading::Entry(StoredPolicyEntry {
            grants: vec![grant()],
            ttl_ms: Some(0),
            expires_at: Some(9),
            minted_under: Some(link),
        }),
        "CONTROL: every field present and well-typed decodes"
    );
    assert_eq!(
        read_stored_policy_entry(&entry(vec![(text("grants"), Value::Array(vec![]))])),
        PolicyEntryReading::Entry(StoredPolicyEntry {
            grants: vec![],
            ttl_ms: None,
            expires_at: None,
            minted_under: None,
        }),
        "`grants: []` is the withdrawal form, an entry"
    );
}
