//! The structural check `validate` runs (core §3.10: *"a required field
//! absent, or a field not of its declared type"*), descending what a member
//! declares: a record type (its fields merged through `extends`), `array_of`,
//! `map_of` and `union_of` (`ENTITY-NATIVE-TYPE-SYSTEM` §6, §7.3;
//! `ENTITY-CBOR-ENCODING` §7.6).
//!
//! ⛔ **A failure inside a member is reported under the TOP-LEVEL member's
//! name, never a dotted path** (`PROPOSAL-POST-0.8.4-M` M3): a `map_of` key may
//! hold `.`, and the core's answer is that the member is not of its declared
//! type. Where inside it failed goes in `reason`, which is never compared.
//!
//! ⛔ **Bounded, and every bound fails closed.** The definitions are loaded
//! once, before the walk ([`load_type_graph`], at most [`MAX_TYPES`]); a name
//! that did not load is *not resolved*, which refuses as the top-level type
//! does. The walk is synchronous over that graph, an `extends` cycle refuses,
//! and validation that needs more than [`MAX_DEPTH`] levels refuses rather than
//! recursing. Before this the check descended nothing: a string where a record
//! was declared answered `valid: true`.
//!
//! ⛔ **A LEVEL IS WHAT `-M` Amendment 2 §10.3 SAYS IT IS, AND NOTHING ELSE**:
//! *"one step of resolution or descent: an `extends` link followed, or a
//! `type_ref` followed into a nested value"*. An array element, a map value and
//! a record member are not levels. This counted exactly those (each element and
//! member one level, `extends` none), so a type nesting itself through
//! `array_of` failed at about 32 records and a 65-link `extends` chain passed:
//! one input, two answers against go (go `-10-b` §5 defects 3 and 5).

use std::collections::{HashMap, HashSet};

use ciborium::Value;
use entity_ecf::ValueExt;

/// The levels `validate` descends, exactly (`ENTITY-NATIVE-TYPE-SYSTEM` §15.3
/// as core `PROPOSAL-POST-0.8.4-M` Amendment 2 §10.3 makes it a MUST for
/// `validate`; *provisional: build 64*). A level is an `extends` link followed,
/// or a `type_ref` followed into a record; the count runs along one path from
/// the entity's own type. A value whose validation needs a 65th level is not
/// satisfied: a violation naming the top-level member it was under, never a
/// pass.
pub(crate) const MAX_DEPTH: usize = 64;

/// §10.3's default `key_type` (`ENTITY-NATIVE-TYPE-SYSTEM` §4.2's `key_type`
/// row and §7.3's key arm: *"`field_spec.key_type or "primitive/string"`"*).
const DEFAULT_KEY_TYPE: &str = "primitive/string";

/// The fault a 65th level reports (§10.3).
fn too_deep() -> String {
    format!(
        "validation descends deeper than {MAX_DEPTH} levels (ENTITY-NATIVE-TYPE-SYSTEM §15.3; \
         -M Am. 2 §10.3)"
    )
}

/// The most type definitions one `validate` loads. A name past it is not
/// resolved, so a type graph wider than this refuses rather than passing.
pub(crate) const MAX_TYPES: usize = 256;

/// Type definitions by name, as loaded: `None` is a name that did not resolve.
pub(crate) type TypeGraph = HashMap<String, Option<Value>>;

fn is_primitive(name: &str) -> bool {
    name.starts_with("primitive/")
}

/// Every type name a definition refers to — its `extends` and each
/// `type_ref` in its field specs, however nested.
pub(crate) fn referenced_types(def: &Value, out: &mut Vec<String>) {
    if let Some(parent) = def.get("extends").and_then(|v| v.as_text()) {
        out.push(parent.to_string());
    }
    if let Some(fields) = def.get("fields").and_then(|v| v.as_map()) {
        for (_, spec) in fields {
            spec_refs(spec, out);
        }
    }
}

fn spec_refs(spec: &Value, out: &mut Vec<String>) {
    // A `map_of`'s `key_type` is part of the declared type (§10.4), so it is
    // loaded with the rest: a key type left out of the graph is *not resolved*.
    for key in ["type_ref", "key_type"] {
        if let Some(name) = spec.get(key).and_then(|v| v.as_text()) {
            out.push(name.to_string());
        }
    }
    for key in ["array_of", "map_of"] {
        if let Some(inner) = spec.get(key) {
            spec_refs(inner, out);
        }
    }
    if let Some(variants) = spec.get("union_of").and_then(|v| v.as_array()) {
        for v in variants {
            spec_refs(v, out);
        }
    }
}

/// Load, through `resolve`, every definition reachable from `root`, at most
/// [`MAX_TYPES`]. `Err` is a read that failed (K-41), never *not resolved*.
pub(crate) async fn load_type_graph<F, Fut, E>(root: &str, resolve: F) -> Result<TypeGraph, E>
where
    F: Fn(String) -> Fut,
    Fut: std::future::Future<Output = Result<Option<Value>, E>>,
{
    let mut graph = TypeGraph::new();
    let mut queue = vec![root.to_string()];
    while let Some(name) = queue.pop() {
        if is_primitive(&name) || graph.contains_key(&name) {
            continue;
        }
        if graph.len() >= MAX_TYPES {
            break;
        }
        let def = resolve(name.clone()).await?;
        if let Some(def) = def.as_ref() {
            referenced_types(def, &mut queue);
        }
        graph.insert(name, def);
    }
    Ok(graph)
}

/// A record's merged field specs, by name.
pub(crate) type Fields = Vec<(String, Value)>;

/// What a named type is, structurally.
enum Shape {
    /// It is (or extends) this primitive, and is checked as it (NTS §5.5.2,
    /// §5.5.3: a structured primitive's fields describe the bytes, not a map).
    Primitive(String),
    /// A record: its fields, merged through `extends` — none, for a named
    /// type that declares no fields.
    ///
    /// ⛔ **A fieldless named type is a bare record, never an open slot**
    /// (`ENTITY-NATIVE-TYPE-SYSTEM` §2.8; `-M` Amendment 1 §9.5 (d)): its
    /// slot holds a map, so `5` there is not of its declared type. This was an
    /// `Open` shape that checked nothing, and answered `valid: true`.
    Record(Vec<(String, Value)>),
}

/// `name`'s shape, resolved through its `extends` chain starting `level`
/// levels deep, and the level after every link followed (each is one, §10.3).
fn shape_of(name: &str, graph: &TypeGraph, level: usize) -> Result<(Shape, usize), String> {
    if is_primitive(name) {
        return Ok((Shape::Primitive(name.to_string()), level));
    }
    let mut level = level;
    let mut fields: Vec<(String, Value)> = Vec::new();
    let mut seen: HashSet<&str> = HashSet::new();
    let mut current = name;
    loop {
        if !seen.insert(current) {
            return Err(format!("circular extends at {current}"));
        }
        let def = graph
            .get(current)
            .and_then(|d| d.as_ref())
            .ok_or_else(|| format!("type not resolved: {current}"))?;
        if let Some(own) = def.get("fields").and_then(|v| v.as_map()) {
            for (k, spec) in own {
                let Some(k) = k.as_text() else { continue };
                if !fields.iter().any(|(n, _)| n == k) {
                    fields.push((k.to_string(), spec.clone()));
                }
            }
        }
        match def.get("extends").and_then(|v| v.as_text()) {
            Some(parent) => {
                // The link to a primitive is a link too: 65 links above
                // `primitive/uint` is a 65th level (VIOLATION-FIELD-6).
                level += 1;
                if level > MAX_DEPTH {
                    return Err(format!("type {name}: {}", too_deep()));
                }
                if is_primitive(parent) {
                    return Ok((Shape::Primitive(parent.to_string()), level));
                }
                current = parent;
            }
            None => break,
        }
    }
    fields.sort_by(|a, b| a.0.cmp(&b.0));
    Ok((Shape::Record(fields), level))
}

/// A whole value against a named type — the top level's check for a type that
/// is (or extends) a primitive, whose `data` is that primitive.
pub(crate) fn check_named(value: &Value, name: &str, graph: &TypeGraph) -> Result<(), String> {
    check_shape(value, name, graph, 0)
}

/// The merged fields of a record type, for the top level's per-member pass
/// (empty for a fieldless one, whose data is still a map), with the level its
/// members are checked at — the entity's own type's `extends` links; the top
/// record itself is not a descent (§10.3). `Ok(None)` for a type that is (or
/// extends) a primitive, checked whole.
pub(crate) fn record_fields(
    name: &str,
    graph: &TypeGraph,
) -> Result<Option<(Fields, usize)>, String> {
    match shape_of(name, graph, 0)? {
        (Shape::Record(fields), level) => Ok(Some((fields, level))),
        (Shape::Primitive(_), _) => Ok(None),
    }
}

/// One member of a record against its field spec: absent, present-null on an
/// optional member, or a value of its declared type. `Ok` when it conforms.
pub(crate) fn check_member(
    value: Option<&Value>,
    spec: &Value,
    graph: &TypeGraph,
    level: usize,
) -> Result<(), String> {
    let optional = spec
        .get("optional")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    match value {
        // NTS §7.2: an absent member with a `default` is valid.
        None if optional || spec.get("default").is_some() => Ok(()),
        None => Err("required field missing".to_string()),
        // Core §2.4: a present null on an optional member is valid and is
        // read as absent.
        Some(Value::Null) if optional => Ok(()),
        Some(v) => check_value(v, spec, graph, level),
    }
}

/// A value against a field spec (NTS §7.3), `level` levels deep. Only a
/// `type_ref` adds a level (§10.3, §12), whatever it reaches: an array
/// element, a map key or value and a union variant are checked at the level
/// they are under.
fn check_value(value: &Value, spec: &Value, graph: &TypeGraph, level: usize) -> Result<(), String> {
    if let Some(name) = spec.get("type_ref").and_then(|v| v.as_text()) {
        return check_type_ref(value, name, graph, level);
    }
    if let Some(element) = spec.get("array_of") {
        let Value::Array(items) = value else {
            return Err("declared an array, not an array".to_string());
        };
        for (i, item) in items.iter().enumerate() {
            check_value(item, element, graph, level).map_err(|e| format!("element {i}: {e}"))?;
        }
        return Ok(());
    }
    if let Some(element) = spec.get("map_of") {
        let Value::Map(entries) = value else {
            return Err("declared a map, not a map".to_string());
        };
        // ⛔ **The keys are descended too** (`-M` Amendment 2 §10.4: *"`map_of`
        // (its keys and its values)"*; NTS §7.3's key arm). They were never
        // read: a text key under `key_type: primitive/uint` answered `valid:
        // true` (VIOLATION-FIELD-7).
        let key_type = spec
            .get("key_type")
            .and_then(|v| v.as_text())
            .unwrap_or(DEFAULT_KEY_TYPE);
        for (i, (k, v)) in entries.iter().enumerate() {
            check_key(k, key_type, graph, level)
                .map_err(|e| format!("key {i}: declared key_type {key_type}: {e}"))?;
            check_value(v, element, graph, level).map_err(|e| format!("entry {i}: {e}"))?;
        }
        return Ok(());
    }
    if let Some(variants) = spec.get("union_of").and_then(|v| v.as_array()) {
        if variants.is_empty() {
            return Ok(());
        }
        // NTS §7.3.1: the first variant that matches wins.
        if variants
            .iter()
            .any(|variant| check_value(value, variant, graph, level).is_ok())
        {
            return Ok(());
        }
        return Err("matches no union_of variant".to_string());
    }
    // A `type_param` left unresolved, or a spec declaring nothing: no check.
    Ok(())
}

/// A map key against its `key_type`: a primitive, or a type extending one
/// (NTS §4.2: *"`key_type` MUST reference a concrete primitive type or a type
/// that extends a concrete primitive"*), its `extends` links counted as levels.
/// A `key_type` that is a record is satisfied by no key; one that does not
/// resolve is not satisfied (`-M` Amendment 1 §9.5 (b)).
fn check_key(key: &Value, key_type: &str, graph: &TypeGraph, level: usize) -> Result<(), String> {
    match shape_of(key_type, graph, level)? {
        (Shape::Primitive(p), _) => check_primitive(key, &p),
        (Shape::Record(_), _) => Err(format!(
            "{key_type} is a record, and a key_type must be a primitive or extend one"
        )),
    }
}

/// A value reached by following a `type_ref`. ⛔ **The `type_ref` itself is a
/// level, whatever it reaches** (`-M` Am. 4 §12, Am. 5 §13): a member declared
/// with a type `N` `extends` links above a primitive takes `1 + N` levels, so
/// 63 links is exactly 64 and 64 links is one past (VIOLATION-FIELD-6). It
/// was counted only into a record, so a primitive-derived type got one free.
fn check_type_ref(
    value: &Value,
    name: &str,
    graph: &TypeGraph,
    level: usize,
) -> Result<(), String> {
    let level = level + 1;
    if level > MAX_DEPTH {
        return Err(format!("declared {name}: {}", too_deep()));
    }
    check_shape(value, name, graph, level)
}

/// `value` against `name`'s shape, `level` levels deep, the type's `extends`
/// links counted on from there.
fn check_shape(value: &Value, name: &str, graph: &TypeGraph, level: usize) -> Result<(), String> {
    match shape_of(name, graph, level)? {
        (Shape::Primitive(p), _) => check_primitive(value, &p),
        (Shape::Record(fields), level) => {
            let Value::Map(entries) = value else {
                return Err(format!(
                    "declared {name}, a record, but the value is not a map"
                ));
            };
            for (member, spec) in &fields {
                let v = entries
                    .iter()
                    .find(|(k, _)| k.as_text() == Some(member.as_str()))
                    .map(|(_, v)| v);
                check_member(v, spec, graph, level).map_err(|e| format!("member {member}: {e}"))?;
            }
            Ok(())
        }
    }
}

/// `ENTITY-CBOR-ENCODING` §7.6.1: the CBOR major type, strictly — integer
/// types reject floats and `primitive/float` rejects integers.
fn check_primitive(value: &Value, primitive: &str) -> Result<(), String> {
    let ok = match primitive {
        "primitive/any" => true,
        "primitive/string" => matches!(value, Value::Text(_)),
        "primitive/bytes" => matches!(value, Value::Bytes(_)),
        "primitive/uint" => {
            matches!(value, Value::Integer(i) if u64::try_from(i128::from(*i)).is_ok())
        }
        "primitive/int" => {
            matches!(value, Value::Integer(i) if i64::try_from(i128::from(*i)).is_ok())
        }
        "primitive/float" => matches!(value, Value::Float(_)),
        "primitive/bool" => matches!(value, Value::Bool(_)),
        "primitive/null" => matches!(value, Value::Null),
        other => return Err(format!("type not resolved: {other}")),
    };
    if ok {
        Ok(())
    } else {
        Err(format!("declared {primitive}, the value is not one"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(s: &str) -> Value {
        Value::Text(s.into())
    }
    fn map(entries: Vec<(&str, Value)>) -> Value {
        Value::Map(entries.into_iter().map(|(k, v)| (text(k), v)).collect())
    }

    /// ⛔ An `extends` cycle is refused, never walked: the bound fails closed.
    #[test]
    fn an_extends_cycle_refuses_rather_than_looping() {
        let mut graph = TypeGraph::new();
        graph.insert(
            "a".into(),
            Some(map(vec![("name", text("a")), ("extends", text("b"))])),
        );
        graph.insert(
            "b".into(),
            Some(map(vec![("name", text("b")), ("extends", text("a"))])),
        );
        let err = check_named(&map(vec![]), "a", &graph).unwrap_err();
        assert!(err.contains("circular"), "{err}");
    }

    /// ⛔ A value nested past [`MAX_DEPTH`] through a self-referencing record
    /// is refused, never a pass and never a stack overflow.
    #[test]
    fn a_value_nested_past_the_bound_refuses() {
        let mut graph = TypeGraph::new();
        graph.insert(
            "node".into(),
            Some(map(vec![
                ("name", text("node")),
                (
                    "fields",
                    map(vec![(
                        "next",
                        map(vec![
                            ("type_ref", text("node")),
                            ("optional", Value::Bool(true)),
                        ]),
                    )]),
                ),
            ])),
        );
        let mut v = map(vec![]);
        for _ in 0..(MAX_DEPTH + 4) {
            v = map(vec![("next", v)]);
        }
        let err = check_named(&v, "node", &graph).unwrap_err();
        assert!(err.contains("deeper"), "{err}");
        // Control: a shallow chain of the same type conforms.
        let mut shallow = map(vec![]);
        for _ in 0..3 {
            shallow = map(vec![("next", shallow)]);
        }
        check_named(&shallow, "node", &graph).expect("a shallow chain conforms");
    }
}
