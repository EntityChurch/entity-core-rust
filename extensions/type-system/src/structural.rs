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
//! and a value nested deeper than [`MAX_DEPTH`] refuses rather than recursing.
//! Before this the check descended nothing: a string where a record was
//! declared answered `valid: true`.

use std::collections::{HashMap, HashSet};

use ciborium::Value;
use entity_ecf::ValueExt;

/// The deepest a value is descended (each array element, map value and record
/// member is one level). Deeper is a violation, never a pass.
pub(crate) const MAX_DEPTH: usize = 64;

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
    if let Some(name) = spec.get("type_ref").and_then(|v| v.as_text()) {
        out.push(name.to_string());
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

fn shape_of(name: &str, graph: &TypeGraph) -> Result<Shape, String> {
    if is_primitive(name) {
        return Ok(Shape::Primitive(name.to_string()));
    }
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
            Some(parent) if is_primitive(parent) => {
                return Ok(Shape::Primitive(parent.to_string()))
            }
            Some(parent) => current = parent,
            None => break,
        }
    }
    fields.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(Shape::Record(fields))
}

/// A whole value against a named type — the top level's check for a type that
/// is (or extends) a primitive, whose `data` is that primitive.
pub(crate) fn check_named(value: &Value, name: &str, graph: &TypeGraph) -> Result<(), String> {
    check_type_ref(value, name, graph, 0)
}

/// The merged fields of a record type, for the top level's per-member pass
/// (empty for a fieldless one, whose data is still a map); `Ok(None)` for a
/// type that is (or extends) a primitive, checked whole.
pub(crate) fn record_fields(
    name: &str,
    graph: &TypeGraph,
) -> Result<Option<Vec<(String, Value)>>, String> {
    match shape_of(name, graph)? {
        Shape::Record(fields) => Ok(Some(fields)),
        Shape::Primitive(_) => Ok(None),
    }
}

/// One member of a record against its field spec: absent, present-null on an
/// optional member, or a value of its declared type. `Ok` when it conforms.
pub(crate) fn check_member(
    value: Option<&Value>,
    spec: &Value,
    graph: &TypeGraph,
    depth: usize,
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
        Some(v) => check_value(v, spec, graph, depth),
    }
}

/// A value against a field spec (NTS §7.3).
fn check_value(value: &Value, spec: &Value, graph: &TypeGraph, depth: usize) -> Result<(), String> {
    if depth > MAX_DEPTH {
        return Err(format!("nested deeper than {MAX_DEPTH} levels"));
    }
    if let Some(name) = spec.get("type_ref").and_then(|v| v.as_text()) {
        return check_type_ref(value, name, graph, depth);
    }
    if let Some(element) = spec.get("array_of") {
        let Value::Array(items) = value else {
            return Err("declared an array, not an array".to_string());
        };
        for (i, item) in items.iter().enumerate() {
            check_value(item, element, graph, depth + 1)
                .map_err(|e| format!("element {i}: {e}"))?;
        }
        return Ok(());
    }
    if let Some(element) = spec.get("map_of") {
        let Value::Map(entries) = value else {
            return Err("declared a map, not a map".to_string());
        };
        for (i, (_, v)) in entries.iter().enumerate() {
            check_value(v, element, graph, depth + 1).map_err(|e| format!("entry {i}: {e}"))?;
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
            .any(|variant| check_value(value, variant, graph, depth).is_ok())
        {
            return Ok(());
        }
        return Err("matches no union_of variant".to_string());
    }
    // A `type_param` left unresolved, or a spec declaring nothing: no check.
    Ok(())
}

fn check_type_ref(
    value: &Value,
    name: &str,
    graph: &TypeGraph,
    depth: usize,
) -> Result<(), String> {
    match shape_of(name, graph)? {
        Shape::Primitive(p) => check_primitive(value, &p),
        Shape::Record(fields) => {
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
                check_member(v, spec, graph, depth + 1)
                    .map_err(|e| format!("member {member}: {e}"))?;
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
