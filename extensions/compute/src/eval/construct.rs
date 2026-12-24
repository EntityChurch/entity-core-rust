//! Entity construction and field access: `compute/field`, `compute/construct`.
//!
//! `eval_field` reads a single field from an entity- or map-typed value.
//! `eval_construct` builds a new entity from `entity_type` and a `fields`
//! map of hash-referenced sub-expressions; field ordering follows the ECF
//! canonical sort (length, then lexical) so the produced bytes are stable
//! across implementations.

use ciborium::Value;
use entity_ecf::ValueExt;
use entity_entity::Entity;

use crate::types::*;

use super::{
    canonical_sorted_pairs, eval_hash_ref, eval_hash_ref_placed, evaluate_placed, EvalContext,
};

pub(super) fn eval_field(
    data: &Value,
    scope: &Scope,
    budget: &mut Budget,
    ctx: &mut EvalContext<'_>,
) -> ComputeValue {
    let name = match data_str(data, "name") {
        Some(n) => n,
        None => {
            return ComputeError::InvalidExpression("compute/field missing 'name'".into())
                .to_value()
        }
    };

    // The target AS PLACED: a member is taken out of it.
    let target = eval_hash_ref_placed(data, "entity", "field target", scope, budget, ctx);
    if target.is_error() {
        return target;
    }

    extract_field(&name, &target)
}

/// Extract a single field from a target value.
///
/// **v3.19c α + N3 ruling (arch `6e73d3d`), and the road (COMPUTE road draft
/// Amendment 1 §9.1).** Two cases:
///
///   1. **Placed** — a record `compute/construct` built in *this* evaluation,
///      reached by a road that kept it as placed ([`PlacedValue`]): the field
///      as it was placed — a `ComputeValue::Entity` for an entity-valued
///      field, so `field(field(construct(…),"inner"),"name")` composes, and a
///      closure **with exactly the road it had** (*"taking it out again
///      (`compute/field`, …) gives back exactly the road it had"*).
///
///   2. **Anything else** — read from the tree, received over the wire,
///      hand-built outside compute, **or byte-identical to a placed record**:
///      per N3 the bare data — `Primitive(Bytes(<hash>))` for an entity-valued
///      field; the caller follows the ref via an explicit
///      `compute/lookup/hash`. **No shape-sniffing, no auto-resolve
///      heuristic**, and ⛔ **no table keyed by content hash**: one handed a
///      record from the tree, and a bare hash equal to a placed record's, that
///      record's members — its closures' roads and environments with them
///      (*"A record that arrived as data yields values that came as data"*;
///      *the road is kept, never recomputed from a hash `[MUST]`*).
fn extract_field(name: &str, target: &ComputeValue) -> ComputeValue {
    if let ComputeValue::Placed(placed) = target {
        if let Some(member) = placed.field(name) {
            return member;
        }
    }
    let target = target.settled();

    // Case 2 — read-back / hand-built: return the bare data per N3.
    let raw = match target {
        ComputeValue::Entity(e) => {
            let entity_data = match decode_data(e) {
                Some(d) => d,
                None => {
                    return ComputeError::TypeMismatch(
                        "Field access requires an entity with decodable data".into(),
                    )
                    .to_value()
                }
            };
            match entity_data.get(name) {
                Some(v) => v.clone(),
                None => {
                    return ComputeError::NotFound(format!("Field not found: {}", name)).to_value()
                }
            }
        }
        ComputeValue::Primitive(Value::Map(_)) => match target.as_primitive().unwrap().get(name) {
            Some(v) => v.clone(),
            None => return ComputeError::NotFound(format!("Field not found: {}", name)).to_value(),
        },
        _ => {
            return ComputeError::TypeMismatch(
                "Field access requires an entity with data, got non-entity value".into(),
            )
            .to_value()
        }
    };

    // Return raw value as-is (Primitive). The caller follows a `system/hash`
    // field via explicit `compute/lookup/hash`; we do NOT shape-sniff bytes
    // length nor try to resolve a hash heuristically (N3).
    ComputeValue::Primitive(raw)
}

/// Evaluate `compute/index` (§2.2). Returns the element at the (evaluated)
/// `index` of the (evaluated) `array`. Pure, core, override-prohibited.
/// - Negative or out-of-range index → `index_out_of_range`.
/// - `null` or non-array `array` → `type_mismatch`.
pub(super) fn eval_index(
    data: &Value,
    scope: &Scope,
    budget: &mut Budget,
    ctx: &mut EvalContext<'_>,
) -> ComputeValue {
    // The array AS PLACED: an element is taken out of it.
    let array_val = eval_hash_ref_placed(data, "array", "index array", scope, budget, ctx);
    if array_val.is_error() {
        return array_val;
    }
    let index_val = eval_hash_ref(data, "index", "index index", scope, budget, ctx);
    if index_val.is_error() {
        return index_val;
    }

    let items = match array_value_as_slice(array_val.settled()) {
        Some(items) => items,
        None => {
            return ComputeError::TypeMismatch("compute/index requires array operand".into())
                .to_value()
        }
    };

    let idx_i128 = match index_val.as_i128() {
        Some(i) => i,
        None => {
            return ComputeError::TypeMismatch("compute/index requires integer index".into())
                .to_value()
        }
    };

    if idx_i128 < 0 {
        return ComputeError::IndexOutOfRange(format!(
            "negative index {} (no from-end indexing)",
            idx_i128
        ))
        .to_value();
    }
    let len = items.len() as i128;
    if idx_i128 >= len {
        return ComputeError::IndexOutOfRange(format!("index {} >= length {}", idx_i128, len))
            .to_value();
    }

    // ⛔ An element a data position of §3.5 placed comes out as placed — a
    // closure with the road it had (COMPUTE road draft Am. 1 §9.1, *taking it
    // out again (`compute/index`, …)*); any other array's element is its bare
    // value (N3).
    if let ComputeValue::Placed(placed) = &array_val {
        if let Some(member) = placed.items().and_then(|m| m.get(idx_i128 as usize)) {
            return member.clone();
        }
    }
    ComputeValue::Primitive(items[idx_i128 as usize].clone())
}

/// Evaluate `compute/length` (§2.2). Returns the element count of the
/// (evaluated) `array`. Pure, core, override-prohibited.
/// - Empty array → `0`.
/// - `null` or non-array → `type_mismatch`.
pub(super) fn eval_length(
    data: &Value,
    scope: &Scope,
    budget: &mut Budget,
    ctx: &mut EvalContext<'_>,
) -> ComputeValue {
    let array_val = eval_hash_ref(data, "array", "length array", scope, budget, ctx);
    if array_val.is_error() {
        return array_val;
    }

    let items = match array_value_as_slice(&array_val) {
        Some(items) => items,
        None => {
            return ComputeError::TypeMismatch("compute/length requires array operand".into())
                .to_value()
        }
    };

    ComputeValue::Primitive(entity_ecf::integer(items.len() as i64))
}

/// Borrow the inner slice if the value is a CBOR array (`null` and any other
/// type return `None`, which the caller turns into `type_mismatch`).
fn array_value_as_slice(value: &ComputeValue) -> Option<&[Value]> {
    match value {
        ComputeValue::Primitive(Value::Array(items)) => Some(items),
        _ => None,
    }
}

pub(super) fn eval_construct(
    data: &Value,
    scope: &Scope,
    budget: &mut Budget,
    ctx: &mut EvalContext<'_>,
) -> ComputeValue {
    let entity_type = match data_str(data, "entity_type") {
        Some(t) => t,
        None => {
            return ComputeError::InvalidExpression(
                "compute/construct missing 'entity_type'".into(),
            )
            .to_value()
        }
    };

    let fields = match data_hash_map(data, "fields") {
        Some(f) => f,
        None => {
            return ComputeError::InvalidExpression("compute/construct missing 'fields'".into())
                .to_value()
        }
    };

    let sorted_fields = canonical_sorted_pairs(&fields);

    // v3.19c α + N3 ruling (arch 6e73d3d): each field is encoded into its
    // bare V7 §1.4 form for the materialized data — entity-/closure-/error-
    // valued fields → bare `system/hash` byte string (with the referenced
    // entity ensured resident in the content store); primitive/record →
    // inline; a `Uint` (numeric-cast → uint result) materializes as its
    // non-negative magnitude, CBOR major type 0 (§2.2 rule 10's exception,
    // F-1). The materialized entity is byte-identical to a hand-built
    // (`Entity::new`) equivalent. (The in-flight fields below still strip the
    // ephemeral cast *tag* per rule 11 — the tag governs downstream unsigned
    // ops, not the materialized encoding.)
    //
    // Alongside the materialized form, this loop **also keeps the original
    // typed `ComputeValue` per field**, on the value it returns
    // ([`PlacedValue`]). That's what `extract_field` reads when an in-flight
    // chain like `field(field(construct(…),"inner"),"name")` composes — it
    // finds the original `ComputeValue::Entity` for "inner" typed, not the
    // bare hash bytes. Any other record — re-read later, read from the tree,
    // or byte-identical — navigates by its bare data, and the caller follows a
    // hash via `compute/lookup/hash` (N3: no shape-sniff, no auto-resolve).
    let mut result_fields: Vec<(Value, Value)> = Vec::new();
    let mut in_flight_fields: std::collections::HashMap<String, ComputeValue> =
        std::collections::HashMap::new();
    for (name, hash) in &sorted_fields {
        let target = match ctx.resolve_or_error(hash, &format!("construct field {}", name)) {
            Ok(e) => e,
            Err(err) => return err,
        };
        // The field's value AS PLACED: it is kept so (N1's construct boundary).
        let value = evaluate_placed(&target, scope, budget, ctx);
        if value.is_error() {
            return value;
        }
        let cbor_val = encode_construct_field_bare(&value, ctx);
        // Strip the ephemeral cast tag at the binding boundary (§2.2 rule 11)
        // so the in-flight typed value matches the materialized one.
        in_flight_fields.insert(name.clone(), crate::types::strip_cast_tag(value));
        result_fields.push((Value::Text(name.clone()), cbor_val));
    }

    let result_data = Value::Map(result_fields);
    let data_bytes = entity_ecf::to_ecf(&result_data);

    let materialized = match Entity::new(&entity_type, data_bytes) {
        Ok(e) => e,
        Err(err) => {
            return ComputeError::InvalidExpression(format!("Failed to create entity: {}", err))
                .to_value()
        }
    };
    // Make the just-constructed entity resident in the content store so the
    // hash is dedup-stable with a hand-built equivalent (this is what makes
    // `lookup/hash` work after the eval boundary).
    let _ = ctx.content_store.put(materialized.clone());
    ctx.encountered
        .insert(materialized.content_hash, materialized.clone());
    // §4.2: a construct this evaluation materialized is one it created, with
    // the kind of the frame that materialized it.
    ctx.record_created(materialized.content_hash);
    // ⛔ The original typed field values RIDE THE VALUE (v3.19c α + N3; the
    // road, COMPUTE road draft Am. 1 §9.1): `field` on this value gives each
    // back as placed, a closure with its road. Never a table keyed by the
    // record's hash, which a byte-identical record from the tree would match.
    // Where the evaluation settles it — a result, a store, a dispatch — it is
    // `materialized`, and a re-read navigates via bare V7 §1.4.
    ComputeValue::Placed(PlacedValue::record(materialized, in_flight_fields))
}

/// Encode a single construct field's evaluated value into its bare V7 §1.4
/// form: entity / closure / error → bare `system/hash` content reference
/// (the entity's `content_hash` bytes — algorithm || digest, variable-length
/// per V7 §1.2; entity made resident in the content store); primitive /
/// record → inlined bare CBOR; `Uint` materializes as its non-negative
/// magnitude (CBOR major type 0) per §2.2 rule 10's exception (F-1).
///
/// This is the "materialize-at-encode" half of v3.19c α — the constructed
/// entity's data fields are bare per V7 §1.4 from the moment of construction,
/// so the constructed entity's `content_hash` equals the hand-built equivalent
/// (`Entity::new` + the same encoded data) byte-for-byte.
fn encode_construct_field_bare(value: &ComputeValue, ctx: &mut EvalContext<'_>) -> Value {
    match value {
        // Materialized as its settled form (a record by hash, an array inline).
        ComputeValue::Placed(p) => encode_construct_field_bare(p.settled(), ctx),
        ComputeValue::Entity(e) => {
            // V7 §1.4: entity references are `system/hash` byte strings. Make
            // the entity resident so navigation can resolve it.
            let _ = ctx.content_store.put(e.clone());
            ctx.encountered.insert(e.content_hash, e.clone());
            Value::Bytes(e.content_hash.to_bytes().to_vec())
        }
        ComputeValue::Closure(c) => {
            let e = c.to_entity();
            let h = e.content_hash;
            let _ = ctx.content_store.put(e.clone());
            ctx.encountered.insert(h, e);
            Value::Bytes(h.to_bytes().to_vec())
        }
        ComputeValue::Error(err) => {
            let e = err.to_entity();
            let h = e.content_hash;
            let _ = ctx.content_store.put(e.clone());
            ctx.encountered.insert(h, e);
            Value::Bytes(h.to_bytes().to_vec())
        }
        ComputeValue::Primitive(v) => v.clone(),
        ComputeValue::Uint(u) => {
            // §2.2 rule 10's exception (F-1): a value produced by
            // `numeric-cast → uint` materializes as its non-negative magnitude
            // — CBOR major type 0 (`0x1b ff…ff` for u64::MAX), never
            // signed-canonical. The cast's value-conversion and its major-0
            // encoding *always* apply, including through materialization into a
            // construct field, not only in flight. Encoding `*u as i64` here
            // collapsed 2⁶⁴−1 back to `-1` (major 1), making the cast a no-op at
            // the materialization boundary and silently diverging the
            // content-hash. Matches `to_result_entity` and `compute_value_to_cbor`.
            Value::Integer(ciborium::value::Integer::from(*u))
        }
    }
}
