//! The v3.24 collection primitives — `range` / `group-by` / `concat` / `assoc`
//! (EXTENSION-COMPUTE §3.5 "The v3.24 collection primitives"), carrying the
//! v3.25 corner rulings (C-1…C-4) and the v3.26 contained-error boundary form.
//!
//! All four are **MUST-given-COMPUTE** (§10.1): they produce boundary bytes, so
//! a peer that computes a different result is divergent, not merely slower.
//! They are evaluated internally within the evaluator (the §3.5 SHOULD),
//! alongside `map`/`filter`/`fold`, and their args types are spec-pinned.
//!
//! # Error-as-value flow-through is §7.2's, not a rule of its own (v3.25)
//!
//! §3.5's table applies §7.2's short-circuit `[MUST]` — which binds *"all
//! expression types that **consume values**"* — position by position, and its
//! SA-9 `store` worked example settles the other side (*"a builtin's write
//! payload is not a consumed operand"*):
//!
//! | Primitive  | Position          | Class                                  | Behaviour |
//! |------------|-------------------|----------------------------------------|-----------|
//! | `range`    | `n`               | consumed — read to size the array       | short-circuit |
//! | `group-by` | derived key       | consumed — compared to assign a group   | short-circuit |
//! | `group-by` | element           | copied into `members`                   | **contain** |
//! | `assoc`    | `index`           | consumed — read to position the write   | short-circuit |
//! | `assoc`    | `value`           | placed into the output (the SA-9 case)  | **contain** |
//! | `concat`   | each `collection` | consumed — its length is read to copy   | short-circuit |
//! | `concat`   | element           | copied into the output                  | **contain** |
//! | `map`      | output element    | placed into the output, never read      | **contain** |
//! | `filter`   | predicate result  | consumed — read for truthiness (§4.5)   | short-circuit |
//! | `fold`     | final accumulator | returned, never read                    | **contain** |
//!
//! The discriminator is the *position*, never the primitive: `assoc`'s `index`
//! and `assoc`'s `value` are the same operation and opposite outcomes, so a
//! uniform per-primitive rule fails exactly one of them (corpus CV-4b vs CV-4a).
//!
//! The last three rows are C-11 Corner 1, ruled 2026-08-21; `map`/`filter`/`fold`
//! predate the §3.5 table and were never in it. See `crate::builtins`, which is
//! where they are evaluated.
//!
//! # The v3.26 contained form
//!
//! Where the table says **contain**, the error is present in the value when
//! that value crosses a materialization boundary (§2.3 N1, scoped v3.26). It
//! materializes **code-only** — content-hashed over `code` alone per §2.4 — and
//! is referenced by a **bare `system/hash`** like any other entity-valued
//! element. Code-only is load-bearing and not tidiness: a contained `message`
//! would fork the containing array's bytes across two conformant peers on a
//! string no spec pins. [`contained_element`] is the single site that does it.
//!
//! **The contained set is defined by a rule, not by a count** — C-11 Corner 1's
//! D2 *replaced* the v3.26 sentence "the contained set is exactly three
//! positions" rather than incrementing it, because an enumeration written at the
//! width of one table is wrong again at the next primitive (it already was: it
//! was taken over the four v3.25 collection primitives, and `map`/`filter`/`fold`
//! predate that table):
//!
//! > A position is **contained** when the primitive **places** the value without
//! > reading it, and **consumed** when the primitive reads it to decide control
//! > flow, ordering, membership, or a write location. A new primitive adds rows
//! > to the table by applying the rule, not by amending the count.
//!
//! Today that rule's extension is the five contained positions above. An error
//! reaching materialization from anywhere *else* — a top-level result, a
//! `compute/construct` field scalar, a scope-binding scalar, an arithmetic
//! operand, `if`'s condition — is the §4.1 defect it has always been, and every
//! one of those sites short-circuits it upstream (`ComputeValue::is_error` is
//! kind-based, so the minted and SA-1 value forms are one fact). Arch's words on
//! the ruling: *"add the carve-out, not remove the guard."*
//!
//! **And the rule that makes all of this well-posed is §2.4's, restated as D1:**
//! a `compute/error` behaves identically regardless of how it was produced.
//! "Minted" vs "value-form" is an in-flight representation, which §2.4 already
//! declares implementation-private — so no disposition anywhere may be decided
//! by which one arrived. That is why every predicate here keys on kind or on
//! `code`, never on the `ComputeValue` variant.

use std::collections::HashMap;

use ciborium::Value;
use entity_ecf::ValueExt;
use entity_entity::Entity;
use entity_hash::Hash;

use crate::builtins::{
    apply_closure_to_value, compute_value_element, elements_as_placed, eval_ref, eval_ref_placed,
    extract_closure, PlacedList,
};
use crate::eval::EvalContext;
use crate::types::*;

// ---------------------------------------------------------------------------
// The v3.26 contained-value boundary
// ---------------------------------------------------------------------------

/// Encode an evaluated value for placement **into an array** — the bare V7 §1.4
/// form, with the v3.26 contained-`compute/error` carve-out.
///
/// Entity-, closure- and error-valued elements become a bare `system/hash`
/// byte string and the referent is made resident in the content store, so the
/// reference is followable (`compute/lookup/hash`) rather than dangling.
/// Primitives inline; a `Uint` keeps CBOR major type 0 per §2.2 rule 10's
/// exception, matching `encode_construct_field_bare`.
///
/// **The error arms are the v3.26 carve-out and they re-canonicalize.** Both
/// in-language error forms funnel to `code`-only bytes: a minted
/// `ComputeValue::Error` via [`ComputeError::to_entity`], and the SA-1 value
/// form (a `compute/error` entity that evaluated *successfully* — an authored
/// literal, or a lookup onto a stored error) via [`materialize_error_value`].
/// The second arm is the one that bites: an SA-1 error carries the diagnostic
/// `message`, so referencing it by its **own** `content_hash` would put an
/// unpinned prose string into the containing array's identity.
pub(crate) fn contained_element(value: &ComputeValue, ctx: &mut EvalContext<'_>) -> Value {
    match value {
        // Its materialized form; the members ride the array as placed.
        ComputeValue::Placed(p) => contained_element(p.settled(), ctx),
        // v3.26 contained form — minted error, already code-only by construction.
        ComputeValue::Error(err) => store_ref(err.to_entity(), ctx),
        // v3.26 contained form — SA-1 value form, re-canonicalized to code-only.
        ComputeValue::Entity(e) if e.entity_type == TYPE_ERROR => {
            store_ref(materialize_error_value(e), ctx)
        }
        ComputeValue::Entity(e) => store_ref(e.clone(), ctx),
        ComputeValue::Closure(c) => store_ref(c.to_entity(), ctx),
        ComputeValue::Primitive(v) => v.clone(),
        ComputeValue::Uint(u) => Value::Integer(ciborium::value::Integer::from(*u)),
    }
}

/// Make `entity` resident and return the bare `system/hash` reference to it.
fn store_ref(entity: Entity, ctx: &mut EvalContext<'_>) -> Value {
    let h = entity.content_hash;
    let _ = ctx.content_store.put(entity.clone());
    ctx.encountered.insert(h, entity);
    Value::Bytes(h.to_bytes().to_vec())
}

/// The referent of a bare V7 §1.4 array element, if this evaluation is the one
/// that put it there.
///
/// Our in-flight arrays are `Vec<Value>` — an entity element is *already*
/// materialized to its bare `system/hash`, so the element's entity **type** is
/// only recoverable by looking the reference up. `concat`'s element-type-match
/// check (§3.5) needs that type, and its error-transparency clause needs to
/// know whether the referent is a `compute/error`. Go keeps typed values inside
/// its collection arrays and reads the type directly; this is the same fact,
/// reached the way our representation allows.
///
/// **Registry-identity resolution only — NOT the N3-forbidden shape sniff.**
/// The lookup is confined to the per-eval `encountered` registry and the
/// envelope `included` map: hashes *this* evaluation materialized or was handed
/// pre-authorized. It never consults the content store, so an arbitrary byte
/// payload cannot be re-read as an entity by looking like a hash, and nothing
/// is auto-resolved *into* the value — the element is copied through
/// byte-for-byte either way. ⚠ It answers a TYPE by hash, never a value or a
/// road: a placed element's members ride the array itself (`PlacedList`).
fn referent_type(v: &Value, ctx: &EvalContext<'_>) -> Option<String> {
    let Value::Bytes(bytes) = v else {
        return None;
    };
    let h = Hash::from_bytes(bytes).ok()?;
    ctx.encountered
        .get(&h)
        .or_else(|| ctx.included.get(&h))
        .map(|e| e.entity_type.clone())
}

/// Whether an already-materialized array element is a contained `compute/error`.
fn element_is_error(v: &Value, ctx: &EvalContext<'_>) -> bool {
    referent_type(v, ctx).as_deref() == Some(TYPE_ERROR)
}

/// Classify an element for `concat`'s element-type-match check.
///
/// `int`/`uint` collapse to one `integer` tag — they are annotations, not
/// distinct value types (§2.2's cross-impl ruling), so a `numeric-cast` result
/// does not make an otherwise-uniform array heterogeneous.
fn element_type_tag(v: &Value, ctx: &EvalContext<'_>) -> String {
    match v {
        Value::Null => "null".to_string(),
        Value::Bool(_) => "bool".to_string(),
        Value::Integer(_) => "integer".to_string(),
        Value::Float(_) => "float".to_string(),
        Value::Text(_) => "string".to_string(),
        Value::Array(_) => "array".to_string(),
        Value::Map(_) => "record".to_string(),
        Value::Bytes(_) => match referent_type(v, ctx) {
            Some(t) => format!("entity:{}", t),
            None => "bytes".to_string(),
        },
        _ => "unknown".to_string(),
    }
}

// ---------------------------------------------------------------------------
// Shared argument helpers
// ---------------------------------------------------------------------------

/// Evaluate a **consumed** (steering) arg: an error-as-value short-circuits
/// (§7.2). This is the disposition for `range`'s `n`, `assoc`'s `index`,
/// `concat`'s `collections`, and `group-by`'s derived key.
fn consumed_arg(
    data: &Value,
    key: &str,
    label: &str,
    scope: &Scope,
    budget: &mut Budget,
    ctx: &mut EvalContext<'_>,
) -> Result<ComputeValue, ComputeValue> {
    let value = eval_ref(data, key, label, scope, budget, ctx);
    if value.is_error() {
        return Err(value);
    }
    Ok(value)
}

/// Evaluate a consumed `collection` arg and require an array: its elements AS
/// PLACED ([`elements_as_placed`]), for a collection an element is taken out
/// of and handed on.
fn consumed_collection_placed(
    data: &Value,
    key: &str,
    label: &str,
    op: &str,
    scope: &Scope,
    budget: &mut Budget,
    ctx: &mut EvalContext<'_>,
) -> Result<Vec<ComputeValue>, ComputeValue> {
    let value = eval_ref_placed(data, key, label, scope, budget, ctx);
    if value.is_error() {
        return Err(value);
    }
    elements_as_placed(&value).ok_or_else(|| {
        ComputeError::TypeMismatch(format!(
            "{}: {} must be an array, got {}",
            op,
            key,
            value_kind(&value)
        ))
        .to_value()
    })
}

fn value_kind(v: &ComputeValue) -> &'static str {
    match v {
        ComputeValue::Placed(p) => value_kind(p.settled()),
        ComputeValue::Primitive(Value::Null) => "null",
        ComputeValue::Primitive(Value::Bool(_)) => "bool",
        ComputeValue::Primitive(Value::Integer(_)) => "integer",
        ComputeValue::Primitive(Value::Float(_)) => "float",
        ComputeValue::Primitive(Value::Text(_)) => "string",
        ComputeValue::Primitive(Value::Bytes(_)) => "bytes",
        ComputeValue::Primitive(Value::Array(_)) => "array",
        ComputeValue::Primitive(Value::Map(_)) => "record",
        ComputeValue::Primitive(_) => "value",
        ComputeValue::Entity(_) => "entity",
        ComputeValue::Closure(_) => "closure",
        ComputeValue::Error(_) => "error",
        ComputeValue::Uint(_) => "integer",
    }
}

// ---------------------------------------------------------------------------
// range (§3.5, v3.25 C-3)
// ---------------------------------------------------------------------------

/// `range(n)` → `[0 … n-1]`, empty when `n` is `0`. **Single-argument form
/// only** — a start offset is expressed inside the lambda, not as a second
/// parameter.
///
/// **A negative `n`, or an `n` exceeding the maximum representable array
/// length, is `count_out_of_range` `[MUST, v3.25]`** — *not* `type_mismatch`
/// (§2.2: `int`/`uint` are annotations, so an out-of-domain magnitude is not a
/// type error) and *not* clamped to `[]`: `n` is a loop bound, so a silent
/// empty propagates through every downstream `map`/`filter`/`fold` and yields a
/// well-formed wrong answer carrying no error.
pub(crate) fn dispatch_range(
    data: &Value,
    scope: &Scope,
    budget: &mut Budget,
    ctx: &mut EvalContext<'_>,
) -> ComputeValue {
    let n_val = match consumed_arg(data, "n", "range n", scope, budget, ctx) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let n = match n_val.as_i128() {
        Some(n) => n,
        None => {
            return ComputeError::TypeMismatch(format!(
                "range: n must be an integer, got {}",
                value_kind(&n_val)
            ))
            .to_value()
        }
    };
    if n < 0 || n > i64::MAX as i128 {
        return ComputeError::CountOutOfRange(format!(
            "range: n must be non-negative and representable, got {}",
            n
        ))
        .to_value();
    }
    // Charge the budget per produced element so range(huge) exhausts rather
    // than OOMs — the same per-element cost map/filter/fold already pay
    // through their per-`evaluate` decrement.
    let n = n as u64;
    if n > budget.operations {
        return ComputeError::BudgetExhausted.to_value();
    }
    budget.operations -= n;

    let out: Vec<Value> = (0..n as i64).map(entity_ecf::integer).collect();
    ComputeValue::Primitive(Value::Array(out))
}

// ---------------------------------------------------------------------------
// group-by (§3.5, v3.25 C-1)
// ---------------------------------------------------------------------------

/// `group-by(collection, fn)` applies `fn` to each element to derive a key and
/// returns the elements grouped by that key in **one pass**.
///
/// **The result is an array of `system/compute/group{key, members}`
/// `[MUST, v3.25]`** — the key is part of the result and is not dropped,
/// because the shapes this primitive exists to serve (a histogram, a bucketed
/// aggregation, a router) are unreadable without their labels. Within a group,
/// elements retain input index order; groups are ordered by **first appearance
/// of their key**, not by key sort order (which would need a total order over
/// arbitrary key types this extension does not define).
///
/// Key **equality** is byte-identity over the canonical ECF encoding of the
/// derived key — the protocol's own value identity, defined for every key type
/// `fn` may return.
///
/// A `compute/error` **key** short-circuits even though the key now has an
/// output position: grouping by an error would make its message string
/// structurally load-bearing, so two failures worded differently would become
/// two groups and one reworded message would change the result's shape. The
/// *elements*, by contrast, are copied into `members` and contain.
pub(crate) fn dispatch_group_by(
    data: &Value,
    scope: &Scope,
    budget: &mut Budget,
    ctx: &mut EvalContext<'_>,
) -> ComputeValue {
    let items = match consumed_collection_placed(
        data,
        "collection",
        "group-by collection",
        "group-by",
        scope,
        budget,
        ctx,
    ) {
        Ok(v) => v,
        Err(e) => return e,
    };
    // As placed: a closure an array held is taken out with its road.
    let fn_val = eval_ref_placed(data, "fn", "group-by fn", scope, budget, ctx);
    if fn_val.is_error() {
        return fn_val;
    }
    let closure = match extract_closure(&fn_val) {
        Some(c) => c,
        None => {
            return ComputeError::TypeMismatch("group-by: fn must be a closure".into()).to_value()
        }
    };

    let mut order: Vec<Vec<u8>> = Vec::new();
    let mut members: HashMap<Vec<u8>, PlacedList> = HashMap::new();
    let mut keys: HashMap<Vec<u8>, (Value, ComputeValue)> = HashMap::new();

    for item in &items {
        let key_val = apply_closure_to_value(&closure, item, scope, budget, ctx);
        // §3.5: the derived key is a CONSUMED position — it is compared to
        // assign a group, so an error key short-circuits.
        if key_val.is_error() {
            return key_val;
        }
        let key_cbor = contained_element(&key_val, ctx);
        let key_bytes = entity_ecf::to_ecf(&key_cbor);
        if !members.contains_key(&key_bytes) {
            order.push(key_bytes.clone());
            keys.insert(key_bytes.clone(), (key_cbor, key_val));
        }
        // `members` is a data position: each element as it was placed.
        members
            .entry(key_bytes)
            .or_default()
            .push(compute_value_element(item), item.clone());
    }

    let mut out = PlacedList::default();
    for key_bytes in &order {
        let (Some(list), Some((key_cbor, key_val))) =
            (members.remove(key_bytes), keys.remove(key_bytes))
        else {
            continue;
        };
        let group_data = entity_ecf::cbor_map! {
            "key" => key_cbor,
            "members" => Value::Array(list.materialized().to_vec())
        };
        let group = match Entity::new(TYPE_GROUP, entity_ecf::to_ecf(&group_data)) {
            Ok(e) => e,
            Err(err) => {
                return ComputeError::InvalidExpression(format!("group-by: build group: {}", err))
                    .to_value()
            }
        };
        let element = store_ref(group.clone(), ctx);
        // ⛔ In flight the group is a record with its members AS PLACED (go's
        // `constructedValue`; COMPUTE road draft Am. 1 §9.1, `members` being
        // one of §3.5's data positions): `field(group, "members")` gives the
        // array back as placed, a closure in it with its road. It stands in
        // the result as its bare hash, as it always did.
        let mut fields = HashMap::new();
        fields.insert("key".to_string(), key_val);
        fields.insert("members".to_string(), list.into_value());
        out.push(
            element,
            ComputeValue::Placed(PlacedValue::record(group, fields)),
        );
    }
    out.into_value()
}

// ---------------------------------------------------------------------------
// concat (§3.5, v3.25 C-4)
// ---------------------------------------------------------------------------

/// `concat(...collections)` joins arrays **order-preserving, one level** — it
/// does not flatten recursively. `concat()` is the empty array; `concat(a)` is
/// `a`. Element types MUST match; a mismatch is a `type_mismatch`
/// **error-as-value**, not a fault.
///
/// **A `compute/error` element is type-transparent to that check
/// `[MUST, v3.25]`**: it neither matches nor mismatches, and flows through
/// untouched. Per §1.5 an error is *"the same model as NaN propagation in IEEE
/// 754"* — a poisoned value **of** the array's element type, not a value of a
/// different type — and §7.2 scopes `concat` to consuming its `collections`,
/// never their elements, so inspecting elements for errors is the one behaviour
/// it must not have.
pub(crate) fn dispatch_concat(
    data: &Value,
    scope: &Scope,
    budget: &mut Budget,
    ctx: &mut EvalContext<'_>,
) -> ComputeValue {
    let collections = match resolve_concat_collections(data, scope, budget, ctx) {
        Ok(c) => c,
        Err(e) => return e,
    };

    let mut out = PlacedList::default();
    let mut tag: Option<String> = None;
    for sub in collections {
        for placed in sub {
            // Each element copied through as it was placed.
            let element = compute_value_element(&placed);
            let element = &element;
            if element_is_error(element, ctx) {
                out.push(element.clone(), placed);
                continue;
            }
            let et = element_type_tag(element, ctx);
            match &tag {
                None => tag = Some(et),
                Some(t) if *t != et => {
                    return ComputeError::TypeMismatch(format!(
                        "concat: element type {:?} does not match {:?}",
                        et, t
                    ))
                    .to_value()
                }
                Some(_) => {}
            }
            out.push(element.clone(), placed);
        }
    }
    out.into_value()
}

/// Resolve `concat`'s `collections` arg into the sub-collections it names.
///
/// **One encoding, since D3.** `collections` is a *single* `system/hash` naming
/// an expression that evaluates to an array of arrays — the form
/// `compute/apply`'s `name → hash` args map produces, the form the corpus
/// carries (CV-5, CV-7c), and the form every seat's evaluator reads.
///
/// **This function previously accepted a second encoding and that is the half of
/// D3 the routing did not scope.** The pre-D3 §3.5 declared `collections` as
/// `{array_of: {type_ref: "system/hash"}}`, so we read a literal CBOR array of
/// expression hashes as well, distinguishing on the field's CBOR kind. C-11
/// Corner 2 withdraws that shape.
///
/// **Recomputed against this tree, D3 is not declaration-only here.** Arch and
/// core-go both scope it as *"declaration-only, nothing on the wire moves"* —
/// true **at go's seat**, where `builtinConcat` resolves `collections` through
/// `evalControlArg` as one arg and the literal-array form was never evaluable.
/// Here it was, so we accepted a program shape go rejects: a divergence in the
/// lenient direction, which is the fail-open one, and one no corpus vector
/// reaches because no vector authors the withdrawn shape. The delta at this seat
/// is the descriptor **plus** this branch; reported as a scope difference rather
/// than closed as written.
///
/// Refusal is now by construction rather than by a branch: a `Value::Array`
/// field is not a `system/hash`, so `eval_ref` rejects it. That is the same
/// disposition go reaches by decoding `Args` as `map[string]hash.Hash`.
///
/// The standing reason for D3 is **uniformity + arity** — the literal-array
/// shape froze `concat`'s arity at authoring time. Arch's originally-published
/// §7.1-walk derivation is **retracted** (`ROUTING-2026-08-21-h` §4a): no
/// implementation had that defect, and `apply.args` / `let.bindings` are older
/// containers of the same kind. Do not carry that argument.
fn resolve_concat_collections(
    data: &Value,
    scope: &Scope,
    budget: &mut Budget,
    ctx: &mut EvalContext<'_>,
) -> Result<Vec<Vec<ComputeValue>>, ComputeValue> {
    if data.get("collections").is_none() {
        return Err(
            ComputeError::MissingArgument("concat: missing 'collections'".into()).to_value(),
        );
    }

    // One hash naming an expression that yields an array of arrays, its
    // sub-collections and their elements AS PLACED.
    let value = eval_ref_placed(
        data,
        "collections",
        "concat collections",
        scope,
        budget,
        ctx,
    );
    if value.is_error() {
        return Err(value);
    }
    let outer = match elements_as_placed(&value) {
        Some(items) => items,
        None => {
            return Err(ComputeError::TypeMismatch(format!(
                "concat: collections must be an array of arrays, got {}",
                value_kind(&value)
            ))
            .to_value())
        }
    };
    let mut out = Vec::with_capacity(outer.len());
    for placed in outer {
        if let Some(items) = elements_as_placed(&placed) {
            out.push(items);
            continue;
        }
        let entry = compute_value_element(&placed);
        match entry {
            // **Each sub-collection is a CONSUMED position** (§7.2 — its length
            // is read in order to copy it), so an error *sub-collection*
            // short-circuits to that error. It must not be reported as
            // `type_mismatch` for "not an array": the operand did not have the
            // wrong type, it had no value at all, and answering with a local
            // complaint loses the real failure.
            //
            // Distinct from an error **element** *of* a valid sub-collection,
            // which is contained (CV-5) — same primitive, two positions,
            // opposite dispositions. Corpus discriminator: **CV-7c**, where
            // `collections` is `assoc([0], 0, E)` → `[E]`, one live error
            // sub-collection.
            //
            // Reached by `element_is_error` rather than by a type check because
            // by this point the sub-collection is already materialized to its
            // bare `system/hash`; the referent lookup is the registry-identity
            // one, never a shape sniff.
            other if element_is_error(&other, ctx) => {
                return Err(contained_error_value(&other, ctx))
            }
            other => {
                return Err(ComputeError::TypeMismatch(format!(
                    "concat: each collection must be an array, got {}",
                    element_type_tag(&other, ctx)
                ))
                .to_value())
            }
        }
    }
    Ok(out)
}

/// Recover the `compute/error` a materialized array element references, as a
/// value that can be short-circuited.
///
/// Only called after [`element_is_error`] has confirmed the referent's type, so
/// the fallback is unreachable in practice; it is written as an
/// `invalid_expression` rather than a panic because a malformed referent is a
/// program's problem, not this peer's.
fn contained_error_value(v: &Value, ctx: &EvalContext<'_>) -> ComputeValue {
    let entity = match v {
        Value::Bytes(bytes) => Hash::from_bytes(bytes)
            .ok()
            .and_then(|h| ctx.encountered.get(&h).or_else(|| ctx.included.get(&h)))
            .cloned(),
        _ => None,
    };
    match entity {
        Some(e) => ComputeValue::Entity(e),
        None => ComputeError::InvalidExpression(
            "concat: error sub-collection referent is not resolvable".into(),
        )
        .to_value(),
    }
}

// ---------------------------------------------------------------------------
// assoc (§3.5, v3.25 C-2)
// ---------------------------------------------------------------------------

/// `assoc(collection, index, value)` returns a new array identical to
/// `collection` except at `index`, which carries `value`.
///
/// **An out-of-range `index` — negative, or ≥ the collection's length — is
/// `index_out_of_range` `[MUST, v3.25]`**, the same code and the same condition
/// as `compute/index` (§2.2): one document must not answer one malformed
/// program with two codes depending on which array operation it reached.
///
/// **`assoc` MUST NOT be an implicit lowering target `[MUST]`** — `map` and
/// `fold` are never lowered onto it; this implementation performs no such
/// lowering, so there is nothing to suppress. The choice stays the author's
/// because an indexed update buys scatter at the cost of sharding.
///
/// `value` is the **data** position: it is placed into the output — the SA-9
/// `store` case — so an error-as-value there contains rather than
/// short-circuiting (§3.5, v3.26). `index` is the consumed position and its
/// opposite. Same operation, two positions, two outcomes.
pub(crate) fn dispatch_assoc(
    data: &Value,
    scope: &Scope,
    budget: &mut Budget,
    ctx: &mut EvalContext<'_>,
) -> ComputeValue {
    let items = match consumed_collection_placed(
        data,
        "collection",
        "assoc collection",
        "assoc",
        scope,
        budget,
        ctx,
    ) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let index_val = match consumed_arg(data, "index", "assoc index", scope, budget, ctx) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let idx = match index_val.as_i128() {
        Some(i) => i,
        None => {
            return ComputeError::TypeMismatch(format!(
                "assoc: index must be an integer, got {}",
                value_kind(&index_val)
            ))
            .to_value()
        }
    };
    if idx < 0 || idx >= items.len() as i128 {
        return ComputeError::IndexOutOfRange(format!(
            "assoc: index {} out of range for array of length {}",
            idx,
            items.len()
        ))
        .to_value();
    }

    // DATA position — deliberately NOT short-circuited (§3.5 flow-through),
    // and placed AS PLACED (COMPUTE road draft Am. 1 §9.1).
    let value = eval_ref_placed(data, "value", "assoc value", scope, budget, ctx);
    let element = contained_element(&value, ctx);

    let mut out = PlacedList::default();
    for (i, item) in items.into_iter().enumerate() {
        if i == idx as usize {
            out.push(element.clone(), value.clone());
        } else {
            out.push(compute_value_element(&item), item);
        }
    }
    out.into_value()
}

#[cfg(test)]
mod tests;
