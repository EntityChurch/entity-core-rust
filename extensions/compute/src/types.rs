use std::collections::BTreeMap;

use ciborium::Value;
use entity_ecf::ValueExt;
use entity_entity::Entity;
use entity_hash::Hash;

// ---------------------------------------------------------------------------
// Constants (§9.3)
// ---------------------------------------------------------------------------

pub const PEER_DEFAULT_MAX_OPS: u64 = 100_000;
pub const PEER_DEFAULT_MAX_DEPTH: u64 = 1_024;
pub const CASCADE_DEPTH_COMPUTE_FREEZE: u32 = 16;

// ---------------------------------------------------------------------------
// Expression type names (§2.1, §2.2)
// ---------------------------------------------------------------------------

pub const TYPE_LITERAL: &str = "compute/literal";
pub const TYPE_LOOKUP_SCOPE: &str = "compute/lookup/scope";
pub const TYPE_LOOKUP_TREE: &str = "compute/lookup/tree";
pub const TYPE_APPLY: &str = "compute/apply";
pub const TYPE_IF: &str = "compute/if";
pub const TYPE_LET: &str = "compute/let";
pub const TYPE_LAMBDA: &str = "compute/lambda";
pub const TYPE_ARITHMETIC: &str = "compute/arithmetic";
pub const TYPE_COMPARE: &str = "compute/compare";
pub const TYPE_LOGIC: &str = "compute/logic";
pub const TYPE_FIELD: &str = "compute/field";
pub const TYPE_CONSTRUCT: &str = "compute/construct";
pub const TYPE_INDEX: &str = "compute/index";
pub const TYPE_LENGTH: &str = "compute/length";
pub const TYPE_NUMERIC_CAST: &str = "compute/numeric-cast";
pub const TYPE_LOOKUP_HASH: &str = "compute/lookup/hash";

// Args types for collection builtins (§3.5)
pub const TYPE_MAP_ARGS: &str = "system/compute/map-args";
pub const TYPE_FILTER_ARGS: &str = "system/compute/filter-args";
pub const TYPE_FOLD_ARGS: &str = "system/compute/fold-args";
pub const TYPE_STORE_ARGS: &str = "system/compute/store-args";

// Args types for the v3.24 collection primitives (§3.5). Pinned in the spec,
// not implementation-owned — a transferable IR requires every peer to agree
// on their shape, so the §3.5 override-prohibition determinism guarantee
// extends to them.
pub const TYPE_RANGE_ARGS: &str = "system/compute/range-args";
pub const TYPE_GROUP_BY_ARGS: &str = "system/compute/group-by-args";
pub const TYPE_CONCAT_ARGS: &str = "system/compute/concat-args";
pub const TYPE_ASSOC_ARGS: &str = "system/compute/assoc-args";

/// `group-by`'s RESULT element type (§3.5, v3.25 C-1): `{key, members}`.
///
/// **A pinned type *name*, not a type-extension registration.** Per §2.3 N1
/// and §4.1's materialization rule a constructed entity is encoded by the
/// runtime kind of the evaluated value, never by the constructed type's
/// declared schema — so a peer with no type extension produces byte-identical
/// groups. The cost of the key-carrying shape is one agreed string.
pub const TYPE_GROUP: &str = "system/compute/group";

// Numeric primitive type names targeted by compute/numeric-cast `to_type` (§2.2)
pub const TYPE_PRIMITIVE_INT: &str = "primitive/int";
pub const TYPE_PRIMITIVE_UINT: &str = "primitive/uint";
pub const TYPE_PRIMITIVE_FLOAT: &str = "primitive/float";

// Value type names (§2.3, §2.4)
pub const TYPE_CLOSURE: &str = "compute/closure";
pub const TYPE_SCOPE: &str = "compute/scope";
pub const TYPE_RESULT: &str = "compute/result";
pub const TYPE_ERROR: &str = "compute/error";

// Subgraph metadata type (§2.5)
pub const TYPE_SUBGRAPH: &str = "system/compute/subgraph";

/// Check whether an entity belongs to the compute type set (§4.2 D2).
///
/// Includes expression types, value types, result/error types, and system types.
/// Used by resolve() to validate expression-graph membership.
pub fn is_compute_type(entity: &Entity) -> bool {
    is_compute_expression(entity)
        || matches!(
            entity.entity_type.as_str(),
            TYPE_CLOSURE
                | TYPE_SCOPE
                | TYPE_RESULT
                | TYPE_ERROR
                | TYPE_SUBGRAPH
                | "system/compute/install-request"
                | "system/compute/install-result"
        )
}

/// Check whether an entity is a compute expression (§4.7).
pub fn is_compute_expression(entity: &Entity) -> bool {
    matches!(
        entity.entity_type.as_str(),
        TYPE_LITERAL
            | TYPE_LOOKUP_SCOPE
            | TYPE_LOOKUP_TREE
            | TYPE_LOOKUP_HASH
            | TYPE_APPLY
            | TYPE_IF
            | TYPE_LET
            | TYPE_LAMBDA
            | TYPE_ARITHMETIC
            | TYPE_COMPARE
            | TYPE_LOGIC
            | TYPE_FIELD
            | TYPE_CONSTRUCT
            | TYPE_INDEX
            | TYPE_LENGTH
            | TYPE_NUMERIC_CAST
    )
}

// ---------------------------------------------------------------------------
// ComputeValue — evaluation result (§2.3, §2.4)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub enum ComputeValue {
    Primitive(Value),
    Entity(Entity),
    Closure(ClosureValue),
    Error(ComputeError),
    /// Ephemeral uint-cast tag (§2.2 rule 11). Produced by
    /// `compute/numeric-cast → primitive/uint` and consumed by the
    /// **immediately-following** operation: `div`/`mod`/`compare` switch to
    /// unsigned interpretation when an operand carries this tag (rule 9).
    /// `add`/`sub`/`mul` ignore the tag — they are sign-agnostic at 64-bit
    /// two's-complement (rule 8) and never branch on operand kind. The tag
    /// does NOT flow through `compute/let` bindings (rule 11 explicitly
    /// pinned: "cast at the point of unsigned use, not at the point of value
    /// definition") — `eval_let` strips it before binding.
    Uint(u64),
    /// ⛔ **In flight only, never materialized (§2.4; COMPUTE road draft
    /// Amendment 1 §9.1)**: a record `compute/construct` built, or an array a
    /// data position of §3.5 filled, carrying every member AS PLACED — a
    /// closure with its road and environment, a placed record with its own
    /// members. [`crate::eval::evaluate`] never returns one: it answers the
    /// materialized form ([`ComputeValue::settle`]), which is what this value
    /// is everywhere but where a member is taken out again. See
    /// [`PlacedValue`].
    #[doc(hidden)]
    Placed(PlacedValue),
}

/// ⛔ **What a placed value carries in flight, beside its materialized form**
/// (§4.8 as the COMPUTE road draft Amendment 1 §9.1 states it: *"The road …
/// belongs to the value in flight, wherever the evaluation places it: a scope
/// binding, a `compute/construct` field, an `apply` argument, or a data
/// position of §3.5. Placing a closure authorizes nothing, and taking it out
/// again (`compute/field`, `compute/index`, a parameter's binding,
/// `load_scope`) gives back exactly the road it had. A record that arrived as
/// data yields values that came as data."*).
///
/// **The members ride THIS value, never a table keyed by its content hash.**
/// Such a table (`EvalContext::constructed_in_flight`, withdrawn) handed a
/// byte-identical record read from the tree, and a bare hash equal to one,
/// the in-flight record's members — its closures' roads and environments
/// with them: *the road is kept, never recomputed from a hash `[MUST]`*. Two
/// records with one hash are one stored entity and two values in flight.
///
/// **In an array the members ride the array's bare element.** §3.5's data
/// positions materialize each element as it is placed (a record or a closure
/// by its bare `system/hash`), and that element is what every operation reads,
/// exactly as before; the members it carries are taken out only by the steps
/// that take a member out — `field` (a record's fields), `apply` and the
/// collection primitives' `fn` (a closure, with its road and environment),
/// `index` and iteration (an array's elements).
///
/// Private fields: only the evaluator places a value.
#[derive(Debug, Clone)]
pub struct PlacedValue {
    /// The materialized form: a record's [`ComputeValue::Entity`], an array's
    /// [`ComputeValue::Primitive`], or — standing in an array — the bare
    /// element the array holds. Never itself `Placed`.
    settled: Box<ComputeValue>,
    members: std::sync::Arc<Members>,
}

#[derive(Debug)]
enum Members {
    /// A record's fields, by name, each as it was placed.
    Fields(std::collections::HashMap<String, ComputeValue>),
    /// An array's elements, in order, each as it was placed.
    Items(Vec<ComputeValue>),
    /// A closure an array holds, with its road and environment.
    Closure(ClosureValue),
}

impl PlacedValue {
    /// A record `compute/construct` materialized as `entity`, its fields as
    /// placed.
    pub(crate) fn record(
        entity: Entity,
        fields: std::collections::HashMap<String, ComputeValue>,
    ) -> Self {
        Self {
            settled: Box::new(ComputeValue::Entity(entity)),
            members: std::sync::Arc::new(Members::Fields(fields)),
        }
    }

    /// An array materialized as `items`, its elements as placed (`placed` is
    /// as long as `items`, element for element).
    pub(crate) fn list(items: Vec<Value>, placed: Vec<ComputeValue>) -> Self {
        debug_assert_eq!(items.len(), placed.len());
        Self {
            settled: Box::new(ComputeValue::Primitive(Value::Array(items))),
            members: std::sync::Arc::new(Members::Items(placed)),
        }
    }

    /// `value` standing in an array as `element`, the bare form the array
    /// holds, carrying what `value` carries in flight; `None` for a value that
    /// carries nothing its element does not (it stands as `element` itself).
    pub(crate) fn in_array(value: &ComputeValue, element: &Value) -> Option<Self> {
        let members = match value {
            ComputeValue::Closure(c) => std::sync::Arc::new(Members::Closure(c.clone())),
            ComputeValue::Placed(p) => p.members.clone(),
            _ => return None,
        };
        Some(Self {
            settled: Box::new(ComputeValue::Primitive(element.clone())),
            members,
        })
    }

    /// The materialized form (never `Placed`).
    pub fn settled(&self) -> &ComputeValue {
        &self.settled
    }

    /// A record's field `name` as it was placed; `None` for anything else or
    /// an absent field.
    pub(crate) fn field(&self, name: &str) -> Option<ComputeValue> {
        match &*self.members {
            Members::Fields(fields) => fields.get(name).cloned(),
            _ => None,
        }
    }

    /// An array's elements as they were placed; `None` for anything else.
    pub(crate) fn items(&self) -> Option<&[ComputeValue]> {
        match &*self.members {
            Members::Items(items) => Some(items),
            _ => None,
        }
    }

    /// The closure an array holds, with its road; `None` for anything else.
    pub(crate) fn closure(&self) -> Option<&ClosureValue> {
        match &*self.members {
            Members::Closure(c) => Some(c),
            _ => None,
        }
    }
}

/// Check if a value carries an active uint cast tag.
///
/// Per §2.2 rule 9: `div`/`mod`/`compare` switch to unsigned interpretation
/// when an operand is uint-tagged. Per rule 11 the tag is ephemeral and
/// consumed by the next operation — `eval_let` and any other binding form
/// strips it before storing in a scope.
pub fn is_uint_tagged(v: &ComputeValue) -> bool {
    matches!(v, ComputeValue::Uint(_))
}

/// Strip the ephemeral uint cast tag (rule 11) at a binding/indirection
/// boundary — `let`, closure args, and the `compute/if` branch trampoline — so
/// the cast's unsigned-**op** intent does not flow through to make a *later*
/// `div`/`mod`/`compare` unsigned (rule 11: cast is consumed at its point of
/// use, not carried through the value).
///
/// The non-negative **magnitude is preserved** (`Integer::from(u)`, CBOR major
/// type 0), NOT collapsed to `u as i64`. Rule 10's exception ("a value produced
/// by numeric-cast → uint encodes major type 0") *always* applies, **including
/// when the value is reached indirectly** — the through-if corpus vector
/// (`…-through-if-materialized`) materializes byte-identically to the direct
/// `construct{v: cast(-1,uint)}`. Collapsing to `u as i64` here re-signed the
/// magnitude (2⁶⁴−1 → −1, major type 1) and was the exact tag-strip-vs-encoding
/// conflation the corpus's seeded sweep caught. Signed-default `div`/`mod`/`lt`/
/// `gt` still reinterpret operands via `as i64`, so operation semantics are
/// unchanged; only the materialized encoding is fixed.
pub fn strip_cast_tag(v: ComputeValue) -> ComputeValue {
    match v {
        ComputeValue::Uint(u) => {
            ComputeValue::Primitive(Value::Integer(ciborium::value::Integer::from(u)))
        }
        other => other,
    }
}

impl ComputeValue {
    /// ⛔ **The materialized form** (§2.4): a placed value's
    /// ([`PlacedValue::settled`]), any other value itself. What leaves the
    /// evaluator, and what every operation reads but `field`, `index` and the
    /// collection primitives' iteration, which take a member out as placed.
    pub fn settle(self) -> ComputeValue {
        match self {
            ComputeValue::Placed(p) => *p.settled,
            other => other,
        }
    }

    /// [`Self::settle`] by reference.
    pub fn settled(&self) -> &ComputeValue {
        match self {
            ComputeValue::Placed(p) => p.settled(),
            other => other,
        }
    }

    /// True for `ComputeValue::Error(_)` and for any `Entity` whose type is
    /// `compute/error` (v3.19b N6 / §3.2 — the NaN-propagation invariant from
    /// §1.5: a `compute/error` *value* is an error regardless of which variant
    /// holds it). Closes the case where a tree-stored `compute/error` reaches
    /// the evaluator as `ComputeValue::Entity` and would otherwise be treated
    /// as opaque data.
    pub fn is_error(&self) -> bool {
        match self {
            ComputeValue::Placed(p) => p.settled().is_error(),
            ComputeValue::Error(_) => true,
            ComputeValue::Entity(e) => e.entity_type == TYPE_ERROR,
            _ => false,
        }
    }

    /// The §9.1 `code` of an error value, in **either** in-language form.
    ///
    /// Kind-based like [`ComputeValue::is_error`]: a minted `ComputeError` and
    /// an SA-1 `compute/error` entity answer the same code, so nothing keyed on
    /// this can become provenance-dependent (§2.4).
    pub fn error_code(&self) -> Option<String> {
        match self {
            ComputeValue::Placed(p) => p.settled().error_code(),
            ComputeValue::Error(e) => Some(e.code().to_string()),
            ComputeValue::Entity(e) if e.entity_type == TYPE_ERROR => {
                decode_data(e).as_ref().and_then(|d| data_str(d, "code"))
            }
            _ => None,
        }
    }

    /// Whether this error is a property of **the evaluation as a whole** rather
    /// than of the element that produced it.
    ///
    /// This is the one carve-out in the C-11 Corner 1 ruling's *"places without
    /// reading = contain"* rule, and the criterion is **a resource shared across
    /// the elements**, not *"it is a limit code"*:
    ///
    /// - `budget_exhausted` — `budget.operations` is one counter for the whole
    ///   evaluation and `saturating_sub` pins it at 0, so once it trips *every*
    ///   later element trips too. Containing it yields `[v1, v2, E, E, E, …]`
    ///   whose split point is a function of cost accounting rather than of the
    ///   data, and the expression then reports **success** for an evaluation
    ///   that was aborted — an abort turned into an unbounded fill.
    /// - `cascade_limit` — engine-global for the same reason (`freeze_subgraph`).
    /// - `depth_exceeded` is **NOT** in the set, and that is the point of stating
    ///   the criterion as sharing rather than as limit-ness: `budget.depth` is
    ///   restored on unwind (`evaluate_trampoline`), so it is per-branch and
    ///   element-wise. `map(λx. <too deep>, [1,2])` fails identically on every
    ///   element for a structural reason, exactly like `map(λx. div(x,0), …)`,
    ///   and contains under the plain rule.
    ///
    /// **Keyed on the code, never on the variant.** Keying on
    /// `ComputeValue::Error(_)` would make the minted form abort where the SA-1
    /// value form contains — reinstating the precise §2.4 provenance-dependence
    /// Corner 1 was ruled to remove. The consequence is worth naming: an
    /// *authored* `compute/error{code: budget_exhausted}` also aborts a `map`.
    /// That is a real cost of the carve-out and it is routed, not hidden.
    pub fn is_shared_resource_error(&self) -> bool {
        matches!(
            self.error_code().as_deref(),
            Some("budget_exhausted") | Some("cascade_limit")
        )
    }

    /// Truthiness per §4.5.
    pub fn is_truthy(&self) -> bool {
        match self {
            ComputeValue::Placed(p) => p.settled().is_truthy(),
            ComputeValue::Primitive(v) => value_is_truthy(v),
            ComputeValue::Entity(_) => true,
            ComputeValue::Closure(_) => true,
            ComputeValue::Error(_) => false,
            ComputeValue::Uint(u) => *u != 0,
        }
    }

    pub fn as_primitive(&self) -> Option<&Value> {
        match self {
            ComputeValue::Placed(p) => p.settled().as_primitive(),
            ComputeValue::Primitive(v) => Some(v),
            _ => None,
        }
    }

    pub fn as_entity(&self) -> Option<&Entity> {
        match self {
            ComputeValue::Placed(p) => p.settled().as_entity(),
            ComputeValue::Entity(e) => Some(e),
            _ => None,
        }
    }

    /// Convert to an i128 if this is a primitive integer (signed or unsigned).
    pub fn as_i128(&self) -> Option<i128> {
        match self {
            ComputeValue::Placed(p) => p.settled().as_i128(),
            ComputeValue::Primitive(Value::Integer(i)) => Some((*i).into()),
            ComputeValue::Uint(u) => Some(*u as i128),
            _ => None,
        }
    }

    /// Convert to f64 if this is a primitive float.
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            ComputeValue::Placed(p) => p.settled().as_f64(),
            ComputeValue::Primitive(Value::Float(f)) => Some(*f),
            _ => None,
        }
    }

    /// Check if this is a numeric value (integer or float).
    pub fn is_numeric(&self) -> bool {
        matches!(
            self.settled(),
            ComputeValue::Primitive(Value::Integer(_))
                | ComputeValue::Primitive(Value::Float(_))
                | ComputeValue::Uint(_)
        )
    }

    /// Check if this is a float value.
    pub fn is_float(&self) -> bool {
        matches!(self.settled(), ComputeValue::Primitive(Value::Float(_)))
    }

    /// Check if this is a string value.
    pub fn is_string(&self) -> bool {
        matches!(self.settled(), ComputeValue::Primitive(Value::Text(_)))
    }

    /// Convert a numeric value to f64 for float promotion.
    pub fn to_f64(&self) -> Option<f64> {
        match self {
            ComputeValue::Placed(p) => p.settled().to_f64(),
            ComputeValue::Primitive(Value::Float(f)) => Some(*f),
            ComputeValue::Primitive(Value::Integer(i)) => {
                let n: i128 = (*i).into();
                Some(n as f64)
            }
            ComputeValue::Uint(u) => Some(*u as f64),
            _ => None,
        }
    }

    pub fn as_str_val(&self) -> Option<&str> {
        match self {
            ComputeValue::Placed(p) => p.settled().as_str_val(),
            ComputeValue::Primitive(Value::Text(s)) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Build a compute/result entity from this value (§2.4).
    pub fn to_result_entity(&self, expression_hash: &Hash) -> Entity {
        match self {
            ComputeValue::Placed(p) => p.settled().to_result_entity(expression_hash),
            ComputeValue::Entity(e) => e.clone(),
            ComputeValue::Error(err) => err.to_entity(),
            ComputeValue::Primitive(v) => {
                let data = entity_ecf::cbor_map! {
                    "expression" => Value::Bytes(expression_hash.to_bytes().to_vec()),
                    "value" => v.clone()
                };
                let data_bytes = entity_ecf::to_ecf(&data);
                Entity::new(TYPE_RESULT, data_bytes).expect("result entity")
            }
            ComputeValue::Closure(c) => c.to_entity(),
            ComputeValue::Uint(u) => {
                // Per §2.2 rule 10's "result intended as unsigned" clause: a
                // value explicitly produced by `numeric-cast → uint` encodes as
                // a genuinely non-negative number (CBOR major type 0).
                let data = entity_ecf::cbor_map! {
                    "expression" => Value::Bytes(expression_hash.to_bytes().to_vec()),
                    "value" => Value::Integer(ciborium::value::Integer::from(*u))
                };
                let data_bytes = entity_ecf::to_ecf(&data);
                Entity::new(TYPE_RESULT, data_bytes).expect("result entity")
            }
        }
    }
}

/// Truthiness for a raw CBOR value (§4.5).
fn value_is_truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Integer(i) => {
            let n: i128 = (*i).into();
            n != 0
        }
        Value::Text(s) => !s.is_empty(),
        Value::Array(arr) => !arr.is_empty(),
        _ => true,
    }
}

// ---------------------------------------------------------------------------
// ClosureValue (§2.3)
// ---------------------------------------------------------------------------

/// A `compute/closure` value. `params`, `body` and `env` are the entity; the
/// rest is in flight only (§2.4) and never reaches the wire or the store.
#[derive(Debug, Clone)]
pub struct ClosureValue {
    pub params: Vec<String>,
    pub body: Hash,
    pub env: Option<Hash>,
    /// ⛔ **§4.8 rule 3 (COMPUTE road-and-memo DRAFT 1 R1): the road this
    /// closure came by, never its bytes.** Private, so nothing outside the
    /// evaluator can give a closure a road: [`ClosureValue::new`] builds one
    /// with none, as data.
    pub(crate) flight: Flight,
}

/// What a closure carries in flight (§2.4), never materialized (§4.8).
#[derive(Debug, Clone, Default)]
pub(crate) struct Flight {
    /// The closure came by a road with authority: a frame with authority built
    /// it from a `compute/lambda`, reached it by a hash in the supplied graph
    /// (§2.3 SA-1), or `load_scope` restored it from a binding that held it so.
    pub(crate) road: bool,
    /// The environment this evaluation captured for it, each binding as it was
    /// bound, roads included (R1, *the road is kept*): what `load_scope`
    /// restores, never values decoded again from the stored `compute/scope`.
    /// `None` for a closure whose environment was not captured in flight.
    pub(crate) env: Option<std::sync::Arc<Scope>>,
}

impl ClosureValue {
    /// A closure with no road: data, as one read from the tree is (§4.8 rule
    /// 3). Its body runs with no authority wherever it is applied.
    pub fn new(params: Vec<String>, body: Hash, env: Option<Hash>) -> Self {
        Self {
            params,
            body,
            env,
            flight: Flight::default(),
        }
    }

    /// Whether this closure came by a road with authority (§4.8 rule 3).
    pub(crate) fn has_road(&self) -> bool {
        self.flight.road
    }

    pub fn to_entity(&self) -> Entity {
        let mut fields = vec![
            (
                Value::Text("body".into()),
                Value::Bytes(self.body.to_bytes().to_vec()),
            ),
            (
                Value::Text("params".into()),
                Value::Array(self.params.iter().map(|p| Value::Text(p.clone())).collect()),
            ),
        ];
        if let Some(ref env) = self.env {
            fields.push((
                Value::Text("env".into()),
                Value::Bytes(env.to_bytes().to_vec()),
            ));
        }
        let data = Value::Map(fields);
        let data_bytes = entity_ecf::to_ecf(&data);
        Entity::new(TYPE_CLOSURE, data_bytes).expect("closure entity")
    }
}

// ---------------------------------------------------------------------------
// Scope (§4.3)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct Scope {
    pub bindings: BTreeMap<String, ComputeValue>,
}

impl Scope {
    pub fn new() -> Self {
        Self {
            bindings: BTreeMap::new(),
        }
    }

    pub fn has(&self, name: &str) -> bool {
        self.bindings.contains_key(name)
    }

    pub fn get(&self, name: &str) -> Option<&ComputeValue> {
        self.bindings.get(name)
    }

    pub fn set(&mut self, name: String, value: ComputeValue) {
        self.bindings.insert(name, value);
    }
}

impl Default for Scope {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Budget (§5.1)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct Budget {
    pub operations: u64,
    pub depth: u64,
}

impl Budget {
    pub fn new(operations: u64, depth: u64) -> Self {
        Self { operations, depth }
    }

    pub fn default_budget() -> Self {
        Self::new(PEER_DEFAULT_MAX_OPS, PEER_DEFAULT_MAX_DEPTH)
    }
}

// ---------------------------------------------------------------------------
// ComputeError (§9.1)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub enum ComputeError {
    BudgetExhausted,
    DepthExceeded,
    TypeMismatch(String),
    DivisionByZero,
    NotFound(String),
    UnknownType(String),
    MissingArgument(String),
    InvalidExpression(String),
    CascadeLimit,
    PermissionDenied(String),
    InstallationGrantInvalid(String),
    IndexOutOfRange(String),
    CastOutOfRange(String),
    /// v3.25 C-3 (§9.1): `range`'s `n` is negative or exceeds the maximum
    /// representable array length. Its own code, following `cast_out_of_range`'s
    /// precedent rather than overloading either neighbour — and deliberately
    /// **not** `type_mismatch`, per §2.2's cross-impl ruling that `int`/`uint`
    /// are annotations rather than distinct value types, so an out-of-domain
    /// *magnitude* is a domain error and not a type error.
    CountOutOfRange(String),
    /// v3.19b N8: a `kind:"entity"` scope binding's hash resolves in neither the
    /// local content store nor the envelope `included`. Error-as-value at
    /// status 200 (F10), not transport failure.
    ScopeUnreachable(String),
}

impl ComputeError {
    pub fn code(&self) -> &str {
        match self {
            ComputeError::BudgetExhausted => "budget_exhausted",
            ComputeError::DepthExceeded => "depth_exceeded",
            ComputeError::TypeMismatch(_) => "type_mismatch",
            ComputeError::DivisionByZero => "division_by_zero",
            ComputeError::NotFound(_) => "not_found",
            ComputeError::UnknownType(_) => "unknown_type",
            ComputeError::MissingArgument(_) => "missing_argument",
            ComputeError::InvalidExpression(_) => "invalid_expression",
            ComputeError::CascadeLimit => "cascade_limit",
            ComputeError::PermissionDenied(_) => "permission_denied",
            ComputeError::InstallationGrantInvalid(_) => "installation_grant_invalid",
            ComputeError::IndexOutOfRange(_) => "index_out_of_range",
            ComputeError::CastOutOfRange(_) => "cast_out_of_range",
            ComputeError::CountOutOfRange(_) => "count_out_of_range",
            ComputeError::ScopeUnreachable(_) => "scope_unreachable",
        }
    }

    pub fn message(&self) -> String {
        match self {
            ComputeError::BudgetExhausted => "Computation budget exhausted".into(),
            ComputeError::DepthExceeded => "Maximum evaluation depth exceeded".into(),
            ComputeError::TypeMismatch(msg) => msg.clone(),
            ComputeError::DivisionByZero => "Division or modulo by zero".into(),
            ComputeError::NotFound(msg) => msg.clone(),
            ComputeError::UnknownType(msg) => msg.clone(),
            ComputeError::MissingArgument(msg) => msg.clone(),
            ComputeError::InvalidExpression(msg) => msg.clone(),
            ComputeError::CascadeLimit => {
                "Cascade depth exceeded during reactive re-evaluation".into()
            }
            ComputeError::PermissionDenied(msg) => msg.clone(),
            ComputeError::InstallationGrantInvalid(msg) => msg.clone(),
            ComputeError::IndexOutOfRange(msg) => msg.clone(),
            ComputeError::CastOutOfRange(msg) => msg.clone(),
            ComputeError::CountOutOfRange(msg) => msg.clone(),
            ComputeError::ScopeUnreachable(msg) => msg.clone(),
        }
    }

    /// Materialized / canonical form of a `compute/error` (§2.4, amended — Q1):
    /// the content-hashed content is `code` **alone**. This is the form that
    /// enters a content hash — written to a `result_path`, placed in a
    /// `construct` field, carried in a materialized subtree, encoded as a
    /// collection element, bound in a scope, or used as a memo key.
    /// `message`/`at`/`expression` MUST NOT enter the hash: they are
    /// diagnostic-only and vary across implementations, so including them would
    /// diverge the error's content-hash between independently-constructed peers
    /// (the same silent dedup/cache/sync divergence class as F-1). The
    /// human-facing `message` survives only in the dispatch-boundary
    /// status-200 form — see `to_dispatch_entity`.
    pub fn to_entity(&self) -> Entity {
        let data = entity_ecf::cbor_map! {
            "code" => Value::Text(self.code().into())
        };
        let data_bytes = entity_ecf::to_ecf(&data);
        Entity::new(TYPE_ERROR, data_bytes).expect("error entity")
    }

    /// Dispatch-boundary status-200 form (F10, §2.4 amended — Q1): when an
    /// evaluated `compute/error` is returned to the caller *as a value* (not a
    /// transport failure), it carries `message` for diagnostics. This is NOT
    /// the canonical/stored form — a peer that stores or forwards this entity
    /// must re-canonicalize to `to_entity` (code-only) for hash convergence.
    pub fn to_dispatch_entity(&self) -> Entity {
        let data = entity_ecf::cbor_map! {
            "code" => Value::Text(self.code().into()),
            "message" => Value::Text(self.message())
        };
        let data_bytes = entity_ecf::to_ecf(&data);
        Entity::new(TYPE_ERROR, data_bytes).expect("error entity")
    }

    pub fn to_value(&self) -> ComputeValue {
        ComputeValue::Error(self.clone())
    }
}

/// §2.4 materialized form of a `compute/error` carried as a **value** — the
/// SA-1 form, an error entity that evaluated *successfully* (an authored
/// literal, or a lookup onto a stored error), as opposed to a minted
/// `ComputeValue::Error`. Re-canonicalizes to `code` alone.
///
/// A value-form error may carry the diagnostic `message`/`at`/`expression`
/// fields, which MUST NOT enter the content hash at a write site: `message` is
/// unpinned prose and `at`/`expression` are impl-dependent attribution, so if
/// any of them were content-addressed, two conformant peers writing the *same*
/// error to the *same* path would produce different entity hashes.
///
/// This is the value-form counterpart to [`ComputeError::to_entity`], so both
/// in-language error forms materialize identically — `is_error` is kind-based
/// (§4.1), one value, one behaviour (§2131 worked example, v3.23). An error
/// that is already code-only re-canonicalizes to itself, byte-for-byte.
///
/// A `compute/error` whose `code` cannot be read is malformed rather than
/// absent; it materializes as `invalid_expression` instead of writing bytes we
/// cannot vouch for.
pub fn materialize_error_value(entity: &Entity) -> Entity {
    let code = decode_data(entity)
        .as_ref()
        .and_then(|data| data_str(data, "code"))
        .unwrap_or_else(|| {
            ComputeError::InvalidExpression(String::new())
                .code()
                .to_string()
        });
    let data = entity_ecf::cbor_map! {
        "code" => Value::Text(code)
    };
    Entity::new(TYPE_ERROR, entity_ecf::to_ecf(&data)).expect("error entity")
}

impl std::fmt::Display for ComputeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code(), self.message())
    }
}

// ---------------------------------------------------------------------------
// CBOR data helpers
// ---------------------------------------------------------------------------

/// Decode entity data bytes into a ciborium Value.
pub fn decode_data(entity: &Entity) -> Option<Value> {
    ciborium::de::from_reader::<Value, _>(entity.data.as_slice()).ok()
}

/// Extract a string field from entity data.
pub fn data_str(data: &Value, key: &str) -> Option<String> {
    data.get(key)?.as_str().map(|s| s.to_string())
}

/// Extract a Hash from a bytes field in entity data.
pub fn data_hash(data: &Value, key: &str) -> Option<Hash> {
    let bytes = data.get(key)?.as_bytes()?;
    Hash::from_bytes(bytes).ok()
}

/// Extract a bool field from entity data.
pub fn data_bool(data: &Value, key: &str) -> Option<bool> {
    match data.get(key)? {
        Value::Bool(b) => Some(*b),
        _ => None,
    }
}

/// Extract a string array from entity data.
pub fn data_str_array(data: &Value, key: &str) -> Option<Vec<String>> {
    let arr = data.get(key)?.as_array()?;
    arr.iter()
        .map(|v| v.as_str().map(|s| s.to_string()))
        .collect()
}

/// Extract the entries of a map field as (String, Value) pairs.
pub fn data_map_entries(data: &Value, key: &str) -> Option<Vec<(String, Value)>> {
    let map = data.get(key)?;
    if let Value::Map(entries) = map {
        let mut result = Vec::new();
        for (k, v) in entries {
            if let Value::Text(s) = k {
                result.push((s.clone(), v.clone()));
            }
        }
        Some(result)
    } else {
        None
    }
}

/// Extract a map field where values are hashes (bytes).
pub fn data_hash_map(data: &Value, key: &str) -> Option<Vec<(String, Hash)>> {
    let map = data.get(key)?;
    if let Value::Map(entries) = map {
        let mut result = Vec::new();
        for (k, v) in entries {
            if let Value::Text(name) = k {
                if let Some(bytes) = v.as_bytes() {
                    if let Ok(h) = Hash::from_bytes(bytes) {
                        result.push((name.clone(), h));
                    }
                }
            }
        }
        Some(result)
    } else {
        None
    }
}
