//! End-to-end test for `system/type:validate`. Builds a content store +
//! location index, registers a `system/type` definition at the
//! conventional path, wires the standard constraint handler under a
//! mock ExecuteFn, and runs the type handler.
// Rows build fixtures with the synchronous writes until step 5 deletes them.
#![allow(clippy::disallowed_methods)]

use std::sync::Arc;

use ciborium::Value;
use entity_ecf::{cbor_map, integer, text, ValueExt};
use entity_entity::Entity;
use entity_handler::{ExecuteOptions, Handler, HandlerContext, HandlerResult, STATUS_OK};
use entity_store::{ContentStore, LocationIndex, MemoryContentStore, MemoryLocationIndex};
use entity_type_system::{StandardConstraintHandler, TypeHandler};

const PEER_ID: &str = "test-peer";

fn store_type_def(
    cs: &Arc<MemoryContentStore>,
    li: &Arc<MemoryLocationIndex>,
    type_name: &str,
    type_data: Value,
) {
    let entity = Entity::new("system/type", entity_ecf::to_ecf(&type_data)).unwrap();
    let hash = cs.put(entity).unwrap();
    li.set(&format!("/{}/system/type/{}", PEER_ID, type_name), hash);
}

fn build_execute_fn(
    constraint_handler: Arc<StandardConstraintHandler>,
) -> entity_handler::ExecuteFn {
    Arc::new(move |handler_path, op, params, _opts: ExecuteOptions| {
        let ch = constraint_handler.clone();
        Box::pin(async move {
            let ctx = HandlerContext::builder(params.clone(), params)
                .pattern(handler_path)
                .operation(op)
                .request_id("test")
                .build();
            ch.handle(&ctx).await
        })
    })
}

fn validate_request(entity_type: &str, entity_data: Value) -> Entity {
    let inline = cbor_map! {
        "type" => text(entity_type),
        "data" => entity_data
    };
    let params = cbor_map! {
        "entity" => inline
    };
    Entity::new("system/type/validate-request", entity_ecf::to_ecf(&params)).unwrap()
}

fn run_validate(
    handler: &TypeHandler,
    params: Entity,
    exec: entity_handler::ExecuteFn,
) -> HandlerResult {
    let ctx = HandlerContext::builder(params.clone(), params)
        .pattern(format!("/{}/system/type", PEER_ID))
        .operation("validate")
        .request_id("test")
        .execute_fn(exec)
        .build();
    futures_block_on(handler.handle(&ctx)).unwrap()
}

// Tokio rt without depending on a runtime macro at file scope.
fn futures_block_on<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(f)
}

#[test]
fn validate_pass_through_constraint() {
    let cs = Arc::new(MemoryContentStore::new());
    let li = Arc::new(MemoryLocationIndex::new());

    // Type def: app/user with a `name` field carrying min_length=1
    // and max_length=10 constraints.
    let min_len_constraint = build_constraint(
        "system/type/constraint/min-length",
        cbor_map! {
            "min_length" => integer(1)
        },
    );
    let max_len_constraint = build_constraint(
        "system/type/constraint/max-length",
        cbor_map! {
            "max_length" => integer(10)
        },
    );
    let name_field = cbor_map! {
        "type_ref" => text("primitive/string"),
        "constraints" => entity_ecf::array(vec![min_len_constraint, max_len_constraint])
    };
    let type_def = cbor_map! {
        "name" => text("app/user"),
        "fields" => Value::Map(vec![
            (text("name"), name_field),
        ])
    };
    store_type_def(&cs, &li, "app/user", type_def);

    // Wire handlers.
    let constraint_handler = Arc::new(StandardConstraintHandler::new(PEER_ID.to_string()));
    let exec = build_execute_fn(constraint_handler);
    let type_handler = TypeHandler::new(
        PEER_ID.to_string(),
        cs.clone() as Arc<dyn ContentStore>,
        li.clone() as Arc<dyn LocationIndex>,
    );

    // Valid case: name = "alice" (5 chars).
    let entity_data = cbor_map! {
        "name" => text("alice")
    };
    let req = validate_request("app/user", entity_data);
    let res = run_validate(&type_handler, req, exec.clone());
    assert_eq!(res.status, STATUS_OK);
    let result: Value = ciborium::from_reader(res.result.data.as_slice()).unwrap();
    assert_eq!(result.get("valid").and_then(|v| v.as_bool()), Some(true));
}

#[test]
fn validate_reports_constraint_violation() {
    let cs = Arc::new(MemoryContentStore::new());
    let li = Arc::new(MemoryLocationIndex::new());

    let max_len_constraint = build_constraint(
        "system/type/constraint/max-length",
        cbor_map! {
            "max_length" => integer(3)
        },
    );
    let name_field = cbor_map! {
        "type_ref" => text("primitive/string"),
        "constraints" => entity_ecf::array(vec![max_len_constraint])
    };
    let type_def = cbor_map! {
        "name" => text("app/user"),
        "fields" => Value::Map(vec![
            (text("name"), name_field),
        ])
    };
    store_type_def(&cs, &li, "app/user", type_def);

    let constraint_handler = Arc::new(StandardConstraintHandler::new(PEER_ID.to_string()));
    let exec = build_execute_fn(constraint_handler);
    let type_handler = TypeHandler::new(
        PEER_ID.to_string(),
        cs.clone() as Arc<dyn ContentStore>,
        li.clone() as Arc<dyn LocationIndex>,
    );

    let entity_data = cbor_map! {
        "name" => text("ALongName")
    };
    let req = validate_request("app/user", entity_data);
    let res = run_validate(&type_handler, req, exec);
    assert_eq!(res.status, STATUS_OK);
    let result: Value = ciborium::from_reader(res.result.data.as_slice()).unwrap();
    assert_eq!(result.get("valid").and_then(|v| v.as_bool()), Some(false));
    let violations = result
        .get("violations")
        .and_then(|v| v.as_array().cloned())
        .unwrap();
    assert_eq!(violations.len(), 1);
    let kind = violations[0].get("kind").and_then(|v| v.as_text()).unwrap();
    assert_eq!(kind, "constraint");
    let constraint = violations[0]
        .get("constraint")
        .and_then(|v| v.as_text())
        .unwrap();
    assert_eq!(constraint, "system/type/constraint/max-length");
}

#[test]
fn validate_unknown_constraint_kind_classified() {
    let cs = Arc::new(MemoryContentStore::new());
    let li = Arc::new(MemoryLocationIndex::new());

    let unknown = build_constraint("system/type/constraint/no-such-kind", cbor_map! {});
    let name_field = cbor_map! {
        "type_ref" => text("primitive/string"),
        "constraints" => entity_ecf::array(vec![unknown])
    };
    let type_def = cbor_map! {
        "name" => text("app/user"),
        "fields" => Value::Map(vec![
            (text("name"), name_field),
        ])
    };
    store_type_def(&cs, &li, "app/user", type_def);

    let constraint_handler = Arc::new(StandardConstraintHandler::new(PEER_ID.to_string()));
    let exec = build_execute_fn(constraint_handler);
    let type_handler = TypeHandler::new(
        PEER_ID.to_string(),
        cs.clone() as Arc<dyn ContentStore>,
        li.clone() as Arc<dyn LocationIndex>,
    );

    let entity_data = cbor_map! {
        "name" => text("anything")
    };
    let req = validate_request("app/user", entity_data);
    let res = run_validate(&type_handler, req, exec);
    let result: Value = ciborium::from_reader(res.result.data.as_slice()).unwrap();
    assert_eq!(result.get("valid").and_then(|v| v.as_bool()), Some(false));
    let violations = result
        .get("violations")
        .and_then(|v| v.as_array().cloned())
        .unwrap();
    let kind = violations[0].get("kind").and_then(|v| v.as_text()).unwrap();
    assert_eq!(kind, "unknown_constraint");
}

#[test]
fn validate_required_field_missing_is_structural() {
    let cs = Arc::new(MemoryContentStore::new());
    let li = Arc::new(MemoryLocationIndex::new());

    let name_field = cbor_map! {
        "type_ref" => text("primitive/string")
    };
    let type_def = cbor_map! {
        "name" => text("app/user"),
        "fields" => Value::Map(vec![
            (text("name"), name_field),
        ])
    };
    store_type_def(&cs, &li, "app/user", type_def);

    let constraint_handler = Arc::new(StandardConstraintHandler::new(PEER_ID.to_string()));
    let exec = build_execute_fn(constraint_handler);
    let type_handler = TypeHandler::new(
        PEER_ID.to_string(),
        cs.clone() as Arc<dyn ContentStore>,
        li.clone() as Arc<dyn LocationIndex>,
    );

    // Entity with no name field.
    let req = validate_request("app/user", Value::Map(vec![]));
    let res = run_validate(&type_handler, req, exec);
    let result: Value = ciborium::from_reader(res.result.data.as_slice()).unwrap();
    assert_eq!(result.get("valid").and_then(|v| v.as_bool()), Some(false));
    let violations = result
        .get("violations")
        .and_then(|v| v.as_array().cloned())
        .unwrap();
    assert_eq!(violations.len(), 1);
    let kind = violations[0].get("kind").and_then(|v| v.as_text()).unwrap();
    assert_eq!(kind, "structural");
}

#[test]
fn validate_optional_field_absent_skips_constraints() {
    let cs = Arc::new(MemoryContentStore::new());
    let li = Arc::new(MemoryLocationIndex::new());

    let min_constraint = build_constraint(
        "system/type/constraint/min-length",
        cbor_map! {
            "min_length" => integer(1)
        },
    );
    let name_field = cbor_map! {
        "type_ref" => text("primitive/string"),
        "optional" => entity_ecf::bool_val(true),
        "constraints" => entity_ecf::array(vec![min_constraint])
    };
    let type_def = cbor_map! {
        "name" => text("app/user"),
        "fields" => Value::Map(vec![
            (text("name"), name_field),
        ])
    };
    store_type_def(&cs, &li, "app/user", type_def);

    let constraint_handler = Arc::new(StandardConstraintHandler::new(PEER_ID.to_string()));
    let exec = build_execute_fn(constraint_handler);
    let type_handler = TypeHandler::new(
        PEER_ID.to_string(),
        cs.clone() as Arc<dyn ContentStore>,
        li.clone() as Arc<dyn LocationIndex>,
    );

    let req = validate_request("app/user", Value::Map(vec![]));
    let res = run_validate(&type_handler, req, exec);
    let result: Value = ciborium::from_reader(res.result.data.as_slice()).unwrap();
    assert_eq!(result.get("valid").and_then(|v| v.as_bool()), Some(true));
}

#[test]
fn validate_type_not_resolved_reports_structural() {
    let cs = Arc::new(MemoryContentStore::new());
    let li = Arc::new(MemoryLocationIndex::new());

    let constraint_handler = Arc::new(StandardConstraintHandler::new(PEER_ID.to_string()));
    let exec = build_execute_fn(constraint_handler);
    let type_handler = TypeHandler::new(
        PEER_ID.to_string(),
        cs.clone() as Arc<dyn ContentStore>,
        li.clone() as Arc<dyn LocationIndex>,
    );

    let req = validate_request("app/missing", Value::Map(vec![]));
    let res = run_validate(&type_handler, req, exec);
    let result: Value = ciborium::from_reader(res.result.data.as_slice()).unwrap();
    assert_eq!(result.get("valid").and_then(|v| v.as_bool()), Some(false));
}

#[test]
fn validate_one_of_with_mixed_types_matches_string() {
    // Mirrors the cross-impl conformance scenario: a string value
    // validates against a one_of list containing strings + numbers
    // (heterogeneous). The §5.5 ECF byte-equality rule MUST find the
    // matching string regardless of other element types.
    let cs = Arc::new(MemoryContentStore::new());
    let li = Arc::new(MemoryLocationIndex::new());

    let one_of_constraint = build_constraint(
        "system/type/constraint/one-of",
        cbor_map! {
            "values" => entity_ecf::array(vec![
                text("alice"),
                text("bob"),
                integer(42),
            ])
        },
    );
    let name_field = cbor_map! {
        "type_ref" => text("primitive/string"),
        "constraints" => entity_ecf::array(vec![one_of_constraint])
    };
    let type_def = cbor_map! {
        "name" => text("app/user"),
        "fields" => Value::Map(vec![
            (text("name"), name_field)
        ])
    };
    store_type_def(&cs, &li, "app/user", type_def);

    let constraint_handler = Arc::new(StandardConstraintHandler::new(PEER_ID.to_string()));
    let exec = build_execute_fn(constraint_handler);
    let type_handler = TypeHandler::new(
        PEER_ID.to_string(),
        cs.clone() as Arc<dyn ContentStore>,
        li.clone() as Arc<dyn LocationIndex>,
    );

    let entity_data = cbor_map! { "name" => text("alice") };
    let req = validate_request("app/user", entity_data);
    let res = run_validate(&type_handler, req, exec);
    let result: Value = ciborium::from_reader(res.result.data.as_slice()).unwrap();
    assert_eq!(
        result.get("valid").and_then(|v| v.as_bool()),
        Some(true),
        "one_of must accept matching string from heterogeneous list, got: {:?}",
        result
    );
}

#[test]
fn validate_narrowing_violation_on_child_type_def() {
    let cs = Arc::new(MemoryContentStore::new());
    let li = Arc::new(MemoryLocationIndex::new());

    // Parent type with min=5 on `age`.
    let parent_min = build_constraint(
        "system/type/constraint/min",
        cbor_map! {
            "min" => integer(5)
        },
    );
    let parent_age_field = cbor_map! {
        "type_ref" => text("primitive/uint"),
        "constraints" => entity_ecf::array(vec![parent_min])
    };
    let parent_def = cbor_map! {
        "name" => text("base/with-min"),
        "fields" => Value::Map(vec![
            (text("age"), parent_age_field)
        ])
    };
    store_type_def(&cs, &li, "base/with-min", parent_def);

    // Child type that WIDENS min — should narrow but widens (min=0).
    let child_min = build_constraint(
        "system/type/constraint/min",
        cbor_map! {
            "min" => integer(0)
        },
    );
    let child_age_field = cbor_map! {
        "type_ref" => text("primitive/uint"),
        "constraints" => entity_ecf::array(vec![child_min])
    };
    let child_def = cbor_map! {
        "name" => text("derived/widened"),
        "extends" => text("base/with-min"),
        "fields" => Value::Map(vec![
            (text("age"), child_age_field)
        ])
    };
    // Validate the child type definition itself by passing the
    // `system/type` entity as the entity to validate.
    // We also need `system/type` registered so structural phase
    // doesn't fail trying to resolve it (it's a core type with no fields
    // requirement). Register the bootstrap system/type definition.
    let system_type_def = cbor_map! {
        "name" => text("system/type"),
        "fields" => Value::Map(vec![])
    };
    store_type_def(&cs, &li, "system/type", system_type_def);

    let constraint_handler = Arc::new(StandardConstraintHandler::new(PEER_ID.to_string()));
    let exec = build_execute_fn(constraint_handler);
    let type_handler = TypeHandler::new(
        PEER_ID.to_string(),
        cs.clone() as Arc<dyn ContentStore>,
        li.clone() as Arc<dyn LocationIndex>,
    );

    let req = validate_request("system/type", child_def);
    let res = run_validate(&type_handler, req, exec);
    let result: Value = ciborium::from_reader(res.result.data.as_slice()).unwrap();
    assert_eq!(result.get("valid").and_then(|v| v.as_bool()), Some(false));
    let violations = result
        .get("violations")
        .and_then(|v| v.as_array().cloned())
        .unwrap();
    let narrowing_violations: Vec<&Value> = violations
        .iter()
        .filter(|v| {
            v.get("reason")
                .and_then(|r| r.as_text())
                .map(|s| s.contains("narrowing violation"))
                .unwrap_or(false)
        })
        .collect();
    assert!(
        !narrowing_violations.is_empty(),
        "expected at least one narrowing violation, got {:?}",
        violations
    );
}

// Build a constraint entry inline-shaped: {content_hash: ..., data:
// <inline>, type: text}. content_hash is computed but not load-bearing
// for the validate path (the type handler looks at type+data only).
fn build_constraint(constraint_type: &str, data: Value) -> Value {
    let data_bytes = entity_ecf::to_ecf(&data);
    let hash = entity_hash::Hash::compute(constraint_type, &data_bytes);
    cbor_map! {
        "content_hash" => Value::Bytes(hash.to_bytes().to_vec()),
        "data" => data,
        "type" => text(constraint_type)
    }
}

// ---------------------------------------------------------------------------
// PROPOSAL-TYPE-OPERATION-ERROR-TAXONOMY §2 / §3 — the two claims routed to
// this seat, pinned so the fold has something to cite besides prose.
// ---------------------------------------------------------------------------

/// §2, the load-bearing half: **a typing verdict is a `200`, never a `400`.**
///
/// `system/type/validate-result` carries `valid: bool` + `violations`, so "this
/// entity does not conform" is the *payload* of a successful analysis, not a
/// refusal of the request. A peer that answered `400` for `valid: false` would
/// make the operation useless to a caller doing schema exploration — every
/// answer it is asking for arrives as an error — and nothing in the landed
/// `EXTENSION-TYPE` text stops it, because that document declares zero error
/// codes. The proposal asks whether this is already true here. It is, and both
/// halves are asserted rather than the first one only.
///
/// **The second row is the one worth the proposal's attention.** An
/// *unresolvable type* is also a `200` with `valid: false` and a `structural`
/// violation here — NOT the `404 not_found` the proposal's §3 table row 4
/// proposes. That is a deliberate split against `compare`/`compatible`, which
/// do answer 404: `validate-result` has a field that can *express* "I could not
/// resolve the type" as an outcome, and `compatibility-report` has no such
/// field, so the same input is an outcome on one operation and a lookup miss on
/// the other. Routed rather than assumed — if the fold takes row 4 as written,
/// this row is what flips.
#[test]
fn a_failed_validation_is_a_200_and_an_unresolvable_type_is_too() {
    let cs = Arc::new(MemoryContentStore::new());
    let li = Arc::new(MemoryLocationIndex::new());

    // `app/user` requires `name`; the entity omits it.
    let type_def = cbor_map! {
        "name" => text("app/user"),
        "fields" => Value::Map(vec![
            (text("name"), cbor_map! { "type_ref" => text("primitive/string") }),
        ])
    };
    store_type_def(&cs, &li, "app/user", type_def);

    let constraint_handler = Arc::new(StandardConstraintHandler::new(PEER_ID.to_string()));
    let type_handler = TypeHandler::new(
        PEER_ID.to_string(),
        cs.clone() as Arc<dyn ContentStore>,
        li.clone() as Arc<dyn LocationIndex>,
    );

    let res = run_validate(
        &type_handler,
        validate_request("app/user", Value::Map(vec![])),
        build_execute_fn(constraint_handler.clone()),
    );
    let result: Value = ciborium::from_reader(res.result.data.as_slice()).unwrap();
    assert_eq!(
        (res.status, result.get("valid").and_then(|v| v.as_bool())),
        (STATUS_OK, Some(false)),
        "a validation FAILURE is a successful analysis: 200 with `valid: false`, \
         never a 4xx. This is the cross-peer-observable divergence the proposal \
         routes now rather than at fold time"
    );

    let res = run_validate(
        &type_handler,
        validate_request("app/missing", Value::Map(vec![])),
        build_execute_fn(constraint_handler),
    );
    let result: Value = ciborium::from_reader(res.result.data.as_slice()).unwrap();
    assert_eq!(
        (res.status, result.get("valid").and_then(|v| v.as_bool())),
        (STATUS_OK, Some(false)),
        "an UNRESOLVABLE type is also a 200 with `valid: false` on `validate` — \
         the result type can carry the outcome, so it is one. `compare` and \
         `compatible` answer 404 for the same input because their result type \
         cannot. Proposal §3 row 4 proposes 404 for both; this row is the \
         measurement it asked for and it disagrees"
    );
}

/// The forced rename: **`invalid_request`, never `bad_request`.**
///
/// `ENTITY-CORE-PROTOCOL` §4.7 — *"Extension specifications use this code for
/// the same class and MUST NOT mint a synonym"* — and §3.3, which names
/// `invalid_request` the default 400 code. `bad_request` appears in no spec code
/// set. `EXTENSION-TYPE` declares no error codes at all, which is why this seat
/// had to pick one; that is arch's gap, and the rename is forced independent of
/// how the taxonomy proposal lands.
///
/// Asserting `!bad_request` on the encoded bytes rather than only
/// `invalid_request`: the error entity carries both a `type` and a `message`,
/// and a message that still said "bad request" would leave the retired spelling
/// on the wire for a client keying off it.
#[test]
fn a_malformed_validate_request_is_invalid_request_never_bad_request() {
    let cs = Arc::new(MemoryContentStore::new());
    let li = Arc::new(MemoryLocationIndex::new());
    let constraint_handler = Arc::new(StandardConstraintHandler::new(PEER_ID.to_string()));
    let type_handler = TypeHandler::new(
        PEER_ID.to_string(),
        cs.clone() as Arc<dyn ContentStore>,
        li.clone() as Arc<dyn LocationIndex>,
    );

    // A `validate-request` with no `entity` field at all — a defect of the
    // REQUEST, which is the whole (small) set that legitimately carries a code.
    let params = Entity::new(
        "system/type/validate-request",
        entity_ecf::to_ecf(&cbor_map! { "not_entity" => text("x") }),
    )
    .unwrap();
    let res = run_validate(&type_handler, params, build_execute_fn(constraint_handler));

    let has = |needle: &str| {
        res.result
            .data
            .windows(needle.len())
            .any(|w| w == needle.as_bytes())
    };
    assert!(
        res.status == 400 && has("invalid_request") && !has("bad_request"),
        "a request defect is 400 `invalid_request`; `bad_request` is a minted \
         synonym §4.7 forbids. Got status {}, invalid_request={}, \
         bad_request={}",
        res.status,
        has("invalid_request"),
        has("bad_request")
    );
}

/// §3.3's code slot is a property of the **`code` field**, not of the spelling
/// appearing somewhere in the body.
///
/// Both handlers in this crate shadowed `entity_handler::error_entity` with a
/// local copy that wrote the code under key `type`, so every error they emitted
/// decoded to `code = absent` at a conformant reader — including the
/// `unsupported_operation` spelling the 0.8.2.7 slot sweep had just landed here,
/// and including `system/protocol/error`'s own REQUIRED `code` field
/// (`core/types::system_protocol_error`). core-go's corrected `checkOptionalOp`
/// is what surfaced it; nothing in this tree could.
///
/// Note why the neighbour above cannot stand in for this: it scans the body for
/// a **substring**, and `invalid_request` is present under `type` and under
/// `code` alike — it passes under both shapes. The discriminator is the KEY, so
/// this asserts on the decoded map key and never on a byte scan or a round-trip
/// through our own reader.
#[test]
fn every_type_handler_error_carries_its_code_in_the_code_field() {
    fn error_fields(data: &[u8]) -> Vec<(String, String)> {
        let v: Value = ciborium::from_reader(data).expect("error body is CBOR");
        match v {
            Value::Map(m) => m
                .iter()
                .filter_map(|(k, val)| {
                    Some((
                        k.as_text()?.to_string(),
                        val.as_text().unwrap_or("<non-text>").to_string(),
                    ))
                })
                .collect(),
            _ => panic!("error body is not a map"),
        }
    }

    fn assert_coded(label: &str, res: &HandlerResult, want_status: u32, want_code: &str) {
        assert_eq!(res.status, want_status, "{label}: status");
        assert_eq!(
            res.result.entity_type, "system/protocol/error",
            "{label}: entity type"
        );
        let fields = error_fields(&res.result.data);
        let code = fields.iter().find(|(k, _)| k == "code").map(|(_, v)| v);
        assert_eq!(
            code.map(String::as_str),
            Some(want_code),
            "{label}: the code MUST be under key `code`. Got fields {fields:?}"
        );
        assert!(
            !fields.iter().any(|(k, _)| k == "type"),
            "{label}: `type` is not a field of system/protocol/error. Got {fields:?}"
        );
    }

    let cs = Arc::new(MemoryContentStore::new());
    let li = Arc::new(MemoryLocationIndex::new());
    let constraint_handler = Arc::new(StandardConstraintHandler::new(PEER_ID.to_string()));
    let type_handler = TypeHandler::new(
        PEER_ID.to_string(),
        cs.clone() as Arc<dyn ContentStore>,
        li.clone() as Arc<dyn LocationIndex>,
    );

    // The 501 row — the spelling the slot sweep landed, in the field that
    // makes it readable. One row per handler: both shadowed the helper, so a
    // fix to one is not a fix to the other.
    let unknown_op = |pattern: String, op: &str| {
        let params = Entity::new(
            "system/type/validate-request",
            entity_ecf::to_ecf(&cbor_map! { "entity" => text("x") }),
        )
        .unwrap();
        HandlerContext::builder(params.clone(), params)
            .pattern(pattern)
            .operation(op)
            .request_id("test")
            .build()
    };

    let res = futures_block_on(
        type_handler.handle(&unknown_op(format!("/{}/system/type", PEER_ID), "converge")),
    )
    .unwrap();
    assert_coded("system/type unknown op", &res, 501, "unsupported_operation");

    let res = futures_block_on(constraint_handler.handle(&unknown_op(
        format!("/{}/system/type/constraint/max", PEER_ID),
        "converge",
    )))
    .unwrap();
    assert_coded(
        "system/type/constraint/* unknown op",
        &res,
        501,
        "unsupported_operation",
    );

    // The 400 row — same helper, so it drifted with it.
    let params = Entity::new(
        "system/type/validate-request",
        entity_ecf::to_ecf(&cbor_map! { "not_entity" => text("x") }),
    )
    .unwrap();
    let res = run_validate(&type_handler, params, build_execute_fn(constraint_handler));
    assert_coded(
        "system/type malformed request",
        &res,
        400,
        "invalid_request",
    );
}

// ── post-0.8.3.38 -D D1: `type_name`, optional; absent, the entity's own type ─

fn user_type_handler() -> (TypeHandler, entity_handler::ExecuteFn) {
    let cs = Arc::new(MemoryContentStore::new());
    let li = Arc::new(MemoryLocationIndex::new());
    store_type_def(
        &cs,
        &li,
        "app/user",
        cbor_map! {
            "name" => text("app/user"),
            "fields" => Value::Map(vec![(
                text("name"),
                cbor_map! { "type_ref" => text("primitive/string") },
            )])
        },
    );
    let exec = build_execute_fn(Arc::new(StandardConstraintHandler::new(
        PEER_ID.to_string(),
    )));
    let handler = TypeHandler::new(
        PEER_ID.to_string(),
        cs as Arc<dyn ContentStore>,
        li as Arc<dyn LocationIndex>,
    );
    (handler, exec)
}

fn valid_of(res: &HandlerResult) -> Option<bool> {
    let v: Value = ciborium::from_reader(res.result.data.as_slice()).ok()?;
    v.as_map()?
        .iter()
        .find(|(k, _)| k.as_text() == Some("valid"))
        .and_then(|(_, v)| v.as_bool())
}

fn code_of(res: &HandlerResult) -> Option<String> {
    let v: Value = ciborium::from_reader(res.result.data.as_slice()).ok()?;
    v.as_map()?
        .iter()
        .find(|(k, _)| k.as_text() == Some("code"))
        .and_then(|(_, v)| v.as_text().map(str::to_string))
}

/// ⭐ **-D D1: a present `type_name` is the type checked against, and it
/// stands without `entity.type`** — the check against a type the entity does
/// not claim.
#[test]
fn type_name_names_the_type_checked_against_without_an_entity_type() {
    let (handler, exec) = user_type_handler();
    let params = Entity::new(
        "system/type/validate-request",
        entity_ecf::to_ecf(&cbor_map! {
            "entity" => cbor_map! { "data" => cbor_map! { "name" => text("bob") } },
            "type_name" => text("app/user")
        }),
    )
    .unwrap();
    let res = run_validate(&handler, params, exec);
    assert_eq!(res.status, STATUS_OK);
    assert_eq!(valid_of(&res), Some(true));
}

/// ⛔ **-D D-c: `type_name` and `entity.type` both absent is `400
/// invalid_request`** — there is nothing to check against.
#[test]
fn type_name_and_entity_type_both_absent_is_400_invalid_request() {
    let (handler, exec) = user_type_handler();
    let params = Entity::new(
        "system/type/validate-request",
        entity_ecf::to_ecf(&cbor_map! {
            "entity" => cbor_map! { "data" => cbor_map! { "name" => text("bob") } }
        }),
    )
    .unwrap();
    let res = run_validate(&handler, params, exec);
    assert_eq!(
        (res.status, code_of(&res).as_deref()),
        (400, Some("invalid_request"))
    );
}

/// ⛔ **-D D1 is a rename on the wire: `type_path` is no longer read.** A
/// sender still writing it is validated against the entity's own type —
/// here a resolvable one, so `valid: true`, where honouring `type_path` (which
/// names nothing) would answer `valid: false`. Mutation: read `type_path` again
/// → this goes red.
#[test]
fn a_legacy_type_path_is_not_read_and_the_entity_type_governs() {
    let (handler, exec) = user_type_handler();
    let params = Entity::new(
        "system/type/validate-request",
        entity_ecf::to_ecf(&cbor_map! {
            "entity" => cbor_map! {
                "type" => text("app/user"),
                "data" => cbor_map! { "name" => text("bob") }
            },
            "type_path" => text("app/nothing-is-here")
        }),
    )
    .unwrap();
    let res = run_validate(&handler, params, exec);
    assert_eq!(res.status, STATUS_OK);
    assert_eq!(valid_of(&res), Some(true));
}

// ── -M Amendment 1 §9.5: `validate` descends, and fails closed ──────────────
//
// Rows VIOLATION-FIELD-2…4 and items (d), (e), (f), driven through the
// handler's `validate`, each with its control. Every failing arm asserts the
// PAIR the row compares: `valid`, and a `structural` violation's `field`.

/// A handler over a store holding `defs`, each `(name, definition)`.
fn handler_with(defs: Vec<(&str, Value)>) -> (TypeHandler, entity_handler::ExecuteFn) {
    let cs = Arc::new(MemoryContentStore::new());
    let li = Arc::new(MemoryLocationIndex::new());
    for (name, def) in defs {
        store_type_def(&cs, &li, name, def);
    }
    let exec = build_execute_fn(Arc::new(StandardConstraintHandler::new(
        PEER_ID.to_string(),
    )));
    let handler = TypeHandler::new(
        PEER_ID.to_string(),
        cs as Arc<dyn ContentStore>,
        li as Arc<dyn LocationIndex>,
    );
    (handler, exec)
}

/// `(valid, [(kind, field)])` of a validate of `data` as `type_name`.
fn verdict(
    handler: &TypeHandler,
    exec: &entity_handler::ExecuteFn,
    type_name: &str,
    data: Value,
) -> (Option<bool>, Vec<(String, String)>) {
    let res = run_validate(handler, validate_request(type_name, data), exec.clone());
    assert_eq!(res.status, STATUS_OK, "validate answers 200 either way");
    let v: Value = ciborium::from_reader(res.result.data.as_slice()).unwrap();
    let violations = v
        .get("violations")
        .and_then(|x| x.as_array().cloned())
        .unwrap_or_default()
        .iter()
        .map(|x| {
            let get = |k: &str| {
                x.get(k)
                    .and_then(|t| t.as_text())
                    .unwrap_or_default()
                    .to_string()
            };
            (get("kind"), get("field"))
        })
        .collect();
    (v.get("valid").and_then(|x| x.as_bool()), violations)
}

fn outer_with_m(name: &str, m_type: &str) -> (String, Value) {
    (
        name.to_string(),
        cbor_map! {
            "name" => text(name),
            "fields" => Value::Map(vec![(text("m"), cbor_map! { "type_ref" => text(m_type) })])
        },
    )
}

fn structural_on(field: &str) -> Vec<(String, String)> {
    vec![("structural".to_string(), field.to_string())]
}

/// ⛔ **VIOLATION-FIELD-2 / §9.5 (b): a member whose type the peer does not
/// resolve is `valid: false`, `structural`, `field` the member** — never a
/// `valid: true` for a check nobody ran. Control: a held type, satisfied.
#[test]
fn violation_field_2_an_unresolved_member_type_fails_closed_naming_the_member() {
    let (outer, outer_def) = outer_with_m("app/vf2-outer", "app/vf2-absent");
    let (control, control_def) = outer_with_m("app/vf2-control", "app/vf2-held");
    let held = cbor_map! {
        "name" => text("app/vf2-held"),
        "fields" => Value::Map(vec![(text("x"), cbor_map! { "type_ref" => text("primitive/uint") })])
    };
    let (h, exec) = handler_with(vec![
        (&outer, outer_def),
        (&control, control_def),
        ("app/vf2-held", held),
    ]);
    let value = cbor_map! { "m" => cbor_map! { "x" => integer(1) } };
    assert_eq!(
        verdict(&h, &exec, &outer, value.clone()),
        (Some(false), structural_on("m"))
    );
    assert_eq!(verdict(&h, &exec, &control, value), (Some(true), vec![]));
}

/// ⛔ **VIOLATION-FIELD-3 / §9.5 (c): a type that only extends a primitive
/// validates as that primitive** (NTS §5.5.2), through two levels of
/// `extends`. Control: an unsigned integer.
#[test]
fn violation_field_3_an_extended_primitive_validates_as_the_primitive() {
    let (outer, outer_def) = outer_with_m("app/vf3-outer", "app/vf3-count");
    let (h, exec) = handler_with(vec![
        (&outer, outer_def),
        (
            "app/vf3-count",
            cbor_map! { "name" => text("app/vf3-count"), "extends" => text("app/vf3-base") },
        ),
        (
            "app/vf3-base",
            cbor_map! { "name" => text("app/vf3-base"), "extends" => text("primitive/uint") },
        ),
    ]);
    assert_eq!(
        verdict(&h, &exec, &outer, cbor_map! { "m" => text("seven") }),
        (Some(false), structural_on("m"))
    );
    assert_eq!(
        verdict(&h, &exec, &outer, cbor_map! { "m" => integer(7) }),
        (Some(true), vec![])
    );
}

/// ⛔ **VIOLATION-FIELD-4 / §9.5 (d): a named type with no fields holds a bare
/// record** (NTS §2.8), so `5` in its slot is not of its declared type. Red
/// before: a fieldless type was an open slot that checked nothing (go's row
/// failed here at `9036ea41`). Control: `{}`.
#[test]
fn violation_field_4_a_fieldless_named_type_holds_a_bare_record() {
    let (outer, outer_def) = outer_with_m("app/vf4-outer", "app/vf4-empty");
    let (h, exec) = handler_with(vec![
        (&outer, outer_def),
        (
            "app/vf4-empty",
            cbor_map! { "name" => text("app/vf4-empty") },
        ),
    ]);
    assert_eq!(
        verdict(&h, &exec, &outer, cbor_map! { "m" => integer(5) }),
        (Some(false), structural_on("m"))
    );
    assert_eq!(
        verdict(&h, &exec, &outer, cbor_map! { "m" => cbor_map! {} }),
        (Some(true), vec![])
    );
}

/// ⛔ **§9.5 (d) at the top level, with (e): an entity of a fieldless type
/// whose data is not a map is `valid: false`, and no member failed, so
/// `field` is `""`.** The same slot rule as a member's, one level up. Control:
/// `{}` data. This is **VIOLATION-FIELD-8** (`-M` Amendment 2 §10.2, §10.5;
/// go's `type.validate_fieldless_own_type_non_map_data_names_the_empty_field`).
#[test]
fn a_fieldless_types_data_is_a_map_and_a_failure_in_no_member_names_the_empty_field() {
    let (h, exec) = handler_with(vec![(
        "app/vf4-empty",
        cbor_map! { "name" => text("app/vf4-empty") },
    )]);
    assert_eq!(
        verdict(&h, &exec, "app/vf4-empty", integer(5)),
        (Some(false), structural_on(""))
    );
    assert_eq!(
        verdict(&h, &exec, "app/vf4-empty", cbor_map! {}),
        (Some(true), vec![])
    );
}

/// ⛔ **§9.5 (f): a narrowing violation on a `system/type` entity names
/// `fields`**, the top-level member it is inside — never the inner field spec's
/// name (`age`), which is M3's dotted path one level down. Control: a child
/// that narrows has no narrowing violation.
#[test]
fn a_narrowing_violation_names_the_fields_member() {
    let min = |n: i64| {
        cbor_map! {
            "type_ref" => text("primitive/uint"),
            "constraints" => entity_ecf::array(vec![build_constraint(
                "system/type/constraint/min",
                cbor_map! { "min" => integer(n) },
            )])
        }
    };
    let (h, exec) = handler_with(vec![
        (
            "base/with-min",
            cbor_map! {
                "name" => text("base/with-min"),
                "fields" => Value::Map(vec![(text("age"), min(5))])
            },
        ),
        (
            "system/type",
            cbor_map! { "name" => text("system/type"), "fields" => Value::Map(vec![]) },
        ),
    ]);
    let child = |n: i64| {
        cbor_map! {
            "name" => text("derived/child"),
            "extends" => text("base/with-min"),
            "fields" => Value::Map(vec![(text("age"), min(n))])
        }
    };
    assert_eq!(
        verdict(&h, &exec, "system/type", child(0)),
        (Some(false), structural_on("fields")),
        "a child widening `min` is one narrowing violation, named `fields`"
    );
    assert_eq!(
        verdict(&h, &exec, "system/type", child(9)),
        (Some(true), vec![]),
        "control: a child that narrows"
    );
}

// ── -M Amendment 2 §10.2–§10.4: VIOLATION-FIELD-5…8 ─────────────────────────
//
// The rows go's oracle `b65b3431` drives on the wire (`type.validate_*`), each
// with its control, and the in-process shapes the wire cannot carry (§4.10(d)
// bounds a received frame's nesting below a 65-record `array_of` value). Every
// failing arm asserts the PAIR: `valid`, and the one `structural` violation's
// `field`.

/// The `system/type` definition, so a `system/type` entity's own data passes
/// phase 1 and only the narrowing walk can fail it.
fn system_type_def() -> (&'static str, Value) {
    (
        "system/type",
        cbor_map! { "name" => text("system/type"), "fields" => Value::Map(vec![]) },
    )
}

/// `prefix0` with no `extends` (a record, or `base` when given), then
/// `prefix1 … prefix{n}`, each extending the one before.
fn extends_chain(prefix: &str, n: usize, base: Option<&str>) -> Vec<(String, Value)> {
    let mut defs = Vec::new();
    let first = format!("{prefix}0");
    defs.push((
        first.clone(),
        match base {
            Some(b) => cbor_map! { "name" => text(&first), "extends" => text(b) },
            None => cbor_map! { "name" => text(&first) },
        },
    ));
    for i in 1..=n {
        let name = format!("{prefix}{i}");
        defs.push((
            name.clone(),
            cbor_map! { "name" => text(&name), "extends" => text(format!("{prefix}{}", i - 1)) },
        ));
    }
    defs
}

fn owned_handler(defs: Vec<(String, Value)>) -> (TypeHandler, entity_handler::ExecuteFn) {
    handler_with(defs.iter().map(|(n, d)| (n.as_str(), d.clone())).collect())
}

/// ⛔ **VIOLATION-FIELD-5 (§10.2, R-M3): a `system/type` entity whose
/// `extends` names a type the peer does not hold → `valid: false`, `field`
/// `extends`** — the failure is at the top-level member `extends`; (f)'s
/// `fields` needs a parent that resolves. This peer named `""`.
///
/// §10.2's row names *"a parent that does not resolve, or whose chain
/// cycles"*, and §10.3 makes a 65th `extends` link a level too many, so all
/// three walk faults are driven. ⚠ **The stored cycle is go `-10-b` §5
/// defect 1** (it overflowed go's stack and ended the peer): a cycle `cy1 ↔
/// cy2` in the STORE, met by the walk, answers — the wire row drives none.
/// Controls: a held parent the narrowing satisfies, and a 64-link chain.
#[test]
fn violation_field_5_an_unresolved_parent_in_the_narrowing_walk_names_extends() {
    let mut defs = extends_chain("app/vf5-l", 64, None);
    defs.push((
        "app/vf5-parent".into(),
        cbor_map! {
            "name" => text("app/vf5-parent"),
            "fields" => Value::Map(vec![(text("a"), cbor_map! { "type_ref" => text("primitive/uint") })])
        },
    ));
    defs.push((
        "app/vf5-cy1".into(),
        cbor_map! { "name" => text("app/vf5-cy1"), "extends" => text("app/vf5-cy2") },
    ));
    defs.push((
        "app/vf5-cy2".into(),
        cbor_map! { "name" => text("app/vf5-cy2"), "extends" => text("app/vf5-cy1") },
    ));
    let (st, st_def) = system_type_def();
    defs.push((st.into(), st_def));
    let (h, exec) = owned_handler(defs);
    let child = |extends: &str| {
        cbor_map! { "name" => text("app/vf5-child"), "extends" => text(extends) }
    };
    for (case, extends) in [
        (
            "extends names a type the peer does not hold",
            "app/vf5-absent",
        ),
        ("a stored cycle (go -10-b §5 defect 1)", "app/vf5-cy1"),
        ("the child extends itself", "app/vf5-child"),
        ("65 links (the child's own, then 64)", "app/vf5-l64"),
    ] {
        assert_eq!(
            verdict(&h, &exec, "system/type", child(extends)),
            (Some(false), structural_on("extends")),
            "{case}: -M Am. 2 §10.2 — a walk fault names `extends`"
        );
    }
    assert_eq!(
        verdict(&h, &exec, "system/type", child("app/vf5-l63")),
        (Some(true), vec![]),
        "control: 64 links is within §10.3's 64 levels"
    );
    assert_eq!(
        verdict(
            &h,
            &exec,
            "system/type",
            cbor_map! {
                "name" => text("app/vf5-child"),
                "extends" => text("app/vf5-parent"),
                "fields" => Value::Map(vec![(text("b"), cbor_map! { "type_ref" => text("primitive/string") })])
            }
        ),
        (Some(true), vec![]),
        "control: extends names a held type the narrowing satisfies"
    );
}

/// ⛔ **VIOLATION-FIELD-6 as `-M` Am. 5 (§13) rewords it: a member whose type
/// is 64 `extends` links above `primitive/uint`, holding `7`, is 65 levels —
/// `m`'s own `type_ref`, then 64 links — so `valid: false`, `field` `m`; 63
/// links (64 levels) is `valid: true`.** A level is *"an `extends` link
/// followed, or a `type_ref` followed into a nested value"*; this peer counted
/// no `extends` link at all, so 65 passed, and then counted `m`'s own
/// `type_ref` only into a record, so 64 links passed (Am. 5's falsifier).
///
/// And the count runs along ONE path: `k` links above a RECORD, then the
/// descent into it, is `k + 1` levels — 64 links then a record is a 65th
/// level. The entity's own type's links count too, and a failure there is
/// inside no member, so `field` is `""` (§9.5 (e)).
#[test]
fn violation_field_6_extends_links_are_levels_and_the_65th_fails_closed() {
    let mut defs = extends_chain("app/vf6-p", 65, Some("primitive/uint"));
    defs.extend(extends_chain("app/vf6-r", 65, None));
    for target in [
        "app/vf6-p62",
        "app/vf6-p63",
        "app/vf6-p64",
        "app/vf6-r62",
        "app/vf6-r63",
        "app/vf6-r64",
    ] {
        defs.push(outer_with_m(&format!("{target}-outer"), target));
    }
    let (h, exec) = owned_handler(defs);
    // `app/vf6-p{i}` is i + 1 links above primitive/uint (p0 extends it).
    for (outer, expect) in [
        ("app/vf6-p62-outer", (Some(true), vec![])),
        ("app/vf6-p63-outer", (Some(false), structural_on("m"))),
        ("app/vf6-p64-outer", (Some(false), structural_on("m"))),
    ] {
        assert_eq!(
            verdict(&h, &exec, outer, cbor_map! { "m" => integer(7) }),
            expect,
            "{outer}: §12/§13 — m's type_ref, then each extends link, is a level; \
             63 links is 64 levels and passes, 64 links is a 65th and fails"
        );
    }
    // `app/vf6-r{k}` is k links above the record r0, then the descent into it.
    for (outer, expect) in [
        ("app/vf6-r62-outer", (Some(true), vec![])),
        ("app/vf6-r63-outer", (Some(true), vec![])),
        ("app/vf6-r64-outer", (Some(false), structural_on("m"))),
    ] {
        assert_eq!(
            verdict(&h, &exec, outer, cbor_map! { "m" => cbor_map! {} }),
            expect,
            "{outer}: k links above a record, then the descent, is k + 1 levels"
        );
    }
    assert_eq!(
        verdict(&h, &exec, "app/vf6-r64", cbor_map! {}),
        (Some(true), vec![]),
        "control: the entity's own type 64 links deep — the top record is no descent"
    );
    assert_eq!(
        verdict(&h, &exec, "app/vf6-r65", cbor_map! {}),
        (Some(false), structural_on("")),
        "the entity's own type 65 links deep: inside no member, so `field` is \"\""
    );
}

/// ⛔ **VIOLATION-FIELD-6 as §10.5 words it, in process: a member declared
/// with a type that nests itself through `array_of`, holding a value nested
/// 65 records deep → `valid: false`, `field` `m`; 63 and 64 → `valid: true`.**
/// Only the `type_ref` into each record is a level; the array element is not.
/// This peer counted every element and every member as a level, so a record
/// cost two and 63 records failed (go `-10-b` §5 defect 5, ours too).
///
/// In process because the wire cannot carry it: §4.10(d) bounds a received
/// frame's nesting at a recommended 64, and 63 records through `array_of` is
/// ~126 CBOR heads (go `-10-b` §3 item 3).
#[test]
fn violation_field_6_a_self_nesting_array_of_type_descends_exactly_64_records() {
    let (h, exec) = handler_with(vec![
        (
            "app/vf6-node",
            cbor_map! {
                "name" => text("app/vf6-node"),
                "fields" => Value::Map(vec![(
                    text("c"),
                    cbor_map! {
                        "array_of" => cbor_map! { "type_ref" => text("app/vf6-node") },
                        "optional" => Value::Bool(true)
                    },
                )])
            },
        ),
        (
            "app/vf6-arr",
            cbor_map! {
                "name" => text("app/vf6-arr"),
                "fields" => Value::Map(vec![(text("m"), cbor_map! { "type_ref" => text("app/vf6-node") })])
            },
        ),
    ]);
    // n records, each the one element of its parent's `c`.
    let nested = |n: usize| {
        let mut v = cbor_map! {};
        for _ in 1..n {
            v = Value::Map(vec![(text("c"), Value::Array(vec![v]))]);
        }
        v
    };
    for (n, expect) in [
        (1, (Some(true), vec![])),
        (63, (Some(true), vec![])),
        (64, (Some(true), vec![])),
        (65, (Some(false), structural_on("m"))),
        (66, (Some(false), structural_on("m"))),
    ] {
        assert_eq!(
            verdict(
                &h,
                &exec,
                "app/vf6-arr",
                Value::Map(vec![(text("m"), nested(n))])
            ),
            expect,
            "{n} records through array_of: §10.3 counts the type_ref into each record, \
             never the array element"
        );
    }
}

/// ⛔ **VIOLATION-FIELD-7 (§10.4, R-M8): a `map_of`'s KEYS are descended
/// into** — a text key under `key_type: primitive/uint` is `valid: false`,
/// `field` `m`. They were never read (`grep key_type
/// extensions/type-system/src/` was empty). NTS §7.3's key arm defaults the
/// key type to `primitive/string`, so an integer key under no `key_type` is
/// a violation too, and a `key_type` that does not resolve is not satisfied
/// (§9.5 (b)). Controls: an unsigned key, a text key under the default, `{}`.
#[test]
fn violation_field_7_a_map_of_key_of_the_wrong_type_is_a_violation() {
    fn map_m<'a>(name: &'a str, key_type: Option<&str>) -> (&'a str, Value) {
        let mut spec = vec![(
            text("map_of"),
            cbor_map! { "type_ref" => text("primitive/bool") },
        )];
        if let Some(k) = key_type {
            spec.push((text("key_type"), text(k)));
        }
        (
            name,
            cbor_map! {
                "name" => text(name),
                "fields" => Value::Map(vec![(text("m"), Value::Map(spec))])
            },
        )
    }
    let (h, exec) = handler_with(vec![
        map_m("app/vf7", Some("primitive/uint")),
        map_m("app/vf7-default", None),
        map_m("app/vf7-unresolved", Some("app/vf7-absent")),
        map_m("app/vf7-extended", Some("app/vf7-bytes")),
        (
            "app/vf7-bytes",
            cbor_map! { "name" => text("app/vf7-bytes"), "extends" => text("primitive/bytes") },
        ),
    ]);
    let m = |k: Value, v: Value| Value::Map(vec![(text("m"), Value::Map(vec![(k, v)]))]);
    let t = Value::Bool(true);
    for (case, ty, data, expect) in [
        (
            "a text key under key_type uint",
            "app/vf7",
            m(text("k"), t.clone()),
            (Some(false), structural_on("m")),
        ),
        (
            "control: an unsigned-integer key",
            "app/vf7",
            m(integer(3), t.clone()),
            (Some(true), vec![]),
        ),
        (
            "a negative-integer key under uint",
            "app/vf7",
            m(integer(-3), t.clone()),
            (Some(false), structural_on("m")),
        ),
        (
            "the value is still checked",
            "app/vf7",
            m(integer(1), text("no")),
            (Some(false), structural_on("m")),
        ),
        (
            "default key type: an integer key",
            "app/vf7-default",
            m(integer(3), t.clone()),
            (Some(false), structural_on("m")),
        ),
        (
            "control: default key type, a text key",
            "app/vf7-default",
            m(text("k"), t.clone()),
            (Some(true), vec![]),
        ),
        (
            "a key_type that does not resolve",
            "app/vf7-unresolved",
            m(text("k"), t.clone()),
            (Some(false), structural_on("m")),
        ),
        (
            "control: key_type extends bytes, a byte key",
            "app/vf7-extended",
            m(Value::Bytes(vec![1, 2]), t.clone()),
            (Some(true), vec![]),
        ),
        (
            "key_type extends bytes, a text key",
            "app/vf7-extended",
            m(text("k"), t.clone()),
            (Some(false), structural_on("m")),
        ),
        (
            "control: an empty map",
            "app/vf7",
            Value::Map(vec![(text("m"), Value::Map(vec![]))]),
            (Some(true), vec![]),
        ),
    ] {
        assert_eq!(
            verdict(&h, &exec, ty, data),
            expect,
            "{case}: -M Am. 2 §10.4"
        );
    }
}

/// ⛔ **VIOLATION-FIELD-9 (`-M` Amendment 4 §12, SA-PY-176; arch `-10-d`
/// G-10d-R2): the levels are ONE count along ONE path, from the entity's own
/// type.** The entity's own type is 40 `extends` links above a record declaring
/// member `m`, and `m`'s type is 40 `extends` links above `primitive/uint`; `m`
/// holds `7` → `valid: false`, `field` `m` (80 levels on the path). A validator
/// counting per walk answers `valid: true` (40 and 40, each within 64).
/// Control: 20 and 20 links → `valid: true`.
#[test]
fn violation_field_9_the_own_types_extends_links_and_the_members_share_one_count() {
    let mut defs = Vec::new();
    for n in [40usize, 20] {
        // `app/vf9-m{n}-{i}` is i + 1 links above primitive/uint.
        defs.extend(extends_chain(
            &format!("app/vf9-m{n}-"),
            n - 1,
            Some("primitive/uint"),
        ));
        let base = format!("app/vf9-base{n}");
        defs.push(outer_with_m(&base, &format!("app/vf9-m{n}-{}", n - 1)));
        // `app/vf9-o{n}-{i}` is i + 1 links above the base record.
        defs.extend(extends_chain(&format!("app/vf9-o{n}-"), n - 1, Some(&base)));
    }
    let (h, exec) = owned_handler(defs);
    assert_eq!(
        verdict(&h, &exec, "app/vf9-o40-39", cbor_map! { "m" => integer(7) }),
        (Some(false), structural_on("m")),
        "40 + 40 links: one count along one path from the entity's own type (-M Am. 4)"
    );
    assert_eq!(
        verdict(&h, &exec, "app/vf9-o20-19", cbor_map! { "m" => integer(7) }),
        (Some(true), vec![]),
        "control: 20 + 20 links"
    );
    assert_eq!(
        verdict(&h, &exec, "app/vf9-m40-39", integer(7)),
        (Some(true), vec![]),
        "control: m's type alone, 40 links, holds 7"
    );
}
