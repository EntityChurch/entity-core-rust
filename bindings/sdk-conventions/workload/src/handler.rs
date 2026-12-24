//! The `host/workload` handler (WORKLOAD §4.1): `apply` and `stop`. `get` and `list` are tree reads
//! of `host/workload/`, authorized as any read is (§4.2: the run grants nobody anything).
//!
//! ⛔ **The input readability check is §6.8 ROW 1 and lives here, at the call site**: a caller's
//! `apply` binds only a tree the caller could already `get` (§4.2, WL-7), judged under this
//! handler's serve bound, which names the held-bundle prefix and nothing else.

use std::collections::BTreeMap;
use std::sync::Arc;

use ciborium::Value;
use entity_capability::{GrantEntry, IdScope, PathScope};
use entity_entity::Entity;
use entity_handler::{error_entity, ActAuthority, HandlerContext, HandlerResult};
use entity_hash::Hash;
use entity_sdk::register_handler::{HandlerBody, HandlerSpec, OperationSpec, RegisteredHandler};
use entity_sdk::PeerContext;

use crate::bundle::{held_entry_path, held_tree_prefix};
use crate::records::BuildStep;
use crate::records::{
    self, decode, get, get_hash, get_text, get_uint, map, req_hash, req_text, text,
};
use crate::supervisor::{
    refused, Admission, ApplyRequest, Authority, Refusal, Supervisor, CODE_CAPABILITY_DENIED,
    CODE_INVALID_PARAMS,
};
use crate::PATTERN;

use crate::records::{OP_APPLY, OP_STOP, TYPE_APPLIED, TYPE_APPLY, TYPE_STOP};

const STATUS_ACCEPTED: u32 = 202;

/// Register `host/workload` on the backend peer. **Hold the returned handle for the peer's
/// lifetime** — dropping it unregisters. Probe the runner ([`Supervisor::probe`]) first: until a
/// no-op run has passed, every `apply` is refused (R-11e-2).
pub async fn install_on(
    ctx: &Arc<PeerContext>,
    supervisor: Arc<Supervisor>,
) -> Result<RegisteredHandler, String> {
    let pid = ctx.peer_id().to_string();
    let spec = HandlerSpec::new(
        PATTERN,
        "workload",
        vec![
            OperationSpec::new(OP_APPLY)
                .with_input(TYPE_APPLY)
                .with_output(TYPE_APPLIED),
            OperationSpec::new(OP_STOP).with_input(TYPE_STOP),
        ],
    )
    .with_description("host/workload: a job under a supervisor, its run records and build records")
    // What this handler's row-1 check may judge a caller against: reading a held bundle.
    .with_internal_scope(vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec![format!("/{pid}/app/file-bundle/held/*")]),
        operations: IdScope::new(vec!["get".into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }]);
    ctx.register_handler(spec, body(supervisor))
        .await
        .map_err(|e| format!("host/workload handler: {e}"))
}

fn refusal(r: Refusal) -> HandlerResult {
    HandlerResult::error(r.status, error_entity(r.code, &r.message))
}

fn bad(message: impl Into<String>) -> HandlerResult {
    HandlerResult::error(400, error_entity(CODE_INVALID_PARAMS, &message.into()))
}

#[allow(clippy::result_large_err)]
fn body(supervisor: Arc<Supervisor>) -> HandlerBody {
    Arc::new(move |ctx: &HandlerContext| {
        let supervisor = supervisor.clone();
        let pid = supervisor.peer_id().to_string();
        // Everything read from `ctx` is read here: the future outlives the borrow.
        let name = entity_handler::require_single_resource_path(
            ctx.resource_target.as_ref(),
            &pid,
            "host/workload (the instance's path)",
        )
        .and_then(|p| instance_name(&pid, &p));
        let operation = ctx.operation.clone();
        let prepared = match (operation.as_str(), &name) {
            (OP_APPLY, Ok(name)) => Some(decode_apply(&ctx.params, name, admission_of(ctx)).map(
                |req| {
                    let authority = authority_of(ctx, &pid, &req, |h| supervisor.lookup(h));
                    (req, authority)
                },
            )),
            _ => None,
        };
        Box::pin(async move {
            let name = match name {
                Ok(n) => n,
                Err(e) => return Ok(e),
            };
            match operation.as_str() {
                OP_APPLY => {
                    let (req, authority) = match prepared {
                        Some(Ok((req, Ok(authority)))) => (req, authority),
                        Some(Ok((_, Err(r)))) => return Ok(refusal(r)),
                        Some(Err(e)) => return Ok(bad(e)),
                        None => return Ok(bad("apply: no params")),
                    };
                    match supervisor.apply(req, authority).await {
                        Ok(applied) => {
                            let entity = records::entity_of(
                                TYPE_APPLIED,
                                &map(vec![
                                    ("attempt", Value::from(applied.attempt)),
                                    ("name", text(&applied.name)),
                                    ("run", text(&applied.run)),
                                ]),
                            )
                            .map_err(entity_handler::HandlerError::Internal)?;
                            // A repeated key answers what it caused, and starts nothing.
                            Ok(if applied.repeated {
                                HandlerResult::ok(entity)
                            } else {
                                HandlerResult::error(STATUS_ACCEPTED, entity)
                            })
                        }
                        Err(r) => Ok(refusal(r)),
                    }
                }
                OP_STOP => {
                    supervisor.stop(&name);
                    Ok(HandlerResult::ok(
                        records::entity_of(TYPE_STOP, &map(vec![("name", text(&name))]))
                            .map_err(entity_handler::HandlerError::Internal)?,
                    ))
                }
                other => Ok(HandlerResult::error(
                    501,
                    error_entity(
                        "unsupported_operation",
                        &format!("host/workload has no `{other}`"),
                    ),
                )),
            }
        })
    })
}

/// `/{pid}/host/workload/{name}` → `name`: an io-name or `{group}/{name}` (Am. 15 23.1), and
/// nothing below it.
#[allow(clippy::result_large_err)]
fn instance_name(pid: &str, path: &str) -> Result<String, HandlerResult> {
    let prefix = format!("/{pid}/{PATTERN}/");
    match path.strip_prefix(&prefix) {
        Some(n) => records::instance_name_parts(n)
            .map(|_| n.to_string())
            .map_err(bad),
        None => Err(bad(format!(
            "the resource must be {prefix}{{name}} or {prefix}{{group}}/{{name}}"
        ))),
    }
}

/// The applying authority (§4.2), read at the call site.
///
/// ⛔ **A peer-root dispatch is the peer's own act, whatever capability rides on it** (core §6.8
/// row 3: *"the capability is informational"*; WORKLOAD §13.1: *"needs no grant entry"*). The
/// same predicate admission reads ([`HandlerContext::readable_is_judged`]), never
/// [`HandlerContext::act_authority`], which puts a presented principal first because it answers
/// what an act is bounded by: read here, it judged the owner's own apply as a caller's grant with no
/// `payload_kinds`, and refused it at the kind step (`403`), one step after admission let it in.
fn authority_of(
    ctx: &HandlerContext,
    pid: &str,
    req: &ApplyRequest,
    lookup: impl Fn(&entity_hash::Hash) -> Option<Entity>,
) -> Result<Authority, Refusal> {
    if !ctx.readable_is_judged() {
        return Ok(Authority::PeerOwnAct);
    }
    match ctx.act_authority() {
        ActAuthority::PeerOwnAct => Ok(Authority::PeerOwnAct),
        ActAuthority::Caller { hash, .. } => {
            // Row 1: could this caller already `get` the held bundle it binds?
            let readable = req
                .inputs
                .values()
                .map(|h| {
                    let entry = held_entry_path(pid, h);
                    let tree = held_tree_prefix(pid, h);
                    let can = |p: &str| ctx.check_caller_path("get", p, "system/tree", pid).is_ok();
                    (*h, can(&entry) || can(&format!("{tree}*")))
                })
                .collect::<BTreeMap<Hash, bool>>();
            Ok(Authority::Caller {
                // Am. 6 14.2's `author`: the request's AUTHOR, never the connection that carried it
                // (over a relay, the relay: R-13i-5). It records who applied and authorizes nothing.
                peer_id: ctx.author_peer_id(lookup).ok_or_else(|| {
                    refused(
                        403,
                        CODE_CAPABILITY_DENIED,
                        "host/workload: the request's author does not resolve to a peer id",
                    )
                })?,
                capability: hash,
                // Core `-P` §5.2: every entry dispatch passed; the supervisor selects the one that
                // names the kind the description asks for, which is not known here.
                passing: ctx.passing().to_vec(),
                readable,
            })
        }
        _ => Err(refused(
            403,
            CODE_CAPABILITY_DENIED,
            "host/workload: an apply needs a caller or the peer's own act",
        )),
    }
}

/// ⛔ **What this dispatch supplied** (WORKLOAD Am. 9 17.1, core §6.8), read at the call site. A
/// peer-root dispatch is not judged, whatever capability rides on it, so the one predicate is
/// [`HandlerContext::readable_is_judged`], never [`HandlerContext::act_authority`]; every other
/// dispatch admits only what `included` carries under the hash the peer computes.
fn admission_of(ctx: &HandlerContext) -> Admission {
    if !ctx.readable_is_judged() {
        return Admission::NotJudged;
    }
    Admission::Supplied(
        ctx.included
            .keys()
            .filter_map(|h| ctx.supplied(h).map(|e| (*h, e.clone())))
            .collect(),
    )
}

fn decode_apply(params: &Entity, name: &str, admission: Admission) -> Result<ApplyRequest, String> {
    let m = decode(params, TYPE_APPLY)?;
    let inputs = match get(&m, "bind") {
        Some(Value::Map(b)) => match get(b, "inputs") {
            Some(Value::Map(i)) => i
                .iter()
                .map(|(k, v)| match (k, v) {
                    (Value::Text(k), Value::Bytes(h)) => Hash::from_bytes(h)
                        .map(|h| (k.clone(), h))
                        .map_err(|e| format!("bind.inputs.{k}: {e}")),
                    _ => Err("bind.inputs holds a member that is not io-name => hash".into()),
                })
                .collect::<Result<BTreeMap<_, _>, _>>()?,
            Some(_) => return Err("bind.inputs is not a map".into()),
            None => BTreeMap::new(),
        },
        Some(_) => return Err("`bind` is not a map".into()),
        None => BTreeMap::new(),
    };
    let build = match get(&m, "build") {
        Some(Value::Map(b)) => Some(BuildStep {
            // Am. 8 16.1: optional on the wire; admission says where it is owed.
            request: get_text(b, "request")?,
            source: req_text(b, "source")?,
            format: req_text(b, "format")?,
            target: get_text(b, "target")?,
        }),
        Some(_) => return Err("`build` is not a map".into()),
        None => None,
    };
    match get_text(&m, "restart")?.as_deref() {
        None | Some("never") => {}
        Some(other) => return Err(format!("restart `{other}`: only `never` is built")),
    }
    Ok(ApplyRequest {
        name: name.to_string(),
        description: req_hash(&m, "description")?,
        lifecycle: req_text(&m, "lifecycle")?,
        inputs,
        timeout_ms: get_uint(&m, "timeout_ms")?,
        runner: get_hash(&m, "runner")?,
        idempotency_key: req_text(&m, "idempotency_key")?,
        build,
        admission,
    })
}
