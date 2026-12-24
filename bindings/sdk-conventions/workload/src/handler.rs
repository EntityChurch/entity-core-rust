//! The `host/workload` handler (WORKLOAD §4.1): `apply` and `stop`. `get` and `list` are tree reads
//! of `host/workload/`, authorized as any read is (§4.2: the run grants nobody anything).
//!
//! ⛔ **The input readability check is §6.8 ROW 1 and lives here, at the call site**: a caller's
//! `apply` binds only a tree the caller could already `get` (§4.2, WL-7), judged under this
//! handler's serve bound, which names the held-bundle prefix and nothing else.

use std::collections::BTreeMap;
use std::sync::Arc;

use ciborium::Value;
use entity_capability::{CapabilityToken, GrantEntry, IdScope, PathScope};
use entity_entity::Entity;
use entity_handler::{error_entity, ActAuthority, HandlerContext, HandlerResult};
use entity_hash::Hash;
use entity_sdk::register_handler::{HandlerBody, HandlerSpec, OperationSpec, RegisteredHandler};
use entity_sdk::PeerContext;

use crate::bundle::{held_entry_path, held_tree_prefix};
use crate::records::{
    self, decode, get, get_hash, get_text, get_uint, map, req_hash, req_text, text,
};
use crate::supervisor::{
    refused, ApplyRequest, Authority, BuildStep, Refusal, Supervisor, CODE_CAPABILITY_DENIED,
    CODE_INVALID_PARAMS,
};
use crate::PATTERN;

pub const OP_APPLY: &str = "apply";
pub const OP_STOP: &str = "stop";
pub const TYPE_APPLY: &str = "host/workload/apply";
pub const TYPE_STOP: &str = "host/workload/stop";
pub const TYPE_APPLIED: &str = "host/workload/applied";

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
            (OP_APPLY, Ok(name)) => Some(decode_apply(&ctx.params, name).map(|req| {
                let authority = authority_of(ctx, &pid, &req, |h| supervisor.lookup(h));
                (req, authority)
            })),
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

/// `/{pid}/host/workload/{name}` → `name`, an io-name and nothing below it.
#[allow(clippy::result_large_err)]
fn instance_name(pid: &str, path: &str) -> Result<String, HandlerResult> {
    let prefix = format!("/{pid}/{PATTERN}/");
    match path.strip_prefix(&prefix) {
        Some(n) if records::is_io_name(n) => Ok(n.to_string()),
        _ => Err(bad(format!(
            "the resource must be {prefix}{{name}}, a name of [a-z0-9]+(-[a-z0-9]+)*"
        ))),
    }
}

/// The applying authority (§4.2), read at the call site.
fn authority_of(
    ctx: &HandlerContext,
    pid: &str,
    req: &ApplyRequest,
    lookup: impl Fn(&entity_hash::Hash) -> Option<Entity>,
) -> Result<Authority, Refusal> {
    match ctx.act_authority() {
        ActAuthority::PeerOwnAct => Ok(Authority::PeerOwnAct),
        ActAuthority::Caller { hash, .. } => {
            let payload_kinds = admitted_kinds(ctx, pid);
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
                // §3.5's owner: the peer whose capability applied it — the request's AUTHOR,
                // never the connection that carried it (over a relay, the relay: R-13i-5).
                peer_id: ctx.author_peer_id(lookup).ok_or_else(|| {
                    refused(
                        403,
                        CODE_CAPABILITY_DENIED,
                        "host/workload: the request's author does not resolve to a peer id",
                    )
                })?,
                capability: hash,
                payload_kinds,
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

/// ⛔ **13.1's `payload_kinds`, from EVERY entry of the presented capability that admits this
/// `apply` here — never only the one dispatch selected.** Dispatch hands the handler the first entry
/// that covers the request (`matching_grant`), so under a grant whose wildcard entry comes first (go's
/// `--debug-grants` harness posture) the literal entry naming the kind was never read and a grant that
/// names the kind in words was refused. `allowances` expand (absent is the most restricted mode), so
/// reading one entry is a selection before the check, failing closed on a grant that admits.
///
/// Each entry is judged **alone** by dispatch's own predicate (`check_permission_with_grant`), with
/// this handler's declaration — it declares no constraint key, so an entry carrying one admits nothing,
/// as dispatch would rule. A wildcard entry still names no kind: §4.2's rule is the kind word's.
fn admitted_kinds(ctx: &HandlerContext, pid: &str) -> Vec<String> {
    let Some(presented) = ctx.principal_capability.as_ref() else {
        return Vec::new();
    };
    let Some(granter) = entity_capability::resolve_granter_peer_id(&presented.granter, pid, |h| {
        ctx.included.get(h)
    }) else {
        return Vec::new();
    };
    let declared: [String; 0] = [];
    let understood = |_: &str, _: &Value| false;
    let mut kinds = Vec::new();
    for entry in &presented.grants {
        let one = CapabilityToken {
            grants: vec![entry.clone()],
            ..presented.clone()
        };
        let admits = entity_capability::check_permission_with_grant(
            &ctx.operation,
            PATTERN,
            pid,
            ctx.resource_target.as_ref(),
            &one,
            pid,
            &granter,
            entity_capability::ConstraintDeclaration::new(&declared, &understood),
        )
        .is_some();
        if !admits {
            continue;
        }
        let named = entry
            .allowances
            .as_ref()
            .and_then(|a| a.get("payload_kinds"))
            .and_then(|v| v.as_array());
        for k in named.into_iter().flatten() {
            if let Some(k) = k.as_text() {
                if !kinds.iter().any(|have: &String| have == k) {
                    kinds.push(k.to_string());
                }
            }
        }
    }
    kinds
}

fn decode_apply(params: &Entity, name: &str) -> Result<ApplyRequest, String> {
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
            request: req_text(b, "request")?,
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
    })
}

/// `apply`'s params, as a caller writes them.
pub fn apply_params(
    description: &Hash,
    lifecycle: &str,
    inputs: &BTreeMap<String, Hash>,
    idempotency_key: &str,
    timeout_ms: Option<u64>,
    build: Option<&BuildStep>,
) -> Result<Entity, String> {
    let mut e = vec![
        ("description", records::hash_value(description)),
        ("idempotency_key", text(idempotency_key)),
        ("lifecycle", text(lifecycle)),
    ];
    if !inputs.is_empty() {
        e.push((
            "bind",
            map(vec![(
                "inputs",
                Value::Map(
                    inputs
                        .iter()
                        .map(|(k, v)| (text(k), records::hash_value(v)))
                        .collect(),
                ),
            )]),
        ));
    }
    if let Some(t) = timeout_ms {
        e.push(("timeout_ms", Value::from(t)));
    }
    if let Some(b) = build {
        let mut m = vec![
            ("format", text(&b.format)),
            ("request", text(&b.request)),
            ("source", text(&b.source)),
        ];
        if let Some(t) = &b.target {
            m.push(("target", text(t)));
        }
        e.push(("build", map(m)));
    }
    records::entity_of(TYPE_APPLY, &map(e))
}
