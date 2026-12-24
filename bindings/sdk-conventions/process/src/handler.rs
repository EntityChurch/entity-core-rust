//! The `host/process` handler (§5.1): `run`, `spawn`, `input`, `resize`, `signal`. `get` and `list` are
//! tree reads of `host/process/`, authorized as any read is.
//!
//! `run` and `spawn` name no process: the bridge names it, and the caller's authority is judged **at
//! the path its record will be bound** (`/{peer}/host/process/{id}`), on the entries that name this
//! bridge literally ([`crate::authority`]). A request naming a resource names the namespace.
//! `input`, `resize` and `signal` name the process **in the resource target**
//! (`/{peer}/host/process/{id}`), never in the URI, and are judged there; §4.6's owner rule follows in
//! the bridge.

use std::sync::Arc;

use entity_capability::{GrantEntry, IdScope, PathScope};
use entity_entity::Entity;
use entity_handler::{error_entity, HandlerContext, HandlerResult};
use entity_sdk::register_handler::{HandlerBody, HandlerSpec, OperationSpec, RegisteredHandler};
use entity_sdk::PeerContext;

use crate::authority::{authority, Authority, CODE_CAPABILITY_DENIED};
use crate::bridge::{refused, Bridge, Ran, Refusal, CODE_INVALID_PARAMS};
use crate::records::{
    decode_resize, decode_signal, input_result_entity, result_entity, InputRequest, RunRequest,
    SpawnRequest, TYPE_INPUT, TYPE_INPUT_RESULT, TYPE_RECORD, TYPE_RESIZE, TYPE_RESULT, TYPE_RUN,
    TYPE_SIGNAL, TYPE_SPAWN,
};
use crate::PATTERN;

pub const OP_RUN: &str = "run";
pub const OP_SPAWN: &str = "spawn";
pub const OP_INPUT: &str = "input";
pub const OP_RESIZE: &str = "resize";
pub const OP_SIGNAL: &str = "signal";

/// Register `host/process` on the peer, after marking `lost` every record a previous run of this peer
/// left `starting` or `running` (§5.4). **Hold the returned handle for the peer's lifetime** — dropping
/// it unregisters. Installing is the owner's act, and so is every grant over it (Am. 1).
pub async fn install_on(
    ctx: &Arc<PeerContext>,
    bridge: Arc<Bridge>,
) -> Result<RegisteredHandler, String> {
    let pid = ctx.peer_id().to_string();
    let lost = bridge
        .recover()
        .await
        .map_err(|r| format!("host/process: lost records not marked: {}", r.message))?;
    if lost > 0 {
        tracing::info!(
            lost,
            "host/process: processes a previous run held are recorded `lost`"
        );
    }
    let ops = [OP_RUN, OP_SPAWN, OP_INPUT, OP_RESIZE, OP_SIGNAL];
    let spec = HandlerSpec::new(
        PATTERN,
        "process",
        vec![
            OperationSpec::new(OP_RUN)
                .with_input(TYPE_RUN)
                .with_output(TYPE_RESULT),
            OperationSpec::new(OP_SPAWN)
                .with_input(TYPE_SPAWN)
                .with_output(TYPE_RESULT),
            OperationSpec::new(OP_INPUT)
                .with_input(TYPE_INPUT)
                .with_output(TYPE_INPUT_RESULT),
            OperationSpec::new(OP_RESIZE)
                .with_input(TYPE_RESIZE)
                .with_output(TYPE_RECORD),
            OperationSpec::new(OP_SIGNAL)
                .with_input(TYPE_SIGNAL)
                .with_output(TYPE_RECORD),
        ],
    )
    .with_description("host/process: a host's processes, reached by a literal grant")
    // What this handler's row-1 check may judge a caller against: each operation at a process's path.
    .with_internal_scope(vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec![PATTERN.into()]),
        resources: PathScope::new(vec![format!("/{pid}/{PATTERN}/*")]),
        operations: IdScope::new(ops.iter().map(|o| o.to_string()).collect()),
        peers: None,
        constraints: None,
        allowances: None,
    }]);
    ctx.register_handler(spec, body(bridge))
        .await
        .map_err(|e| format!("host/process handler: {e}"))
}

fn refusal(r: Refusal) -> HandlerResult {
    HandlerResult::error(r.status, error_entity(r.code, &r.message))
}

fn answer(e: Result<Entity, String>) -> Result<HandlerResult, entity_handler::HandlerError> {
    Ok(HandlerResult::ok(
        e.map_err(entity_handler::HandlerError::Internal)?,
    ))
}

fn ran(r: Result<Ran, Refusal>) -> Result<HandlerResult, entity_handler::HandlerError> {
    match r {
        Ok(ran) => answer(result_entity(&ran.record, &ran.log, ran.output.as_deref())),
        Err(r) => Ok(refusal(r)),
    }
}

/// What each operation reads from the context before the future runs.
enum Prepared {
    Run(String, RunRequest, Authority),
    Spawn(String, SpawnRequest, Authority),
    Input(String, InputRequest, Authority),
    Resize(String, u16, u16, Authority),
    Signal(String, i32, Authority),
}

#[allow(clippy::result_large_err)]
fn body(bridge: Arc<Bridge>) -> HandlerBody {
    Arc::new(move |ctx: &HandlerContext| {
        let bridge = bridge.clone();
        let pid = bridge.peer_id().to_string();
        let operation = ctx.operation.clone();
        // Everything read from `ctx` is read here: the future outlives the borrow.
        let prepared = prepare(ctx, &bridge, &pid, &operation);
        Box::pin(async move {
            match prepared {
                None => Ok(HandlerResult::error(
                    501,
                    error_entity(
                        "unsupported_operation",
                        &format!("host/process has no `{operation}`"),
                    ),
                )),
                Some(Err(r)) => Ok(refusal(r)),
                Some(Ok(Prepared::Run(id, req, a))) => ran(bridge.run(id, req, a).await),
                Some(Ok(Prepared::Spawn(id, req, a))) => ran(bridge.spawn(id, req, a).await),
                Some(Ok(Prepared::Input(id, req, a))) => match bridge.input(&id, req, a).await {
                    Ok(i) => answer(input_result_entity(
                        i.accepted,
                        i.next_seq,
                        i.state.as_deref(),
                    )),
                    Err(r) => Ok(refusal(r)),
                },
                Some(Ok(Prepared::Resize(id, cols, rows, a))) => {
                    match bridge.resize(&id, cols, rows, a).await {
                        Ok(record) => answer(record.to_entity()),
                        Err(r) => Ok(refusal(r)),
                    }
                }
                Some(Ok(Prepared::Signal(id, signal, a))) => {
                    match bridge.signal(&id, signal, a).await {
                        Ok(record) => answer(record.to_entity()),
                        Err(r) => Ok(refusal(r)),
                    }
                }
            }
        })
    })
}

fn bad(e: String) -> Refusal {
    refused(400, CODE_INVALID_PARAMS, e)
}

fn prepare(
    ctx: &HandlerContext,
    bridge: &Bridge,
    pid: &str,
    operation: &str,
) -> Option<Result<Prepared, Refusal>> {
    let lookup = |h: &entity_hash::Hash| bridge.lookup(h);
    let judged = |op: &str, at: &str| {
        authority(ctx, pid, op, at, lookup).map_err(|m| refused(403, CODE_CAPABILITY_DENIED, m))
    };
    Some(match operation {
        OP_RUN => starting(ctx, pid, OP_RUN).and_then(|at| {
            let req = RunRequest::decode(&ctx.params).map_err(bad)?;
            Ok(Prepared::Run(at.0, req, judged(OP_RUN, &at.1)?))
        }),
        OP_SPAWN => starting(ctx, pid, OP_SPAWN).and_then(|at| {
            let req = SpawnRequest::decode(&ctx.params).map_err(bad)?;
            Ok(Prepared::Spawn(at.0, req, judged(OP_SPAWN, &at.1)?))
        }),
        OP_INPUT => process(ctx, pid).and_then(|(id, at)| {
            let a = judged(OP_INPUT, &at)?;
            let req = InputRequest::decode(&ctx.params).map_err(bad)?;
            Ok(Prepared::Input(id, req, a))
        }),
        OP_RESIZE => process(ctx, pid).and_then(|(id, at)| {
            let a = judged(OP_RESIZE, &at)?;
            let (cols, rows) = decode_resize(&ctx.params).map_err(bad)?;
            Ok(Prepared::Resize(id, cols, rows, a))
        }),
        OP_SIGNAL => process(ctx, pid).and_then(|(id, at)| {
            let a = judged(OP_SIGNAL, &at)?;
            let (_, signal) = decode_signal(&ctx.params).map_err(bad)?;
            Ok(Prepared::Signal(id, signal, a))
        }),
        _ => return None,
    })
}

/// `run`/`spawn`: no resource, or the namespace with or without its trailing `/` (go's client names it
/// with one). Mints the process id and answers it with the path its record will be bound at.
fn starting(ctx: &HandlerContext, pid: &str, op: &str) -> Result<(String, String), Refusal> {
    let namespace = format!("/{pid}/{PATTERN}");
    if let Some(rt) = ctx.resource_target.as_ref() {
        if rt
            .targets
            .iter()
            .any(|t| t.strip_suffix('/').unwrap_or(t) != namespace)
        {
            return Err(refused(
                400,
                CODE_INVALID_PARAMS,
                format!("`{op}` names no process; its resource, if any, is {namespace}"),
            ));
        }
    }
    let id = Bridge::mint_id();
    let at = format!("{namespace}/{id}");
    Ok((id, at))
}

/// `input`/`resize`/`signal`: the one process the resource target names, `/{peer}/host/process/{id}`.
fn process(ctx: &HandlerContext, pid: &str) -> Result<(String, String), Refusal> {
    let path = entity_handler::require_single_resource_path(
        ctx.resource_target.as_ref(),
        pid,
        "host/process (the process's path)",
    )
    .map_err(|_| {
        refused(
            400,
            CODE_INVALID_PARAMS,
            format!("the resource names no process: one /{pid}/{PATTERN}/{{id}}"),
        )
    })?;
    let id = path
        .strip_prefix(&format!("/{pid}/{PATTERN}/"))
        .filter(|id| !id.is_empty() && !id.contains('/'))
        .ok_or_else(|| {
            refused(
                400,
                CODE_INVALID_PARAMS,
                format!("`{path}` names no process: one /{pid}/{PATTERN}/{{id}}"),
            )
        })?
        .to_string();
    Ok((id, path))
}

/// `run`'s params, as a caller writes them.
pub fn run_params(req: &RunRequest) -> Result<Entity, String> {
    req.to_entity()
}
