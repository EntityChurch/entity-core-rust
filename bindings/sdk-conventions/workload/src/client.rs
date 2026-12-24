//! ⭐ **A caller of a host's `host/workload`, over dispatch** (arch `-15-p` R-15p-4): the typed
//! operations a verb, a window and an agent call. Apply a job or a build step, stop it, read an
//! instance's runs and one run, the records about an output (PACKAGE §2), and the runs found from an
//! input (A6-2). Each is one dispatch to the host, or a tree read of what the host binds.
//!
//! ⛔ **Every operation's error is an [`OpError`]**: the host's refusal arrives as its `status`,
//! `code` and words, and a verb branches on [`OpError::status`] and [`OpError::code`] (core-rust
//! `CR-14h-2`). A prefix with nothing under it reads as empty, and any other refusal stays one: *not
//! shared* never arrives as *nothing there*.
//!
//! Over [`DispatchHandle`], so it runs on every arm that has one: a native peer and a page. It holds
//! no state and starts no task. What a reader may conclude from a record is theirs (PACKAGE A5-1):
//! this returns every record it reads, and judges none.

use std::collections::BTreeMap;

use entity_attestation::AttestationData;
use entity_entity::Entity;
use entity_hash::Hash;
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_dispatch::op_error::OpError;
use entity_sdk_dispatch::remote_read::{
    empty_params, listing_children, remote_execute, resource_opts,
};

use crate::records::{
    apply_params, decode, entity_of, get_uint, map, req_text, text, BuildStep, Run, OP_APPLY,
    OP_STOP, TYPE_APPLIED, TYPE_STOP,
};
use crate::PATTERN;

/// `/{host}/host/workload/{name}`: the instance, and the resource `apply` and `stop` name.
pub fn instance_path(host: &str, name: &str) -> String {
    format!("/{host}/{PATTERN}/{name}")
}

/// `/{host}/host/workload/{name}/runs/`: every run of the instance (WORKLOAD §3.6).
pub fn runs_prefix(host: &str, name: &str) -> String {
    format!("{}/runs/", instance_path(host, name))
}

/// `/{host}/app/builds/provenance/{output_hex}/`: the records about `output` (PACKAGE §2).
pub fn provenance_prefix(host: &str, output: &Hash) -> String {
    format!("/{host}/app/builds/provenance/{}/", output.to_hex())
}

/// `/{host}/app/builds/inputs/{input_hex}/`: every run handed `input` (PACKAGE A6-2).
pub fn inputs_prefix(host: &str, input: &Hash) -> String {
    format!("/{host}/app/builds/inputs/{}/", input.to_hex())
}

/// What a job asks (WORKLOAD §4.1). `build` makes it a build step (13.3, 16.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobAsk {
    pub description: Hash,
    /// `bind.inputs`: input → bundle name, each held on the host and readable by the caller.
    pub inputs: BTreeMap<String, Hash>,
    /// A caller that retries sends the key it made the first time (WL-3).
    pub idempotency_key: String,
    pub timeout_ms: Option<u64>,
    pub build: Option<BuildStep>,
}

/// What the host answered an `apply`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applied {
    pub name: String,
    /// The run's id: its record is at `{runs_prefix}{run}`.
    pub run: String,
    pub attempt: u64,
    /// The key was seen before (`200`): nothing started, and this is the run it caused.
    pub repeated: bool,
}

/// One `build-provenance` record, as bound, decoded and not judged.
#[derive(Debug, Clone)]
pub struct Recorded {
    pub at: String,
    pub hash: Hash,
    pub statement: AttestationData,
}

fn handler_uri(host: &str) -> String {
    format!("entity://{host}/{PATTERN}")
}

/// `system/tree get` at `path`; the host's `404` is `None`.
async fn tree_get(
    dispatch: &DispatchHandle,
    host: &str,
    path: &str,
) -> Result<Option<Entity>, OpError> {
    let r = remote_execute(
        dispatch,
        format!("entity://{host}/system/tree"),
        "get".into(),
        empty_params(),
        resource_opts(path),
    )
    .await?;
    match r.status {
        200 => Ok(Some(r.result)),
        404 => Ok(None),
        _ => Err(OpError::answered(&r)),
    }
}

/// The paths bound directly under `prefix` (one segment below it, something bound there).
async fn bound_under(
    dispatch: &DispatchHandle,
    host: &str,
    prefix: &str,
) -> Result<Vec<String>, OpError> {
    let Some(listing) = tree_get(dispatch, host, prefix).await? else {
        return Ok(Vec::new());
    };
    Ok(listing_children(&listing, prefix)
        .map_err(|e| OpError::Malformed(e.to_string()))?
        .into_iter()
        .filter(|c| c.bound)
        .map(|c| format!("{prefix}{}", c.name))
        .collect())
}

/// Every run bound directly under `prefix`, with the path it is bound at.
async fn runs_under(
    dispatch: &DispatchHandle,
    host: &str,
    prefix: &str,
) -> Result<Vec<(String, Run)>, OpError> {
    let mut out = Vec::new();
    for at in bound_under(dispatch, host, prefix).await? {
        // Unbound between the listing and the read: gone, not an error.
        if let Some(e) = tree_get(dispatch, host, &at).await? {
            out.push((at, Run::from_entity(&e).map_err(OpError::Malformed)?));
        }
    }
    Ok(out)
}

/// ⭐ **Apply a job at `/{host}/host/workload/{name}`** (WORKLOAD §4.1). `202` is a new run, `200` a
/// repeated key (WL-3); every refusal is the host's, typed.
pub async fn apply_job(
    dispatch: &DispatchHandle,
    host: &str,
    name: &str,
    ask: &JobAsk,
) -> Result<Applied, OpError> {
    let params = apply_params(
        &ask.description,
        "job",
        &ask.inputs,
        &ask.idempotency_key,
        ask.timeout_ms,
        ask.build.as_ref(),
    )
    .map_err(OpError::Invalid)?;
    let r = remote_execute(
        dispatch,
        handler_uri(host),
        OP_APPLY.into(),
        params,
        resource_opts(&instance_path(host, name)),
    )
    .await?;
    let repeated = match r.status {
        202 => false,
        200 => true,
        _ => return Err(OpError::answered(&r)),
    };
    let m = decode(&r.result, TYPE_APPLIED).map_err(OpError::Malformed)?;
    Ok(Applied {
        name: req_text(&m, "name").map_err(OpError::Malformed)?,
        run: req_text(&m, "run").map_err(OpError::Malformed)?,
        attempt: get_uint(&m, "attempt")
            .map_err(OpError::Malformed)?
            .ok_or_else(|| OpError::Malformed("`attempt` is required".into()))?,
        repeated,
    })
}

/// Stop the instance `name`'s running attempt, ended by the caller (§4.4).
pub async fn stop(dispatch: &DispatchHandle, host: &str, name: &str) -> Result<(), OpError> {
    let params =
        entity_of(TYPE_STOP, &map(vec![("name", text(name))])).map_err(OpError::Invalid)?;
    let r = remote_execute(
        dispatch,
        handler_uri(host),
        OP_STOP.into(),
        params,
        resource_opts(&instance_path(host, name)),
    )
    .await?;
    OpError::ok(r).map(|_| ())
}

/// Every run of the instance `name`, each with the path it is bound at.
pub async fn runs(
    dispatch: &DispatchHandle,
    host: &str,
    name: &str,
) -> Result<Vec<(String, Run)>, OpError> {
    runs_under(dispatch, host, &runs_prefix(host, name)).await
}

/// The run record at `at`. None there is the host's `404`, typed.
pub async fn read_run(dispatch: &DispatchHandle, host: &str, at: &str) -> Result<Run, OpError> {
    match tree_get(dispatch, host, at).await? {
        Some(e) => Run::from_entity(&e).map_err(OpError::Malformed),
        None => Err(OpError::Answered {
            status: 404,
            code: None,
            message: Some(format!("no run at {at}")),
        }),
    }
}

/// ⭐ **Every `build-provenance` record bound about `output`** (PACKAGE §2), each with its settings
/// in `statement.properties`. Two outputs under one key are the reader's to show (A4-2); this reads.
pub async fn records_about(
    dispatch: &DispatchHandle,
    host: &str,
    output: &Hash,
) -> Result<Vec<Recorded>, OpError> {
    let mut out = Vec::new();
    for at in bound_under(dispatch, host, &provenance_prefix(host, output)).await? {
        if let Some(e) = tree_get(dispatch, host, &at).await? {
            let statement = AttestationData::from_entity(&e)
                .map_err(|err| OpError::Malformed(format!("{at}: {err}")))?;
            out.push(Recorded {
                at,
                hash: e.content_hash,
                statement,
            });
        }
    }
    Ok(out)
}

/// ⭐ **Every run handed `input`**, failed ones included (PACKAGE A6-2): from a repository version's
/// bundle name to what was built from it.
pub async fn runs_from(
    dispatch: &DispatchHandle,
    host: &str,
    input: &Hash,
) -> Result<Vec<(String, Run)>, OpError> {
    runs_under(dispatch, host, &inputs_prefix(host, input)).await
}
