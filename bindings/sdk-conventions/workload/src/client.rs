//! ⭐ **A caller of a host's `host/workload`, over dispatch** (arch `-15-p` R-15p-4): the typed
//! operations a verb, a window and an agent call. Apply a job or a build step, stop it, read an
//! instance's runs and one run, the files of a held output (FILE-BUNDLE §2.3), the records about an
//! output (PACKAGE §2), and the runs found from an input (A6-2). Each is one dispatch to the host, or a tree read of what the host binds.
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
use entity_local_files::BundleEntry;
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_dispatch::op_error::OpError;
use entity_sdk_dispatch::remote_read::{
    empty_params, listing_children, remote_execute, resource_opts,
};

use crate::records::{
    apply_params, decode, decode_log_page, entity_of, get_uint, map, req_text, text, BuildStep,
    Description, Offered, Resources, Run, Stack, KIND_CONTAINER_STACK, OP_APPLY, OP_STOP,
    TYPE_APPLIED, TYPE_LOG_HEAD, TYPE_STACK, TYPE_STOP,
};
use crate::PATTERN;

/// `/{host}/host/workload/{name}`: the instance, and the resource `apply` and `stop` name. `name`
/// is one segment or `{group}/{name}` (WORKLOAD Am. 15 23.1).
pub fn instance_path(host: &str, name: &str) -> String {
    format!("/{host}/{PATTERN}/{name}")
}

/// `/{host}/host/workload/{name}/runs/`: every run of the instance (WORKLOAD §3.6).
pub fn runs_prefix(host: &str, name: &str) -> String {
    format!("{}/runs/", instance_path(host, name))
}

/// `/{host}/host/workload/offered/{kind}`: the runner the host offers for `kind` (RUNNER 15.2).
pub fn offered_path(host: &str, kind: &str) -> String {
    format!("/{host}/{PATTERN}/offered/{kind}")
}

/// `/{host}/app/builds/provenance/{output_hex}/`: the records about `output` (PACKAGE §2).
pub fn provenance_prefix(host: &str, output: &Hash) -> String {
    format!("/{host}/app/builds/provenance/{}/", output.to_hex())
}

/// `app/builds/runs/`: where a host keeps every ended run of an ungrouped instance, by the hash
/// of its bytes (PACKAGE A3-3).
pub const KEPT_RUNS: &str = "app/builds/runs/";

/// `/{host}/app/builds/` and, for a grouped instance's, `{group}/` (WORKLOAD Am. 15 23.4).
fn builds_in(host: &str, group: Option<&str>) -> String {
    match group {
        Some(g) => format!("/{host}/app/builds/{g}/"),
        None => format!("/{host}/app/builds/"),
    }
}

/// `/{host}/app/builds/[{group}/]runs/{run_hex}`: the ended run `host` keeps as `run` (PACKAGE
/// A3-3), in the group of the instance it is a run of (WORKLOAD 23.4).
pub fn kept_run_path(host: &str, group: Option<&str>, run: &Hash) -> String {
    format!("{}runs/{}", builds_in(host, group), run.to_hex())
}

/// The instance whose run is at `at`, `/{host}/host/workload/{name}/runs/{id}` ([`runs_prefix`]);
/// `None` for a path that is not one.
pub fn instance_of_run<'a>(host: &str, at: &'a str) -> Option<&'a str> {
    let rest = at.strip_prefix(&format!("/{host}/{PATTERN}/"))?;
    let (name, id) = rest.rsplit_once("/runs/")?;
    (!name.is_empty() && !id.is_empty() && !id.contains('/')).then_some(name)
}

/// ⭐ **Where `host` keeps the run at `at` once it ended**, `run` the hash of its entity: in the group
/// of its instance (23.4), as the supervisor files it. `None` when `at` is not a run's path.
pub fn kept_run_path_of(host: &str, at: &str, run: &Hash) -> Option<String> {
    let name = instance_of_run(host, at)?;
    Some(kept_run_path(
        host,
        name.split_once('/').map(|(g, _)| g),
        run,
    ))
}

/// `/{host}/app/builds/[{group}/]inputs/{input_hex}/`: every run handed `input` (PACKAGE A6-2) in
/// one group (WORKLOAD 23.4): one group's runs are never in another's index.
pub fn inputs_prefix(host: &str, group: Option<&str>, input: &Hash) -> String {
    format!("{}inputs/{}/", builds_in(host, group), input.to_hex())
}

/// What a job asks (WORKLOAD §4.1). `build` makes it a build step (13.3, 16.1).
#[derive(Debug, Clone)]
pub struct JobAsk {
    pub description: Hash,
    /// `bind.inputs`: input → bundle name, each held on the host and readable by the caller.
    pub inputs: BTreeMap<String, Hash>,
    /// A caller that retries sends the key it made the first time (WL-3).
    pub idempotency_key: String,
    pub timeout_ms: Option<u64>,
    pub build: Option<BuildStep>,
    /// ⛔ **The entities this apply supplies** (WORKLOAD Am. 9 17.1): the description and the stack
    /// its payload names, carried in the request's `included`. **A host admits a caller's
    /// description only when it is supplied**. One it holds for someone else is answered as not
    /// held (`404 entity_not_found`, WL-32). Empty supplies nothing, which only the host's own act
    /// can apply.
    pub supplied: Vec<Entity>,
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
    let mut opts = resource_opts(&instance_path(host, name));
    opts.included = ask.supplied.clone();
    let r = remote_execute(dispatch, handler_uri(host), OP_APPLY.into(), params, opts).await?;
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

/// What an apply names and supplies (WORKLOAD Am. 9 17.1): the description's hash, and the
/// entities to carry in [`JobAsk::supplied`].
#[derive(Debug, Clone)]
pub struct Supplied {
    pub description: Hash,
    pub entities: Vec<Entity>,
}

/// ⭐ **A `container-stack` description over `stack`, and both to supply** (17.1). The stack is
/// checked for its type only: whether its members are ones a runner implements is the host's to
/// answer (RUNNER 20.3), never the caller's to judge. No reserve is stated.
pub fn describe_stack(stack: Entity) -> Result<Supplied, OpError> {
    describe_step(stack, false)
}

/// [`describe_stack`], and with `reach` the description asks for the network
/// (`requests.reach = {connect: "any"}`): the host gives it to a caller whose entry carries
/// `allowances.reach: true`, and to its own act.
pub fn describe_step(stack: Entity, reach: bool) -> Result<Supplied, OpError> {
    if stack.entity_type != TYPE_STACK {
        return Err(OpError::Invalid(format!(
            "a `{}` is not a `{TYPE_STACK}`",
            stack.entity_type
        )));
    }
    // RUNNER §3: the payload kind is the stack's environment's (`container-stack`, `native-stack`).
    let payload_kind = match Stack::from_entity(&stack) {
        Ok(s) => s.environment.payload_kind(),
        Err(_) => KIND_CONTAINER_STACK.into(),
    };
    let description = Description {
        payload_kind,
        payload: stack.content_hash,
        reserve: Resources::default(),
        has_requests: reach,
        reach,
    }
    .to_entity()
    .map_err(OpError::Invalid)?;
    Ok(Supplied {
        description: description.content_hash,
        entities: vec![description, stack],
    })
}

/// ⭐ **Read the stack bound at `at` on `peer`, and describe it to supply** ([`describe_stack`]).
/// `at` is any path the caller can read: its own tree, a repository's, another peer's. Nothing
/// bound there is `404`, typed, as [`read_run`]'s is.
pub async fn supply_stack(
    dispatch: &DispatchHandle,
    peer: &str,
    at: &str,
) -> Result<Supplied, OpError> {
    match tree_get(dispatch, peer, at).await? {
        Some(stack) => describe_stack(stack),
        None => Err(OpError::Answered {
            status: 404,
            code: None,
            message: Some(format!("no stack at {at}")),
        }),
    }
}

/// ⭐ **The runner `host` offers for `kind`** (RUNNER 15.2, R-11e-2): bound only after its no-op run
/// passed, so `None` is *no runner offered* — none named, or its probe has not passed.
pub async fn offered(
    dispatch: &DispatchHandle,
    host: &str,
    kind: &str,
) -> Result<Option<Offered>, OpError> {
    match tree_get(dispatch, host, &offered_path(host, kind)).await? {
        Some(e) => Offered::from_entity(&e)
            .map(Some)
            .map_err(OpError::Malformed),
        None => Ok(None),
    }
}

/// ⭐ **The instances `host` keeps runs for**: every name under `/{host}/host/workload/` with
/// something below it, but the `offered` entries, and **each group's as `{group}/{name}`**
/// (WORKLOAD Am. 15 23.1). An instance is bound at its name; a group is not, and has instances
/// below it. A host with none answers `[]`; a group the caller may not read stays a refusal.
pub async fn instances(dispatch: &DispatchHandle, host: &str) -> Result<Vec<String>, OpError> {
    let children = |listing: &Entity, prefix: &str| {
        listing_children(listing, prefix).map_err(|e| OpError::Malformed(e.to_string()))
    };
    let prefix = format!("/{host}/{PATTERN}/");
    let Some(listing) = tree_get(dispatch, host, &prefix).await? else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for c in children(&listing, &prefix)? {
        if !c.has_children || c.name == "offered" {
            continue;
        }
        if c.bound {
            out.push(c.name);
            continue;
        }
        let group = format!("{prefix}{}/", c.name);
        // Emptied between the two reads: no instances, not an error.
        let Some(listing) = tree_get(dispatch, host, &group).await? else {
            continue;
        };
        out.extend(
            children(&listing, &group)?
                .into_iter()
                .filter(|i| i.bound && i.has_children)
                .map(|i| format!("{}/{}", c.name, i.name)),
        );
    }
    Ok(out)
}

/// Every run of the instance `name`, each with the path it is bound at.
pub async fn runs(
    dispatch: &DispatchHandle,
    host: &str,
    name: &str,
) -> Result<Vec<(String, Run)>, OpError> {
    runs_under(dispatch, host, &runs_prefix(host, name)).await
}

/// One run of a host's, with the instance it is a run of and where it is bound.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostRun {
    pub instance: String,
    pub at: String,
    pub run: Run,
}

/// ⭐ **Every run `host` keeps, newest first**: each instance's ([`instances`], then [`runs`]),
/// failed ones too (PACKAGE A4-1). A host with none answers `[]`; a refusal stays one.
pub async fn host_runs(dispatch: &DispatchHandle, host: &str) -> Result<Vec<HostRun>, OpError> {
    let mut out = Vec::new();
    for instance in instances(dispatch, host).await? {
        for (at, run) in runs(dispatch, host, &instance).await? {
            out.push(HostRun {
                instance: instance.clone(),
                at,
                run,
            });
        }
    }
    newest_first(&mut out);
    Ok(out)
}

/// By `started_at`, newest first; ties by path, so the order is the same on every read.
fn newest_first(runs: &mut [HostRun]) {
    runs.sort_by(|a, b| {
        b.run
            .started_at
            .cmp(&a.run.started_at)
            .then_with(|| a.at.cmp(&b.at))
    });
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

/// `{run}/log`: the live log of the run bound at `run_at` (WORKLOAD §3.6), a head there and its
/// pages at `{log}/{n}`.
pub fn live_log(run_at: &str) -> String {
    format!("{run_at}/log")
}

/// What one read of a run's live log found.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct LogRead {
    /// Each page read, `(number, its bytes)`, ascending.
    pub pages: Vec<(u64, Vec<u8>)>,
    /// The head says the log has ended: the run has, and its whole log is the run's `log`.
    pub ended: bool,
    /// Pages before the head's `oldest` were dropped before this caller read them (the retain
    /// bound): the whole log is the run's `log` once it has ended.
    pub missed: bool,
}

impl LogRead {
    /// The page to read from next, after a read from `from`.
    pub fn next_page(&self, from: u64) -> u64 {
        self.pages.last().map_or(from, |(n, _)| n + 1)
    }

    /// Every page's bytes, in order.
    pub fn bytes(&self) -> Vec<u8> {
        self.pages
            .iter()
            .flat_map(|(_, b)| b.iter().copied())
            .collect()
    }
}

/// ⭐ **Read the live log of the run at `run_at` from page `from`** (append-log rule 9): the head,
/// then every held page from `from`; the head is authoritative for `ended` and `oldest`. `None`:
/// no head there — a host that writes no live log, or a run kept from before one did.
pub async fn read_live_log(
    dispatch: &DispatchHandle,
    host: &str,
    run_at: &str,
    from: u64,
) -> Result<Option<LogRead>, OpError> {
    let log = live_log(run_at);
    let Some(head) = tree_get(dispatch, host, &log).await? else {
        return Ok(None);
    };
    let head = entity_sdk_append_log::HeadView::decode(&head, TYPE_LOG_HEAD)
        .map_err(|e| OpError::Malformed(format!("{log}: {e}")))?;
    let mut read = LogRead {
        ended: head.ended,
        ..Default::default()
    };
    if head.oldest > from && head.oldest <= head.current {
        read.missed = true;
    }
    if head.oldest > head.current {
        return Ok(Some(read)); // nothing held yet (rule 10)
    }
    for n in from.max(head.oldest)..=head.current {
        let at = format!("{log}/{n}");
        let Some(page) = tree_get(dispatch, host, &at).await? else {
            // Dropped between the head and this read: the next head says so.
            read.missed = true;
            continue;
        };
        let (_, bytes) =
            decode_log_page(&page).map_err(|e| OpError::Malformed(format!("{at}: {e}")))?;
        read.pages.push((n, bytes));
    }
    Ok(Some(read))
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
/// bundle name to what was built from it. **In one group** (WORKLOAD Am. 15 23.4), `None` the
/// ungrouped instances': another group's runs are never found here.
pub async fn runs_from(
    dispatch: &DispatchHandle,
    host: &str,
    group: Option<&str>,
    input: &Hash,
) -> Result<Vec<(String, Run)>, OpError> {
    runs_under(dispatch, host, &inputs_prefix(host, group, input)).await
}

/// ⭐ **The files of the bundle `host` holds as `name`** — a run's output, or an input it was handed:
/// path → entry, `""` alone for a bundle whose root is a file or a link. `None`: `host` holds no
/// bundle by that name.
///
/// FILE-BUNDLE §2.3: *reading a held bundle is a read of that prefix, authorized as any read is*, so
/// this is tree reads of the held prefix and nothing else: a refusal stays one. **Nothing read is
/// trusted**: every entry is decoded (W1–W2), a redundant `directory` dropped as §2.2 drops it, and
/// the name recomputed from what was read. Entries that do not compute `name` are refused, never
/// shown as the output's (a holder's wrong write misleads nobody who checks, SOFTWARE-TREE O10).
///
/// Entries only: a file's bytes are its blob, which this does not fetch.
pub async fn held_files(
    dispatch: &DispatchHandle,
    host: &str,
    name: &Hash,
) -> Result<Option<BTreeMap<String, BundleEntry>>, OpError> {
    let decode = |at: &str, e: &Entity| {
        BundleEntry::from_entity(e).map_err(|why| OpError::Malformed(format!("{at}: {why}")))
    };
    let mut entries = BTreeMap::new();
    let one = entity_sdk_file_bundle::held_entry_path(host, name);
    if let Some(e) = tree_get(dispatch, host, &one).await? {
        entries.insert(String::new(), decode(&one, &e)?);
    } else {
        let prefix = entity_sdk_file_bundle::held_tree_prefix(host, name);
        // A listing names one level: walk it, a directory at a time.
        let mut pending = vec![prefix.clone()];
        while let Some(dir) = pending.pop() {
            let Some(listing) = tree_get(dispatch, host, &dir).await? else {
                continue;
            };
            for child in
                listing_children(&listing, &dir).map_err(|e| OpError::Malformed(e.to_string()))?
            {
                let at = format!("{dir}{}", child.name);
                if child.bound {
                    // Unbound between the listing and the read: gone, not an error.
                    if let Some(e) = tree_get(dispatch, host, &at).await? {
                        let rel = at[prefix.len()..].to_string();
                        entries.insert(rel, decode(&at, &e)?);
                    }
                }
                if child.has_children {
                    pending.push(format!("{at}/"));
                }
            }
        }
        let empty = entity_sdk_file_bundle::empty_name().map_err(OpError::Malformed)?;
        if entries.is_empty() && *name != empty {
            return Ok(None);
        }
    }
    let redundant: Vec<String> = entries
        .iter()
        .filter(|(k, e)| entity_sdk_file_bundle::redundant(&entries, k, e))
        .map(|(k, _)| k.clone())
        .collect();
    for k in redundant {
        entries.remove(&k);
    }
    let (computed, _) = entity_sdk_file_bundle::name_of(&entries).map_err(OpError::Malformed)?;
    if computed != *name {
        return Err(OpError::Malformed(format!(
            "what {host} holds as {} names {} (FILE-BUNDLE §2.2)",
            name.to_hex(),
            computed.to_hex()
        )));
    }
    Ok(Some(entries))
}
