//! **A build's bytes are read through its run** — `app/builds` answering `get-request` (CONTENT
//! §4.1–§4.4) on the path of a run its host KEPT (`app/builds/[{H}/]runs/{run_hex}`, PACKAGE A3-3; a
//! build's step in its repository's group, BUILD-FILE Am. 6 §15.1, WORKLOAD 23.4), for the
//! run's log and for any file in an output the run names. Whoever may read the run may read what it
//! printed and what it made, and nothing in `system/content` is granted (browser-rust B-381).
//!
//! ## What the body checks (CONTENT §4.4 step 1)
//!
//! 1. The resource is `/{host}/app/builds/runs/{run_hex}` or `/{host}/app/builds/{group}/runs/{run_hex}`
//!    — else `404 not_found`.
//! 2. The entity bound there is a run whose hash **is** `{run_hex}`, as the supervisor keeps every
//!    ended run — else `404`. A kept run is never rewritten, so the record and its name agree.
//! 3. The blob asked is the run's `log`, or the `content` of a file entry in one of the run's
//!    `outputs` — else every hash is `missing`, exactly as *not held*.
//!
//! ## ⛔ Why the run, and not the held prefix
//!
//! An output is held at `app/file-bundle/held/` (FILE-BUNDLE §2.3), and so is every bundle a run was
//! **handed**: a caller supplies an input, and a bundle naming a blob this host holds for somebody
//! else is held as readily as one the caller made. A handler admitting what the held prefix names
//! would serve that blob to its supplier. The run record is the host's own word, written only by its
//! supervisor, and it names what the run *produced*: its outputs and its log. Inputs are not served
//! here; a repository version's bytes are `app/repos`'s.
//!
//! An output's files are found from its name alone: the name of a bundle rooted at a directory **is**
//! its trie's root, and of a one-file bundle its entry's hash (§2.2), so the entries are read by hash
//! and nothing bound under the held prefix since is consulted.
//!
//! Step 2's answer and the frame budget are [`entity_sdk_content_handler`]'s.

use std::sync::{Arc, Weak};

use entity_capability::{GrantEntry, IdScope, PathScope};
use entity_entity::Entity;
use entity_handler::{
    require_single_resource_path, HandlerContext, HandlerResult, STATUS_BAD_REQUEST,
    STATUS_INTERNAL_ERROR, STATUS_NOT_FOUND,
};
use entity_hash::Hash;
use entity_local_files::BundleEntry;
use entity_sdk::register_handler::{HandlerBody, HandlerSpec, OperationSpec, RegisteredHandler};
use entity_sdk::PeerContext;
use entity_sdk_content_handler::client::ClosureMiss;
use entity_sdk_content_handler::{not_served, refuse, serve_admitted};
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_dispatch::error::DispatchError;
use entity_sdk_dispatch::op_error::OpError;
use entity_sdk_workload::client::kept_run_path_of;
use entity_sdk_workload::records::Run;
use entity_store::ContentStore;
use entity_tree::trie::{Entry, SnapshotNodeData};

#[cfg(not(target_arch = "wasm32"))]
mod build_op;
pub mod publish;
pub mod published;
pub mod record;

pub use record::{
    read_repository_path, repository_path, started_path, started_prefix, Started, State, Step,
    StepState, BUILDS, TYPE_BUILD, TYPE_STARTED,
};

/// ⭐ **`build`**: start a build of a repository's version on the host, walked there (`build_op`).
pub const OP_BUILD: &str = "build";

/// Where the handler is bound: `/{host}/app/builds` (PACKAGE's records live below it).
pub const PATTERN: &str = "app/builds";

/// The operation — CONTENT §4.2's convention name.
pub const GET_REQUEST: &str = entity_sdk_content_handler::GET_REQUEST;

/// How many trie nodes one output may span before the walk stops and the blob is *not held*. A
/// bound on what one request costs the host, far above any real output's (a node holds up to 32).
pub const MAX_NODES: usize = 65_536;

/// **What reading a build's bytes on `host` takes**: `get-request` on [`PATTERN`] over every kept
/// run, in any group: `app/builds/*`, since a pattern cannot name `{group}/runs/` (core §5.4) and the
/// body serves nothing but a kept run (step 1). Beside the `system/tree` `get` over `app/builds/*`
/// that reads the runs, as a share gives a folder's (one entry per handler, K-24).
pub fn read_grant(host: &str) -> GrantEntry {
    GrantEntry {
        readable: true,
        handlers: PathScope::new(vec![PATTERN.into()]),
        resources: PathScope::new(vec![format!("/{host}/{BUILDS}*")]),
        operations: IdScope::new(vec![GET_REQUEST.into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }
}

/// ⭐ **What starting builds on `host` and following them takes**: `build` on [`PATTERN`], over the
/// records it writes, and their reads (`system/tree` `get`, `system/subscription` `subscribe`). The
/// host checks the rest of the caller's grant at the door: the `host/workload` `apply` entries the
/// steps need, and reads of the repositories built. One entry per handler (K-24). `h`: one
/// repository's builds ([`started_prefix`], Am. 6 §15.3); `None`: every repository's on the host.
pub fn build_grants(host: &str, h: Option<&str>) -> Vec<GrantEntry> {
    let records = match h {
        Some(h) => format!("{}*", started_prefix(host, h)),
        None => format!("/{host}/{BUILDS}*"),
    };
    let entry = |handler: &str, ops: &[&str]| GrantEntry {
        readable: true,
        handlers: PathScope::new(vec![handler.into()]),
        resources: PathScope::new(vec![records.clone()]),
        operations: IdScope::new(ops.iter().map(|o| o.to_string()).collect()),
        peers: None,
        constraints: None,
        allowances: None,
    };
    vec![
        entry(PATTERN, &[OP_BUILD]),
        entry("system/tree", &["get"]),
        entry("system/subscription", &["subscribe", "unsubscribe"]),
    ]
}

/// Register `app/builds` on `ctx`. **Hold the registration for the peer's lifetime** — dropping it
/// unregisters. A build walked here runs a step only on an image the host already holds; a host that
/// can fetch one registers through [`install_with_images`].
pub async fn install_on(
    ctx: &Arc<PeerContext>,
    peer_id: &str,
) -> Result<RegisteredHandler, OpError> {
    install(ctx, peer_id, Hooks::default()).await
}

/// ⭐ [`install_on`], and **before each step the walk makes the step's image held through `images`**:
/// held, else pulled, else built from the version's recipe, as the build file's `[image]` says
/// (RUNNER §2: the host fetches; `entity_sdk_workload::images`).
#[cfg(not(target_arch = "wasm32"))]
pub async fn install_with_images(
    ctx: &Arc<PeerContext>,
    peer_id: &str,
    images: Arc<dyn entity_sdk_workload::images::Images>,
) -> Result<RegisteredHandler, OpError> {
    install(
        ctx,
        peer_id,
        Hooks {
            images: Some(images),
        },
    )
    .await
}

/// What a host hands the walk beyond the peer.
#[derive(Clone, Default)]
struct Hooks {
    #[cfg(not(target_arch = "wasm32"))]
    images: Option<Arc<dyn entity_sdk_workload::images::Images>>,
}

async fn install(
    ctx: &Arc<PeerContext>,
    peer_id: &str,
    hooks: Hooks,
) -> Result<RegisteredHandler, OpError> {
    #[cfg_attr(target_arch = "wasm32", allow(unused_mut))]
    let mut ops = vec![OperationSpec::new(GET_REQUEST)
        .with_input(entity_sdk_content_handler::request_type(PATTERN))
        .with_output(entity_sdk_content_handler::CONTENT_RESPONSE)];
    #[cfg(not(target_arch = "wasm32"))]
    {
        ops.push(
            OperationSpec::new(OP_BUILD)
                .with_input(TYPE_BUILD)
                .with_output(TYPE_STARTED),
        );
        // A build still walking when the host stopped is ended, before anyone can ask for it.
        build_op::fail_interrupted(ctx, peer_id).await;
    }
    let spec = HandlerSpec::new(PATTERN, "builds", ops)
        .with_description(
            "builds: start a build of a repository's version, walked here; a kept run's log and its \
             outputs' files, to a caller who may read the run",
        )
        // What `build`'s door may judge a caller against: reading a repository's versions here.
        .with_internal_scope(vec![GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["system/revision".into()]),
            // `/*`, not `/{peer_id}/*`: a repository this host KEEPS is held at its publisher's
            // address (`B-408`, keeping §8.5), and the host's grants decide who reads that copy.
            resources: PathScope::new(vec!["/*".into()]),
            operations: IdScope::new(vec!["fetch".into()]),
            peers: None,
            constraints: None,
            allowances: None,
        }]);
    ctx.register_handler(spec, body(Arc::downgrade(ctx), peer_id.to_string(), hooks))
        .await
        .map_err(|e| {
            OpError::Dispatch(DispatchError::Peer {
                status: None,
                code: None,
                text: format!("app/builds handler: {e}"),
            })
        })
}

/// **Weak**, because the handler lives in the peer's own registry.
#[cfg_attr(target_arch = "wasm32", allow(unused_variables))]
fn body(peer: Weak<PeerContext>, local_pid: String, hooks: Hooks) -> HandlerBody {
    Arc::new(move |ctx: &HandlerContext| {
        #[cfg(not(target_arch = "wasm32"))]
        if ctx.operation == OP_BUILD {
            let params = record::decode_build_params(&ctx.params);
            let resource = require_single_resource_path(
                ctx.resource_target.as_ref(),
                &local_pid,
                "app/builds build (the repository's started records)",
            );
            let peer = peer.upgrade();
            let asker = peer
                .as_ref()
                .map(|p| build_op::Asker::of(ctx, p, &local_pid));
            let local_pid = local_pid.clone();
            let images = hooks.images.clone();
            return Box::pin(async move {
                let (Some(peer), Some(asker)) = (peer, asker) else {
                    return Ok(refuse(
                        STATUS_INTERNAL_ERROR,
                        "internal_error",
                        "the peer is gone",
                    ));
                };
                let resource = match resource {
                    Ok(r) => r,
                    Err(refused) => return Ok(refused),
                };
                Ok(match params {
                    Ok(ask) => build_op::serve(peer, local_pid, asker, resource, ask, images).await,
                    Err(why) => refuse(STATUS_BAD_REQUEST, "invalid_params", &why),
                })
            });
        }
        let path = require_single_resource_path(
            ctx.resource_target.as_ref(),
            &local_pid,
            "app/builds (a kept run's path)",
        );
        let params = entity_sdk_content_handler::decode_request(
            &entity_sdk_content_handler::request_type(PATTERN),
            &ctx.params,
        );
        let peer = peer.upgrade();
        let local_pid = local_pid.clone();
        Box::pin(async move {
            let path = match path {
                Ok(p) => p,
                Err(refused) => return Ok(refused),
            };
            let request = match params {
                Ok(r) => r,
                Err(why) => return Ok(refuse(STATUS_BAD_REQUEST, "invalid_params", &why)),
            };
            let Some(peer) = peer else {
                return Ok(refuse(
                    STATUS_INTERNAL_ERROR,
                    "internal_error",
                    "the peer is gone",
                ));
            };
            Ok(serve(&peer, &local_pid, &path, &request.blob, &request.hashes).await)
        })
    })
}

/// Steps 1–3 of the module doc, then the answer. The dispatcher checked the caller's grant on `path`
/// before this body ran.
async fn serve(
    peer: &PeerContext,
    local_pid: &str,
    path: &str,
    blob: &Hash,
    hashes: &[Hash],
) -> HandlerResult {
    let not_found = || refuse(STATUS_NOT_FOUND, "not_found", "no kept run at that path");
    let failed = |e: String| refuse(STATUS_INTERNAL_ERROR, "storage_error", &e);
    // 1. A kept run's path: `runs/{run_hex}`, or `{group}/runs/{run_hex}` (WORKLOAD 23.4).
    let Some(rest) = path.strip_prefix(&format!("/{local_pid}/{BUILDS}")) else {
        return not_found();
    };
    let named = rest.strip_prefix("runs/").or_else(|| {
        rest.split_once('/')
            .and_then(|(_, r)| r.strip_prefix("runs/"))
    });
    let Some(named) = named.filter(|n| !n.is_empty() && !n.contains('/')) else {
        return not_found();
    };
    // 2. The run bound there, named by its own hash.
    let record = match peer.store().load(path).await {
        Ok(Some(e)) => e,
        Ok(None) => return not_found(),
        Err(e) => return failed(format!("the run is held and could not be read: {e}")),
    };
    if record.content_hash.to_hex() != named {
        return not_found();
    }
    let Ok(run) = Run::from_entity(&record) else {
        return not_found();
    };
    // 3. The run's log, or a file in one of its outputs.
    match run_names(peer, &run, blob).await {
        Ok(true) => serve_admitted(peer, blob, hashes).await,
        Ok(false) => not_served(hashes),
        Err(e) => failed(e),
    }
}

/// Whether `run` names `blob`: as its log, or as the content of a file entry in one of its outputs.
async fn run_names(peer: &PeerContext, run: &Run, blob: &Hash) -> Result<bool, String> {
    if run.log.as_ref() == Some(blob) {
        return Ok(true);
    }
    for output in run.outputs.values() {
        if output_names(peer, output, blob).await? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether the bundle named `name` holds a file whose content is `blob`, read by hash from the name
/// (§2.2): a one-file bundle's entry, or every entry of the trie the name roots. An output this host
/// does not hold names nothing.
async fn output_names(peer: &PeerContext, name: &Hash, blob: &Hash) -> Result<bool, String> {
    let Some(root) = load(peer, *name).await? else {
        return Ok(false);
    };
    if let Ok(entry) = BundleEntry::from_entity(&root) {
        return Ok(names(&entry, blob));
    }
    let mut pending = vec![root];
    let mut walked = 0usize;
    while let Some(node) = pending.pop() {
        walked += 1;
        if walked > MAX_NODES {
            return Ok(false);
        }
        let Some(node) = SnapshotNodeData::from_cbor(&node.data) else {
            return Ok(false);
        };
        for e in node.data {
            match e {
                Entry::Bucket(b) => {
                    for (_, h) in b {
                        if let Some(leaf) = load(peer, h).await? {
                            if BundleEntry::from_entity(&leaf).is_ok_and(|e| names(&e, blob)) {
                                return Ok(true);
                            }
                        }
                    }
                }
                Entry::Link(sub) => match load(peer, sub).await? {
                    Some(n) => pending.push(n),
                    None => return Ok(false),
                },
            }
        }
    }
    Ok(false)
}

async fn load(peer: &PeerContext, h: Hash) -> Result<Option<Entity>, String> {
    peer.store()
        .load_by_hash(&h)
        .await
        .map_err(|e| e.to_string())
}

fn names(entry: &BundleEntry, blob: &Hash) -> bool {
    matches!(entry, BundleEntry::File { content, .. } if content == blob)
}

// ---------------------------------------------------------------------------
// The reader's half
// ---------------------------------------------------------------------------

/// Where `host` keeps `run`, read at `at`, once it ended (PACKAGE A3-3): the path every read of its
/// bytes names, in its instance's group (WORKLOAD 23.4; a build's step, `{H}`).
pub fn kept_at(host: &str, at: &str, run: &Run) -> Result<String, String> {
    kept_run_path_of(host, at, &run.to_entity()?.content_hash)
        .ok_or_else(|| format!("{at} is not the path of a run on {host}"))
}

/// ⭐ **The bytes of `blob`, which `run` (read at `at`) on `host` printed or made**: its log, or a file in one of
/// its outputs. Read through the kept run, the blob and every chunk checked as they arrive. A run
/// still going has not been kept and is not served yet; a blob the run does not name is
/// [`ClosureMiss::NotServed`], exactly as one the host does not hold.
pub async fn run_bytes(
    dispatch: &DispatchHandle,
    host: &str,
    at: &str,
    run: &Run,
    blob: &Hash,
) -> Result<Vec<u8>, ClosureMiss> {
    let closure = if host == dispatch.local_peer_id() {
        local_closure(dispatch, blob).await?
    } else {
        let kept = kept_at(host, at, run).map_err(ClosureMiss::Failed)?;
        entity_sdk_content_handler::client::closure_through(dispatch, host, PATTERN, &kept, blob)
            .await?
    };
    let store = entity_store::MemoryContentStore::new();
    for e in closure {
        store
            .put(e)
            .map_err(|e| ClosureMiss::Failed(e.to_string()))?;
    }
    let store: Arc<dyn ContentStore> = Arc::new(store);
    entity_content::reassemble_async(&store, blob)
        .await
        .map_err(|e| ClosureMiss::Failed(e.to_string()))
}

/// ⭐ **Start a build of `version` of `repo` on `host`, walked there** ([`OP_BUILD`]). `whose`: the peer
/// at whose address `host` holds it, the host itself or a publisher whose repository it keeps (Am. 6
/// §15.2); the call names the record's absolute path, and its resource is the build's own record under
/// the repository's `{H}`. `202` answers
/// the record of a new build, `200` the one an earlier call with the same `key` started; a refusal is
/// the host's, naming what the caller may not do. Follow the record at [`Started::path`]
/// ([`read_started`]).
pub async fn build(
    dispatch: &DispatchHandle,
    host: &str,
    whose: &str,
    repo: &entity_sdk_repos::records::Repo,
    version: &Hash,
    key: &str,
) -> Result<Started, OpError> {
    build_steps(dispatch, host, whose, repo, version, key, None).await
}

/// ⭐ [`build`] **of the steps `steps`** and every step they read (BUILD-FILE 17.4); `None`, every step. A
/// name that is no step of the file is refused at the call (`400`), naming it, with nothing written.
pub async fn build_steps(
    dispatch: &DispatchHandle,
    host: &str,
    whose: &str,
    repo: &entity_sdk_repos::records::Repo,
    version: &Hash,
    key: &str,
    steps: Option<&[String]>,
) -> Result<Started, OpError> {
    let params = record::build_params(
        &repository_path(whose, repo.id.as_str()),
        version,
        key,
        steps,
    )
    .map_err(OpError::Invalid)?;
    let h = entity_sdk_repos::kept::subject_of(whose, repo);
    let r = entity_sdk_dispatch::remote_read::remote_execute(
        dispatch,
        format!("entity://{host}/{PATTERN}"),
        OP_BUILD.into(),
        params,
        // The record's own path: `{H}`'s filing, and the id the host derives from this caller and key.
        entity_sdk_dispatch::remote_read::resource_opts(&started_path(
            host,
            &h,
            &record::started_id(&dispatch.local_peer_id(), key),
        )),
    )
    .await?;
    match r.status {
        200 | 202 => Started::from_entity(&r.result).map_err(OpError::Malformed),
        _ => Err(OpError::answered(&r)),
    }
}

/// The record of a build on `host`, as it stands. `None`: nothing is bound there.
pub async fn read_started(
    dispatch: &DispatchHandle,
    host: &str,
    at: &str,
) -> Result<Option<Started>, OpError> {
    let r = entity_sdk_dispatch::remote_read::remote_execute(
        dispatch,
        format!("entity://{host}/system/tree"),
        "get".into(),
        entity_sdk_dispatch::remote_read::empty_params(),
        entity_sdk_dispatch::remote_read::resource_opts(at),
    )
    .await?;
    match r.status {
        200 => Started::from_entity(&r.result)
            .map(Some)
            .map_err(OpError::Malformed),
        404 => Ok(None),
        _ => Err(OpError::answered(&r)),
    }
}

/// This peer's own blob and its chunks.
async fn local_closure(dispatch: &DispatchHandle, blob: &Hash) -> Result<Vec<Entity>, ClosureMiss> {
    let load = |h: Hash| async move {
        dispatch
            .content_load(&h)
            .await
            .map_err(|e| ClosureMiss::Failed(e.to_string()))?
            .ok_or(ClosureMiss::NotServed)
    };
    let b = load(*blob).await?;
    let chunks = entity_sdk_content_handler::layout::layout(&b)
        .map_err(ClosureMiss::Failed)?
        .chunks;
    let mut out = vec![b];
    for c in chunks {
        out.push(load(c).await?);
    }
    Ok(out)
}
