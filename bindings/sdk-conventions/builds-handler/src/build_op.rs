//! ⭐ **`build`: one request starts a build of a repository's version on this host, and the host walks
//! it** (`APP-CONVENTION-BUILD-FILE` Am. 1, named `build` here; browser-rust `AUDIT-2026-12-17-h` §3).
//! A walk in the caller dies with the caller; this one does not.
//!
//! ## Who is checked, and where (the hybrid)
//!
//! **Dispatch checks the top-level call**: the caller's token admits `build` on `app/builds`. **This
//! body checks the rest against the caller's same token, before it answers** — the build file is
//! read and every name resolved first ([`entity_sdk_repos::build::prepare`]), so every step's kind and
//! reach, and every repository it reads, are known at the door:
//!
//! - the caller can **read** each repository version the build binds (`system/revision` `fetch` on
//!   its versioned prefix: how a remote reader reads one, WORKLOAD §4.2's row 1);
//! - the caller's entries for `host/workload` `apply` on each step's instance **admit its kind, and
//!   its reach** when it asks for the network — by `entity_sdk_workload::supervisor::{admits_kind, admits_reach}`, the rule the
//!   supervisor itself applies. One rule, read from the caller's one grant, never a copy of it.
//!
//! A refusal names what failed, and nothing is written. Then the record is written, the walk is
//! spawned, and the answer is `202` with the record.
//!
//! ## ⭐ Every step is checked again (Am. 2 §10.2, `BF-12`/`BF-13`)
//!
//! The capability that admitted `build` is **kept with its chain** (core §6.5) for the walk, and
//! **before each step** it is verified again in this peer's frame — every link's signature, validity
//! and this peer's revocation markers, by the kernel's own predicate
//! ([`entity_protocol::stored_capability_verifies`], core §5.1) — and the step's `apply` is judged
//! against it once more ([`door_step`]). **A grant revoked or narrowed during a build refuses the
//! next step**: the record ends `failed` at that step, its `why` opening with the code.
//!
//! ⚠ **Interim, and how it differs from §10.2's wording.** §10.2 makes each step's `apply` *for the
//! caller*, admitted at the supervisor on the kept capability (core §6.8 row 1). The kernel's
//! in-process road does not yet carry an armed principal's passing entries, so the supervisor
//! refuses every such `apply` at its kind step whatever the caller holds (browser-rust BR-17e-2,
//! measured 12-17 (l)). Until it does, this body makes that decision through the core's own check
//! (core §5.2's last sentence) and the step is applied as the host's own act. When the road exists,
//! each step is dispatched armed with the kept capability instead, and this re-check is the
//! supervisor's.
//!
//! **A repeat** of one caller's key answers its build (`200`), and the same key for another version is
//! refused. **On the host's restart** a build still `walking` is ended `failed` ([`fail_interrupted`]);
//! building again resumes, because every step that succeeded is found and reused.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use entity_capability::{
    check_caller_path, check_permission_passing, resolve_granter_peer_id, CapabilityToken,
    ConstraintDeclaration, ResourceTarget, ServeBound,
};
use entity_entity::Entity;
use entity_handler::{ActAuthority, HandlerContext, HandlerResult};
use entity_hash::Hash;
use entity_sdk::PeerContext;
use entity_sdk_content_handler::refuse;
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_repos::build::{self, BuildError, Outputs, PlannedStep, Prepared};
use entity_sdk_repos::records::RepoId;
use entity_sdk_workload::client::instance_path;
use entity_sdk_workload::images::Images;
use entity_sdk_workload::records::OP_APPLY;

use crate::record::{
    read_repository_path, repository_path, started_id, started_path, started_prefix, Started,
    State, Step, StepState, BUILDS,
};

const STATUS_ACCEPTED: u32 = 202;

/// Who asked, read off the request before the body's first await.
pub(crate) enum Asker {
    /// The host's own act (a peer-root dispatch): nothing to check.
    Host,
    /// A caller: its peer id, its token, the frame its token's paths are read in, this handler's
    /// serve bound (the ceiling a row-1 check judges under), and the capability as it arrived, with
    /// the chain and identities that came with it — what each step verifies again (core §6.5).
    Caller {
        by: String,
        token: Box<CapabilityToken>,
        granter: Option<String>,
        ceiling: Option<ServeBound>,
        kept: Option<Kept>,
    },
    /// Neither: refused, as an absent authority has no grants.
    Nobody,
}

impl Asker {
    pub(crate) fn of(ctx: &HandlerContext, peer: &PeerContext, local_pid: &str) -> Self {
        if !ctx.readable_is_judged() {
            return Asker::Host;
        }
        match ctx.act_authority() {
            ActAuthority::PeerOwnAct => Asker::Host,
            ActAuthority::Caller { capability, .. } => {
                let Some(by) = ctx.author_peer_id(|h| peer.store().get_by_hash(h)) else {
                    return Asker::Nobody;
                };
                Asker::Caller {
                    by,
                    token: Box::new(capability.clone()),
                    granter: resolve_granter_peer_id(&capability.granter, local_pid, |h| {
                        ctx.included.get(h)
                    }),
                    ceiling: ctx.serve_bound.clone(),
                    kept: ctx
                        .capability_hash
                        .and_then(|h| ctx.included.get(&h).cloned())
                        .map(|capability| Kept {
                            capability: Box::new(capability),
                            included: ctx.included.clone(),
                        }),
                }
            }
            _ => Asker::Nobody,
        }
    }
}

/// ⭐ **The capability that admitted `build`, kept for its walk** (core §6.5): the entity under the
/// hash the dispatcher computed, and everything its request carried, which is where the chain's links
/// and identities came from. Each step verifies it again ([`recheck`]).
#[derive(Clone)]
pub(crate) struct Kept {
    capability: Box<Entity>,
    included: HashMap<Hash, Entity>,
}

/// What a walk is handed beyond the build: the caller's authority to check each step against again,
/// and the host's fetch of each step's image.
struct WalkWith {
    authority: Option<StepAuthority>,
    images: Option<Arc<dyn Images>>,
}

/// What each step is checked against again: the kept capability, read as the door read it.
struct StepAuthority {
    kept: Kept,
    token: Box<CapabilityToken>,
    granter: Option<String>,
}

/// ⭐ **The body of `build`**, after the request was read.
pub(crate) async fn serve(
    peer: Arc<PeerContext>,
    local_pid: String,
    asker: Asker,
    resource: String,
    ask: crate::record::BuildAsk,
    images: Option<Arc<dyn Images>>,
) -> HandlerResult {
    let crate::record::BuildAsk {
        repository,
        version,
        key,
    } = ask;
    // ⭐ Whose: the peer the record's path names, the host's own or one whose repository it keeps (Am. 6
    // §15.2). Either is read from this host's store, where it is held.
    let (whose, id) = match read_repository_path(&local_pid, &repository) {
        Ok(p) => p,
        Err(why) => return refuse(400, "invalid_params", &why),
    };
    let repository = repository_path(&whose, &id);
    let by = match &asker {
        Asker::Host => local_pid.clone(),
        Asker::Caller { by, .. } => by.clone(),
        Asker::Nobody => {
            return refuse(
                403,
                "capability_denied",
                "app/builds build: no authority asked",
            )
        }
    };
    let dispatch = DispatchHandle::Direct(peer.clone());
    let id_ok = match RepoId::new(&id) {
        Ok(i) => i,
        Err(e) => return refuse(400, "invalid_params", &format!("`{repository}`: {e}")),
    };
    let repo = match entity_sdk_repos::read::repo(
        &entity_sdk_repos::kept::held(&dispatch, &whose),
        &id_ok,
    )
    .await
    {
        Ok(Some(r)) => r,
        Ok(None) => {
            return refuse(
                404,
                "not_found",
                &if whose == local_pid {
                    format!("there is no repository `{id}` here")
                } else {
                    format!("this host holds no repository `{id}` of {whose}'s")
                },
            )
        }
        Err(e) => return refuse(500, "storage_error", &e.to_string()),
    };
    // ⭐ Filed under `{H}` (Am. 6 §15.1). The resource the grant was checked on must be this build's
    // record there: a grant over one repository's `{H}` never starts another's.
    let h = entity_sdk_repos::kept::subject_of(&whose, &repo);
    let id = started_id(&by, &key);
    let at = started_path(&local_pid, &h, &id);
    if resource != at {
        return refuse(
            400,
            "invalid_path",
            &format!(
                "the resource must be {at}: this build's record among the builds of {repository} \
                 ({})",
                started_prefix(&local_pid, &h)
            ),
        );
    }
    match peer.store().load(&at).await {
        Ok(Some(e)) => {
            return match Started::from_entity(&e) {
                Ok(r) if r.repository == repository && r.version == version => HandlerResult::ok(e),
                Ok(_) => refuse(
                    409,
                    "conflict",
                    "this key started another build; a new build takes a new key",
                ),
                Err(why) => refuse(500, "storage_error", &why),
            };
        }
        Ok(None) => {}
        Err(e) => return refuse(500, "storage_error", &e.to_string()),
    }
    // ⛔ A caller that cannot read the repository is told only that, before the host reads it for them.
    if let Asker::Caller { .. } = &asker {
        let own = entity_sdk_repos::create::versioned_prefix(&whose, &repo);
        if let Err(why) = may_read(&asker, &local_pid, &own) {
            return refuse(403, "capability_denied", &why);
        }
    }
    let prepared = match build::prepare_of(&dispatch, &local_pid, &whose, &repo, &version).await {
        Ok(p) => p,
        Err(e) => return refused_by(&e),
    };
    if let Err(why) = door(&asker, &local_pid, &prepared) {
        return refuse(403, "capability_denied", &why);
    }
    // ⭐ A kept repository's version is held here as a bundle by its name, as the host holds its own
    // repositories' (REPOS 13g.3), so a step may bind it (`B-408`). Idempotent.
    if whose != local_pid {
        if let Err(why) = hold_version(&peer, &dispatch, &version).await {
            return refuse(500, "storage_error", &why);
        }
    }
    // Every step is checked again on the capability that admitted this; one that cannot be kept
    // cannot be checked, and the build is refused before anything is written.
    let authority = match asker {
        Asker::Caller {
            token,
            granter,
            kept: Some(kept),
            ..
        } => Some(StepAuthority {
            kept,
            token,
            granter,
        }),
        Asker::Caller { kept: None, .. } => {
            return refuse(
                403,
                "capability_denied",
                "the capability you presented did not arrive whole, so its steps could not be \
                 checked again; nothing was started",
            )
        }
        Asker::Host | Asker::Nobody => None,
    };

    // The record first, then the walk.
    let record = Started {
        id,
        repository,
        subject: h,
        version,
        key: key.clone(),
        by,
        started_at: now_ms(),
        state: State::Walking,
        why: None,
        steps: prepared
            .order()
            .into_iter()
            .map(|step| Step {
                step,
                state: StepState::Pending,
                run: None,
                why: None,
            })
            .collect(),
    };
    let entity = match record.to_entity() {
        Ok(e) => e,
        Err(why) => return refuse(500, "internal_error", &why),
    };
    if let Err(e) = peer.store().put_async(&at, entity.clone()).await {
        return refuse(500, "storage_error", &e.to_string());
    }
    let with = WalkWith { authority, images };
    tokio::spawn(walk(peer, local_pid, at, record, prepared, key, with));
    HandlerResult::error(STATUS_ACCEPTED, entity)
}

/// ⭐ **The door**: every repository the build reads is readable by the caller, and every step's
/// `apply` is admitted by the caller's own entries. `Err` names what is not, for a person.
fn door(asker: &Asker, local_pid: &str, prepared: &Prepared) -> Result<(), String> {
    let Asker::Caller { token, granter, .. } = asker else {
        return Ok(());
    };
    // `BF-16`: a refused input names the step and the input that bind it.
    for read in prepared.reads() {
        may_read(asker, local_pid, &read.prefix).map_err(|why| match &read.by {
            Some((step, mount)) => format!("{why} (step `{step}`, input `{mount}`)"),
            None => why,
        })?;
    }
    for step in prepared.steps() {
        door_step(token, granter.as_deref(), local_pid, &step)?;
    }
    Ok(())
}

/// One step's `apply`, judged against the caller's entries: at the door for every step, and again
/// before each step is applied ([`recheck`]).
fn door_step(
    token: &CapabilityToken,
    granter: Option<&str>,
    local_pid: &str,
    step: &PlannedStep,
) -> Result<(), String> {
    let passing = passing(token, granter, local_pid, step)?;
    if !entity_sdk_workload::supervisor::admits_kind(&passing, &step.kind) {
        return Err(format!(
            "you may not run a `{}` here (step `{}`)",
            step.kind, step.step
        ));
    }
    if step.network && !entity_sdk_workload::supervisor::admits_reach(&passing, &step.kind) {
        return Err(format!(
            "step `{}` asks for the network, and you may not give a build the network here",
            step.step
        ));
    }
    Ok(())
}

/// The caller's entries that pass for one step's `apply`; `Err` when none does.
fn passing(
    token: &CapabilityToken,
    granter: Option<&str>,
    local_pid: &str,
    step: &PlannedStep,
) -> Result<Vec<entity_capability::GrantEntry>, String> {
    let granter = granter.ok_or("your token's granter is not one this host can resolve")?;
    let passing = check_permission_passing(
        OP_APPLY,
        entity_sdk_workload::PATTERN,
        local_pid,
        Some(&ResourceTarget {
            targets: vec![instance_path(local_pid, &step.instance)],
            exclude: vec![],
        }),
        token,
        local_pid,
        granter,
        ConstraintDeclaration::keys_only(&[]),
    );
    if passing.is_empty() {
        return Err(format!(
            "you may not run builds here (step `{}`)",
            step.step
        ));
    }
    Ok(passing)
}

/// ⭐ **Before a step, its image held here** ([`Images::ensure`]): fetched or built as the build
/// file's `[image]` says, when the host does not hold it. **Getting it uses the network**, so a
/// caller's entries must give a build the network, as a step asking for it is judged
/// ([`door_step`]). An image built under another digest is the one the step runs on
/// ([`Prepared::run_on`]), and its run records it.
async fn fetch_image(
    peer: &PeerContext,
    local_pid: &str,
    images: &dyn Images,
    prepared: &mut Prepared,
    step: &PlannedStep,
    authority: Option<&StepAuthority>,
) -> Result<(), String> {
    let Some((digest, from)) = prepared.image(&step.step) else {
        return Ok(());
    };
    if images.holds(&digest).await? {
        return Ok(());
    }
    if let (Some(a), false) = (authority, from.is_empty()) {
        let passing = passing(&a.token, a.granter.as_deref(), local_pid, step)
            .map_err(|why| format!("capability_denied: {why}"))?;
        if !entity_sdk_workload::supervisor::admits_reach(&passing, &step.kind) {
            return Err(format!(
                "capability_denied: step `{}` needs its image fetched, which uses the network, and \
                 you may not give a build the network here",
                step.step
            ));
        }
    }
    let obtained = images
        .ensure(peer, &digest, &from, &prepared.bundle())
        .await?;
    tracing::info!(
        "build: step `{}`: {}",
        step.step,
        obtained.describe(&digest)
    );
    let on = obtained.digest(&digest).to_string();
    if on != digest {
        prepared.run_on(&step.step, &on);
    }
    Ok(())
}

/// ⭐ **Before a step: is the kept capability still good here, and does it still admit this step?**
/// (Am. 2 §10.2, core §5.1.) `Err` is the step's `why`, opening with the code the wire would answer
/// for the same capability (`capability_revoked`, `capability_expired`, …).
async fn recheck(
    peer: &PeerContext,
    local_pid: &str,
    authority: &StepAuthority,
    step: &PlannedStep,
) -> Result<(), String> {
    let kernel = peer.peer();
    match entity_protocol::stored_capability_verifies(
        local_pid,
        peer.identity_hash(),
        kernel.content_store().as_ref(),
        kernel.location_index().as_ref(),
        &authority.kept.capability,
        &authority.kept.included,
    )
    .await
    {
        Err(e) => Err(format!(
            "storage_error: the permission this build runs on could not be read again before \
             step `{}`: {e}",
            step.step
        )),
        Ok(Err(code)) => Err(format!(
            "{code}: the permission this build runs on no longer holds here; step `{}` was not \
             started",
            step.step
        )),
        Ok(Ok(())) => door_step(
            &authority.token,
            authority.granter.as_deref(),
            local_pid,
            step,
        )
        .map_err(|why| format!("capability_denied: {why}")),
    }
}

/// Could the caller read the repository versioned at `prefix` itself: `fetch` on it, as a remote
/// reader of a version does.
fn may_read(asker: &Asker, local_pid: &str, prefix: &str) -> Result<(), String> {
    let Asker::Caller {
        token,
        granter,
        ceiling,
        ..
    } = asker
    else {
        return Ok(());
    };
    let refused = || format!("you may not read {prefix}");
    let (Some(granter), Some(ceiling)) = (granter.as_deref(), ceiling.as_ref()) else {
        return Err(refused());
    };
    if check_caller_path(
        "fetch",
        prefix,
        token,
        ceiling,
        "system/revision",
        local_pid,
        granter,
    ) {
        Ok(())
    } else {
        Err(refused())
    }
}

/// What a build that could not be prepared answers.
fn refused_by(e: &BuildError) -> HandlerResult {
    let why = e.to_string();
    match e {
        BuildError::NoBuildFile | BuildError::Input(..) => refuse(404, "not_found", &why),
        BuildError::File(_) => refuse(400, "invalid_params", &why),
        BuildError::Read(_) => refuse(404, "not_found", &why),
        BuildError::Apply(_) | BuildError::Step { .. } => refuse(500, "internal_error", &why),
    }
}

/// ⭐ **The walk**: each step in order, the caller's kept capability checked again before it
/// ([`recheck`]), the record written as each starts and ends; the first that does not succeed ends
/// the build `failed`, naming it. Applied as the host's own act (the module doc's *Interim*).
async fn walk(
    peer: Arc<PeerContext>,
    local_pid: String,
    at: String,
    mut record: Started,
    mut prepared: Prepared,
    key: String,
    with: WalkWith,
) {
    let WalkWith { authority, images } = with;
    let dispatch = DispatchHandle::Direct(peer.clone());
    let mut outputs = Outputs::new();
    let planned = prepared.steps();
    for name in prepared.order() {
        let Some(step) = planned.iter().find(|s| s.step == name) else {
            let why = format!("step `{name}` is not in the plan");
            return fail(&peer, &at, &mut record, &name, None, why).await;
        };
        if let Some(authority) = &authority {
            if let Err(why) = recheck(&peer, &local_pid, authority, step).await {
                return fail(&peer, &at, &mut record, &name, None, why).await;
            }
        }
        if let Some(images) = &images {
            let fetched = fetch_image(
                &peer,
                &local_pid,
                images.as_ref(),
                &mut prepared,
                step,
                authority.as_ref(),
            )
            .await;
            if let Err(why) = fetched {
                return fail(&peer, &at, &mut record, &name, None, why).await;
            }
        }
        let stepped = match build::step(&dispatch, &prepared, &outputs, &name, &key).await {
            Ok(s) => s,
            Err(e) => return fail(&peer, &at, &mut record, &name, None, e.to_string()).await,
        };
        let run = Some(stepped.run.run_path.clone());
        if let Some(s) = record.step_mut(&name) {
            s.state = if stepped.run.reused {
                StepState::Reused
            } else {
                StepState::Running
            };
            s.run = run.clone();
        }
        put(&peer, &at, &record).await;
        match build::settle(&dispatch, &prepared, &mut outputs, &stepped).await {
            Ok(_) => {
                if let Some(s) = record.step_mut(&name) {
                    if s.state == StepState::Running {
                        s.state = StepState::Ran;
                    }
                }
                put(&peer, &at, &record).await;
            }
            Err(e) => return fail(&peer, &at, &mut record, &name, run, e.to_string()).await,
        }
    }
    record.state = State::Ended;
    put(&peer, &at, &record).await;
}

async fn fail(
    peer: &PeerContext,
    at: &str,
    record: &mut Started,
    step: &str,
    run: Option<String>,
    why: String,
) {
    if let Some(s) = record.step_mut(step) {
        s.state = StepState::Failed;
        s.run = run.or(s.run.take());
        s.why = Some(why.clone());
    }
    record.state = State::Failed;
    record.why = Some(why);
    put(peer, at, record).await;
}

/// The record written; a failed write is logged, and the walk goes on (the runs are the evidence).
async fn put(peer: &PeerContext, at: &str, record: &Started) {
    let result = match record.to_entity() {
        Ok(e) => peer
            .store()
            .put_async(at, e)
            .await
            .map_err(|e| e.to_string()),
        Err(why) => Err(why),
    };
    if let Err(why) = result {
        tracing::warn!("app/builds: the record at {at} was not written: {why}");
    }
}

/// ⭐ **At the host's start, every build still `walking` is ended `failed`**: its walk lived in the
/// process that stopped. Building again resumes it.
pub(crate) async fn fail_interrupted(peer: &PeerContext, local_pid: &str) {
    let prefix = format!("/{local_pid}/{BUILDS}");
    let Ok(all) = peer.store().list_entities_async(&prefix).await else {
        return;
    };
    for (at, e) in all {
        // `{H}/started/{id}` exactly: the runs and inputs beside them are not records of builds.
        let Some(rest) = at.strip_prefix(&prefix) else {
            continue;
        };
        if !matches!(rest.split('/').collect::<Vec<_>>()[..], [_, "started", _]) {
            continue;
        }
        let Ok(mut r) = Started::from_entity(&e) else {
            continue;
        };
        if r.state != State::Walking {
            continue;
        }
        let why = "the host restarted during this build; build again to resume it".to_string();
        if let Some(s) = r.steps.iter_mut().find(|s| s.state == StepState::Running) {
            s.state = StepState::Failed;
            s.why = Some(why.clone());
        }
        r.state = State::Failed;
        r.why = Some(why);
        put(peer, &at, &r).await;
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Hold `version`'s files as a bundle on this host (FILE-BUNDLE §2.3), read back from this store and
/// named by the read, never on trust.
async fn hold_version(
    peer: &PeerContext,
    dispatch: &DispatchHandle,
    version: &Hash,
) -> Result<(), String> {
    let files = entity_sdk_repos::bundle::version_files(dispatch, version)
        .await
        .map_err(|e| format!("version {}: {e}", version.to_hex()))?;
    entity_sdk_workload::bundle::hold(
        peer,
        &entity_sdk_workload::bundle::Bundle {
            name: files.bundle,
            entries: files.entries,
            report: Vec::new(),
        },
    )
    .await
}
