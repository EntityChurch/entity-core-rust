//! The supervisor (WORKLOAD §4.4 for a job; RUNNER §2's only caller).
//!
//! **Admission, in this order, each before any run record is written** (§4.1, WL-1/2/3/7/20): the
//! payload kind against the applying authority · `requests` (`reach` as `connect: "any"`, on the
//! peer's own act or an entry whose `allowances.reach` admits it, Am. 12 §20) · the stack against the kind · the idempotency key ·
//! the runner this host offers for the stack's environment · the driver's `admit` · the limit and the
//! reserve against the runner's ceilings · every input bound, held, and readable by the caller. Then
//! the instance, then the run record (**before** the attempt, WL-8), then the attempt in the
//! background; `apply` answers `202`.
//!
//! **Ruled** (WORKLOAD Am. 5 13.1–13.4, RUNNER Am. 9 20.1–20.4; first decided here, R-13a-1…6):
//! - a grant names the payload kinds it admits in **`allowances.payload_kinds`** of the entry that
//!   authorized the request (13.1); `"*"` admits every kind (Am. 6 14.1, WL-24), and absent admits
//!   none (WL-1). ⛔ **The authorizing entry is the first passing entry that names the kind asked**
//!   (core `-P` DRAFT 4 §5.2, WORKLOAD Am. 7 §15): an earlier entry naming none does not hide it.
//!   The peer's own act needs no grant entry;
//! - the runner's `offered` entry is at `host/workload/offered/{kind}` (13.2);
//! - a run's `runner.container` is the hash of a `host/workload/oci-image` entity `{oci}` (20.1);
//! - a job is a **build step** only when `apply` names its source and format ([`BuildStep`],
//!   13.3); without one the ended run is kept and no `build-provenance` is minted (WL-25). Under
//!   a **`{kind}-stack` format the request is the stack** (Am. 8 16.1, RUNNER 22.1): no `request`
//!   input, `request.hash` is the run's `{kind}_stack`, `target` is `""`. Under any other format
//!   `request` names a bound input, and no such format here states `target`'s spelling yet, so
//!   the caller's is recorded;
//! - every kept run is also bound at `app/builds/inputs/{input_hex}/{run_hex}` for each input it
//!   was handed (Am. 8 16.2, PACKAGE A6-2), and a record copies the run's `isolation` and
//!   `instance` (A6-3). **A grouped instance's (`{group}/{name}`, Am. 15 23.1) are filed under
//!   `app/builds/{group}/`** (23.4), and an ungrouped one's stay flat until 23.4's refusal lands;
//! - `environment.engine` is `{name: command[0], digest: the image entity}` (20.2);
//! - no runner offered is `503 no_runner_offered`, a limit or reserve over a ceiling `503
//!   insufficient_capacity` (13.4, WL-27); a stack member the runner does not implement is `400
//!   unsupported_mode`, by name (20.3); `processes` is a ceiling like the rest (20.4).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};
use std::time::{SystemTime, UNIX_EPOCH};

use ciborium::Value;
use entity_capability::GrantEntry;
use entity_entity::Entity;
use entity_handler::{authorizing_entry, Authorizing, EntryJudgement};
use entity_hash::Hash;
use entity_local_files::BundleEntry;
use entity_sdk::PeerContext;
use tokio::sync::Mutex;

use crate::bundle::{self, Bundle};
use crate::driver::{Cancel, Driver, EndedBy, RunEnd, RunSpec};
use crate::live_log::{self, LiveLog};
use crate::records::{
    self, map, oci_image_entity, text, Description, Environment, Instance, MountDir, Offered,
    Resources, Run, Stack, StackRefusal, KIND_CONTAINER_STACK,
};

// Every code this supervisor emits, each defined in a specification (§3.3's force).
pub(crate) const CODE_INVALID_PARAMS: &str = "invalid_params";
pub(crate) const CODE_UNSUPPORTED_MODE: &str = "unsupported_mode";
pub(crate) const CODE_CAPABILITY_DENIED: &str = "capability_denied";
pub(crate) const CODE_ENTITY_NOT_FOUND: &str = "entity_not_found";
pub(crate) const CODE_CONTENT_NOT_FOUND: &str = "content_not_found";
/// WORKLOAD §4.1: *"refuses `insufficient_capacity` before writing a run record"*.
pub(crate) const CODE_INSUFFICIENT_CAPACITY: &str = "insufficient_capacity";
pub(crate) const CODE_SERVICE_UNAVAILABLE: &str = "service_unavailable";
/// WORKLOAD 13.4 (Am. 5): no runner offered for the payload kind, so the sender applies
/// elsewhere (never `service_unavailable`, which says retry here).
pub(crate) const CODE_NO_RUNNER_OFFERED: &str = "no_runner_offered";
pub(crate) const CODE_STORAGE_ERROR: &str = "storage_error";

/// A refusal: the `status`/`code` pair and what is missing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub status: u32,
    pub code: &'static str,
    pub message: String,
}

/// The refusal carrier `status_code_vocabulary.rs` reads (`refused(` + three digits + the code).
pub(crate) fn refused(status: u32, code: &'static str, message: impl Into<String>) -> Refusal {
    Refusal {
        status,
        code,
        message: message.into(),
    }
}

/// Whose authority an `apply` runs under (§4.2).
#[derive(Debug, Clone)]
pub enum Authority {
    /// The peer's own act: its person pressed something (12.3's last bullet).
    PeerOwnAct,
    Caller {
        peer_id: String,
        capability: Option<Hash>,
        /// Every grant entry dispatch passed, in order (core `-P` DRAFT 4 §5.2). The entry whose
        /// `allowances.payload_kinds` apply is selected once the kind is known ([`Self::admits_kind`]).
        passing: Vec<GrantEntry>,
        /// Per input bundle name: whether the caller may read its held prefix (§4.2, WL-7),
        /// decided by the handler at the call site (row 1).
        readable: BTreeMap<Hash, bool>,
    },
}

impl Authority {
    fn admits_kind(&self, kind: &str) -> bool {
        match self {
            Authority::PeerOwnAct => true,
            Authority::Caller { passing, .. } => admits_kind(passing, kind),
        }
    }

    /// `requests.reach` ([`admits_reach`]). The peer's own act needs none.
    fn admits_reach(&self, kind: &str) -> bool {
        match self {
            Authority::PeerOwnAct => true,
            Authority::Caller { passing, .. } => admits_reach(passing, kind),
        }
    }

    fn can_read(&self, input: &Hash) -> bool {
        match self {
            Authority::PeerOwnAct => true,
            Authority::Caller { readable, .. } => readable.get(input).copied().unwrap_or(false),
        }
    }

    fn author(&self, local: &str) -> String {
        match self {
            Authority::PeerOwnAct => local.to_string(),
            Authority::Caller { peer_id, .. } => peer_id.clone(),
        }
    }

    fn capability(&self) -> Option<Hash> {
        match self {
            Authority::PeerOwnAct => None,
            Authority::Caller { capability, .. } => *capability,
        }
    }
}

/// ⭐ **Am. 7 §15: some passing entry names the kind word, or `"*"` for every kind** (Am. 6 14.1); its
/// terms apply whole. None does: refused. **One rule, read by two callers**: the supervisor at the
/// `apply`, and a handler deciding a secondary `apply` from a caller's grants through the core's own
/// check before it applies on that caller's word (`app/builds` `build`; core §5.2's last sentence).
pub fn admits_kind(passing: &[GrantEntry], kind: &str) -> bool {
    matches!(
        authorizing_entry(passing, |e| {
            if payload_kinds(e).into_iter().any(|k| k == "*" || k == kind) {
                EntryJudgement::AdmitsAsAsked
            } else {
                EntryJudgement::Refuses(())
            }
        }),
        Some(Authorizing::AsAsked(_))
    )
}

/// `requests.reach`: some passing entry that admits `kind` also admits the reach in
/// `allowances.reach` (WORKLOAD Am. 12 §20; absent admits none). Read by the same two callers.
pub fn admits_reach(passing: &[GrantEntry], kind: &str) -> bool {
    matches!(
        authorizing_entry(passing, |e| {
            if payload_kinds(e).into_iter().any(|k| k == "*" || k == kind) && allows_reach(e) {
                EntryJudgement::AdmitsAsAsked
            } else {
                EntryJudgement::Refuses(())
            }
        }),
        Some(Authorizing::AsAsked(_))
    )
}

/// 13.1's `allowances.payload_kinds` of one entry. Absent is the most restricted mode (core §3.6):
/// no kind.
fn payload_kinds(entry: &GrantEntry) -> Vec<&str> {
    entry
        .allowances
        .as_ref()
        .and_then(|a| a.get("payload_kinds"))
        .and_then(|v| v.as_array())
        .map(|ks| ks.iter().filter_map(|k| k.as_text()).collect())
        .unwrap_or_default()
}

/// WORKLOAD Am. 12 §20: `allowances.reach` is APPLICATION §7's map, and it refuses, never narrows.
/// This runner serves only `connect: "any"`, so an entry admits it only by `connect: "any"`; an
/// origin list, or no `reach`, admits none.
fn allows_reach(entry: &GrantEntry) -> bool {
    let Some(Value::Map(kinds)) = entry.allowances.as_ref().and_then(|a| a.get("reach")) else {
        return false;
    };
    kinds.iter().any(|(k, v)| {
        k.as_text() == Some("connect") && matches!(v, Value::Text(any) if any == "any")
    })
}

pub use crate::records::BuildStep;

/// ⛔ **How an `apply` reaches the description and its stack** (WORKLOAD Am. 9 17.1, core §6.8).
/// `apply` names them by hash and names no path they are bound at, so a principal's apply admits
/// each only when it is **supplied**: its bytes arrived in this request, under the hash the peer
/// computed. **That the store holds one admits it for no one** (WL-32): a description the host
/// holds for another caller is answered as not held.
#[derive(Debug, Clone)]
pub enum Admission {
    /// A peer-root dispatch (§6.8 row 3, [`entity_handler::HandlerContext::readable_is_judged`]):
    /// not judged, so the store answers. The probe's own apply is one.
    NotJudged,
    /// Every other dispatch: what this request supplied, by the hash the peer computed.
    Supplied(BTreeMap<Hash, Entity>),
}

/// Content-addressed: two admissions are one when they hold one set of hashes.
impl PartialEq for Admission {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::NotJudged, Self::NotJudged) => true,
            (Self::Supplied(a), Self::Supplied(b)) => a.keys().eq(b.keys()),
            _ => false,
        }
    }
}
impl Eq for Admission {}

/// An `apply` (WORKLOAD §4.1), as decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyRequest {
    pub name: String,
    pub description: Hash,
    pub lifecycle: String,
    /// `bind.inputs`: input → bundle name.
    pub inputs: BTreeMap<String, Hash>,
    pub timeout_ms: Option<u64>,
    /// The runner identity asked for (§3.2); absent: the one offered for the kind.
    pub runner: Option<Hash>,
    pub idempotency_key: String,
    pub build: Option<BuildStep>,
    /// How the description and its stack are admitted (Am. 9 17.1).
    pub admission: Admission,
}

/// What `apply` answers (`202`), and what a repeated key answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applied {
    pub name: String,
    pub run: String,
    pub attempt: u64,
    /// `true` when the key was seen before and nothing started.
    pub repeated: bool,
}

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// What a probe established: the runner record's hash and the entry written for it.
#[derive(Debug, Clone)]
struct OfferedRunner {
    offered: Offered,
    system: String,
}

pub struct Supervisor {
    peer: Weak<PeerContext>,
    peer_id: String,
    /// ⭐ One driver per environment kind (RUNNER §3: `container`, `native`); the first is the one
    /// [`Self::probe`] and [`Self::probe_on_first_apply`] are for.
    drivers: Vec<Arc<dyn Driver>>,
    scratch: PathBuf,
    /// The host's ceiling when the runner states none (12.1: a job with no limit runs under it).
    default_limit_ms: u64,
    /// By environment kind: each runner that has passed its no-op run.
    offered: Mutex<BTreeMap<String, OfferedRunner>>,
    /// Set by [`Supervisor::probe_on_first_apply`]: the ceilings a probe on a first apply's image
    /// states. One such probe at a time ([`Self::probing`]).
    first_apply: std::sync::Mutex<Option<(Resources, Option<u64>)>>,
    probing: Mutex<()>,
    /// Admission is one at a time, so a key seen twice at once starts one run (WL-3).
    admission: Mutex<()>,
    running: std::sync::Mutex<BTreeMap<String, Arc<Cancel>>>,
}

impl Supervisor {
    /// `scratch` is where runs are laid out on the host: never `/tmp` (it is memory).
    pub fn new(
        peer: &Arc<PeerContext>,
        driver: Arc<dyn Driver>,
        scratch: impl Into<PathBuf>,
    ) -> Arc<Self> {
        Self::with_drivers(peer, vec![driver], scratch)
    }

    /// ⭐ **A supervisor over several runners, one per environment kind** (RUNNER §3), the first the
    /// one [`Self::probe`] probes. A stack runs on the driver of its environment's kind, once that
    /// driver has passed its no-op: each driver beyond the first runs its own no-op on the first apply
    /// that asks for its kind ([`Self::apply`]).
    pub fn with_drivers(
        peer: &Arc<PeerContext>,
        drivers: Vec<Arc<dyn Driver>>,
        scratch: impl Into<PathBuf>,
    ) -> Arc<Self> {
        assert!(
            !drivers.is_empty(),
            "a supervisor runs on at least one driver"
        );
        Arc::new(Self {
            peer: Arc::downgrade(peer),
            peer_id: peer.peer_id().to_string(),
            drivers,
            scratch: scratch.into(),
            default_limit_ms: 60 * 60 * 1000,
            offered: Mutex::new(BTreeMap::new()),
            first_apply: std::sync::Mutex::new(None),
            probing: Mutex::new(()),
            admission: Mutex::new(()),
            running: std::sync::Mutex::new(BTreeMap::new()),
        })
    }

    pub fn peer_id(&self) -> &str {
        &self.peer_id
    }

    /// The first driver: the one [`Self::probe`] and a first apply's no-op are for.
    fn driver(&self) -> &Arc<dyn Driver> {
        &self.drivers[0]
    }

    /// The driver that runs an environment of `kind`, if this supervisor has one.
    fn driver_for(&self, kind: &str) -> Option<&Arc<dyn Driver>> {
        self.drivers.iter().find(|d| d.environment_kind() == kind)
    }

    /// An entity by its hash from this peer's content store (an identity the envelope did not carry).
    pub(crate) fn lookup(&self, hash: &entity_hash::Hash) -> Option<entity_entity::Entity> {
        self.peer.upgrade()?.store().get_by_hash(hash)
    }

    fn peer(&self) -> Result<Arc<PeerContext>, Refusal> {
        self.peer.upgrade().ok_or_else(|| {
            refused(
                503,
                CODE_SERVICE_UNAVAILABLE,
                "host/workload: the peer is gone",
            )
        })
    }

    pub fn instance_path(&self, name: &str) -> String {
        format!("/{}/host/workload/{name}", self.peer_id)
    }

    pub fn run_path(&self, name: &str, id: &str) -> String {
        format!("/{}/host/workload/{name}/runs/{id}", self.peer_id)
    }

    pub fn offered_path(&self, kind: &str) -> String {
        format!("/{}/host/workload/offered/{kind}", self.peer_id)
    }

    // ── the probe (R-11e-2; RUNNER 15.2: an entry claims only what a run on it has shown) ──────

    /// Run the driver's no-op stack and, only if it passed, write this runner's `offered` entry,
    /// naming that run. Call at start-up and whenever what the runner rests on changes. A failed
    /// probe removes any entry this host wrote before: *presence is not validity*.
    pub async fn probe(
        self: &Arc<Self>,
        ceilings: Resources,
        time_ms: Option<u64>,
    ) -> Result<Offered, String> {
        let driver = self.driver().clone();
        self.probe_with(&driver, ceilings, time_ms, driver.probe_stack())
            .await
    }

    /// ⭐ **Probe on the first apply's own image** (R-11e-2, for a host that names no probe image):
    /// until a no-op passes nothing is offered, and the first `apply` from a caller whose grant
    /// admits a `container-stack` runs the driver's no-op on the image that apply names
    /// ([`Driver::probe_stack_on`]) before it is admitted. A probe that fails refuses that apply
    /// with its reason, and the next tries again. `ceilings` and `time_ms` are what the entry states,
    /// as [`Self::probe`]'s are.
    pub fn probe_on_first_apply(&self, ceilings: Resources, time_ms: Option<u64>) {
        *self.first_apply.lock().unwrap_or_else(|p| p.into_inner()) = Some((ceilings, time_ms));
    }

    async fn probe_with(
        self: &Arc<Self>,
        driver: &Arc<dyn Driver>,
        ceilings: Resources,
        time_ms: Option<u64>,
        stack: Option<Stack>,
    ) -> Result<Offered, String> {
        let peer = self.peer().map_err(|r| r.message)?;
        let kind = driver.environment_kind();
        let withdraw = || async {
            let _ = peer.store().remove_async(&self.offered_path(kind)).await;
            self.offered.lock().await.remove(kind);
        };
        let described = match driver.describe().await {
            Ok(d) => d,
            Err(e) => {
                withdraw().await;
                return Err(format!("probe: describe failed: {e}"));
            }
        };
        let Some(stack) = stack else {
            withdraw().await;
            return Err("probe: the driver has no probe stack, so it is not offered".into());
        };
        let runner_entity = described.record.to_entity()?;
        let runner_hash = put_content(&peer, runner_entity).await?;
        let provisional = OfferedRunner {
            offered: Offered {
                kind: kind.to_string(),
                runner: runner_hash,
                arch: described.arch.clone(),
                capacity: ceilings.clone(),
                time_ms,
                shown_by: None,
            },
            system: described.system.clone(),
        };
        let stack_entity = stack.to_entity()?;
        let stack_hash = put_content(&peer, stack_entity).await?;
        let description = Description {
            payload_kind: stack.environment.payload_kind(),
            payload: stack_hash,
            reserve: Resources::default(),
            has_requests: false,
            reach: false,
        };
        let description_hash = put_content(&peer, description.to_entity()?).await?;
        let key = format!("probe-{}", hex(&entity_crypto::random_bytes::<16>()));
        let request = ApplyRequest {
            name: format!("probe-{kind}"),
            description: description_hash,
            lifecycle: "job".into(),
            inputs: BTreeMap::new(),
            timeout_ms: Some(time_ms.unwrap_or(120_000).min(120_000)),
            runner: None,
            idempotency_key: key,
            build: None,
            // The probe is the peer's own act on what it just stored.
            admission: Admission::NotJudged,
        };
        let (run, handle) = self
            .admit_and_start(&peer, request, Authority::PeerOwnAct, Some(&provisional))
            .await
            .map_err(|r| format!("probe: {}: {}", r.code, r.message))?;
        let ended = handle
            .await
            .map_err(|e| format!("probe: the run task failed: {e}"))?;
        let passed = ended.as_ref().is_some_and(|(r, _)| {
            r.state == "ended"
                && r.ended_by.as_deref() == Some("payload")
                && r.exit_code == Some(0)
                && r.outputs.len() == stack.outputs().count()
        });
        if !passed {
            withdraw().await;
            let why = ended
                .map(|(r, _)| format!("{:?}", (r.state, r.ended_by, r.exit_code, r.reason)))
                .unwrap_or_else(|| "no ended run record".into());
            return Err(format!(
                "probe: the no-op run {} did not pass: {why}",
                run.run
            ));
        }
        let mut offered = provisional;
        offered.offered.shown_by = ended.map(|(_, h)| h);
        peer.store()
            .put_async(&self.offered_path(kind), offered.offered.to_entity()?)
            .await
            .map_err(|e| format!("probe: the offered entry was not kept: {e}"))?;
        let entry = offered.offered.clone();
        self.offered.lock().await.insert(kind.to_string(), offered);
        Ok(entry)
    }

    // ── apply ───────────────────────────────────────────────────────────────────────────────────

    pub async fn apply(
        self: &Arc<Self>,
        request: ApplyRequest,
        authority: Authority,
    ) -> Result<Applied, Refusal> {
        let peer = self.peer()?;
        let first = self.driver().environment_kind();
        if !self.offered.lock().await.contains_key(first) {
            if let Some((ceilings, time_ms, noop, kind)) =
                self.first_apply_noop(&peer, &request, &authority).await
            {
                // ⛔ **In a task of its own, outside the caller's dispatch.** A dispatch runs in a
                // write scope that commits when it answers (`entity_store::scope`); a no-op inside it
                // put `starting` there while its run task put `running` and `ended` at once, so on a
                // store that defers its commit (SQLite) the scope landed `starting` last and the run
                // read `starting` for good (measured on B, browser-rust 12-18 (a)).
                let this = self.clone();
                let probed = tokio::spawn(async move {
                    let _one = this.probing.lock().await;
                    if this.offered.lock().await.contains_key(first) {
                        return Ok(());
                    }
                    let driver = this.driver().clone();
                    this.probe_with(&driver, ceilings, time_ms, Some(noop))
                        .await
                        .map(|_| ())
                })
                .await
                .unwrap_or_else(|e| Err(format!("the no-op's task failed: {e}")));
                if let Err(why) = probed {
                    return Err(refused(
                        503,
                        CODE_NO_RUNNER_OFFERED,
                        format!(
                            "no `{kind}` runner is offered here: its no-op run on this image did not pass: {why}"
                        ),
                    ));
                }
                tracing::info!(
                    "host/workload: the runner passed its no-op run on the first apply's image"
                );
            }
        }
        // ⭐ Every other driver (RUNNER §3: `native`) is probed on its own no-op the first time an apply
        // asks for its kind, by a caller admitted it: nothing is offered before a no-op passed (R-11e-2).
        if let Some(driver) = self.other_to_probe(&peer, &request, &authority).await {
            let kind = driver.environment_kind();
            let time_ms = self
                .first_apply
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .as_ref()
                .and_then(|(_, t)| *t);
            let this = self.clone();
            let probed = tokio::spawn(async move {
                let _one = this.probing.lock().await;
                if this.offered.lock().await.contains_key(kind) {
                    return Ok(());
                }
                let stack = driver.probe_stack();
                this.probe_with(&driver, Resources::default(), time_ms, stack)
                    .await
                    .map(|_| ())
            })
            .await
            .unwrap_or_else(|e| Err(format!("the no-op's task failed: {e}")));
            if let Err(why) = probed {
                return Err(refused(
                    503,
                    CODE_NO_RUNNER_OFFERED,
                    format!(
                        "no `{kind}` runner is offered here: its no-op run did not pass: {why}"
                    ),
                ));
            }
            tracing::info!("host/workload: the `{kind}` runner passed its no-op run");
        }
        let (applied, _handle) = self
            .admit_and_start(&peer, request, authority, None)
            .await?;
        Ok(applied)
    }

    /// The driver beyond the first that `request` asks for, when it has not passed its no-op and the
    /// caller is admitted its kind: what [`Self::apply`] probes first. Reads only.
    async fn other_to_probe(
        &self,
        peer: &Arc<PeerContext>,
        request: &ApplyRequest,
        authority: &Authority,
    ) -> Option<Arc<dyn Driver>> {
        let description = admitted(
            peer,
            &request.admission,
            &request.description,
            "description",
        )
        .await
        .ok()?;
        let kind = Description::from_entity(&description).ok()?.payload_kind;
        if !authority.admits_kind(&kind) {
            return None;
        }
        let driver = self.driver_for(kind.strip_suffix("-stack")?)?;
        let env = driver.environment_kind();
        if env == self.driver().environment_kind() || self.offered.lock().await.contains_key(env) {
            return None;
        }
        Some(driver.clone())
    }

    /// [`Self::probe_on_first_apply`]'s no-op, on `request`'s own image, and the ceilings it states:
    /// `None` when there is none to run (not set, a caller not admitted a `container-stack`, or a
    /// request admission will refuse anyway), so admission answers as it would have. Reads only.
    async fn first_apply_noop(
        &self,
        peer: &Arc<PeerContext>,
        request: &ApplyRequest,
        authority: &Authority,
    ) -> Option<(Resources, Option<u64>, Stack, String)> {
        let (ceilings, time_ms) = self
            .first_apply
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()?;
        if !authority.admits_kind(KIND_CONTAINER_STACK) {
            return None;
        }
        let description = admitted(
            peer,
            &request.admission,
            &request.description,
            "description",
        )
        .await
        .ok()?;
        let description = Description::from_entity(&description).ok()?;
        let stack = admitted(
            peer,
            &request.admission,
            &description.payload,
            "payload stack",
        )
        .await
        .ok()?;
        let stack = Stack::from_entity(&stack).ok()?;
        let noop = self.driver().probe_stack_on(&stack.environment)?;
        Some((
            ceilings,
            time_ms,
            noop,
            stack.environment.kind().to_string(),
        ))
    }

    /// `stop` (§4.1): ends the instance's current run with `ended_by: "caller"`.
    pub fn stop(&self, name: &str) -> bool {
        let running = self.running.lock().unwrap_or_else(|p| p.into_inner());
        match running.get(name) {
            Some(c) => {
                c.fire(EndedBy::Caller);
                true
            }
            None => false,
        }
    }

    #[allow(clippy::type_complexity)]
    async fn admit_and_start(
        self: &Arc<Self>,
        peer: &Arc<PeerContext>,
        request: ApplyRequest,
        authority: Authority,
        provisional: Option<&OfferedRunner>,
    ) -> Result<(Applied, tokio::task::JoinHandle<Option<(Run, Hash)>>), Refusal> {
        records::instance_name_parts(&request.name)
            .map_err(|why| refused(400, CODE_INVALID_PARAMS, why))?;
        if request.idempotency_key.is_empty() {
            return Err(refused(
                400,
                CODE_INVALID_PARAMS,
                "`idempotency_key` is required",
            ));
        }
        if request.lifecycle != "job" {
            return Err(refused(
                400,
                CODE_UNSUPPORTED_MODE,
                format!(
                    "lifecycle `{}`: this supervisor runs jobs; a service is not built yet",
                    request.lifecycle
                ),
            ));
        }
        // Am. 9 17.1: supplied, or (a peer-root dispatch) held; anything else is not held.
        let description_entity = admitted(
            peer,
            &request.admission,
            &request.description,
            "description",
        )
        .await?;
        let description = Description::from_entity(&description_entity)
            .map_err(|e| refused(400, CODE_INVALID_PARAMS, e))?;
        // WL-1, WL-24: the authorizing entry names the kind, or `"*"`.
        if !authority.admits_kind(&description.payload_kind) {
            return Err(refused(
                403,
                CODE_CAPABILITY_DENIED,
                format!(
                    "no grant entry that authorized this apply names payload kind `{}` (or `*`) \
                     in allowances.payload_kinds",
                    description.payload_kind
                ),
            ));
        }
        let Some(driver) = description
            .payload_kind
            .strip_suffix("-stack")
            .and_then(|k| self.driver_for(k))
            .cloned()
        else {
            let runs: Vec<String> = self
                .drivers
                .iter()
                .map(|d| format!("`{}-stack`", d.environment_kind()))
                .collect();
            return Err(refused(
                400,
                CODE_UNSUPPORTED_MODE,
                format!(
                    "payload kind `{}`: this host runs {}",
                    description.payload_kind,
                    runs.join(", ")
                ),
            ));
        };
        let reach = requested_reach(&description_entity)?;
        // WORKLOAD Am. 12 §20: an entry admits reach by `allowances.reach` (`connect: "any"` here);
        // absent admits none. The peer's own act needs no grant entry (§13.1).
        if reach && !authority.admits_reach(&description.payload_kind) {
            return Err(refused(
                403,
                CODE_CAPABILITY_DENIED,
                "`requests.reach`: no grant entry that admits this kind admits it in `allowances.reach` \
                 (WORKLOAD §20: `{connect: \"any\"}`)",
            ));
        }
        // A hash inside an admitted entity admits nothing by itself (§6.8): the stack is its own.
        let stack_entity = admitted(
            peer,
            &request.admission,
            &description.payload,
            "payload stack",
        )
        .await?;
        let stack = Stack::from_entity(&stack_entity).map_err(|e| match e {
            // RUNNER 20.3: a closed stack, refused by the member before any run.
            StackRefusal::Unsupported(_) => refused(400, CODE_UNSUPPORTED_MODE, e.to_string()),
            StackRefusal::Malformed(m) => refused(400, CODE_INVALID_PARAMS, m),
        })?;
        // RUNNER §3: the kind word and the stack's environment agree.
        if format!("{}-stack", stack.environment.kind()) != description.payload_kind {
            return Err(refused(
                400,
                CODE_INVALID_PARAMS,
                format!(
                    "payload kind `{}` disagrees with its stack's `{}` environment",
                    description.payload_kind,
                    stack.environment.kind()
                ),
            ));
        }

        let _admission = self.admission.lock().await;
        self.name_is_free(peer, &request.name).await?;

        // WL-3: a repeated key starts nothing and answers what it caused.
        if let Some(prior) = self
            .run_by_key(peer, &request.name, &request.idempotency_key)
            .await?
        {
            let same = prior.description == request.description
                && prior.lifecycle == request.lifecycle
                && prior.inputs == request.inputs;
            if !same {
                return Err(refused(
                    400,
                    CODE_INVALID_PARAMS,
                    "this idempotency_key was applied with different parameters",
                ));
            }
            let finished = tokio::spawn(async { None });
            return Ok((
                Applied {
                    name: request.name,
                    run: prior.id,
                    attempt: prior.attempt,
                    repeated: true,
                },
                finished,
            ));
        }

        // WL-2: a runner this host offers for the environment, by identity.
        let looked = self
            .offered
            .lock()
            .await
            .get(stack.environment.kind())
            .cloned();
        let Some(offered) = provisional.or(looked.as_ref()) else {
            return Err(refused(
                503,
                CODE_NO_RUNNER_OFFERED,
                format!(
                    "no `{}` runner is offered here: none has passed its no-op run",
                    stack.environment.kind()
                ),
            ));
        };
        if offered.offered.kind != stack.environment.kind() {
            return Err(refused(
                503,
                CODE_NO_RUNNER_OFFERED,
                format!("no `{}` runner is offered here", stack.environment.kind()),
            ));
        }
        if let Some(asked) = request.runner {
            if asked != offered.offered.runner {
                return Err(refused(
                    400,
                    CODE_INVALID_PARAMS,
                    "the runner asked for is not the one this host offers for the kind",
                ));
            }
        }
        driver
            .admit(&stack)
            .map_err(|e| refused(400, CODE_INVALID_PARAMS, format!("runner admit: {e}")))?;

        // 15.1 / 15.2: the limit within the ceiling, the reserve within each stated one.
        let ceiling_ms = offered.offered.time_ms;
        let limit_ms = match (request.timeout_ms, ceiling_ms) {
            (Some(l), Some(c)) if l > c => {
                return Err(refused(
                    503,
                    CODE_INSUFFICIENT_CAPACITY,
                    format!("the limit {l} ms is above the runner's ceiling time_ms = {c}"),
                ))
            }
            (Some(l), _) => l,
            (None, Some(c)) => c,
            (None, None) => self.default_limit_ms,
        };
        let cap = &offered.offered.capacity;
        for (what, reserve, ceiling) in [
            (
                "memory_bytes",
                description.reserve.memory_bytes,
                cap.memory_bytes,
            ),
            (
                "scratch_bytes",
                description.reserve.scratch_bytes,
                cap.scratch_bytes,
            ),
            ("cpus", description.reserve.cpus, cap.cpus),
            ("processes", description.reserve.processes, cap.processes),
        ] {
            if let (Some(r), Some(c)) = (reserve, ceiling) {
                if r > c {
                    return Err(refused(
                        503,
                        CODE_INSUFFICIENT_CAPACITY,
                        format!("reserve {what} = {r} is above the runner's ceiling {what} = {c}"),
                    ));
                }
            }
        }

        // §3.3 / §4.2 (WL-7): every input bound, held here, and readable by the caller.
        let declared: Vec<&str> = stack.inputs().collect();
        for name in request.inputs.keys() {
            if !declared.contains(&name.as_str()) {
                return Err(refused(
                    400,
                    CODE_INVALID_PARAMS,
                    format!("input `{name}` is not an `in` mount of the stack"),
                ));
            }
        }
        let mut inputs: BTreeMap<String, Bundle> = BTreeMap::new();
        for name in declared {
            let Some(bound) = request.inputs.get(name) else {
                return Err(refused(
                    400,
                    CODE_INVALID_PARAMS,
                    format!("input `{name}` is not bound: an unbound input refuses the run"),
                ));
            };
            if !authority.can_read(bound) {
                return Err(refused(
                    403,
                    CODE_CAPABILITY_DENIED,
                    format!("input `{name}`: the caller cannot read that bundle here"),
                ));
            }
            let held = bundle::read_held(peer, bound)
                .await
                .map_err(|e| refused(400, CODE_INVALID_PARAMS, format!("input `{name}`: {e}")))?
                .ok_or_else(|| {
                    refused(
                        404,
                        CODE_CONTENT_NOT_FOUND,
                        format!("input `{name}`: that bundle is not held here"),
                    )
                })?;
            inputs.insert(name.to_string(), held);
        }
        if let Some(step) = &request.build {
            check_build_step(step, &description.payload_kind, &inputs)?;
        }

        // 17.1: the supervisor stores what it admitted, once the apply is admitted whole.
        if let Admission::Supplied(_) = &request.admission {
            for e in [description_entity, stack_entity] {
                put_content(peer, e).await.map_err(storage)?;
            }
        }

        // The run's identity and its records, written before the attempt (§3.6, WL-8).
        let id = hex(&entity_crypto::random_bytes::<16>());
        let kind = stack.environment.kind().to_string();
        let mut runner = BTreeMap::from([
            (format!("{kind}_runner"), offered.offered.runner),
            (format!("{kind}_stack"), description.payload),
        ]);
        match &stack.environment {
            Environment::ContainerOci(d) => {
                let image_hash = put_content(peer, oci_image_entity(d).map_err(storage)?)
                    .await
                    .map_err(storage)?;
                runner.insert(kind.clone(), image_hash);
            }
            // RUNNER §3: a native run names no environment hash; the host is the environment.
            Environment::Native(_) => {}
            other => {
                return Err(refused(
                    400,
                    CODE_UNSUPPORTED_MODE,
                    format!("environment `{}`", other.kind()),
                ))
            }
        }
        let run = Run {
            id: id.clone(),
            description: request.description,
            idempotency_key: request.idempotency_key.clone(),
            attempt: 1,
            lifecycle: request.lifecycle.clone(),
            runner,
            system: offered.system.clone(),
            sandbox: false,
            // 12.6 / 18.4: the image is named by its layers, not the files the command reads.
            hermetic: false,
            isolation: driver.isolation(&stack),
            instance: "fresh".into(),
            presented: 1,
            inputs: request.inputs.clone(),
            limit_ms: Some(limit_ms),
            given: description.reserve.clone(),
            started_at: now_ms(),
            state: "starting".into(),
            ended_at: None,
            exit_code: None,
            ended_by: None,
            limit: None,
            outputs: BTreeMap::new(),
            log: None,
            reason: None,
        };
        let instance = Instance {
            description: request.description,
            lifecycle: request.lifecycle.clone(),
            author: authority.author(&self.peer_id),
            capability: authority.capability(),
            status: "starting".into(),
            reason: None,
            updated_at: now_ms(),
        };
        self.put(
            peer,
            &self.instance_path(&request.name),
            instance.to_entity().map_err(storage)?,
        )
        .await?;
        // A supervisor that cannot write the run record does not start the attempt.
        self.put(
            peer,
            &self.run_path(&request.name, &id),
            run.to_entity().map_err(storage)?,
        )
        .await?;

        let cancel = Arc::new(Cancel::default());
        self.running
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(request.name.clone(), cancel.clone());
        let this = self.clone();
        let peer = peer.clone();
        let name = request.name.clone();
        let build = request.build.clone();
        let handle = tokio::spawn(async move {
            let ended = this
                .attempt(
                    &peer, &driver, &name, stack, reach, run, instance, inputs, build, cancel,
                )
                .await;
            this.running
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&name);
            ended
        });
        Ok((
            Applied {
                name: request.name,
                run: id,
                attempt: 1,
                repeated: false,
            },
            handle,
        ))
    }

    /// ⛔ **A group is never also an ungrouped instance's name** (Am. 15 23.1), in either order:
    /// `{g}/{n}` while an instance is bound at `{g}`, or `{g}` while something other than its own
    /// runs is bound below it. Read under the admission lock, so two applies cannot both pass it.
    async fn name_is_free(&self, peer: &PeerContext, name: &str) -> Result<(), Refusal> {
        let load = |at: String| async move {
            peer.store()
                .load(&at)
                .await
                .map_err(|e| refused(500, CODE_STORAGE_ERROR, format!("{at}: {e}")))
        };
        let clash = match records::instance_name_parts(name)
            .map_err(|why| refused(400, CODE_INVALID_PARAMS, why))?
        {
            (Some(group), _) => load(self.instance_path(group)).await?.is_some(),
            // An instance bound here is one already: nothing below it is a group's.
            (None, _) if load(self.instance_path(name)).await?.is_some() => false,
            (None, _) => {
                let prefix = format!("{}/", self.instance_path(name));
                peer.store()
                    .list_entities_async(&prefix)
                    .await
                    .map_err(|e| refused(500, CODE_STORAGE_ERROR, format!("{prefix}: {e}")))?
                    .iter()
                    .any(|(p, _)| {
                        let below = &p[prefix.len()..];
                        !records::INSTANCE_RESERVED.contains(&below.split('/').next().unwrap_or(""))
                    })
            }
        };
        if clash {
            return Err(refused(
                400,
                CODE_INVALID_PARAMS,
                format!(
                    "`{name}`: a group is never also an ungrouped instance's name (WORKLOAD 23.1)"
                ),
            ));
        }
        Ok(())
    }

    /// The run with `key` under instance `name`, if any (every run is kept, so this is the record).
    ///
    /// ⛔ **Loaded, never listed from the snapshot**: a synchronous listing answers a cold body as
    /// absent, so after a restart a repeated key would find no run and start a second one (WL-3).
    /// A store that cannot answer refuses the apply; it is never read as "no prior run".
    async fn run_by_key(
        &self,
        peer: &PeerContext,
        name: &str,
        key: &str,
    ) -> Result<Option<Run>, Refusal> {
        let prefix = format!("{}/runs/", self.instance_path(name));
        let listed = peer
            .store()
            .list_entities_async(&prefix)
            .await
            .map_err(|e| refused(500, CODE_STORAGE_ERROR, format!("{prefix}: {e}")))?;
        Ok(listed
            .into_iter()
            .filter(|(p, _)| !p[prefix.len()..].contains('/'))
            .filter_map(|(_, e)| Run::from_entity(&e).ok())
            .find(|r| r.idempotency_key == key))
    }

    async fn put(&self, peer: &PeerContext, path: &str, entity: Entity) -> Result<Hash, Refusal> {
        peer.store()
            .put_async(path, entity)
            .await
            .map(|(h, _)| h)
            .map_err(|e| refused(500, CODE_STORAGE_ERROR, format!("{path}: {e}")))
    }

    /// The attempt: lay out the mounts, run, lift the outputs, end the records, keep them.
    /// Returns the ended run and the hash it is kept under at `app/builds/runs/`.
    #[allow(clippy::too_many_arguments)]
    async fn attempt(
        &self,
        peer: &Arc<PeerContext>,
        driver: &Arc<dyn Driver>,
        name: &str,
        stack: Stack,
        reach: bool,
        mut run: Run,
        mut instance: Instance,
        inputs: BTreeMap<String, Bundle>,
        build: Option<BuildStep>,
        cancel: Arc<Cancel>,
    ) -> Option<(Run, Hash)> {
        let dir = self.scratch.join(&run.id);
        // §3.6: the live log is open before anything is laid out, so a reader handed the run finds it.
        let mut live = LiveLog::open(peer, format!("{}/log", self.run_path(name, &run.id))).await;
        let laid = self.lay_out(peer, &dir, &stack, &inputs).await;
        let end = match laid {
            Ok((mounts, not_presented)) => {
                if !not_presented.is_empty() {
                    run.presented = 0;
                    run.reason = Some(format!("not presented: {}", not_presented.join("; ")));
                }
                run.state = "running".into();
                if let Ok(e) = run.to_entity() {
                    let _ = peer
                        .store()
                        .put_async(&self.run_path(name, &run.id), e)
                        .await;
                }
                let spec = RunSpec {
                    run_id: run.id.clone(),
                    stack: stack.clone(),
                    mounts: mounts.clone(),
                    limit_ms: run.limit_ms.unwrap_or(self.default_limit_ms),
                    given: run.given.clone(),
                    log_path: dir.join("log"),
                    reach,
                };
                let log_path = spec.log_path.clone();
                let running = driver.run(spec, cancel);
                tokio::pin!(running);
                let end = loop {
                    tokio::select! {
                        end = &mut running => break end,
                        _ = tokio::time::sleep(live_log::FOLLOW_EVERY) => {
                            live.follow(peer, &log_path).await;
                        }
                    }
                };
                if let RunEnd::Ended { .. } = end {
                    self.lift_outputs(peer, &stack, &mounts, &mut run).await;
                }
                end
            }
            Err(e) => RunEnd::FailedToStart(e),
        };
        let retained = tokio::fs::read(dir.join("log")).await.ok();
        if let Some(bytes) = &retained {
            run.log = bundle::store_blob(peer, bytes).await.ok();
        }
        run.ended_at = Some(now_ms());
        let declared = stack.outputs().count();
        let succeeded = match end {
            RunEnd::FailedToStart(reason) => {
                run.state = "failed-to-start".into();
                run.reason = Some(join_reason(run.reason.take(), reason));
                false
            }
            RunEnd::Ended {
                exit_code,
                ended_by,
                reason,
            } => {
                run.state = "ended".into();
                run.exit_code = exit_code;
                if let EndedBy::Limit(which) = &ended_by {
                    run.limit = Some(which.clone());
                }
                run.ended_by = Some(ended_by.word().into());
                if let Some(r) = reason {
                    run.reason = Some(join_reason(run.reason.take(), r));
                }
                // §4.4 step 4: ended by the payload, every output, exit-zero.
                ended_by == EndedBy::Payload
                    && exit_code == Some(0)
                    && run.outputs.len() == declared
            }
        };
        instance.status = if succeeded { "succeeded" } else { "failed" }.into();
        instance.updated_at = now_ms();
        remove_scratch(&dir);

        let Ok(run_entity) = run.to_entity() else {
            live.end(peer, retained.as_deref(), records::log_end(&run))
                .await;
            return None;
        };
        let _ = peer
            .store()
            .put_async(&self.run_path(name, &run.id), run_entity.clone())
            .await;
        if let Ok(e) = instance.to_entity() {
            let _ = peer.store().put_async(&self.instance_path(name), e).await;
        }
        // PACKAGE A3-3: the ended run, named by the hash of its bytes. Every run, failed ones too.
        // Am. 15 23.4: a grouped instance's runs are filed in its group, and found only there.
        let group = name.split_once('/').map(|(g, _)| g);
        let kept_at = crate::client::kept_run_path(&self.peer_id, group, &run_entity.content_hash);
        if let Err(e) = peer.store().put_async(&kept_at, run_entity.clone()).await {
            tracing::warn!(run = %run.id, "host/workload: the ended run was not kept at {kept_at}: {e}");
        }
        // The live log ends last: a reader told *ended* finds the run ended and kept, its log with it.
        live.end(peer, retained.as_deref(), records::log_end(&run))
            .await;
        // PACKAGE A6-2 / Am. 8 16.2: and found from every input it was handed, failed runs too.
        let handed: std::collections::BTreeSet<&Hash> = run.inputs.values().collect();
        for input in handed {
            let at = format!(
                "{}{}",
                crate::client::inputs_prefix(&self.peer_id, group, input),
                run_entity.content_hash.to_hex()
            );
            if let Err(e) = peer.store().put_async(&at, run_entity.clone()).await {
                tracing::warn!(run = %run.id, "host/workload: the ended run was not indexed at {at}: {e}");
            }
        }
        if succeeded {
            if let Some(step) = &build {
                for (output, attested) in &run.outputs {
                    if let Err(e) = self
                        .mint_provenance(peer, &run, &stack, &inputs, step, output, attested)
                        .await
                    {
                        tracing::warn!(run = %run.id, output, "host/workload: build-provenance not minted: {e}");
                    }
                }
            }
        }
        Some((run, run_entity.content_hash))
    }

    /// Each mount's host side (driver.rs's [`RunSpec::mounts`]); returns what was not presented.
    async fn lay_out(
        &self,
        peer: &PeerContext,
        dir: &Path,
        stack: &Stack,
        inputs: &BTreeMap<String, Bundle>,
    ) -> Result<(BTreeMap<String, PathBuf>, Vec<String>), String> {
        remove_scratch(dir);
        tokio::fs::create_dir_all(dir.join("in"))
            .await
            .map_err(|e| format!("scratch: {e}"))?;
        tokio::fs::create_dir_all(dir.join("out"))
            .await
            .map_err(|e| format!("scratch: {e}"))?;
        let mut mounts = BTreeMap::new();
        let mut not_presented = Vec::new();
        for (name, mount) in &stack.mounts {
            match mount.dir {
                MountDir::In => {
                    let held = inputs
                        .get(name)
                        .ok_or_else(|| format!("input `{name}` is not bound"))?;
                    let at = dir.join("in").join(name);
                    let missed = bundle::materialize(peer, held, &at)
                        .await
                        .map_err(|e| format!("input `{name}`: {e}"))?;
                    not_presented.extend(missed.into_iter().map(|m| format!("{name}: {m}")));
                    mounts.insert(name.clone(), at);
                }
                MountDir::Out if mount.is_file => {
                    let at = dir.join("out").join(name);
                    let f = std::fs::File::create(&at).map_err(|e| format!("out `{name}`: {e}"))?;
                    f.set_modified(UNIX_EPOCH)
                        .map_err(|e| format!("out `{name}`: {e}"))?;
                    mounts.insert(name.clone(), at);
                }
                MountDir::Out => {
                    let at = dir.join("out").join(name);
                    tokio::fs::create_dir_all(&at)
                        .await
                        .map_err(|e| format!("out `{name}`: {e}"))?;
                    mounts.insert(name.clone(), at);
                }
            }
        }
        Ok((mounts, not_presented))
    }

    /// §3.3: each declared output the run produced, lifted, named and held. One not produced is
    /// absent from the record (and the job fails).
    async fn lift_outputs(
        &self,
        peer: &PeerContext,
        stack: &Stack,
        mounts: &BTreeMap<String, PathBuf>,
        run: &mut Run,
    ) {
        for (name, mount) in stack.outputs() {
            let Some(at) = mounts.get(name) else { continue };
            let lifted = if mount.is_file {
                let written = std::fs::metadata(at)
                    .and_then(|m| m.modified())
                    .map(|t| t != UNIX_EPOCH)
                    .unwrap_or(false);
                if !written {
                    continue;
                }
                bundle::lift_file(peer, at).await
            } else {
                bundle::lift_dir(peer, at).await
            };
            let lifted = match lifted {
                Ok(b) => b,
                Err(e) => {
                    run.reason = Some(join_reason(run.reason.take(), format!("out `{name}`: {e}")));
                    continue;
                }
            };
            if let Err(e) = bundle::hold(peer, &lifted).await {
                run.reason = Some(join_reason(
                    run.reason.take(),
                    format!("out `{name}` not held: {e}"),
                ));
                continue;
            }
            if !lifted.report.is_empty() {
                run.reason = Some(join_reason(
                    run.reason.take(),
                    format!("out `{name}`: {}", lifted.report.join("; ")),
                ));
            }
            run.outputs.insert(name.to_string(), lifted.name);
        }
    }

    /// PACKAGE §2: one `build-provenance` per output, signed by this peer, kept at
    /// `app/builds/provenance/{attested_hex}/{attestation_hex}`.
    #[allow(clippy::too_many_arguments)]
    async fn mint_provenance(
        &self,
        peer: &PeerContext,
        run: &Run,
        stack: &Stack,
        inputs: &BTreeMap<String, Bundle>,
        step: &BuildStep,
        output: &str,
        attested: &Hash,
    ) -> Result<Hash, String> {
        let entity_ref = |h: &Hash| {
            map(vec![
                ("subgraph_type", text("content")),
                ("hash", records::hash_value(h)),
            ])
        };
        let request_hash = match &step.request {
            Some(request) => match inputs.get(request).and_then(|b| b.entries.get("")) {
                Some(BundleEntry::File { content, .. }) => *content,
                _ => return Err("the request input is not a one-file bundle".into()),
            },
            // RUNNER 22.1: the request is the stack that ran, named as the run names it.
            None => run
                .runner
                .get(&format!("{}_stack", stack.environment.kind()))
                .copied()
                .ok_or("the run records no stack")?,
        };
        let source = inputs
            .get(&step.source)
            .ok_or("the source input is not bound")?
            .name;
        let build_inputs: Vec<Value> = inputs
            .iter()
            .filter(|(n, _)| Some(*n) != step.request.as_ref() && **n != step.source)
            .map(|(_, b)| entity_ref(&b.name))
            .collect();
        let artifact_size = self.closure_size(peer, attested).await?;
        let image = run
            .runner
            .get(stack.environment.kind())
            .copied()
            .ok_or("the run records no environment")?;
        let mut environment = vec![
            ("system", text(&run.system)),
            (
                "engine",
                map(vec![
                    ("name", text(&stack.command[0])),
                    ("digest", records::hash_value(&image)),
                ]),
            ),
            ("sandbox", Value::Bool(run.sandbox)),
            ("hermetic", Value::Bool(run.hermetic)),
            // PACKAGE A6-3 / Am. 8 16.2: the run's, verbatim.
            ("isolation", run.isolation.to_value()),
            ("instance", text(&run.instance)),
        ];
        environment.push((
            "runner",
            Value::Map(
                run.runner
                    .iter()
                    .map(|(k, v)| (text(k), records::hash_value(v)))
                    .collect(),
            ),
        ));
        let properties = match map(vec![
            ("kind", text("build-provenance")),
            ("schema", text("3")),
            ("output", text(output)),
            ("source_ref", entity_ref(&source)),
            ("build_inputs", Value::Array(build_inputs)),
            (
                "request",
                map(vec![
                    ("format", text(&step.format)),
                    ("hash", records::hash_value(&request_hash)),
                ]),
            ),
            ("target", text(step.target.as_deref().unwrap_or_default())),
            ("environment", map(environment)),
            ("artifact_size", Value::from(artifact_size)),
        ]) {
            Value::Map(m) => m,
            _ => unreachable!("map() builds a map"),
        };
        let att = entity_attestation::AttestationData {
            attesting: peer.identity_hash(),
            attested: *attested,
            properties,
            supersedes: None,
            not_before: None,
            expires_at: None,
        };
        // (a) entity-derived: the statement is built and encoded HERE, and its own content hash is
        // what is signed — never a hash handed in.
        let att_entity = att.to_entity().map_err(|e| e.to_string())?;
        let signature = entity_types::SignatureData {
            target: att_entity.content_hash,
            signer: peer.identity_hash(),
            signature: peer.sign(&att_entity.content_hash.to_bytes()),
        }
        .to_entity()
        .map_err(|e| e.to_string())?;
        let path = format!(
            "{}{}",
            crate::client::provenance_prefix(&self.peer_id, attested),
            att_entity.content_hash.to_hex()
        );
        let params = create_request(&att);
        let opts = entity_handler::ExecuteOptions {
            resource: Some(entity_capability::ResourceTarget {
                targets: vec![path.clone()],
                exclude: vec![],
            }),
            included: vec![signature],
            ..Default::default()
        };
        let result = peer
            .execute("system/attestation", "create", params, opts)
            .await
            .map_err(|e| e.to_string())?;
        if !(200..300).contains(&result.status) {
            return Err(format!(
                "system/attestation:create answered {}",
                result.status
            ));
        }
        Ok(att_entity.content_hash)
    }

    /// PACKAGE §2's `artifact_size`: every blob's bytes in the output's closure, once each.
    async fn closure_size(&self, peer: &PeerContext, attested: &Hash) -> Result<u64, String> {
        let held = bundle::read_held(peer, attested)
            .await?
            .ok_or("the output is not held")?;
        let mut blobs = std::collections::BTreeSet::new();
        for entry in held.entries.values() {
            if let BundleEntry::File { content, .. } = entry {
                blobs.insert(*content);
            }
        }
        let mut total = 0u64;
        for b in blobs {
            let blob = load(peer, &b)
                .await?
                .ok_or("a blob of the output is not held")?;
            let m = records::decode(&blob, "system/content/blob")?;
            total += records::get_uint(&m, "total_size")?.ok_or("a blob names no total_size")?;
        }
        Ok(total)
    }
}

/// RUNNER 22.1: a `{kind}-stack` format, whose request is the stack that runs.
pub fn is_stack_format(format: &str) -> bool {
    format.ends_with("-stack")
}

/// WORKLOAD 13.3 as Am. 8 16.1 amends it; each refusal before any run record.
fn check_build_step(
    step: &BuildStep,
    payload_kind: &str,
    inputs: &BTreeMap<String, Bundle>,
) -> Result<(), Refusal> {
    if step.format.is_empty() {
        return Err(refused(
            400,
            CODE_INVALID_PARAMS,
            "build.format is required",
        ));
    }
    if is_stack_format(&step.format) {
        if step.format != payload_kind {
            return Err(refused(
                400,
                CODE_INVALID_PARAMS,
                format!(
                    "build.format `{}` names a stack kind other than the payload's `{payload_kind}` \
                     (WORKLOAD 16.1)",
                    step.format
                ),
            ));
        }
        if step.request.is_some() {
            return Err(refused(
                400,
                CODE_INVALID_PARAMS,
                format!(
                    "build.request: under `{}` the request is the stack, so none is named \
                     (WORKLOAD 16.1)",
                    step.format
                ),
            ));
        }
        if step.target.as_deref().is_some_and(|t| !t.is_empty()) {
            return Err(refused(
                400,
                CODE_INVALID_PARAMS,
                format!(
                    "build.target: under `{}` it is \"\"; the stack's environment says what it \
                     runs on (RUNNER 22.1)",
                    step.format
                ),
            ));
        }
        if !inputs.contains_key(&step.source) {
            return Err(refused(
                400,
                CODE_INVALID_PARAMS,
                format!("build.source `{}` is not a bound input", step.source),
            ));
        }
        return Ok(());
    }
    let Some(request_name) = &step.request else {
        return Err(refused(
            400,
            CODE_INVALID_PARAMS,
            format!(
                "build.request is required under format `{}` (WORKLOAD 16.1)",
                step.format
            ),
        ));
    };
    let request = inputs.get(request_name).ok_or_else(|| {
        refused(
            400,
            CODE_INVALID_PARAMS,
            format!("build.request `{request_name}` is not a bound input"),
        )
    })?;
    if !matches!(request.entries.get(""), Some(BundleEntry::File { .. }))
        || request.entries.len() != 1
    {
        return Err(refused(
            400,
            CODE_INVALID_PARAMS,
            "build.request must be a one-file bundle: request.hash is over its bytes (PACKAGE §2.2)",
        ));
    }
    if !inputs.contains_key(&step.source) || step.source == *request_name {
        return Err(refused(
            400,
            CODE_INVALID_PARAMS,
            format!(
                "build.source `{}` is not a bound input other than the request",
                step.source
            ),
        ));
    }
    // 13.3: `target` is the request's where its format states the spelling; no format here does,
    // so the caller's is recorded, and the record (PACKAGE §2) cannot be written without one.
    if step.target.as_deref().is_none_or(str::is_empty) {
        return Err(refused(
            400,
            CODE_INVALID_PARAMS,
            format!(
                "build.target: format `{}` states no spelling this host reads, so the caller's \
                 is required",
                step.format
            ),
        ));
    }
    Ok(())
}

/// `system/attestation:create`'s params for `att`, as the SDK's own wrapper writes them.
fn create_request(att: &entity_attestation::AttestationData) -> Entity {
    let value = Value::Map(vec![
        (text("attested"), records::hash_value(&att.attested)),
        (text("attesting"), records::hash_value(&att.attesting)),
        (text("properties"), Value::Map(att.properties.clone())),
    ]);
    Entity::new(
        entity_types::TYPE_ATTESTATION_CREATE_REQ,
        entity_ecf::to_ecf(&value),
    )
    .expect("an attestation create-request is a valid entity")
}

/// ⛔ **What the description's `requests` asks of this supervisor** (WORKLOAD §3: a supervisor
/// provides `slots` and `reach`; APPLICATION §6–§7). Served: `reach` as `{connect: "any"}`, and
/// nothing else — the one form a runner that passes the network or none can enforce, and
/// APPLICATION §7 forbids presenting reach as enforced when it is not. `true`: reach is asked and
/// served. Every other request is `400 unsupported_mode`, by name; a malformed one `400
/// invalid_params`; an empty `requests` or `reach` is spelled absent, never `{}`.
fn requested_reach(description: &Entity) -> Result<bool, Refusal> {
    let invalid = |m: String| refused(400, CODE_INVALID_PARAMS, m);
    let unsupported = |m: String| refused(400, CODE_UNSUPPORTED_MODE, m);
    let fields = records::decode(description, records::TYPE_DESCRIPTION).map_err(invalid)?;
    let requests = match records::get(&fields, "requests") {
        None => return Ok(false),
        Some(Value::Map(r)) => r,
        Some(_) => return Err(invalid("`requests` is not a map".into())),
    };
    if requests.is_empty() {
        return Err(invalid(
            "`requests: {}`: asking for nothing is spelled absent".into(),
        ));
    }
    let mut reach = false;
    for (key, value) in requests {
        match key.as_text() {
            Some("reach") => {
                let Value::Map(kinds) = value else {
                    return Err(invalid("`requests.reach` is not a map".into()));
                };
                if kinds.is_empty() {
                    return Err(invalid(
                        "`requests.reach: {}`: no reach is spelled absent".into(),
                    ));
                }
                for (kind, origins) in kinds {
                    match (kind.as_text(), origins) {
                        (Some("connect"), Value::Text(any)) if any == "any" => reach = true,
                        (Some("connect"), Value::Array(_)) => {
                            return Err(unsupported(
                                "`requests.reach.connect` as a list of origins: this runner gives \
                                 the network or none, so it cannot enforce one; ask for `\"any\"`"
                                    .into(),
                            ))
                        }
                        (Some(k @ ("media" | "image" | "links")), _) => {
                            return Err(unsupported(format!(
                                "`requests.reach.{k}`: a web mechanism a container stack has no seam for"
                            )))
                        }
                        (k, _) => {
                            return Err(invalid(format!(
                                "`requests.reach`: `{}` is not a reach kind with a valid value",
                                k.unwrap_or("?")
                            )))
                        }
                    }
                }
            }
            Some(other) => {
                return Err(unsupported(format!(
                    "`requests.{other}`: this supervisor provides `reach` only"
                )))
            }
            None => return Err(invalid("`requests` has a key that is not text".into())),
        }
    }
    Ok(reach)
}

/// A body by hash, loaded (a cold body is read, never answered absent); a store that cannot
/// answer is an error, never "not held".
/// ⛔ **The one admission of an entity an `apply` names by hash** (Am. 9 17.1, core §6.8). A
/// principal's apply reads only what it supplied; a peer-root one reads the store. Not supplied and
/// not held are **one answer**, `404 entity_not_found` with one message, at one step, so the answer
/// says nothing about what the host holds.
async fn admitted(
    peer: &PeerContext,
    admission: &Admission,
    hash: &Hash,
    what: &str,
) -> Result<Entity, Refusal> {
    let found = match admission {
        Admission::NotJudged => load(peer, hash).await.map_err(storage)?,
        Admission::Supplied(supplied) => supplied.get(hash).cloned(),
    };
    found.ok_or_else(|| {
        refused(
            404,
            CODE_ENTITY_NOT_FOUND,
            format!("the {what} is not held here"),
        )
    })
}

async fn load(peer: &PeerContext, hash: &Hash) -> Result<Option<Entity>, String> {
    peer.store()
        .load_by_hash(hash)
        .await
        .map_err(|e| format!("{hash:?}: {e}"))
}

async fn put_content(peer: &PeerContext, entity: Entity) -> Result<Hash, String> {
    peer.store()
        .put_content_async(entity)
        .await
        .map_err(|e| e.to_string())
}

/// Remove a run's scratch: a presented `in` is sealed `0555` (RUNNER 12.1), so each directory is
/// made writable again first, or the removal stops at the first sealed one and leaks the rest.
fn remove_scratch(dir: &Path) {
    fn unseal(p: &Path) {
        let Ok(meta) = std::fs::symlink_metadata(p) else {
            return;
        };
        if !meta.file_type().is_dir() && cfg!(not(unix)) {
            // Windows: a presented file is read-only, which a removal there may stop at.
            let _ = crate::host_fs::set_mode(p, 0o600);
        }
        if meta.file_type().is_dir() {
            let _ = crate::host_fs::set_mode(p, 0o700);
            if let Ok(rd) = std::fs::read_dir(p) {
                for e in rd.flatten() {
                    unseal(&e.path());
                }
            }
        }
    }
    unseal(dir);
    let _ = std::fs::remove_dir_all(dir);
}

fn storage(e: String) -> Refusal {
    refused(500, CODE_STORAGE_ERROR, e)
}

fn join_reason(prior: Option<String>, more: String) -> String {
    match prior {
        Some(p) => format!("{p}; {more}"),
        None => more,
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
