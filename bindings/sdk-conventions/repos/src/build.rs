//! ⭐ **Build a version** (arch `-16-b` BR-16b-1; WORKLOAD Am. 10 §18.1; REPOS 13f): read the
//! repository's build file at the version ([`BUILD_FILE`]), describe the stack it names, and apply a
//! build of the version's bundle on the repository's own peer, supplying both in the request.
//!
//! **Read, then supply.** The file is read in the caller's frame, through the file's path as any file
//! of the version is ([`live::file_bytes`]), so the grant on the path is the authority. The host never
//! reads a committed file as its own act (§18.1): it is handed the description and the stack, and
//! the version's bundle by name, which it must already hold (REPOS 13g.3).
//!
//! The version is the stack's one `in` mount that the file's `[inputs]` does not bind. Every bound
//! mount is a version of another repository on the same peer, read here as the version is and handed
//! by its bundle name ([`manifest::InputFrom`]); the host must hold each one, as it holds the version
//! (REPOS 13g.3). A build file leaving none or several mounts unbound is refused before anything is
//! sent: which input is the version would be a guess.
//!
//! ⭐ **An input is pinned by its contents** (BUILD-FILE §3, `B-480` P1): `paths` hands only those
//! paths of the version, a tree of its own ([`narrow`]), and `tree` is that tree's bundle name. A stated
//! `version` whose tree is another is refused naming both; a `tree` with no version is answered by
//! the head when it holds it, else by the newest version on the log that does ([`PIN_LOOK_AT`]), and a
//! host that holds none is refused naming the tree. Two hosts holding different versions with the
//! same files there hand one name.
//!
//! ⭐ **A build file of several steps is walked in order** ([`start`]): a step's input may be another
//! step's output, a step that already succeeded with the same stack and inputs is not run again, and
//! a step given `network = true` asks for the network, which the host serves to a caller whose
//! entry carries `allowances.reach: true`.
//!
//! A step runs as `host/workload/{H}/{step}` (BUILD-FILE Am. 6 §15.1; WORKLOAD 23.1's group), `{H}` the
//! hash of the repository's absolute versioned prefix, so every build of one repository is filed in
//! one group, its runs kept at `app/builds/{H}/runs/` (23.4), and two publishers' repositories with one
//! id never share them; [`built_from`] reads a run's input back as the version it was, or as the output
//! of the step and run that made it.

use std::collections::{BTreeMap, BTreeSet};

use entity_hash::Hash;
use entity_local_files::BundleEntry;
use entity_sdk_dispatch::dispatch_handle::{delay_ms, DispatchHandle};
use entity_sdk_dispatch::op_error::OpError;
use entity_sdk_file_bundle::name_of;
use entity_sdk_workload::client::{self, Applied, JobAsk};
use entity_sdk_workload::manifest::{self, ImageFrom, InputFrom};
use entity_sdk_workload::records::{BuildStep, Environment, Run};

use crate::create::RepoActError;
use crate::live;
use crate::read::{self, LogEntry};
use crate::records::{Repo, RepoId};

pub use entity_sdk_workload::manifest::BUILD_FILE;

/// A build the host started, or found already started under the key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Started {
    /// The peer it runs on: the repository's.
    pub host: String,
    pub applied: Applied,
    /// The run's record: `/{host}/host/workload/{repo}/runs/{run}`.
    pub run_path: String,
    /// The version's bundle name, which the build was handed as its input.
    pub bundle: Hash,
    /// Every further input, by mount: the version of another repository it was.
    pub others: BTreeMap<String, Source>,
    /// ⭐ Every step of the build file, in the order walked: the run that stands for it, started now
    /// or found done. The fields above are the last step's.
    pub steps: Vec<StepRun>,
}

/// One step of a build, and the run that stands for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepRun {
    /// The step's name in the build file ([`manifest::ONE_STEP`] for a file of one).
    pub step: String,
    /// The instance its runs are kept under: the repository's id for a file of one step, else
    /// `{repo}-{step}`.
    pub instance: String,
    /// The run's record.
    pub run_path: String,
    /// A run that already ended with the same stack and the same inputs, and was not run again.
    pub reused: bool,
    /// Every input it was handed, by mount.
    pub inputs: BTreeMap<String, Hash>,
}

/// One further input of a build: a version of another repository on the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    pub repo: RepoId,
    /// The version the pin resolved to on this host.
    pub version: Hash,
    /// The bundle the build was handed: the version's, or the tree of its `paths` ([`narrow`]).
    pub bundle: Hash,
    /// The paths handed, when the input names them; `None`: the whole version.
    pub paths: Option<Vec<String>>,
}

/// How many versions of an input's repository are read, newest first, for one that holds a `tree`
/// pinned without a version. One version read each.
pub const PIN_LOOK_AT: usize = 64;

/// An input's pin, as the build file states it: one resolution per distinct pin.
type Pin = (String, Option<Hash>, Option<Hash>, Option<Vec<String>>);

/// ⭐ **The entries of `entries` that `paths` hands, at their own paths** (BUILD-FILE §3): every entry
/// when `None`. A path that names nothing in the version is refused, naming it, so a misspelt path is
/// never handed as an empty tree.
pub fn narrow(
    entries: &BTreeMap<String, BundleEntry>,
    paths: Option<&[String]>,
) -> Result<BTreeMap<String, BundleEntry>, String> {
    let Some(paths) = paths else {
        return Ok(entries.clone());
    };
    if let Some(p) = paths
        .iter()
        .find(|p| !entries.keys().any(|e| manifest::covers(p, e)))
    {
        return Err(format!("`{p}` is not a path of this version"));
    }
    Ok(entries
        .iter()
        .filter(|(rel, _)| manifest::handed(Some(paths), rel))
        .map(|(rel, e)| (rel.clone(), e.clone()))
        .collect())
}

/// ⭐ **The bundle name of what `paths` hands of `entries`** ([`narrow`], then FILE-BUNDLE §2.2): the
/// value a build file's `tree` pin writes, computed by the rule a press checks it with.
pub fn tree_name(
    entries: &BTreeMap<String, BundleEntry>,
    paths: Option<&[String]>,
) -> Result<Hash, String> {
    name_of(&narrow(entries, paths)?).map(|(name, _)| name)
}

/// The bundle name of what `paths` hands of `files`.
fn tree_of(files: &crate::bundle::VersionFiles, paths: Option<&[String]>) -> Result<Hash, String> {
    if paths.is_none() {
        return Ok(files.bundle);
    }
    name_of(&narrow(&files.entries, paths)?).map(|(name, _)| name)
}

/// ⭐ **What `source` hands its step, read back from this peer's store**: the version's files,
/// narrowed to its `paths`, their name recomputed and checked against the one the build hands. What a
/// host holds before a step binds it (FILE-BUNDLE §2.3).
pub async fn source_files(
    dispatch: &DispatchHandle,
    source: &Source,
) -> Result<BTreeMap<String, BundleEntry>, RepoActError> {
    let files = crate::bundle::version_files(dispatch, &source.version).await?;
    let entries = narrow(&files.entries, source.paths.as_deref()).map_err(RepoActError::Bundle)?;
    let (name, _) = name_of(&entries).map_err(RepoActError::Bundle)?;
    if name != source.bundle {
        return Err(RepoActError::Bundle(format!(
            "version {} of `{}` hands {}, not {}",
            source.version.to_hex(),
            source.repo.as_str(),
            name.to_hex(),
            source.bundle.to_hex()
        )));
    }
    Ok(entries)
}

/// Why a version was not built.
#[derive(Debug)]
pub enum BuildError {
    /// The version holds no [`BUILD_FILE`].
    NoBuildFile,
    /// The build file is not one a stack can be read from, or names no single input.
    File(String),
    /// A further input the build file names could not be found (`mount`, and why).
    Input(String, String),
    /// The version or the file could not be read.
    Read(RepoActError),
    /// The host refused the apply, typed (`404`: it does not hold the version's bundle, or what it
    /// was supplied did not arrive).
    Apply(OpError),
    /// ⭐ A step whose output a later step takes did not succeed: its name, its run, and how it ended.
    /// Nothing after it was started.
    Step {
        step: String,
        run_path: String,
        why: String,
    },
}

impl std::fmt::Display for BuildError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BuildError::NoBuildFile => write!(f, "this version has no {BUILD_FILE}"),
            BuildError::File(why) => write!(f, "{BUILD_FILE}: {why}"),
            BuildError::Input(mount, why) => write!(f, "{BUILD_FILE}: input `{mount}`: {why}"),
            BuildError::Read(e) => write!(f, "{e}"),
            BuildError::Apply(e) => write!(f, "{e}"),
            BuildError::Step {
                step,
                run_path,
                why,
            } => write!(f, "step `{step}` did not succeed ({why}): {run_path}"),
        }
    }
}

impl std::error::Error for BuildError {}

/// How often a step whose output a later step takes is read while it runs.
const POLL_MS: u32 = 2_000;

/// ⭐ **A build file read and every name in it resolved, nothing applied yet** ([`prepare`]): what a
/// caller, or a handler checking a caller at its door, knows before the first step. Walked by
/// [`step`] and [`settle`], in [`Prepared::order`].
#[derive(Debug, Clone)]
pub struct Prepared {
    /// The host that walks it: the dispatch's own peer.
    author: String,
    /// Whose repository it is: the host's own, or one the host keeps for its publisher.
    publisher: String,
    repo: Repo,
    version: Hash,
    bundle: Hash,
    file: manifest::BuildFile,
    resolved: BTreeMap<Pin, Source>,
    others: BTreeMap<String, Source>,
    /// Every repository the build reads: the version's own, then each step's repository inputs.
    reads: Vec<Read>,
    /// ⭐ The steps asked (BUILD-FILE 17.4), sorted; `None`: every step.
    asked: Option<Vec<String>>,
    /// The steps this build runs: the steps asked and every step they read.
    runs: BTreeSet<String>,
    /// ⭐ Each `paths` input of the version being built (BUILD-FILE §3), by its paths: the tree it hands.
    own: BTreeMap<Vec<String>, Source>,
    /// ⭐ The image digest each step on a step-built environment runs on (§5), once its image step ran
    /// and the host loaded the layout ([`Self::run_on`]).
    run_on: BTreeMap<String, String>,
}

/// ⭐ **One repository a build reads, and what reads it** — so a caller refused it is told which step
/// and which input (`APP-CONVENTION-BUILD-FILE` `BF-16`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Read {
    /// The repository's versioned prefix (`create::versioned_prefix`).
    pub prefix: String,
    /// The step and the mount that bind it; `None` for the version being built, which every step reads.
    pub by: Option<(String, String)>,
}

/// One step of a [`Prepared`] build, as the door sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedStep {
    pub step: String,
    /// The instance its runs are kept under ([`StepRun::instance`]).
    pub instance: String,
    /// The payload kind its `apply` asks for.
    pub kind: String,
    /// The step asks for the network (`requests.reach`).
    pub network: bool,
}

impl Prepared {
    /// The steps this build runs, in the order they are walked: every step, or the steps asked and
    /// every step they read (BUILD-FILE 17.4).
    pub fn order(&self) -> Vec<String> {
        self.file
            .order()
            .into_iter()
            .filter(|n| self.runs.contains(*n))
            .map(str::to_string)
            .collect()
    }

    /// ⭐ The steps asked, sorted, as the request records them; `None`: every step.
    pub fn asked(&self) -> Option<&[String]> {
        self.asked.as_deref()
    }

    /// ⭐ **The plans of this build, by target** (BUILD-FILE D4, D4a; `B-480` step 3): one per step asked;
    /// asked for none, one per deliverable (`[deliver]`); a file that names neither is one plan over every
    /// step, its target `""` (D13: what a build built before deliverables keeps meaning). Each holds its
    /// target's step and every step it reads, and **each step's entry is the same in every plan that holds
    /// it**, so a target's hash moves only when something it reads moves. Computed with no step run;
    /// call it before the walk, while every stack is the one the file writes.
    pub fn plans(&self) -> Result<BTreeMap<String, crate::plan::Plan>, String> {
        use crate::plan::{Plan, PlanDeliver};
        let mut targets: Vec<(String, String, Option<PlanDeliver>)> = Vec::new();
        match (&self.asked, self.file.deliver.is_empty()) {
            (Some(asked), _) => {
                for a in asked {
                    targets.push((a.clone(), a.clone(), None));
                }
            }
            (None, false) => {
                for (name, d) in &self.file.deliver {
                    targets.push((
                        name.clone(),
                        d.step.clone(),
                        Some(PlanDeliver {
                            name: name.clone(),
                            step: d.step.clone(),
                            file: d.file.clone(),
                        }),
                    ));
                }
            }
            (None, true) => targets.push((String::new(), String::new(), None)),
        }
        let mut out = BTreeMap::new();
        for (target, root, deliver) in targets {
            let steps = if root.is_empty() {
                self.order()
            } else {
                let mut closure = BTreeSet::new();
                let mut pending = vec![root];
                while let Some(n) = pending.pop() {
                    if closure.insert(n.clone()) {
                        pending.extend(self.reads_from(&n));
                    }
                }
                closure.into_iter().collect()
            };
            let mut planned = Vec::new();
            for id in steps {
                planned.push(self.plan_step(&id)?);
            }
            planned.sort_by(|a, b| a.id.cmp(&b.id));
            out.insert(
                target.clone(),
                Plan {
                    target,
                    steps: planned,
                    deliver,
                },
            );
        }
        Ok(out)
    }

    /// Step `id` as a plan holds it (D4c): its lowered stack, each input by what it is handed, with a pin's
    /// labels as the file wrote them.
    fn plan_step(&self, id: &str) -> Result<crate::plan::PlanStep, String> {
        use crate::plan::{PlanInput, PlanStep};
        let step = self
            .file
            .steps
            .get(id)
            .ok_or_else(|| format!("there is no step `{id}`"))?;
        let mut inputs = BTreeMap::new();
        for m in step.unbound() {
            inputs.insert(
                m.to_string(),
                PlanInput::Tree {
                    tree: self.bundle,
                    repository: None,
                    version: None,
                    paths: None,
                },
            );
        }
        for (mount, from) in &step.inputs {
            let i = match from {
                InputFrom::Repository {
                    id: repo,
                    version,
                    tree,
                    paths,
                } => PlanInput::Tree {
                    tree: self
                        .resolved
                        .get(&(repo.clone(), *version, *tree, paths.clone()))
                        .ok_or_else(|| format!("step `{id}`: input `{mount}` was not resolved"))?
                        .bundle,
                    repository: Some(repo.clone()),
                    version: *version,
                    paths: paths.clone(),
                },
                InputFrom::Step { step, output } => PlanInput::Step {
                    step: step.clone(),
                    output: output.clone(),
                },
                InputFrom::Version { paths, .. } => PlanInput::Tree {
                    tree: self
                        .own
                        .get(paths)
                        .ok_or_else(|| format!("step `{id}`: input `{mount}` was not resolved"))?
                        .bundle,
                    repository: None,
                    version: None,
                    paths: Some(paths.clone()),
                },
            };
            inputs.insert(mount.clone(), i);
        }
        Ok(PlanStep {
            id: id.to_string(),
            stack: self.lowered(id)?,
            inputs,
            reach: step.network,
        })
    }

    /// ⭐ What each repository input of step `id` resolved to on this host (17.2), for its plan run.
    pub fn resolved_for(&self, id: &str) -> Vec<crate::plan::Resolved> {
        let Some(step) = self.file.steps.get(id) else {
            return Vec::new();
        };
        step.inputs
            .iter()
            .filter_map(|(mount, from)| match from {
                InputFrom::Repository {
                    id: repo,
                    version,
                    tree,
                    paths,
                } => self
                    .resolved
                    .get(&(repo.clone(), *version, *tree, paths.clone()))
                    .map(|s| crate::plan::Resolved {
                        step: id.to_string(),
                        input: mount.clone(),
                        repository: s.repo.as_str().to_string(),
                        version: s.version,
                        tree: s.bundle,
                    }),
                InputFrom::Step { .. } | InputFrom::Version { .. } => None,
            })
            .collect()
    }

    /// ⭐ Step `name`'s stack as lowered (D5a): its `source_date_epoch`, else the root's, else
    /// [`SOURCE_DATE_EPOCH`].
    pub fn lowered(&self, name: &str) -> Result<entity_sdk_workload::records::Stack, String> {
        let step = self
            .file
            .steps
            .get(name)
            .ok_or_else(|| format!("there is no step `{name}`"))?;
        let epoch = step
            .source_date_epoch
            .or(self.file.source_date_epoch)
            .unwrap_or(SOURCE_DATE_EPOCH);
        Ok(lowered(&step.stack, epoch))
    }

    /// The steps of the file whose output `step` reads, directly: each step input's, and the step
    /// whose image it runs on (§5).
    pub fn reads_from(&self, step: &str) -> Vec<String> {
        self.file
            .steps
            .get(step)
            .map(|s| s.reads_steps().into_iter().map(str::to_string).collect())
            .unwrap_or_default()
    }

    /// ⭐ **The step and output whose image step `name` runs on**, when its environment is step-built
    /// (BUILD-FILE §5): what the host loads before the step ([`Self::run_on`]).
    pub fn image_step(&self, name: &str) -> Option<(String, String)> {
        match &self.file.steps.get(name)?.stack.environment {
            Environment::ContainerStep { step, output } => Some((step.clone(), output.clone())),
            _ => None,
        }
    }

    /// ⭐ **Step `name` runs on the image `digest`**: the manifest digest of the layout its image step made,
    /// as this host loaded it (§5 item 4). The plan keeps `{step, output}`; only the dispatch is the digest.
    pub fn run_on(&mut self, name: &str, digest: &str) {
        self.run_on.insert(name.to_string(), digest.to_string());
    }

    /// ⭐ **Step `name`'s stack as it is dispatched**: [`Self::lowered`], with a step-built environment
    /// replaced by the digest the host loaded ([`Self::run_on`]). Refused before that: a runner is never
    /// handed `{step, output}`.
    pub fn dispatched(&self, name: &str) -> Result<entity_sdk_workload::records::Stack, String> {
        let mut stack = self.lowered(name)?;
        if let Environment::ContainerStep { step, output } = &stack.environment {
            let digest = self.run_on.get(name).ok_or_else(|| {
                format!("step `{name}` runs on step `{step}`'s output `{output}`, which is not loaded here")
            })?;
            stack.environment = Environment::ContainerOci(digest.clone());
        }
        Ok(stack)
    }

    /// Every step this build runs, in order, with what its `apply` will ask.
    pub fn steps(&self) -> Vec<PlannedStep> {
        self.order()
            .iter()
            .map(String::as_str)
            .map(|name| PlannedStep {
                step: name.to_string(),
                instance: self.instance(name),
                kind: self.file.steps[name].stack.environment.payload_kind(),
                network: self.file.steps[name].network,
            })
            .collect()
    }

    /// ⭐ **The versioned prefix of every repository this build reads** (`create::versioned_prefix`),
    /// the version's own first: what a caller must be able to read for the build to bind it.
    pub fn reads(&self) -> &[Read] {
        &self.reads
    }

    /// Every further input, by mount ([`Started::others`]).
    pub fn others(&self) -> &BTreeMap<String, Source> {
        &self.others
    }

    /// ⭐ **Whose repository it is** (`B-408`): the host's own, or one it keeps for its publisher
    /// (keeping §8.5), held here at the publisher's address.
    pub fn publisher(&self) -> &str {
        &self.publisher
    }

    /// The peer that runs it: the host.
    pub fn author(&self) -> &str {
        &self.author
    }

    pub fn repo(&self) -> &Repo {
        &self.repo
    }

    pub fn version(&self) -> Hash {
        self.version
    }

    /// The version's bundle name, which the build is handed as its input.
    pub fn bundle(&self) -> Hash {
        self.bundle
    }

    /// ⭐ **The image step `name` runs on, and where its file says to get it** (`[image]`), when its
    /// environment is an image named by digest: what a host fetches before the step
    /// (`entity_sdk_workload::images`).
    pub fn image(&self, name: &str) -> Option<(String, ImageFrom)> {
        let step = self.file.steps.get(name)?;
        match &step.stack.environment {
            Environment::ContainerOci(d) => Some((d.clone(), step.image.clone())),
            _ => None,
        }
    }

    /// Whether a later step takes `step`'s output, so the walk waits on it before going on.
    pub fn is_taken(&self, step: &str) -> bool {
        self.file
            .steps
            .values()
            .any(|s| s.reads_steps().contains(&step))
    }

    fn one(&self) -> bool {
        self.file.is_one_step()
    }

    fn instance(&self, name: &str) -> String {
        instance_of(&self.publisher, &self.repo, (!self.one()).then_some(name))
    }

    fn declared(&self, name: &str) -> usize {
        self.file.steps[name].stack.outputs().count()
    }
}

/// ⭐ **The `SOURCE_DATE_EPOCH` the `plain` lowering sets when the file writes none** (BUILD-FILE D5a; `B-480`
/// step 5): 1980-01-02T00:00:00Z, the day after the earliest time a ZIP entry holds, so every common archive
/// format can carry it in every time zone. Never a version's time, a commit's `authored_at` or the clock.
pub const SOURCE_DATE_EPOCH: u64 = 315_619_200;

/// ⭐ **A stack as the `plain` lowering runs it** (D5a): `SOURCE_DATE_EPOCH` set in its `env` to `epoch`, as a
/// decimal string. A function of the plan entry alone; the file may not set it (refused when read).
pub fn lowered(
    stack: &entity_sdk_workload::records::Stack,
    epoch: u64,
) -> entity_sdk_workload::records::Stack {
    let mut s = stack.clone();
    s.env
        .insert("SOURCE_DATE_EPOCH".to_string(), epoch.to_string());
    s
}

/// What the steps walked so far made, by step and output: what a later step's inputs are read from.
pub type Outputs = BTreeMap<String, BTreeMap<String, Hash>>;

/// One step [`step`] started or found done.
#[derive(Debug, Clone)]
pub struct Stepped {
    pub run: StepRun,
    /// The apply's answer; `None` when an ended run stood for the step.
    pub applied: Option<Applied>,
    /// The run that stood for it, when one did: already ended.
    pub ended: Option<Run>,
}

/// ⭐ **Read `version`'s build file on `author` and resolve every name in it** — the version, each
/// further input's version and bundle — and refuse a file no stack can be read from, before anything
/// is applied. `author`'s own repository, read on `author` (live when it is another peer).
pub async fn prepare(
    dispatch: &DispatchHandle,
    author: &str,
    repo: &Repo,
    version: &Hash,
) -> Result<Prepared, BuildError> {
    prepare_of(dispatch, author, author, repo, version).await
}

/// ⭐ [`prepare`], **of `publisher`'s repository on the host `author`** (`B-408`). When `publisher`
/// is not the host, the repository is one the host KEEPS (keeping §8.5), held at the publisher's
/// address ([`crate::kept::held`]), and every read is of the host's own store, so only the host that
/// keeps it prepares it. A version is location-independent: the version built is the publisher's.
pub async fn prepare_of(
    dispatch: &DispatchHandle,
    author: &str,
    publisher: &str,
    repo: &Repo,
    version: &Hash,
) -> Result<Prepared, BuildError> {
    prepare_steps_of(dispatch, author, publisher, repo, version, None).await
}

/// ⭐ [`prepare_of`] **of the steps `asked`** (BUILD-FILE 17.4): the build runs them and every step they
/// read, directly or through another step, and no other, and **only those steps' pins are resolved**,
/// so a build of one platform's steps is never refused for an input only another platform reads.
/// `None`: every step. A name that is no step of the file is refused, naming it, before anything.
pub async fn prepare_steps_of(
    dispatch: &DispatchHandle,
    author: &str,
    publisher: &str,
    repo: &Repo,
    version: &Hash,
    asked: Option<&[String]>,
) -> Result<Prepared, BuildError> {
    let kept = publisher != author;
    if kept && author != dispatch.local_peer_id() {
        return Err(BuildError::File(format!(
            "{publisher}'s repository is built on the host that keeps it, not from here"
        )));
    }
    let files = if kept {
        crate::bundle::version_files(dispatch, version).await
    } else {
        live::fetch_version(dispatch, author, repo, version).await
    }
    .map_err(BuildError::Read)?;
    let file = build_file(dispatch, author, repo, version, &files.entries)
        .await?
        .ok_or(BuildError::NoBuildFile)?;
    let one = file.is_one_step();
    if one && file.steps[manifest::ONE_STEP].unbound().is_empty() {
        return Err(BuildError::File(
            "leaves no `in` mount for the version".into(),
        ));
    }
    if let Some((name, _)) = file.steps.iter().find(|(_, s)| s.unbound().len() > 1) {
        let at = if one {
            String::new()
        } else {
            format!("step `{name}` ")
        };
        return Err(BuildError::File(format!(
            "{at}leaves more than one `in` mount unbound; which is the version?"
        )));
    }
    let asked: Option<Vec<String>> = match asked {
        None => None,
        Some([]) => return Err(BuildError::File("`steps` names no step".into())),
        Some(names) => {
            let set: BTreeSet<String> = names.iter().cloned().collect();
            if let Some(n) = set.iter().find(|n| !file.steps.contains_key(n.as_str())) {
                return Err(BuildError::File(format!(
                    "`{n}` is no step of this build file (its steps: {})",
                    file.steps.keys().cloned().collect::<Vec<_>>().join(", ")
                )));
            }
            Some(set.into_iter().collect())
        }
    };
    let runs: BTreeSet<String> = match &asked {
        None => file.steps.keys().cloned().collect(),
        Some(names) => {
            let mut runs = BTreeSet::new();
            let mut pending: Vec<String> = names.clone();
            while let Some(n) = pending.pop() {
                if runs.insert(n.clone()) {
                    pending.extend(file.steps[&n].reads_steps().into_iter().map(str::to_string));
                }
            }
            runs
        }
    };
    // Every repository input of a step this build runs, read once per pin.
    let mut resolved: BTreeMap<Pin, Source> = BTreeMap::new();
    let mut others = BTreeMap::new();
    let mut reads = vec![Read {
        prefix: crate::create::versioned_prefix(publisher, repo),
        by: None,
    }];
    let mut prefixes: BTreeMap<Pin, String> = BTreeMap::new();
    let mut own: BTreeMap<Vec<String>, Source> = BTreeMap::new();
    for (name, step) in file.steps.iter().filter(|(n, _)| runs.contains(*n)) {
        for (mount, from) in &step.inputs {
            // ⭐ `paths` of the version being built (§3): a tree of their own, held as any pin's is.
            if let InputFrom::Version { tree, paths } = from {
                let handed = tree_of(&files, Some(paths))
                    .map_err(|why| BuildError::Input(mount.clone(), why))?;
                if let Some(t) = tree.filter(|t| *t != handed) {
                    return Err(BuildError::Input(
                        mount.clone(),
                        format!(
                            "the version being built hands the tree {} at {}, not the pinned {}",
                            handed.to_hex(),
                            paths.join(", "),
                            t.to_hex()
                        ),
                    ));
                }
                let source = Source {
                    repo: repo.id.clone(),
                    version: *version,
                    bundle: handed,
                    paths: Some(paths.clone()),
                };
                own.insert(paths.clone(), source.clone());
                others.entry(mount.clone()).or_insert(source);
                continue;
            }
            if let InputFrom::Repository {
                id,
                version,
                tree,
                paths,
            } = from
            {
                let k = (id.clone(), *version, *tree, paths.clone());
                if !resolved.contains_key(&k) {
                    let (found, prefix) = resolve(dispatch, author, publisher, &k)
                        .await
                        .map_err(|why| BuildError::Input(mount.clone(), why))?;
                    prefixes.insert(k.clone(), prefix);
                    resolved.insert(k.clone(), found);
                }
                reads.push(Read {
                    prefix: prefixes[&k].clone(),
                    by: Some((name.clone(), mount.clone())),
                });
                others
                    .entry(mount.clone())
                    .or_insert_with(|| resolved[&k].clone());
            }
        }
    }
    Ok(Prepared {
        author: author.to_string(),
        publisher: publisher.to_string(),
        repo: repo.clone(),
        version: *version,
        bundle: files.bundle,
        file,
        resolved,
        others,
        reads,
        asked,
        runs,
        own,
        run_on: BTreeMap::new(),
    })
}

/// ⭐ **Start step `name` of `prepared`, or find a run that stands for it.** Its inputs are the version,
/// versions of other repositories, and `outputs` of the steps before it. A run of its instance that
/// already succeeded with the same stack and inputs stands for it and nothing is applied; otherwise
/// it is applied under `{key}-{name}` (`key` itself for a file of one step).
pub async fn step(
    dispatch: &DispatchHandle,
    prepared: &Prepared,
    outputs: &Outputs,
    name: &str,
    key: &str,
) -> Result<Stepped, BuildError> {
    let author = prepared.author.as_str();
    let step = prepared
        .file
        .steps
        .get(name)
        .ok_or_else(|| BuildError::File(format!("there is no step `{name}`")))?;
    let instance = prepared.instance(name);
    let mut inputs = BTreeMap::new();
    for m in step.unbound() {
        inputs.insert(m.to_string(), prepared.bundle);
    }
    for (mount, from) in &step.inputs {
        let bundle = match from {
            InputFrom::Repository {
                id,
                version,
                tree,
                paths,
            } => prepared.resolved[&(id.clone(), *version, *tree, paths.clone())].bundle,
            InputFrom::Step { step: from, output } => *outputs
                .get(from.as_str())
                .and_then(|o| o.get(output))
                .ok_or_else(|| BuildError::Step {
                    step: from.clone(),
                    run_path: String::new(),
                    why: format!("it has no output `{output}`"),
                })?,
            InputFrom::Version { paths, .. } => {
                prepared
                    .own
                    .get(paths)
                    .ok_or_else(|| BuildError::File(format!("input `{mount}` was not resolved")))?
                    .bundle
            }
        };
        inputs.insert(mount.clone(), bundle);
    }
    let source = step
        .unbound()
        .first()
        .map(|m| m.to_string())
        .or_else(|| step.stack.inputs().next().map(str::to_string))
        .unwrap_or_default();
    let dispatched = prepared.dispatched(name).map_err(BuildError::File)?;
    let format = dispatched.environment.payload_kind();
    let supplied = client::describe_step(
        dispatched.to_entity().map_err(BuildError::File)?,
        step.network,
    )
    .map_err(BuildError::Apply)?;
    let declared = prepared.declared(name);
    let done = client::runs(dispatch, author, &instance)
        .await
        .map_err(BuildError::Apply)?
        .into_iter()
        .filter(|(_, r)| {
            r.description == supplied.description && r.inputs == inputs && succeeded(r, declared)
        })
        .max_by_key(|(_, r)| r.ended_at);
    let (run_path, applied, ended) = match done {
        Some((at, r)) => (at, None, Some(r)),
        None => {
            // ⛔ **On its own peer, an apply is the peer's own act, and that reads the store, never
            // what the request carried** (WORKLOAD Am. 9 17.1; the supervisor's `admitted`). So the
            // host walking a build keeps the description and stack before it applies them.
            if author == dispatch.local_peer_id() {
                for e in &supplied.entities {
                    dispatch.content_put_kept(e.clone()).await.map_err(|why| {
                        BuildError::File(format!("could not keep the step: {why}"))
                    })?;
                }
            }
            let ask = JobAsk {
                description: supplied.description,
                inputs: inputs.clone(),
                idempotency_key: if prepared.one() {
                    key.to_string()
                } else {
                    format!("{key}-{name}")
                },
                timeout_ms: None,
                build: Some(BuildStep {
                    request: None,
                    source,
                    format,
                    target: None,
                }),
                supplied: supplied.entities,
            };
            let applied = client::apply_job(dispatch, author, &instance, &ask)
                .await
                .map_err(BuildError::Apply)?;
            let at = format!("{}{}", client::runs_prefix(author, &instance), applied.run);
            (at, Some(applied), None)
        }
    };
    Ok(Stepped {
        run: StepRun {
            step: name.to_string(),
            instance,
            reused: ended.is_some(),
            run_path,
            inputs,
        },
        applied,
        ended,
    })
}

/// ⭐ **Wait for `stepped` to end, and refuse one that did not succeed** ([`BuildError::Step`]). A
/// success is recorded in `outputs`, for the steps after it.
pub async fn settle(
    dispatch: &DispatchHandle,
    prepared: &Prepared,
    outputs: &mut Outputs,
    stepped: &Stepped,
) -> Result<Run, BuildError> {
    let name = stepped.run.step.as_str();
    let run = match &stepped.ended {
        Some(r) => r.clone(),
        None => ended(dispatch, &prepared.author, &stepped.run.run_path).await?,
    };
    if !succeeded(&run, prepared.declared(name)) {
        return Err(BuildError::Step {
            step: name.to_string(),
            run_path: stepped.run.run_path.clone(),
            why: how_it_ended(&run),
        });
    }
    outputs.insert(name.to_string(), run.outputs.clone());
    Ok(run)
}

/// ⭐ **Build `version` of `author`'s `repo` on `author`**, under the caller's `key` (a caller that
/// retries sends the key it made the first time, WL-3).
///
/// ⭐ **Every step of the build file, in order**: [`prepare`], then [`step`] each, [`settle`]-ing one
/// whose output a later step takes; one that does not succeed stops the walk, and nothing after it
/// starts. The last steps, whose outputs nothing here takes, are started and not waited on. Pressing
/// again with a new key resumes: every step that succeeded is found, and the first that did not is
/// run again.
pub async fn start(
    dispatch: &DispatchHandle,
    author: &str,
    repo: &Repo,
    version: &Hash,
    key: &str,
) -> Result<Started, BuildError> {
    let prepared = prepare(dispatch, author, repo, version).await?;
    let mut outputs = Outputs::new();
    let mut walked: Vec<StepRun> = Vec::new();
    let mut last = None;
    for name in prepared.order() {
        let stepped = step(dispatch, &prepared, &outputs, &name, key).await?;
        if prepared.is_taken(&name) {
            settle(dispatch, &prepared, &mut outputs, &stepped).await?;
        }
        last = Some((
            stepped.run.instance.clone(),
            stepped.run.run_path.clone(),
            stepped.applied,
        ));
        walked.push(stepped.run);
    }
    let (instance, run_path, applied) = last.expect("a build file has a step");
    Ok(Started {
        host: author.to_string(),
        applied: applied.unwrap_or(Applied {
            name: instance,
            run: run_path.rsplit('/').next().unwrap_or_default().to_string(),
            attempt: 0,
            repeated: true,
        }),
        run_path,
        bundle: prepared.bundle,
        others: prepared.others,
        steps: walked,
    })
}

/// Did `run` succeed: ended by its payload, exit 0, every declared output (WORKLOAD §4.4 step 4).
fn succeeded(run: &Run, declared: usize) -> bool {
    run.state == "ended"
        && run.ended_by.as_deref() == Some("payload")
        && run.exit_code == Some(0)
        && run.outputs.len() == declared
}

fn how_it_ended(run: &Run) -> String {
    let mut why = run.state.clone();
    if let Some(code) = run.exit_code {
        why.push_str(&format!(", exit {code}"));
    }
    if let Some(by) = &run.ended_by {
        why.push_str(&format!(", ended by {by}"));
    }
    if let Some(r) = &run.reason {
        why.push_str(&format!(": {r}"));
    }
    why
}

/// The run at `run_path` once it has ended, read every [`POLL_MS`].
async fn ended(dispatch: &DispatchHandle, host: &str, run_path: &str) -> Result<Run, BuildError> {
    loop {
        let run = client::read_run(dispatch, host, run_path)
            .await
            .map_err(BuildError::Apply)?;
        if run.ended_at.is_some() {
            return Ok(run);
        }
        delay_ms(POLL_MS).await;
    }
}

/// The build file in a version's `entries`, read through its path at `version` and parsed. `None`:
/// the version holds none.
async fn build_file(
    dispatch: &DispatchHandle,
    author: &str,
    repo: &Repo,
    version: &Hash,
    entries: &BTreeMap<String, BundleEntry>,
) -> Result<Option<manifest::BuildFile>, BuildError> {
    let content = match entries.get(BUILD_FILE) {
        Some(BundleEntry::File { content, .. }) => *content,
        Some(_) => return Err(BuildError::File("not a file".into())),
        None => return Ok(None),
    };
    let bytes = live::file_bytes(dispatch, author, repo, BUILD_FILE, Some(version), &content)
        .await
        .map_err(BuildError::Read)?;
    let text = String::from_utf8(bytes).map_err(|_| BuildError::File("not text".into()))?;
    manifest::build_file_from_toml(&text)
        .map(Some)
        .map_err(BuildError::File)
}

/// The version a further input's pin names among `publisher`'s repositories as `author` reads them (a
/// repository `author` keeps, from its own store: [`prepare_of`]), the bundle it hands, and its
/// repository's versioned prefix: the stated version, or the head of the repository's default branch
/// now; with `tree` and no version, the newest version that hands that tree.
async fn resolve(
    dispatch: &DispatchHandle,
    author: &str,
    publisher: &str,
    (id, version, tree, paths): &Pin,
) -> Result<(Source, String), String> {
    let id = RepoId::new(id).map_err(|e| format!("`{id}` is not a repository id: {e}"))?;
    let kept = publisher != author;
    let (repo, at) = if kept {
        head_of(
            &crate::kept::held(dispatch, publisher),
            publisher,
            &id,
            version.as_ref(),
        )
        .await?
    } else {
        head_of(
            &live::source(dispatch, author),
            author,
            &id,
            version.as_ref(),
        )
        .await?
    };
    let files = if kept {
        crate::bundle::version_files(dispatch, &at).await
    } else {
        live::fetch_version(dispatch, author, &repo, &at).await
    }
    .map_err(|e| e.to_string())?;
    let paths = paths.as_deref();
    let at_paths = match paths {
        Some(ps) => format!(" at {}", ps.join(", ")),
        None => String::new(),
    };
    let handed = tree_of(&files, paths).map_err(|why| format!("version {}: {why}", at.to_hex()))?;
    let (at, handed) = match tree {
        Some(t) if *t != handed && version.is_some() => {
            return Err(format!(
                "the pin's version {} of `{}` hands the tree {}{at_paths}, not its tree {}; \
                 a version and a tree given together must agree",
                at.to_hex(),
                id.as_str(),
                handed.to_hex(),
                t.to_hex()
            ))
        }
        Some(t) if *t != handed => {
            let found = if kept {
                None
            } else {
                find_version(
                    dispatch,
                    author,
                    &repo,
                    |f| tree_of(f, paths).is_ok_and(|h| h == *t),
                    PIN_LOOK_AT,
                )
                .await
                .map_err(|e| e.to_string())?
            };
            match found {
                Some((entry, _)) => (entry.version, *t),
                None => {
                    return Err(format!(
                        "no version of `{}` here hands the pinned tree {}{at_paths} (its head \
                         hands {}; {} looked at)",
                        id.as_str(),
                        t.to_hex(),
                        handed.to_hex(),
                        if kept {
                            "the kept head"
                        } else {
                            "the newest 64"
                        }
                    ))
                }
            }
        }
        _ => (at, handed),
    };
    let prefix = crate::create::versioned_prefix(publisher, &repo);
    Ok((
        Source {
            repo: id,
            version: at,
            bundle: handed,
            paths: paths.map(<[String]>::to_vec),
        },
        prefix,
    ))
}

/// `publisher`'s repository `id` read through `src`, and the version asked, or its head now.
async fn head_of(
    src: &impl read::Records,
    publisher: &str,
    id: &RepoId,
    version: Option<&Hash>,
) -> Result<(Repo, Hash), String> {
    let repo = read::repo(src, id)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("there is no repository `{}` here", id.as_str()))?;
    let version = match version {
        Some(v) => *v,
        None => read::head(src, publisher, &repo)
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| {
                format!(
                    "`{}` has no {} branch",
                    id.as_str(),
                    repo.default_branch.as_str()
                )
            })?,
    };
    Ok((repo, version))
}

/// ⭐ **The version of `author`'s `repo` whose bundle name is `bundle`**: a build's input read back as
/// the version it was (§7). The newest `look_at` versions on the log are read, newest first, each as a
/// whole version with its bundle name recomputed by the reader ([`live::fetch_version`]), and the first
/// that names `bundle` is answered with its log entry, commit record included. `None`: none of those
/// names it, or `author` keeps no log for `repo`.
///
/// ⚠ One version read per version looked at: the §13a.1 listing record, which keys a version's bundle
/// name, has no writer yet. A version that cannot be read is the error, never skipped.
pub async fn version_of(
    dispatch: &DispatchHandle,
    author: &str,
    repo: &Repo,
    bundle: &Hash,
    look_at: usize,
) -> Result<Option<LogEntry>, RepoActError> {
    Ok(
        find_version(dispatch, author, repo, |f| f.bundle == *bundle, look_at)
            .await?
            .map(|(entry, _)| entry),
    )
}

/// The newest of `repo`'s newest `look_at` versions whose files `names`, with its files.
async fn find_version(
    dispatch: &DispatchHandle,
    author: &str,
    repo: &Repo,
    names: impl Fn(&crate::bundle::VersionFiles) -> bool,
    look_at: usize,
) -> Result<Option<(LogEntry, crate::bundle::VersionFiles)>, RepoActError> {
    let src = live::source(dispatch, author);
    let (mut page, mut seen) = (None, 0);
    loop {
        let Some(view) = read::log(&src, author, &repo.id, page).await? else {
            return Ok(None);
        };
        for entry in view.entries {
            if seen == look_at {
                return Ok(None);
            }
            seen += 1;
            let files = live::fetch_version(dispatch, author, repo, &entry.version).await?;
            if names(&files) {
                return Ok(Some((entry, files)));
            }
        }
        if view.page <= view.head.oldest {
            return Ok(None);
        }
        page = Some(view.page - 1);
    }
}

/// ⭐ **The instance a step of a build of `publisher`'s `repo` runs as** (BUILD-FILE Am. 6 §15.1):
/// `{H}/{step}`, `{H}` as the group (WORKLOAD 23.1), so its ended runs are kept at
/// `app/builds/{H}/runs/` and indexed at `app/builds/{H}/inputs/` (23.4). `None`: the one step of a
/// file with no `[steps]` table, named [`manifest::ONE_STEP`].
pub fn instance_of(publisher: &str, repo: &Repo, step: Option<&str>) -> String {
    let h = crate::kept::subject_of(publisher, repo);
    format!("{h}/{}", step.unwrap_or(manifest::ONE_STEP))
}

/// What one input of a run was.
#[derive(Debug, Clone, PartialEq)]
pub enum BuiltFrom {
    /// A version of `repo` on the host, with its log entry (commit record included).
    Version { repo: RepoId, entry: Box<LogEntry> },
    /// `repo`, which it would be a version of, is on the host, and none of its newest `look_at`
    /// versions has this bundle name.
    NotFound { repo: RepoId },
    /// ⭐ The output of another step of the same build: the step, and the run of it whose output
    /// this is (`None`: no run of that step kept on the host made it).
    StepOutput {
        step: String,
        run_path: Option<String>,
    },
    /// No repository on the host is known to be its source: an input handed by name, and nothing
    /// more is known about it here.
    NotARepository,
}

/// ⭐ **What each input of the run of `instance` on `host` was**, read back from the run's own facts:
/// a build of one of `host`'s own repositories runs each step as the instance `{H}/{step}`
/// ([`instance_of`]), so the version built is found among that repository's
/// newest `look_at` versions; that version's build file then says where each further input of the
/// step came from: a version of another repository, found there the same way, or the output of
/// another step, found among that step's runs. What a Builds window and a verb show as *built from*.
///
/// A build file that no longer reads leaves the further inputs [`BuiltFrom::NotARepository`]: it is
/// the version's own record of where they came from, and nothing else says so.
pub async fn built_from(
    dispatch: &DispatchHandle,
    host: &str,
    instance: &str,
    inputs: &BTreeMap<String, Hash>,
    look_at: usize,
) -> Result<BTreeMap<String, BuiltFrom>, RepoActError> {
    let mut out: BTreeMap<String, BuiltFrom> = inputs
        .keys()
        .map(|m| (m.clone(), BuiltFrom::NotARepository))
        .collect();
    let src = live::source(dispatch, host);
    let Some((repo, step)) = repo_of_instance(&src, host, instance).await? else {
        return Ok(out);
    };
    let wanted = |f: &crate::bundle::VersionFiles| inputs.values().any(|h| *h == f.bundle);
    let Some((entry, files)) = find_version(dispatch, host, &repo, wanted, look_at).await? else {
        out.values_mut().for_each(|v| {
            *v = BuiltFrom::NotFound {
                repo: repo.id.clone(),
            }
        });
        return Ok(out);
    };
    let version = entry.version;
    for (m, h) in inputs {
        if *h == files.bundle {
            out.insert(
                m.clone(),
                BuiltFrom::Version {
                    repo: repo.id.clone(),
                    entry: Box::new(entry.clone()),
                },
            );
        }
    }
    let Ok(Some(file)) = build_file(dispatch, host, &repo, &version, &files.entries).await else {
        return Ok(out);
    };
    let step = step.unwrap_or_else(|| manifest::ONE_STEP.to_string());
    let Some(step) = file.steps.get(&step) else {
        return Ok(out);
    };
    for (m, from) in &step.inputs {
        let Some(h) = inputs.get(m) else { continue };
        let read = match from {
            InputFrom::Repository { id, paths, .. } => {
                let Some(other) = (match RepoId::new(id) {
                    Ok(id) => read::repo(&src, &id).await?,
                    Err(_) => None,
                }) else {
                    continue;
                };
                // ⭐ A `paths` input was handed their tree, never the version's: matched as handed.
                let hands = |f: &crate::bundle::VersionFiles| {
                    tree_of(f, paths.as_deref()).is_ok_and(|t| t == *h)
                };
                match find_version(dispatch, host, &other, hands, look_at)
                    .await?
                    .map(|(e, _)| e)
                {
                    Some(e) => BuiltFrom::Version {
                        repo: other.id.clone(),
                        entry: Box::new(e),
                    },
                    None => BuiltFrom::NotFound {
                        repo: other.id.clone(),
                    },
                }
            }
            // ⭐ `paths` of the version this run built: matched as handed, in this repository.
            InputFrom::Version { paths, .. } => {
                let hands = |f: &crate::bundle::VersionFiles| {
                    tree_of(f, Some(paths)).is_ok_and(|t| t == *h)
                };
                match find_version(dispatch, host, &repo, hands, look_at)
                    .await?
                    .map(|(e, _)| e)
                {
                    Some(e) => BuiltFrom::Version {
                        repo: repo.id.clone(),
                        entry: Box::new(e),
                    },
                    None => BuiltFrom::NotFound {
                        repo: repo.id.clone(),
                    },
                }
            }
            InputFrom::Step { step: from, output } => {
                let made = instance_of(host, &repo, Some(from));
                let run_path = client::runs(dispatch, host, &made)
                    .await
                    .map_err(|e| RepoActError::Dispatch(e.to_string()))?
                    .into_iter()
                    .find(|(_, r)| r.outputs.get(output) == Some(h))
                    .map(|(at, _)| at);
                BuiltFrom::StepOutput {
                    step: from.clone(),
                    run_path,
                }
            }
        };
        out.insert(m.clone(), read);
    }
    Ok(out)
}

/// The repository an instance's runs build, and the step (`None` for a build of one step): the
/// instance is `{H}/{step}` ([`instance_of`]), and `{H}` is found among `host`'s own repositories, by
/// its catalog. ⚠ A run made before the move (`{H}`, `{H}-{step}`) is read the old way.
async fn repo_of_instance(
    src: &live::Live,
    host: &str,
    instance: &str,
) -> Result<Option<(Repo, Option<String>)>, RepoActError> {
    let (h, step) = match instance
        .split_once('/')
        .or_else(|| instance.split_once('-'))
    {
        Some((h, step)) => (h, Some(step.to_string())),
        None => (instance, None),
    };
    let rows = read::catalog(src)
        .await?
        .map(|(_, rows)| rows)
        .unwrap_or_default();
    for row in rows {
        let crate::records::CatalogRow::Entry(entry) = row else {
            continue;
        };
        if let Some(repo) = read::repo(src, &entry.id).await? {
            if crate::kept::subject_of(host, &repo) == h {
                return Ok(Some((repo, step)));
            }
        }
    }
    Ok(None)
}
