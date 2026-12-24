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
//! ⭐ **A build file of several steps is walked in order** ([`start`]): a step's input may be another
//! step's output, a step that already succeeded with the same stack and inputs is not run again, and
//! a step given `network = true` asks for the network, which the host serves to a caller whose
//! entry carries `allowances.reach: true`.
//!
//! The instance is the repository's id (`{repo}-{step}` for a step of several), so every build of
//! one repository is one instance's runs, and [`built_from`] reads a run's input back as the version
//! it was, or as the output of the step and run that made it.

use std::collections::BTreeMap;

use entity_hash::Hash;
use entity_local_files::BundleEntry;
use entity_sdk_dispatch::dispatch_handle::{delay_ms, DispatchHandle};
use entity_sdk_dispatch::op_error::OpError;
use entity_sdk_workload::client::{self, Applied, JobAsk};
use entity_sdk_workload::manifest::{self, InputFrom};
use entity_sdk_workload::records::{BuildStep, Run, KIND_CONTAINER_STACK};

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
    pub version: Hash,
    /// The bundle the build was handed.
    pub bundle: Hash,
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

/// ⭐ **Build `version` of `author`'s `repo` on `author`**, under the caller's `key` (a caller that
/// retries sends the key it made the first time, WL-3).
///
/// ⭐ **Every step of the build file, in order** ([`manifest::BuildFile::order`]). A step's inputs
/// are the version (its one unbound `in` mount), versions of other repositories, and the outputs of
/// the steps before it. A step whose stack and inputs are those of a run of its instance that already
/// succeeded is not run again: that run stands for it. Otherwise it is applied under `{key}-{step}`,
/// and when a later step takes its output, read until it ends; one that does not succeed stops the
/// walk ([`BuildError::Step`]), and nothing after it starts. The last steps, whose outputs nothing
/// here takes, are started and not waited on. Pressing again with a new key resumes: every step that
/// succeeded is found, and the first that did not is run again.
pub async fn start(
    dispatch: &DispatchHandle,
    author: &str,
    repo: &Repo,
    version: &Hash,
    key: &str,
) -> Result<Started, BuildError> {
    let files = live::fetch_version(dispatch, author, repo, version)
        .await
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
    // Every repository input, read once per repository and version asked.
    let mut resolved: BTreeMap<(String, Option<Hash>), Source> = BTreeMap::new();
    let mut others = BTreeMap::new();
    for step in file.steps.values() {
        for (mount, from) in &step.inputs {
            if let InputFrom::Repository { id, version } = from {
                let k = (id.clone(), *version);
                if !resolved.contains_key(&k) {
                    let found = resolve(dispatch, author, id, version.as_ref())
                        .await
                        .map_err(|why| BuildError::Input(mount.clone(), why))?;
                    resolved.insert(k.clone(), found);
                }
                others
                    .entry(mount.clone())
                    .or_insert_with(|| resolved[&k].clone());
            }
        }
    }
    let taken: std::collections::BTreeSet<&str> = file
        .steps
        .values()
        .flat_map(|s| s.inputs.values())
        .filter_map(|i| match i {
            InputFrom::Step { step, .. } => Some(step.as_str()),
            InputFrom::Repository { .. } => None,
        })
        .collect();
    let mut outputs: BTreeMap<&str, BTreeMap<String, Hash>> = BTreeMap::new();
    let mut walked: Vec<StepRun> = Vec::new();
    let mut last = None;
    for name in file.order() {
        let step = &file.steps[name];
        let instance = if one {
            repo.id.as_str().to_string()
        } else {
            format!("{}-{name}", repo.id.as_str())
        };
        let mut inputs = BTreeMap::new();
        for m in step.unbound() {
            inputs.insert(m.to_string(), files.bundle);
        }
        for (mount, from) in &step.inputs {
            let bundle = match from {
                InputFrom::Repository { id, version } => resolved[&(id.clone(), *version)].bundle,
                InputFrom::Step { step: from, output } => *outputs
                    .get(from.as_str())
                    .and_then(|o| o.get(output))
                    .ok_or_else(|| BuildError::Step {
                        step: from.clone(),
                        run_path: String::new(),
                        why: format!("it has no output `{output}`"),
                    })?,
            };
            inputs.insert(mount.clone(), bundle);
        }
        let source = step
            .unbound()
            .first()
            .map(|m| m.to_string())
            .or_else(|| step.stack.inputs().next().map(str::to_string))
            .unwrap_or_default();
        let supplied = client::describe_step(
            step.stack.to_entity().map_err(BuildError::File)?,
            step.network,
        )
        .map_err(BuildError::Apply)?;
        let declared = step.stack.outputs().count();
        let done = client::runs(dispatch, author, &instance)
            .await
            .map_err(BuildError::Apply)?
            .into_iter()
            .filter(|(_, r)| {
                r.description == supplied.description
                    && r.inputs == inputs
                    && succeeded(r, declared)
            })
            .max_by_key(|(_, r)| r.ended_at);
        let (run_path, applied, reused, run) = match done {
            Some((at, r)) => (at, None, true, Some(r)),
            None => {
                let ask = JobAsk {
                    description: supplied.description,
                    inputs: inputs.clone(),
                    idempotency_key: if one {
                        key.to_string()
                    } else {
                        format!("{key}-{name}")
                    },
                    timeout_ms: None,
                    build: Some(BuildStep {
                        request: None,
                        source,
                        format: KIND_CONTAINER_STACK.into(),
                        target: None,
                    }),
                    supplied: supplied.entities,
                };
                let applied = client::apply_job(dispatch, author, &instance, &ask)
                    .await
                    .map_err(BuildError::Apply)?;
                let at = format!("{}{}", client::runs_prefix(author, &instance), applied.run);
                (at, Some(applied), false, None)
            }
        };
        if taken.contains(name) {
            let run = match run {
                Some(r) => r,
                None => ended(dispatch, author, &run_path).await?,
            };
            if !succeeded(&run, declared) {
                return Err(BuildError::Step {
                    step: name.to_string(),
                    run_path,
                    why: how_it_ended(&run),
                });
            }
            outputs.insert(name, run.outputs.clone());
        }
        walked.push(StepRun {
            step: name.to_string(),
            instance: instance.clone(),
            run_path: run_path.clone(),
            reused,
            inputs,
        });
        last = Some((instance, run_path, applied));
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
        bundle: files.bundle,
        others,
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

/// The version a further input names on `author`, and its bundle name: the stated version, or the
/// head of the repository's default branch now.
async fn resolve(
    dispatch: &DispatchHandle,
    author: &str,
    id: &str,
    version: Option<&Hash>,
) -> Result<Source, String> {
    let id = RepoId::new(id).map_err(|e| format!("`{id}` is not a repository id: {e}"))?;
    let src = live::source(dispatch, author);
    let repo = read::repo(&src, &id)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("there is no repository `{}` here", id.as_str()))?;
    let version = match version {
        Some(v) => *v,
        None => read::head(&src, author, &repo)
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
    let files = live::fetch_version(dispatch, author, &repo, &version)
        .await
        .map_err(|e| e.to_string())?;
    Ok(Source {
        repo: id,
        version,
        bundle: files.bundle,
    })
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
        find_version(dispatch, author, repo, |b| b == bundle, look_at)
            .await?
            .map(|(entry, _)| entry),
    )
}

/// The newest of `repo`'s newest `look_at` versions whose bundle name `names`, with its files.
async fn find_version(
    dispatch: &DispatchHandle,
    author: &str,
    repo: &Repo,
    names: impl Fn(&Hash) -> bool,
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
            if names(&files.bundle) {
                return Ok(Some((entry, files)));
            }
        }
        if view.page <= view.head.oldest {
            return Ok(None);
        }
        page = Some(view.page - 1);
    }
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
/// a build of a repository runs as the instance named by the repository's id, or `{repo}-{step}` for
/// a step of a build of several ([`start`]), so the version built is found among that repository's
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
    let Some((repo, step)) = repo_of_instance(&src, instance).await? else {
        return Ok(out);
    };
    let wanted = |b: &Hash| inputs.values().any(|h| h == b);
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
            InputFrom::Repository { id, .. } => {
                let Some(other) = (match RepoId::new(id) {
                    Ok(id) => read::repo(&src, &id).await?,
                    Err(_) => None,
                }) else {
                    continue;
                };
                match version_of(dispatch, host, &other, h, look_at).await? {
                    Some(e) => BuiltFrom::Version {
                        repo: other.id.clone(),
                        entry: Box::new(e),
                    },
                    None => BuiltFrom::NotFound {
                        repo: other.id.clone(),
                    },
                }
            }
            InputFrom::Step { step: from, output } => {
                let made = format!("{}-{from}", repo.id.as_str());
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
/// instance is the repository's id, or `{repo}-{step}` (a repository id may itself hold `-`, so each
/// split is tried, longest repository first).
async fn repo_of_instance(
    src: &live::Live,
    instance: &str,
) -> Result<Option<(Repo, Option<String>)>, RepoActError> {
    if let Ok(id) = RepoId::new(instance) {
        if let Some(repo) = read::repo(src, &id).await? {
            return Ok(Some((repo, None)));
        }
    }
    for (i, _) in instance.rmatch_indices('-') {
        let (head, step) = (&instance[..i], &instance[i + 1..]);
        if let Ok(id) = RepoId::new(head) {
            if let Some(repo) = read::repo(src, &id).await? {
                return Ok(Some((repo, Some(step.to_string()))));
            }
        }
    }
    Ok(None)
}
