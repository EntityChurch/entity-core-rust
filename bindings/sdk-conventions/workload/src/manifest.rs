//! ⭐ **A build file: a container stack a person writes by hand** (WORKLOAD Am. 10 §18.1: `apply` admits
//! by *supplied*, so a caller reads the file and supplies what it describes). The first format is TOML,
//! with the stack entity's own members and nothing else (RUNNER §12):
//!
//! ```toml
//! command = ["make", "dist"]
//! workdir = "/in/src"          # optional
//!
//! [environment.container]
//! oci = "sha256:…"             # the image, by OCI manifest digest
//!
//! [env]                        # optional
//! CARGO_HOME = "/cache"
//!
//! [mounts.src]
//! dir = "in"
//! at = "/in/src"
//!
//! [mounts.out]
//! dir = "out"
//! at = "/out"
//! ```
//!
//! ⭐ **A build of several sources** names where each further `in` mount comes from, in one table
//! that is **not the stack's** and never reaches it ([`BuildFile::inputs`]): the caller reads it,
//! finds each input and hands it by name, as it hands the version (17.1). The stack, and so its
//! hash, is the same with or without it.
//!
//! ```toml
//! [mounts.core]
//! dir = "in"
//! at = "/work/entity-core-rust"
//!
//! [inputs.core]                # the `core` mount is a version of another repository
//! repository = "entity-core-rust"
//! version = "…"                # optional, a version hash in hex; the default branch's head if absent
//! tree = "…"                   # optional, the bundle name of the files handed: the portable pin
//! paths = ["Cargo.lock", "bindings"]  # optional: only these paths are handed, a tree of their own
//! ```
//!
//! ⭐ **A pin is by content** (BUILD-FILE §3, `B-480` P1): `tree` names exactly the files the step is
//! handed (the whole version's, or `paths`' only), so any version holding those files satisfies it, on
//! any host. `version` is exact but names one history. Given both, they must agree; given `tree` alone,
//! the caller finds a version that holds it. **There is no git `commit` pin**: a repository version is
//! already a name by content, and git is where a version came from, never what it is.
//!
//! ⭐⭐ **A build of several steps** (B-381) names each under `[steps.<name>]`, each a stack of its
//! own with its own `[inputs]`, and nothing else at the top. An input may be **another step's
//! output** (`step = "<name>"`, and `output = "<out mount>"` when it has more than one), and
//! `network = true` gives a step the network (`requests.reach`, RUNNER 12.4). A step runs on
//! whatever engine its environment names and the host offers; today that is a container.
//!
//! ```toml
//! [steps.deps]
//! command = ["sh", "/in/src/fetch.sh"]
//! network = true
//! [steps.deps.environment.container]
//! oci = "sha256:…"
//! [steps.deps.mounts.src]
//! dir = "in"
//! at = "/in/src"
//! [steps.deps.mounts.out]
//! dir = "out"
//! at = "/out"
//!
//! [steps.app]
//! command = ["sh", "/in/src/build.sh"]
//! # … environment and mounts as above, and:
//! [steps.app.mounts.deps]
//! dir = "in"
//! at = "/in/deps"
//! [steps.app.inputs.deps]
//! step = "deps"
//! ```
//!
//! ⭐⭐ **An image the build makes is a step** (BUILD-FILE D3e, §5): its output an OCI image layout, and
//! every step that runs on it names it `{ container: { step, output } }`. **The file never writes its
//! digest**: each host builds it, its run records the digest it made, and a second host's other digest
//! is a second record, never a refusal. Its inputs are the recipe by `paths` of the version being built,
//! so it is built again only when the recipe moves. It runs on the host's own engine (`native`):
//!
//! ```toml
//! [steps.image]
//! command = ["sh", "ctx/tools/build-image.sh"]   # the engine builds the recipe into out/
//! network = true
//! [steps.image.environment]
//! native = "x86_64-linux"
//! [steps.image.mounts.ctx]
//! dir = "in"
//! at = "ctx"
//! [steps.image.mounts.out]
//! dir = "out"
//! at = "out"
//! [steps.image.inputs.ctx]
//! paths = ["Dockerfile", "tools/build-image.sh"]   # of the version being built
//!
//! [steps.app.environment.container]
//! step = "image"
//! output = "out"
//! ```
//!
//! **An image the build does not make** (a registry's) is named by digest, and `[image]` beside the
//! step's stack says where the host pulls it from ([`ImageFrom`], not the stack's): `pull` is a
//! repository, pulled **by the stack's digest**, which the runtime checks. ⛔ `containerfile` is
//! refused when read, naming §5: a recipe the build reads is a step.
//!
//! ```toml
//! [steps.deps.image]
//! pull = "docker.io/library/rust"
//! ```
//!
//! A format is only a surface: the file is read into the stack entity's data and checked by
//! [`Stack::from_entity`], so a member a runner does not implement is refused by name, never dropped
//! (RUNNER 20.3), and two files that say the same stack name the same hash. Another format (CBOR
//! diagnostic notation, for one) is another reader into the same [`Stack`].
//!
//! Where a repository keeps it ([`BUILD_FILE`]) is this crate's first answer, not yet a convention
//! (arch B-579): until two hosts agree, the caller chooses (17.1).

use std::collections::BTreeMap;

use ciborium::Value;
use entity_hash::Hash;

use crate::records::{entity_of, Environment, MountDir, Stack, TYPE_STACK};

/// Where a repository keeps its build file, relative to the repository's root.
pub const BUILD_FILE: &str = ".entity/build.toml";

/// The table that says where further inputs come from. Not a member of the stack.
const INPUTS: &str = "inputs";

/// The table of a build of several steps, each a stack of its own.
const STEPS: &str = "steps";

/// A step's own key, not a member of its stack: whether its run is given the network.
const NETWORK: &str = "network";

/// A step's own table, not a member of its stack: where the host gets its image ([`ImageFrom`]).
const IMAGE: &str = "image";

/// The one step of a file that names no `[steps]`.
pub const ONE_STEP: &str = "build";

/// ⭐ The root's and a step's own key, not a member of any stack: the `SOURCE_DATE_EPOCH` the lowering sets
/// (BUILD-FILE D5a), seconds as an unsigned integer; a step's wins.
const SOURCE_DATE_EPOCH_KEY: &str = "source_date_epoch";

/// ⭐ The table of a build's deliverables (BUILD-FILE D4, D9; `B-480` step 4): each by name, the step that
/// makes it and optionally one file of its output. Not a member of any stack.
const DELIVER: &str = "deliver";

/// ⭐ **A build file read: its steps, by name.** A file with no `[steps]` table is one step, named
/// [`ONE_STEP`]. Every step's inputs are checked against the steps beside it, and the steps form no
/// cycle, so [`Self::order`] always answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildFile {
    pub steps: BTreeMap<String, Step>,
    /// ⭐ `[deliver.<name>]`: what the build delivers, by name (D9). Each names a step of the file. A
    /// deliverable is a target: a build asked for no steps builds every one (D4a).
    pub deliver: BTreeMap<String, Deliver>,
    /// ⭐ The root's `source_date_epoch` (D5a), when written.
    pub source_date_epoch: Option<u64>,
}

/// ⭐ One deliverable: the step that makes it, and the one file of its output it is, when it is one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deliver {
    pub step: String,
    pub file: Option<String>,
}

/// One step: a stack, where its inputs come from, and whether it is given the network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    pub stack: Stack,
    /// By `in` mount name. A mount absent here is the caller's own to supply (for a repository's
    /// build, the version being built).
    pub inputs: BTreeMap<String, InputFrom>,
    /// `network = true`: the run asks `requests.reach = {connect: "any"}` (RUNNER 12.4).
    pub network: bool,
    /// `[image]`: where the host gets the stack's image when it does not hold it.
    pub image: ImageFrom,
    /// ⭐ The step's own `source_date_epoch` (D5a), when written; it wins over the root's.
    pub source_date_epoch: Option<u64>,
}

/// ⭐ **Where the host gets a foreign image when it does not hold it** (`[image]`; the module doc).
/// Empty: only an image the host already holds runs the step.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImageFrom {
    /// `pull`: a repository, pulled from as `<pull>@<the stack's digest>`; the runtime checks the digest.
    pub pull: Option<String>,
}

impl ImageFrom {
    /// Names nowhere to get an image from.
    pub fn is_empty(&self) -> bool {
        self.pull.is_none()
    }
}

impl Step {
    /// ⭐ **Every step of the file this one reads**: each step input's, and the step whose image its
    /// environment is (§5). What orders the walk, and what a failure stops (17.3).
    pub fn reads_steps(&self) -> Vec<&str> {
        let mut out: Vec<&str> = self
            .inputs
            .values()
            .filter_map(|i| match i {
                InputFrom::Step { step, .. } => Some(step.as_str()),
                _ => None,
            })
            .collect();
        if let Environment::ContainerStep { step, .. } = &self.stack.environment {
            if !out.contains(&step.as_str()) {
                out.push(step);
            }
        }
        out
    }

    /// The `in` mounts [`Self::inputs`] does not name, in name order.
    pub fn unbound(&self) -> Vec<&str> {
        self.stack
            .inputs()
            .filter(|n| !self.inputs.contains_key(*n))
            .collect()
    }
}

impl BuildFile {
    /// Is this file one step, with no `[steps]` table?
    pub fn is_one_step(&self) -> bool {
        self.steps.len() == 1 && self.steps.contains_key(ONE_STEP)
    }

    /// The steps in an order where every step comes after each step it takes an output from; ties
    /// by name, so the order is the same on every read.
    pub fn order(&self) -> Vec<&str> {
        let mut done: Vec<&str> = Vec::new();
        while done.len() < self.steps.len() {
            let next = self
                .steps
                .iter()
                .find(|(name, step)| {
                    !done.contains(&name.as_str())
                        && step.reads_steps().iter().all(|s| done.contains(s))
                })
                .map(|(name, _)| name.as_str())
                .expect("a build file is checked for cycles when read");
            done.push(next);
        }
        done
    }
}

/// Where one input comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputFrom {
    /// A version of the repository `id` on the same peer: `version` when stated, else the head of its
    /// default branch at the time the build is started. ⭐ `tree`, when stated, is the bundle name of
    /// the files the step must be handed (`paths`' only, when stated, else the version's), and is the
    /// pin (BUILD-FILE §3).
    Repository {
        id: String,
        version: Option<Hash>,
        tree: Option<Hash>,
        paths: Option<Vec<String>>,
    },
    /// ⭐ The output of another step of the same file: its `out` mount `output`, or its only one.
    Step { step: String, output: String },
    /// ⭐ **Only `paths` of the version being built** (BUILD-FILE §3, `paths` with no `repository`), a
    /// tree of their own: so a step that reads a few files of the version, as an image step reads its
    /// recipe, runs again only when those move. `tree`, when stated, must be that tree.
    Version {
        tree: Option<Hash>,
        paths: Vec<String>,
    },
}

/// ⭐ **The stack a TOML build file describes**, checked as the stack entity is. A file that says
/// where further inputs come from, or has several steps, is refused here: [`build_file_from_toml`]
/// reads it.
pub fn stack_from_toml(text: &str) -> Result<Stack, String> {
    let mut file = build_file_from_toml(text)?;
    if !file.is_one_step() {
        return Err(format!(
            "`[{STEPS}]` is read by a build of a repository, not here"
        ));
    }
    let step = file.steps.remove(ONE_STEP).expect("one step");
    if !step.inputs.is_empty() || step.network || !step.image.is_empty() {
        return Err(format!(
            "`[{INPUTS}]`, `{NETWORK}` and `[{IMAGE}]` are read by a build of a repository, not here"
        ));
    }
    Ok(step.stack)
}

/// ⭐ **A TOML build file: its steps, each a stack, where each further input comes from, and whether
/// it is given the network.** Every `[inputs.<m>]` must name an `in` mount of its stack; a `step`
/// input must name another step and one of its `out` mounts; the steps form no cycle; a step name
/// is a name of `[a-z0-9]+(-[a-z0-9]+)*`; a member nobody knows is refused by name.
pub fn build_file_from_toml(text: &str) -> Result<BuildFile, String> {
    let mut table: toml::Table = toml::from_str(text).map_err(|e| format!("not TOML: {e}"))?;
    let deliver_raw = table.remove(DELIVER);
    let root_epoch = epoch_of(table.remove(SOURCE_DATE_EPOCH_KEY), SOURCE_DATE_EPOCH_KEY)?;
    let mut raw = BTreeMap::new();
    match table.remove(STEPS) {
        None => {
            raw.insert(ONE_STEP.to_string(), (table, String::new()));
        }
        Some(toml::Value::Table(steps)) => {
            if let Some(k) = table.keys().next() {
                return Err(format!(
                    "`{k}`: a file with `[{STEPS}]` holds nothing else; it belongs to a step"
                ));
            }
            if steps.is_empty() {
                return Err(format!("`[{STEPS}]` names no step"));
            }
            for (name, v) in steps {
                if !crate::records::is_io_name(&name) {
                    return Err(format!(
                        "`{STEPS}.{name}`: a step name is [a-z0-9]+(-[a-z0-9]+)*"
                    ));
                }
                let toml::Value::Table(t) = v else {
                    return Err(format!("`{STEPS}.{name}` is not a table"));
                };
                let at = format!("{STEPS}.{name}.");
                raw.insert(name, (t, at));
            }
        }
        Some(_) => return Err(format!("`{STEPS}` is not a table")),
    }
    let mut steps = BTreeMap::new();
    for (name, (mut t, at)) in raw {
        let bound = t.remove(INPUTS);
        let network = match t.remove(NETWORK) {
            None => false,
            Some(toml::Value::Boolean(b)) => b,
            Some(_) => return Err(format!("`{at}{NETWORK}` is not true or false")),
        };
        let image = t.remove(IMAGE);
        let source_date_epoch = epoch_of(
            t.remove(SOURCE_DATE_EPOCH_KEY),
            &format!("{at}{SOURCE_DATE_EPOCH_KEY}"),
        )?;
        // D4c: the lowering writes `SOURCE_DATE_EPOCH` and each `MATRIX_<AXIS>`; a file that sets one is refused.
        if let Some(toml::Value::Table(env)) = t.get("env") {
            if let Some(k) = env
                .keys()
                .find(|k| *k == "SOURCE_DATE_EPOCH" || k.starts_with("MATRIX_"))
            {
                return Err(format!(
                    "`{at}env.{k}` is the lowering's to set, never the file's; write `{SOURCE_DATE_EPOCH_KEY}` instead"
                ));
            }
        }
        let data = value_of(&toml::Value::Table(t), "")?;
        let entity = entity_of(TYPE_STACK, &data)?;
        let stack = Stack::from_entity(&entity).map_err(|e| format!("{at}{e}"))?;
        let image = match image {
            None => ImageFrom::default(),
            Some(v) => image_from(&stack, &at, &v)?,
        };
        let inputs = match bound {
            None => BTreeMap::new(),
            Some(toml::Value::Table(t)) => t
                .iter()
                .map(|(m, v)| Ok((m.clone(), input_from(&stack, &at, m, v)?)))
                .collect::<Result<_, String>>()?,
            Some(_) => return Err(format!("`{at}{INPUTS}` is not a table")),
        };
        steps.insert(
            name,
            Step {
                stack,
                inputs,
                network,
                image,
                source_date_epoch,
            },
        );
    }
    // Each step input names a step beside it and one of its `out` mounts.
    let outs: BTreeMap<String, Vec<String>> = steps
        .iter()
        .map(|(n, s)| {
            (
                n.clone(),
                s.stack.outputs().map(|(o, _)| o.to_string()).collect(),
            )
        })
        .collect();
    for (name, step) in steps.iter_mut() {
        for (mount, from) in step.inputs.iter_mut() {
            let InputFrom::Step {
                step: from_step,
                output,
            } = from
            else {
                continue;
            };
            let at = format!("{STEPS}.{name}.{INPUTS}.{mount}");
            let Some(its) = outs.get(from_step.as_str()) else {
                return Err(format!("`{at}`: there is no step `{from_step}`"));
            };
            if from_step == name {
                return Err(format!("`{at}`: a step cannot take its own output"));
            }
            if output.is_empty() {
                match its.as_slice() {
                    [one] => *output = one.clone(),
                    _ => {
                        return Err(format!(
                            "`{at}`: step `{from_step}` has {} `out` mounts; name one as `output`",
                            its.len()
                        ))
                    }
                }
            } else if !its.contains(output) {
                return Err(format!(
                    "`{at}`: step `{from_step}` has no `out` mount `{output}`"
                ));
            }
        }
    }
    // ⭐ §5: a step-built environment names a step beside it and one of its `out` mounts.
    for (name, step) in &steps {
        if let Environment::ContainerStep {
            step: from_step,
            output,
        } = &step.stack.environment
        {
            let at = format!("{STEPS}.{name}.environment.container");
            let Some(its) = outs.get(from_step.as_str()) else {
                return Err(format!("`{at}.step`: there is no step `{from_step}`"));
            };
            if from_step == name {
                return Err(format!("`{at}.step`: a step cannot run on its own output"));
            }
            if !its.contains(output) {
                return Err(format!(
                    "`{at}.output`: step `{from_step}` has no `out` mount `{output}`"
                ));
            }
        }
    }
    let deliver = match deliver_raw {
        None => BTreeMap::new(),
        Some(v) => deliver_of(&v, &steps)?,
    };
    let file = BuildFile {
        steps,
        deliver,
        source_date_epoch: root_epoch,
    };
    // No cycle: every step can be placed after the ones it takes from.
    let mut done: Vec<&str> = Vec::new();
    while done.len() < file.steps.len() {
        let Some(next) = file.steps.iter().find(|(n, s)| {
            !done.contains(&n.as_str()) && s.reads_steps().iter().all(|r| done.contains(r))
        }) else {
            let left: Vec<&str> = file
                .steps
                .keys()
                .map(String::as_str)
                .filter(|n| !done.contains(n))
                .collect();
            return Err(format!(
                "`[{STEPS}]`: {} take each other's outputs in a cycle",
                left.join(", ")
            ));
        };
        done.push(next.0.as_str());
    }
    Ok(file)
}

fn image_from(stack: &Stack, step_at: &str, v: &toml::Value) -> Result<ImageFrom, String> {
    let at = format!("{step_at}{IMAGE}");
    let toml::Value::Table(t) = v else {
        return Err(format!("`{at}` is not a table"));
    };
    // ⛔ D3e: a recipe the build reads is a step (§5), never a road to a digest the file writes.
    if t.contains_key("containerfile") {
        return Err(format!(
            "`{at}.containerfile`: an image built from a recipe the build reads is a step's output \
             (BUILD-FILE §5, D3e); write an image step and run this one on \
             `environment.container = {{ step, output }}`"
        ));
    }
    if !matches!(stack.environment, Environment::ContainerOci(_)) {
        return Err(format!(
            "`{at}`: only an image named by `environment.container.oci` is fetched"
        ));
    }
    if let Some(k) = t.keys().find(|k| k.as_str() != "pull") {
        return Err(format!("`{at}.{k}` is not a member of `{IMAGE}`"));
    }
    let text = |k: &str| match t.get(k) {
        None => Ok(None),
        Some(toml::Value::String(s)) if !s.is_empty() => Ok(Some(s.clone())),
        Some(_) => Err(format!("`{at}.{k}` is not a name")),
    };
    let pull = text("pull")?;
    if let Some(p) = &pull {
        if p.contains('@') || p.contains(char::is_whitespace) {
            return Err(format!(
                "`{at}.pull` is a repository; the digest is the stack's, never written here"
            ));
        }
    }
    let image = ImageFrom { pull };
    if image.is_empty() {
        return Err(format!("`{at}` names no `pull`"));
    }
    Ok(image)
}

fn input_from(
    stack: &Stack,
    step_at: &str,
    name: &str,
    v: &toml::Value,
) -> Result<InputFrom, String> {
    let at = format!("{step_at}{INPUTS}.{name}");
    match stack.mounts.get(name) {
        Some(m) if m.dir == MountDir::In => {}
        Some(_) => return Err(format!("`{at}`: `{name}` is not an `in` mount")),
        None => return Err(format!("`{at}`: the stack has no mount `{name}`")),
    }
    let toml::Value::Table(t) = v else {
        return Err(format!("`{at}` is not a table"));
    };
    if let Some(k) = t.keys().find(|k| {
        !matches!(
            k.as_str(),
            "repository" | "version" | "tree" | "paths" | "step" | "output"
        )
    }) {
        return Err(format!("`{at}.{k}` is not a member of an input"));
    }
    let text = |k: &str| match t.get(k) {
        None => Ok(None),
        Some(toml::Value::String(s)) if !s.is_empty() => Ok(Some(s.clone())),
        Some(_) => Err(format!("`{at}.{k}` is not a name")),
    };
    match (text("repository")?, text("step")?) {
        (Some(_), Some(_)) => Err(format!("`{at}` names both a `repository` and a `step`")),
        (None, None) if t.contains_key("paths") => {
            for k in ["version", "output"] {
                if t.contains_key(k) {
                    return Err(format!(
                        "`{at}.{k}`: `paths` with no `repository` are the version being built's"
                    ));
                }
            }
            let tree = match t.get("tree") {
                None => None,
                Some(toml::Value::String(hex)) => Some(
                    hash_of(hex)
                        .ok_or_else(|| format!("`{at}.tree` is not a bundle name in hex"))?,
                ),
                Some(_) => return Err(format!("`{at}.tree` is not a bundle name in hex")),
            };
            Ok(InputFrom::Version {
                tree,
                paths: paths_of(&t["paths"], &format!("{at}.paths"))?,
            })
        }
        (None, None) => Err(format!("`{at}` names no `repository`, `step` or `paths`")),
        (None, Some(step)) => {
            for k in ["version", "tree", "paths"] {
                if t.contains_key(k) {
                    return Err(format!(
                        "`{at}.{k}`: a step's output is pinned by its step, never here"
                    ));
                }
            }
            Ok(InputFrom::Step {
                step,
                output: text("output")?.unwrap_or_default(),
            })
        }
        (Some(id), None) => {
            if t.contains_key("output") {
                return Err(format!("`{at}.output` belongs to a `step` input"));
            }
            let hash = |k: &str, what: &str| match t.get(k) {
                None => Ok(None),
                Some(toml::Value::String(hex)) => hash_of(hex)
                    .map(Some)
                    .ok_or_else(|| format!("`{at}.{k}` is not {what} in hex")),
                Some(_) => Err(format!("`{at}.{k}` is not {what} in hex")),
            };
            let version = hash("version", "a version hash")?;
            let tree = hash("tree", "a bundle name")?;
            let paths = match t.get("paths") {
                None => None,
                Some(v) => Some(paths_of(v, &format!("{at}.paths"))?),
            };
            Ok(InputFrom::Repository {
                id,
                version,
                tree,
                paths,
            })
        }
    }
}

/// A `source_date_epoch`: seconds since the Unix epoch, an unsigned integer.
fn epoch_of(v: Option<toml::Value>, at: &str) -> Result<Option<u64>, String> {
    match v {
        None => Ok(None),
        Some(toml::Value::Integer(i)) if i >= 0 => Ok(Some(i as u64)),
        Some(_) => Err(format!("`{at}` is not a count of seconds")),
    }
}

/// `[deliver]`: each deliverable by an I/O name, naming a step of the file and, optionally, a relative file.
fn deliver_of(
    v: &toml::Value,
    steps: &BTreeMap<String, Step>,
) -> Result<BTreeMap<String, Deliver>, String> {
    let toml::Value::Table(t) = v else {
        return Err(format!("`{DELIVER}` is not a table"));
    };
    let mut out = BTreeMap::new();
    for (name, d) in t {
        let at = format!("{DELIVER}.{name}");
        if !crate::records::is_io_name(name) {
            return Err(format!(
                "`{at}`: a deliverable's name is [a-z0-9]+(-[a-z0-9]+)*"
            ));
        }
        let toml::Value::Table(d) = d else {
            return Err(format!("`{at}` is not a table"));
        };
        if let Some(k) = d.keys().find(|k| !matches!(k.as_str(), "step" | "file")) {
            return Err(format!("`{at}.{k}` is not a member of a deliverable"));
        }
        let step = match d.get("step") {
            Some(toml::Value::String(s)) if steps.contains_key(s) => s.clone(),
            Some(toml::Value::String(s)) => {
                return Err(format!("`{at}.step`: there is no step `{s}`"))
            }
            _ => return Err(format!("`{at}` names no `step`")),
        };
        let file = match d.get("file") {
            None => None,
            Some(toml::Value::String(f))
                if !f.is_empty()
                    && !f.starts_with('/')
                    && !f.split('/').any(|s| s.is_empty() || s == "..") =>
            {
                Some(f.clone())
            }
            Some(_) => return Err(format!("`{at}.file` is not a path inside the output")),
        };
        out.insert(name.clone(), Deliver { step, file });
    }
    Ok(out)
}

/// `paths`: a non-empty list of relative paths inside a version, each named once, none inside another.
/// A path is a file or a directory; a directory hands everything under it.
fn paths_of(v: &toml::Value, at: &str) -> Result<Vec<String>, String> {
    let toml::Value::Array(items) = v else {
        return Err(format!("`{at}` is not a list of paths"));
    };
    if items.is_empty() {
        return Err(format!(
            "`{at}` names no path; leave it out to hand the whole version"
        ));
    }
    let mut out: Vec<String> = Vec::new();
    for item in items {
        let toml::Value::String(p) = item else {
            return Err(format!("`{at}` holds something that is not a path"));
        };
        let p = p.trim_end_matches('/');
        if p.is_empty()
            || p.starts_with('/')
            || p.split('/').any(|s| s.is_empty() || s == "." || s == "..")
        {
            return Err(format!("`{at}`: `{p}` is not a path inside the version"));
        }
        if let Some(q) = out.iter().find(|q| covers(q, p) || covers(p, q)) {
            return Err(format!(
                "`{at}`: `{p}` and `{q}` overlap; name each path once"
            ));
        }
        out.push(p.to_string());
    }
    // In the order the file wrote them (D4c): the plan holds them so.
    Ok(out)
}

/// ⭐ Whether the path `path` of a version is one of `paths`, or under one: what a `paths` input hands.
pub fn covers(dir_or_file: &str, path: &str) -> bool {
    path == dir_or_file
        || path
            .strip_prefix(dir_or_file)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// ⭐ **Whether `path` is handed by an input of `paths`**: every path when `None`.
pub fn handed(paths: Option<&[String]>, path: &str) -> bool {
    paths.is_none_or(|ps| ps.iter().any(|p| covers(p, path)))
}

/// A hash as [`Hash::to_hex`] writes it.
fn hash_of(hex: &str) -> Option<Hash> {
    if !hex.len().is_multiple_of(2) || !hex.is_ascii() {
        return None;
    }
    let bytes: Option<Vec<u8>> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
        .collect();
    Hash::from_bytes(&bytes?).ok()
}

/// TOML's text, integers, booleans, arrays and tables, as CBOR's. A float or a date is no member of
/// a stack, and is refused at its place rather than turned into something else.
fn value_of(v: &toml::Value, at: &str) -> Result<Value, String> {
    let place = |k: &str| {
        if at.is_empty() {
            k.to_string()
        } else {
            format!("{at}.{k}")
        }
    };
    Ok(match v {
        toml::Value::String(s) => Value::Text(s.clone()),
        toml::Value::Integer(i) => Value::Integer((*i).into()),
        toml::Value::Boolean(b) => Value::Bool(*b),
        toml::Value::Array(a) => Value::Array(
            a.iter()
                .enumerate()
                .map(|(i, v)| value_of(v, &format!("{at}[{i}]")))
                .collect::<Result<_, _>>()?,
        ),
        toml::Value::Table(t) => Value::Map(
            t.iter()
                .map(|(k, v)| Ok((Value::Text(k.clone()), value_of(v, &place(k))?)))
                .collect::<Result<_, String>>()?,
        ),
        toml::Value::Float(_) | toml::Value::Datetime(_) => {
            return Err(format!("`{at}` is not a value a stack holds"))
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::records::{Environment, MountDir};

    const DIGEST: &str = "sha256:3333333333333333333333333333333333333333333333333333333333333333";

    fn file(extra: &str) -> String {
        format!(
            "command = [\"make\", \"dist\"]\nworkdir = \"/in/src\"\n{extra}\n\
             [environment.container]\noci = \"{DIGEST}\"\n\n[env]\nCARGO_HOME = \"/cache\"\n\n\
             [mounts.src]\ndir = \"in\"\nat = \"/in/src\"\n\n[mounts.out]\ndir = \"out\"\nat = \"/out\"\n"
        )
    }

    /// The file's members are the stack's, and the entity is the one a caller makes by hand.
    /// Falsify: drop `env` in the conversion ⇒ the `env` assert fails.
    #[test]
    fn a_build_file_is_the_stack_it_names() {
        let s = stack_from_toml(&file("")).unwrap();
        assert_eq!(s.environment, Environment::ContainerOci(DIGEST.into()));
        assert_eq!(s.command, vec!["make", "dist"]);
        assert_eq!(s.workdir.as_deref(), Some("/in/src"));
        assert_eq!(s.env.get("CARGO_HOME").map(String::as_str), Some("/cache"));
        assert_eq!(s.mounts["src"].dir, MountDir::In);
        assert_eq!(s.mounts["out"].at, "/out");
        assert_eq!(
            s.to_entity().unwrap(),
            stack_from_toml(&file("")).unwrap().to_entity().unwrap(),
            "the same file, the same stack hash"
        );
    }

    /// ⭐ `[inputs]` binds an `in` mount to another repository, and is no member of the stack: the
    /// same stack with and without it names one hash. The unbound `in` mount is the caller's own.
    /// Falsify: leave `inputs` in the table ⇒ `Stack::from_entity` refuses it by name, RED.
    #[test]
    fn inputs_say_where_further_sources_come_from_and_are_not_the_stack() {
        let v = Hash::compute("test", b"a version");
        let core = format!(
            "{}\n[mounts.core]\ndir = \"in\"\nat = \"/in/core\"\n",
            file("")
        );
        let with = format!(
            "{core}\n[inputs.core]\nrepository = \"entity-core-rust\"\nversion = \"{}\"\n",
            v.to_hex()
        );
        let f = build_file_from_toml(&with).unwrap();
        let f = &f.steps[ONE_STEP];
        assert_eq!(
            f.inputs["core"],
            InputFrom::Repository {
                id: "entity-core-rust".into(),
                version: Some(v),
                tree: None,
                paths: None,
            }
        );
        assert_eq!(
            f.unbound(),
            vec!["src"],
            "the version is the mount no input names"
        );
        assert_eq!(
            f.stack.to_entity().unwrap(),
            build_file_from_toml(&core).unwrap().steps[ONE_STEP]
                .stack
                .to_entity()
                .unwrap(),
            "the bindings are not the stack"
        );
        let head = with.replace(&format!("version = \"{}\"\n", v.to_hex()), "");
        assert_eq!(
            build_file_from_toml(&head).unwrap().steps[ONE_STEP].inputs["core"],
            InputFrom::Repository {
                id: "entity-core-rust".into(),
                version: None,
                tree: None,
                paths: None,
            },
            "no version: the head when the build starts"
        );
        assert!(stack_from_toml(&with).unwrap_err().contains("[inputs]"));
        assert!(stack_from_toml(&format!("{}\nnetwork = true\n", file("")))
            .unwrap_err()
            .contains("network"));
    }

    /// A binding must name an `in` mount the stack has, with members it knows. Falsify: drop the
    /// direction check ⇒ binding `out` is accepted, RED.
    #[test]
    fn an_input_that_names_no_in_mount_or_an_unknown_member_is_refused() {
        let bind = |t: &str| build_file_from_toml(&format!("{}\n{t}\n", file(""))).unwrap_err();
        assert!(bind("[inputs.out]\nrepository = \"x\"").contains("not an `in` mount"));
        assert!(bind("[inputs.nope]\nrepository = \"x\"").contains("no mount `nope`"));
        assert!(
            bind("[inputs.src]\nrepository = \"x\"\nbranch = \"y\"").contains("inputs.src.branch")
        );
        assert!(bind("[inputs.src]\nversion = \"00\"")
            .contains("names no `repository`, `step` or `paths`"));
        assert!(bind("[inputs.src]\nrepository = \"x\"\nversion = \"zz\"")
            .contains("not a version hash"));
    }

    /// ⭐ **`[deliver]`** (D9): each deliverable names a step and, optionally, a file; a step that does not
    /// exist, an unknown member, or an escaping file is refused naming it. Falsify: drop the step check ⇒
    /// `nope` is read, RED.
    #[test]
    fn deliverables_name_a_step_of_the_file() {
        let two = format!("{}{}", step("app", ""), step("windows", ""));
        let f = build_file_from_toml(&format!(
            "{two}[deliver.appimage]\nstep = \"app\"\nfile = \"x.AppImage\"\n\
             [deliver.installer]\nstep = \"windows\"\n"
        ))
        .unwrap();
        assert_eq!(
            f.deliver["appimage"],
            Deliver {
                step: "app".into(),
                file: Some("x.AppImage".into())
            }
        );
        assert_eq!(f.deliver["installer"].file, None);
        let refused = |d: &str| build_file_from_toml(&format!("{two}{d}")).unwrap_err();
        assert!(refused("[deliver.a]\nstep = \"nope\"\n").contains("no step `nope`"));
        assert!(refused("[deliver.a]\nstep = \"app\"\nsign = true\n").contains("deliver.a.sign"));
        assert!(refused("[deliver.a]\nstep = \"app\"\nfile = \"../x\"\n").contains("not a path"));
        assert!(build_file_from_toml(&two).unwrap().deliver.is_empty());
    }

    /// ⭐ **The epoch is the file's to write and the lowering's to set** (D5a, D4c): `source_date_epoch` at the
    /// root and on a step, read beside the stack and never in it; an `env` that sets `SOURCE_DATE_EPOCH` or a
    /// `MATRIX_` is refused naming it. Falsify: drop the `env` check ⇒ the file's own is read, RED.
    #[test]
    fn the_epoch_is_written_beside_the_stack_and_never_in_its_env() {
        let f = build_file_from_toml(&format!(
            "source_date_epoch = 1734912000\n{}{}",
            step("app", "source_date_epoch = 1700000000"),
            step("web", "")
        ))
        .unwrap();
        assert_eq!(f.source_date_epoch, Some(1734912000));
        assert_eq!(f.steps["app"].source_date_epoch, Some(1700000000));
        assert_eq!(f.steps["web"].source_date_epoch, None);
        assert!(f.steps["app"].stack.env.is_empty(), "never in the stack");
        let refused = |env: &str| {
            build_file_from_toml(&format!(
                "{}[steps.app.env]\n{env} = \"1\"\n",
                step("app", "")
            ))
            .unwrap_err()
        };
        assert!(refused("SOURCE_DATE_EPOCH").contains("env.SOURCE_DATE_EPOCH"));
        assert!(refused("MATRIX_OS").contains("env.MATRIX_OS"));
        assert!(
            build_file_from_toml(&format!("source_date_epoch = -1\n{}", step("app", "")))
                .unwrap_err()
                .contains("not a count of seconds")
        );
    }

    /// ⭐ **A pin by content** (BUILD-FILE §3, `B-480` P1): `tree` and `paths` are read beside
    /// `version`, `paths` sorted and each named once; a git `commit` is no member of an input.
    /// Falsify: drop `tree` from the members ⇒ refused as unknown, RED; drop the overlap check ⇒
    /// `["a", "a/b"]` is read, RED.
    #[test]
    fn an_input_is_pinned_by_its_tree_over_its_paths() {
        let t = Hash::compute("test", b"a tree");
        let core = format!(
            "{}\n[mounts.core]\ndir = \"in\"\nat = \"/in/core\"\n",
            file("")
        );
        let bind = |extra: &str| {
            build_file_from_toml(&format!(
                "{core}\n[inputs.core]\nrepository = \"entity-core-rust\"\n{extra}\n"
            ))
        };
        let f = bind(&format!(
            "tree = \"{}\"\npaths = [\"bindings/\", \"Cargo.lock\"]",
            t.to_hex()
        ))
        .unwrap();
        assert_eq!(
            f.steps[ONE_STEP].inputs["core"],
            InputFrom::Repository {
                id: "entity-core-rust".into(),
                version: None,
                tree: Some(t),
                paths: Some(vec!["bindings".into(), "Cargo.lock".into()]),
            }
        );
        let refused = |extra: &str| bind(extra).unwrap_err();
        assert!(refused("tree = \"zz\"").contains("not a bundle name"));
        assert!(refused("paths = []").contains("names no path"));
        assert!(refused("paths = [\"a\", \"a/b\"]").contains("overlap"));
        assert!(refused("paths = [\"../x\"]").contains("not a path inside"));
        assert!(refused("paths = [\"/x\"]").contains("not a path inside"));
        assert!(refused("commit = \"1a2b3c4d\"").contains("inputs.core.commit"));
        assert!(covers("a", "a/b") && covers("a", "a") && !covers("a", "ab"));
        assert!(handed(None, "x") && !handed(Some(&["a".into()]), "ab/c"));
    }

    fn step(name: &str, extra: &str) -> String {
        format!(
            "[steps.{name}]\ncommand = [\"sh\", \"x\"]\n{extra}\n\
             [steps.{name}.environment.container]\noci = \"{DIGEST}\"\n\
             [steps.{name}.mounts.src]\ndir = \"in\"\nat = \"/in/src\"\n\
             [steps.{name}.mounts.out]\ndir = \"out\"\nat = \"/out\"\n"
        )
    }

    /// ⭐ **Steps chain** (B-381): a step's input is another step's output, by name; the order puts
    /// every step after the ones it takes from; `network` is the step's, not its stack's. Falsify:
    /// order by name alone ⇒ `aa` (which takes `zz`'s output) comes first, RED.
    #[test]
    fn steps_chain_by_output_and_run_in_order() {
        let text = format!(
            "{}{}[steps.aa.mounts.deps]\ndir = \"in\"\nat = \"/in/deps\"\n\
             [steps.aa.inputs.deps]\nstep = \"zz\"\n",
            step("zz", "network = true"),
            step("aa", "")
        );
        let f = build_file_from_toml(&text).unwrap();
        assert!(!f.is_one_step());
        assert_eq!(f.order(), vec!["zz", "aa"]);
        assert!(f.steps["zz"].network);
        assert!(!f.steps["aa"].network);
        assert_eq!(
            f.steps["aa"].inputs["deps"],
            InputFrom::Step {
                step: "zz".into(),
                output: "out".into()
            },
            "the only `out` mount, when none is named"
        );
        assert_eq!(f.steps["aa"].unbound(), vec!["src"]);
        assert!(stack_from_toml(&text).unwrap_err().contains("[steps]"));
    }

    /// A step input names a step that exists, an `out` mount it has, and no cycle. Falsify: drop the
    /// cycle check ⇒ `order` panics instead of the read refusing, RED.
    #[test]
    fn a_step_input_to_nothing_or_in_a_cycle_is_refused() {
        let deps = |name: &str, from: &str, extra: &str| {
            format!(
                "[steps.{name}.mounts.deps]\ndir = \"in\"\nat = \"/in/deps\"\n\
                 [steps.{name}.inputs.deps]\nstep = \"{from}\"\n{extra}\n"
            )
        };
        let e =
            build_file_from_toml(&format!("{}{}", step("a", ""), deps("a", "b", ""))).unwrap_err();
        assert!(e.contains("no step `b`"), "{e}");
        let e = build_file_from_toml(&format!(
            "{}{}{}{}",
            step("a", ""),
            deps("a", "b", ""),
            step("b", ""),
            deps("b", "a", "")
        ))
        .unwrap_err();
        assert!(e.contains("cycle"), "{e}");
        let e = build_file_from_toml(&format!(
            "{}{}{}",
            step("a", ""),
            deps("a", "b", "output = \"nope\""),
            step("b", "")
        ))
        .unwrap_err();
        assert!(e.contains("no `out` mount `nope`"), "{e}");
        let e = build_file_from_toml(&format!("command = [\"x\"]\n{}", step("a", ""))).unwrap_err();
        assert!(e.contains("belongs to a step"), "{e}");
        let e = build_file_from_toml(&step("Bad_Name", "")).unwrap_err();
        assert!(e.contains("step name"), "{e}");
    }

    /// `[image]` says where the host pulls a foreign image from, and is not the stack's: the stack (and
    /// its hash) is the same with or without it. ⛔ `containerfile` is refused naming §5 (D3e). Falsify:
    /// leave `image` in the table ⇒ `Stack::from_entity` refuses `image` as a member, RED; read
    /// `containerfile` again ⇒ its row reads `Ok`, RED.
    #[test]
    fn image_says_where_the_host_pulls_a_foreign_image_and_is_not_the_stack() {
        let text = format!(
            "{}[steps.zz.image]\npull = \"docker.io/library/rust\"\n",
            step("zz", "")
        );
        let f = build_file_from_toml(&text).unwrap();
        assert_eq!(
            f.steps["zz"].image,
            ImageFrom {
                pull: Some("docker.io/library/rust".into()),
            }
        );
        let bare = build_file_from_toml(&step("zz", "")).unwrap();
        assert!(bare.steps["zz"].image.is_empty());
        assert_eq!(
            f.steps["zz"].stack, bare.steps["zz"].stack,
            "not the stack's"
        );

        let refused = |image: &str, says: &str| {
            let e = build_file_from_toml(&format!("{}[steps.zz.image]\n{image}\n", step("zz", "")))
                .unwrap_err();
            assert!(e.contains(says), "{image}: {e}");
        };
        refused(
            &format!("pull = \"x/y@{DIGEST}\""),
            "the digest is the stack's",
        );
        refused("containerfile = \"Dockerfile\"", "BUILD-FILE §5, D3e");
        refused("tag = \"latest\"", "`steps.zz.image.tag` is not a member");
        refused("", "names no `pull`");
        // One step with no `[steps]`: `[image]` beside the stack, read by a build, not by `stack_from_toml`.
        let one = file("[image]\npull = \"docker.io/library/rust\"");
        assert!(build_file_from_toml(&one).unwrap().steps[ONE_STEP]
            .image
            .pull
            .is_some());
        assert!(stack_from_toml(&one).unwrap_err().contains("[image]"));
    }

    /// ⭐⭐ **An image the build makes is a step** (BUILD-FILE D3e, §5): a `native` image step reading
    /// `paths` of the version being built, and a step on `{container: {step, output}}`, which is walked
    /// after it and writes no digest. Falsify: drop the environment from `reads_steps` ⇒ `order` puts
    /// `app` first, RED; skip the §5 check ⇒ the `output = "nope"` row reads `Ok`, RED; accept `oci`
    /// beside `step` ⇒ its row reads `Ok`, RED.
    #[test]
    fn an_image_the_build_makes_is_a_step_and_its_digest_is_never_written() {
        let image = "[steps.image]\ncommand = [\"sh\", \"ctx/build-image.sh\"]\nnetwork = true\n\
             [steps.image.environment]\nnative = \"x86_64-linux\"\n\
             [steps.image.mounts.ctx]\ndir = \"in\"\nat = \"ctx\"\n\
             [steps.image.mounts.out]\ndir = \"out\"\nat = \"out\"\n\
             [steps.image.inputs.ctx]\npaths = [\"Dockerfile\", \"build-image.sh\"]\n";
        let app = |env: &str| {
            format!(
                "[steps.app]\ncommand = [\"make\"]\n[steps.app.environment.container]\n{env}\n\
                 [steps.app.mounts.src]\ndir = \"in\"\nat = \"/in/src\"\n\
                 [steps.app.mounts.out]\ndir = \"out\"\nat = \"/out\"\n"
            )
        };
        let f = build_file_from_toml(&format!(
            "{}{image}",
            app("step = \"image\"\noutput = \"out\"")
        ))
        .unwrap();
        assert_eq!(f.order(), vec!["image", "app"], "the image step first");
        assert_eq!(f.steps["app"].reads_steps(), vec!["image"]);
        assert_eq!(
            f.steps["app"].stack.environment,
            Environment::ContainerStep {
                step: "image".into(),
                output: "out".into()
            }
        );
        assert_eq!(
            f.steps["image"].stack.environment,
            Environment::Native("x86_64-linux".into())
        );
        assert_eq!(
            f.steps["image"].stack.mounts["ctx"].at, "ctx",
            "a native `at` is relative"
        );
        assert_eq!(
            f.steps["image"].inputs["ctx"],
            InputFrom::Version {
                tree: None,
                paths: vec!["Dockerfile".into(), "build-image.sh".into()]
            }
        );
        assert!(
            f.steps["image"].unbound().is_empty(),
            "`ctx` is bound by its paths"
        );
        // The plan's form: `{container: {output, step}}` and `{native: <platform>}`, round-tripped.
        for s in ["app", "image"] {
            let st = &f.steps[s].stack;
            assert_eq!(
                &crate::records::Stack::from_entity(&st.to_entity().unwrap()).unwrap(),
                st
            );
        }

        let refused = |text: String, says: &str| {
            let e = build_file_from_toml(&text).unwrap_err();
            assert!(e.contains(says), "{e}");
        };
        refused(
            format!(
                "{}{image}",
                app(&format!(
                    "step = \"image\"\noutput = \"out\"\noci = \"{DIGEST}\""
                ))
            ),
            "never written (BUILD-FILE D3e)",
        );
        refused(
            format!("{}{image}", app("step = \"image\"\noutput = \"nope\"")),
            "has no `out` mount `nope`",
        );
        refused(
            format!("{}{image}", app("step = \"gone\"\noutput = \"out\"")),
            "there is no step `gone`",
        );
        refused(
            format!("{}{image}", app("step = \"image\"")),
            "needs its `output`",
        );
        refused(
            image.replace("at = \"ctx\"", "at = \"../ctx\""),
            "a native `at` is a path inside the run's directory",
        );
        refused(
            image.replace(
                "paths = [\"Dockerfile\", \"build-image.sh\"]",
                "version = \"00\"\npaths = [\"Dockerfile\"]",
            ),
            "the version being built's",
        );
    }

    /// RUNNER 20.3: a member no runner implements is refused by name, never dropped. Falsify: skip
    /// `Stack::from_entity`'s check ⇒ `Ok`.
    #[test]
    fn a_member_the_stack_has_not_is_refused_by_name() {
        let e = stack_from_toml(&file("cache = \"/x\"")).unwrap_err();
        assert!(e.contains("cache"), "{e}");
        let e = stack_from_toml(&file("timeout = 1.5")).unwrap_err();
        assert!(e.contains("timeout"), "{e}");
        assert!(stack_from_toml("command = [")
            .unwrap_err()
            .starts_with("not TOML"));
    }
}
