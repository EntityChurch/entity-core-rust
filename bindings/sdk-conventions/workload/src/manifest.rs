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
//! ```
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
//! ⭐ **Where the host gets a step's image when it does not hold it** names `[image]` beside the step's
//! stack, a table that is **not the stack's** either ([`ImageFrom`]): RUNNER §2 has the host fetch every
//! byte by name and the runner pull nothing, so the file says where the host may fetch it from.
//! `pull` is a repository the image is pulled from **by the stack's digest**, which the runtime
//! checks; `containerfile` is a recipe in the version being built, built with the version's root as
//! its context. The host tries what it holds, then `pull`, then `containerfile`; an image it builds
//! may have another digest than the one written, and the run records the one it ran on.
//!
//! ```toml
//! [steps.deps.image]
//! containerfile = "Dockerfile"
//! pull = "docker.io/library/rust"   # optional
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

/// ⭐ **A build file read: its steps, by name.** A file with no `[steps]` table is one step, named
/// [`ONE_STEP`]. Every step's inputs are checked against the steps beside it, and the steps form no
/// cycle, so [`Self::order`] always answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildFile {
    pub steps: BTreeMap<String, Step>,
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
}

/// ⭐ **Where the host gets a step's image when it does not hold it** (`[image]`; the module doc). Both
/// empty: only an image the host already holds runs the step.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImageFrom {
    /// `pull`: a repository, pulled from as `<pull>@<the stack's digest>`; the runtime checks the digest.
    pub pull: Option<String>,
    /// `containerfile`: a path in the version being built, relative to its root, built with that root
    /// as the context.
    pub containerfile: Option<String>,
}

impl ImageFrom {
    /// Names nowhere to get an image from.
    pub fn is_empty(&self) -> bool {
        self.pull.is_none() && self.containerfile.is_none()
    }
}

impl Step {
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
                        && step.inputs.values().all(|i| match i {
                            InputFrom::Step { step, .. } => done.contains(&step.as_str()),
                            InputFrom::Repository { .. } => true,
                        })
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
    /// default branch at the time the build is started.
    Repository { id: String, version: Option<Hash> },
    /// ⭐ The output of another step of the same file: its `out` mount `output`, or its only one.
    Step { step: String, output: String },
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
    let file = BuildFile { steps };
    // No cycle: every step can be placed after the ones it takes from.
    let mut done: Vec<&str> = Vec::new();
    while done.len() < file.steps.len() {
        let Some(next) = file.steps.iter().find(|(n, s)| {
            !done.contains(&n.as_str())
                && s.inputs.values().all(|i| match i {
                    InputFrom::Step { step, .. } => done.contains(&step.as_str()),
                    InputFrom::Repository { .. } => true,
                })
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
    if !matches!(stack.environment, Environment::ContainerOci(_)) {
        return Err(format!(
            "`{at}`: only an image named by `environment.container.oci` is fetched"
        ));
    }
    if let Some(k) = t
        .keys()
        .find(|k| !matches!(k.as_str(), "pull" | "containerfile"))
    {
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
    let containerfile = text("containerfile")?;
    if let Some(c) = &containerfile {
        if !c.split('/').all(entity_entity::is_safe_path_segment) {
            return Err(format!(
                "`{at}.containerfile` is not a path inside the version"
            ));
        }
    }
    let image = ImageFrom {
        pull,
        containerfile,
    };
    if image.is_empty() {
        return Err(format!("`{at}` names no `pull` or `containerfile`"));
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
    if let Some(k) = t
        .keys()
        .find(|k| !matches!(k.as_str(), "repository" | "version" | "step" | "output"))
    {
        return Err(format!("`{at}.{k}` is not a member of an input"));
    }
    let text = |k: &str| match t.get(k) {
        None => Ok(None),
        Some(toml::Value::String(s)) if !s.is_empty() => Ok(Some(s.clone())),
        Some(_) => Err(format!("`{at}.{k}` is not a name")),
    };
    match (text("repository")?, text("step")?) {
        (Some(_), Some(_)) => Err(format!("`{at}` names both a `repository` and a `step`")),
        (None, None) => Err(format!("`{at}` names no `repository` or `step`")),
        (None, Some(step)) => {
            if t.contains_key("version") {
                return Err(format!("`{at}.version`: a step's output has no version"));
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
            let version = match t.get("version") {
                None => None,
                Some(toml::Value::String(hex)) => Some(
                    hash_of(hex)
                        .ok_or_else(|| format!("`{at}.version` is not a version hash in hex"))?,
                ),
                Some(_) => return Err(format!("`{at}.version` is not a version hash in hex")),
            };
            Ok(InputFrom::Repository { id, version })
        }
    }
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
                version: Some(v)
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
                version: None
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
        assert!(bind("[inputs.src]\nversion = \"00\"").contains("names no `repository` or `step`"));
        assert!(bind("[inputs.src]\nrepository = \"x\"\nversion = \"zz\"")
            .contains("not a version hash"));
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

    /// `[image]` says where the host gets a step's image, and is not the stack's: the stack (and its
    /// hash) is the same with or without it. Falsify: leave `image` in the table ⇒ `Stack::from_entity`
    /// refuses `image` as a member, RED; skip `image_from`'s checks ⇒ the digest-in-`pull` and `..` rows
    /// read `Ok`, RED.
    #[test]
    fn image_says_where_the_host_gets_the_image_and_is_not_the_stack() {
        let text = format!(
            "{}[steps.zz.image]\ncontainerfile = \"tools/Containerfile\"\npull = \"docker.io/library/rust\"\n",
            step("zz", "")
        );
        let f = build_file_from_toml(&text).unwrap();
        assert_eq!(
            f.steps["zz"].image,
            ImageFrom {
                pull: Some("docker.io/library/rust".into()),
                containerfile: Some("tools/Containerfile".into()),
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
        refused(
            "containerfile = \"../Dockerfile\"",
            "not a path inside the version",
        );
        refused(
            "containerfile = \"/Dockerfile\"",
            "not a path inside the version",
        );
        refused("tag = \"latest\"", "`steps.zz.image.tag` is not a member");
        refused("", "names no `pull` or `containerfile`");
        // One step with no `[steps]`: `[image]` beside the stack, read by a build, not by `stack_from_toml`.
        let one = file("[image]\ncontainerfile = \"Dockerfile\"");
        assert!(build_file_from_toml(&one).unwrap().steps[ONE_STEP]
            .image
            .containerfile
            .is_some());
        assert!(stack_from_toml(&one).unwrap_err().contains("[image]"));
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
