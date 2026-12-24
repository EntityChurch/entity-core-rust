//! ⭐ **The plan: the one record of what a build is** (`APP-CONVENTION-BUILD-FILE` DRAFT 3 D4, D4a, D4b;
//! browser-rust `B-480` step 3). A press computes it from the build file and the pinned inputs with no step
//! run, **one plan per target** (a deliverable, or a step asked by name: the target's step and every step
//! it reads), and nobody writes one by hand.
//!
//! ⭐ **Its bytes are D4c's CDDL, whole**: `{format_version: 1, steps: {label => plan-step}, ? deliver: {name =>
//! {step, ? file}}}`; a step `{substrate: "plain", plain: {stack: <RUNNER §24's stack, lowered, inline>}, inputs:
//! {mount => {tree, ? repository, ? version, ? paths} | {step, output}}, ? reach: {connect: "any"}}`. The source is
//! `{tree}` on the one unbound `in` mount; a pin carries the labels the file wrote; the epoch's one home is the
//! lowered stack's `env` (D5a); `deliver` names the target alone. **No run settings**, and not `[image]`.
//!
//! **Its hash is derive-to-meet** (D4b): the floor-format hash of the plan entity's canonical bytes, so two
//! hosts that read one file at one set of pins compute one hash, whatever version of the repository each
//! resolved a `tree` pin from. Where every environment is named by digest, a step's stack hash is its request
//! hash ([`PlanStep::request`]).
//!
//! **The plan run** is the record of one press of one plan ([`PlanRun`]): the plan, the steps asked, each
//! step's state, run and outputs, and the version each pin resolved from.

use std::collections::BTreeMap;

use ciborium::Value;
use entity_entity::Entity;
use entity_hash::Hash;
use entity_sdk_workload::records::Stack;

/// The plan's entity type.
pub const TYPE_PLAN: &str = "app/builds/plan";
/// The plan run's entity type.
pub const TYPE_PLAN_RUN: &str = "app/builds/plan-run";
/// D4's request format (PACKAGE A3-3): what a plan is pressed as.
pub const PLAN_FORMAT: &str = "entity-build-plan";
/// The plan run's `format`.
pub const PLAN_RUN_FORMAT: &str = "entity-build-plan-run";
/// This reader's version of both, in the bytes (D13: a record keeps meaning what it meant).
pub const PLAN_VERSION: u64 = 1;
/// The only substrate this host lowers: a container stack (D5's `plain`).
pub const SUBSTRATE_PLAIN: &str = "plain";

/// One input of a planned step (D4c's `plan-input`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanInput {
    /// The bundle name it is handed, with the pin's labels as the file wrote them: none for the version
    /// being built.
    Tree {
        tree: Hash,
        repository: Option<String>,
        version: Option<Hash>,
        paths: Option<Vec<String>>,
    },
    /// An output of another step of the plan.
    Step { step: String, output: String },
}

/// One step of a plan: a `plain` step, its stack as lowered (D5a).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanStep {
    pub id: String,
    /// The stack as the lowering runs it: the file's, with `SOURCE_DATE_EPOCH` in its `env`.
    pub stack: Stack,
    pub inputs: BTreeMap<String, PlanInput>,
    /// The step is given the network (`reach: {connect: "any"}`).
    pub reach: bool,
}

impl PlanStep {
    /// ⭐ The step's request hash (RUNNER 22.1): its lowered stack's hash as a `host/workload/stack`.
    pub fn request(&self) -> Result<Hash, String> {
        Ok(self.stack.to_entity()?.content_hash)
    }
}

/// What a plan delivers, when its target is a deliverable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanDeliver {
    pub name: String,
    pub step: String,
    pub file: Option<String>,
}

/// ⭐ **A plan**: one target's steps, sorted by id, and its deliverable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// The deliverable's name, the step asked, or `""` for a whole file that names neither (D13). Not in the
    /// bytes: a deliverable names itself in `deliver`, and a step asked is the one no other step reads.
    pub target: String,
    pub steps: Vec<PlanStep>,
    pub deliver: Option<PlanDeliver>,
}

fn text(s: &str) -> Value {
    Value::Text(s.to_string())
}

fn map(entries: Vec<(&str, Value)>) -> Value {
    Value::Map(entries.into_iter().map(|(k, v)| (text(k), v)).collect())
}

fn bytes(h: &Hash) -> Value {
    Value::Bytes(h.to_bytes())
}

impl Plan {
    /// The plan as an entity (D4c): its canonical bytes are what two hosts compare.
    pub fn to_entity(&self) -> Result<Entity, String> {
        let mut steps = Vec::new();
        for s in &self.steps {
            let stack: Value = ciborium::from_reader(s.stack.to_entity()?.data.as_slice())
                .map_err(|e| format!("step `{}`: its stack: {e}", s.id))?;
            let inputs = s
                .inputs
                .iter()
                .map(|(m, i)| {
                    let v = match i {
                        PlanInput::Tree {
                            tree,
                            repository,
                            version,
                            paths,
                        } => {
                            let mut e = vec![("tree", bytes(tree))];
                            if let Some(r) = repository {
                                e.push(("repository", text(r)));
                            }
                            if let Some(v) = version {
                                e.push(("version", bytes(v)));
                            }
                            if let Some(p) = paths {
                                e.push((
                                    "paths",
                                    Value::Array(p.iter().map(|p| text(p)).collect()),
                                ));
                            }
                            map(e)
                        }
                        PlanInput::Step { step, output } => {
                            map(vec![("step", text(step)), ("output", text(output))])
                        }
                    };
                    (text(m), v)
                })
                .collect();
            let mut e = vec![
                ("substrate", text(SUBSTRATE_PLAIN)),
                ("plain", map(vec![("stack", stack)])),
                ("inputs", Value::Map(inputs)),
            ];
            if s.reach {
                e.push(("reach", map(vec![("connect", text("any"))])));
            }
            steps.push((text(&s.id), map(e)));
        }
        let mut e = vec![
            ("format_version", Value::from(PLAN_VERSION)),
            ("steps", Value::Map(steps)),
        ];
        if let Some(d) = &self.deliver {
            let mut m = vec![("step", text(&d.step))];
            if let Some(f) = &d.file {
                m.push(("file", text(f)));
            }
            e.push(("deliver", Value::Map(vec![(text(&d.name), map(m))])));
        }
        Entity::new(TYPE_PLAN, entity_ecf::to_ecf(&map(e))).map_err(|e| format!("{TYPE_PLAN}: {e}"))
    }

    /// ⭐ The plan's hash (D4b): its entity's content hash, in the floor format.
    pub fn hash(&self) -> Result<Hash, String> {
        Ok(self.to_entity()?.content_hash)
    }

    /// The planned step `id`.
    pub fn step(&self, id: &str) -> Option<&PlanStep> {
        self.steps.iter().find(|s| s.id == id)
    }
}

/// One step of a plan run: how it ended, the run that stands for it, and its outputs by bundle name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanRunStep {
    pub id: String,
    /// `ran` · `reused` · `failed` · `not-run` (17.3).
    pub state: String,
    pub run: Option<String>,
    pub outputs: BTreeMap<String, Hash>,
    pub why: Option<String>,
}

/// What one pin resolved to on this host (17.2): the repository, the version, and the tree handed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    pub step: String,
    pub input: String,
    pub repository: String,
    pub version: Hash,
    pub tree: Hash,
}

/// ⭐ **A plan run**: one press of one plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanRun {
    pub plan: Hash,
    pub target: String,
    /// The steps the build was asked for (17.4), `None`: every target.
    pub asked: Option<Vec<String>>,
    pub steps: Vec<PlanRunStep>,
    pub resolved: Vec<Resolved>,
    /// The build record it was pressed by.
    pub build: String,
    /// The deliverable's bytes, when the plan delivers one file and its step made it.
    pub deliverable: Option<Hash>,
}

impl PlanRun {
    pub fn to_entity(&self) -> Result<Entity, String> {
        let steps = self
            .steps
            .iter()
            .map(|s| {
                let mut m = vec![("id", text(&s.id)), ("state", text(&s.state))];
                if let Some(r) = &s.run {
                    m.push(("run", text(r)));
                }
                m.push((
                    "outputs",
                    Value::Map(s.outputs.iter().map(|(o, h)| (text(o), bytes(h))).collect()),
                ));
                if let Some(w) = &s.why {
                    m.push(("why", text(w)));
                }
                map(m)
            })
            .collect();
        let resolved = self
            .resolved
            .iter()
            .map(|r| {
                map(vec![
                    ("step", text(&r.step)),
                    ("input", text(&r.input)),
                    ("repository", text(&r.repository)),
                    ("version", bytes(&r.version)),
                    ("tree", bytes(&r.tree)),
                ])
            })
            .collect();
        let mut e = vec![
            ("format", text(PLAN_RUN_FORMAT)),
            ("version", Value::from(PLAN_VERSION)),
            ("plan", bytes(&self.plan)),
            ("target", text(&self.target)),
            ("steps", Value::Array(steps)),
            ("resolved", Value::Array(resolved)),
            ("build", text(&self.build)),
        ];
        if let Some(a) = &self.asked {
            e.push(("asked", Value::Array(a.iter().map(|s| text(s)).collect())));
        }
        if let Some(d) = &self.deliverable {
            e.push(("deliverable", bytes(d)));
        }
        Entity::new(TYPE_PLAN_RUN, entity_ecf::to_ecf(&map(e)))
            .map_err(|e| format!("{TYPE_PLAN_RUN}: {e}"))
    }
}

/// ⭐ **The deliverable a plan run names** (its `deliverable`): the bytes its plan delivered, when the plan
/// delivers one file and its step made it. `None`: a run of a plan that delivers nothing, or of a step asked by
/// name. What a static publication carries whole ([`PlanRun::deliverable`]).
pub fn deliverable_of(e: &Entity) -> Result<Option<Hash>, String> {
    if e.entity_type != TYPE_PLAN_RUN {
        return Err(format!("`{}` is not a {TYPE_PLAN_RUN}", e.entity_type));
    }
    let v: Value = ciborium::from_reader(e.data.as_slice())
        .map_err(|e| format!("{TYPE_PLAN_RUN}: not CBOR: {e}"))?;
    let m = v
        .as_map()
        .ok_or_else(|| format!("{TYPE_PLAN_RUN}: not a map"))?;
    let at = |k: &str| {
        m.iter()
            .find(|(n, _)| n.as_text() == Some(k))
            .map(|(_, v)| v)
    };
    if at("format").and_then(Value::as_text) != Some(PLAN_RUN_FORMAT) {
        return Err(format!(
            "{TYPE_PLAN_RUN}: its format is not `{PLAN_RUN_FORMAT}`"
        ));
    }
    match at("deliverable") {
        None => Ok(None),
        Some(d) => {
            let raw = d
                .as_bytes()
                .ok_or_else(|| format!("{TYPE_PLAN_RUN}: `deliverable` is not a byte string"))?;
            Hash::from_bytes(raw)
                .map(Some)
                .map_err(|_| format!("{TYPE_PLAN_RUN}: `deliverable` is not a hash"))
        }
    }
}

/// `app/builds/{H}/plans/{plan_hex}`, absolute under `host` (D4).
pub fn plan_path(host: &str, h: &str, plan: &Hash) -> String {
    format!("/{host}/app/builds/{h}/plans/{}", plan.to_hex())
}

/// `app/builds/{H}/plan-runs/{run_hex}`, absolute under `host`. ⚠ D4 names `…/runs/`, where WORKLOAD 23.4
/// already keeps a build's ended runs; asked of arch, and filed here apart until it rules.
pub fn plan_run_path(host: &str, h: &str, run: &Hash) -> String {
    format!("/{host}/app/builds/{h}/plan-runs/{}", run.to_hex())
}
