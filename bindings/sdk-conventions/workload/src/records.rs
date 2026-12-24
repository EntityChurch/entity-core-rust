//! The records two hosts agree on (WORKLOAD §3, RUNNER §3–§4, their amendments): the description,
//! the stack, the instance, the run, the runner record and its `offered` entry.
//!
//! Each is a CBOR map in ECF, absent members never written (one value, one encoding). Decoding
//! ignores a member it does not know (MUST-ignore) and refuses a known one of the wrong shape —
//! ⛔ **except a stack, which is CLOSED** (RUNNER 20.3): a stack is executed, so a member this
//! runner does not implement is refused by name ([`StackRefusal::Unsupported`]), never dropped.

use std::collections::BTreeMap;

use ciborium::Value;
use entity_entity::Entity;
use entity_hash::Hash;

pub const TYPE_DESCRIPTION: &str = "host/workload/description";
pub const TYPE_STACK: &str = "host/workload/stack";
pub const TYPE_INSTANCE: &str = "host/workload/instance";
pub const TYPE_RUN: &str = "host/workload/run";
/// RUNNER §4's `runner-common`, for a runner with no kind document of its own yet.
pub const TYPE_RUNNER: &str = "host/workload/runner";
/// RUNNER §4 / 15.2's `offered-runner`. Kept at `host/workload/offered/{kind}`: DEVICE's
/// `system/device/host/offered` holds the kinds a host can run only until its owed split, and
/// that half is the workload's (DEVICE §1's mapping row).
pub const TYPE_OFFERED: &str = "host/workload/offered";
/// RUNNER 12.6's interim container environment, `{oci: "sha256:<hex>"}`, as an entity so the run
/// record's `runner` map stays `tstr => hash` (§4) while recording the image by digest (18.5).
pub const TYPE_OCI_IMAGE: &str = "host/workload/oci-image";

// ── the operations (WORKLOAD §4.1): one spelling for the handler and every caller ───────────────
pub const OP_APPLY: &str = "apply";
pub const OP_STOP: &str = "stop";
pub const TYPE_APPLY: &str = "host/workload/apply";
pub const TYPE_STOP: &str = "host/workload/stop";
pub const TYPE_APPLIED: &str = "host/workload/applied";

/// ⭐ **A run's live log** (§3.6): *"an append log at `host/workload/{name}/runs/{id}/log` while the
/// run runs, watched as a process's output is"*, its head and pages under these tags (the append
/// log's §2: the tags are the instance's). Each page item is [`log_item`], the console and driver
/// output as it was written, in order; the ended head's `end` is [`log_end`]'s.
pub const TYPE_LOG_HEAD: &str = "host/workload/log-head";
pub const TYPE_LOG_PAGE: &str = "host/workload/log-page";

/// RUNNER §3's payload kind for a stack on an OCI image (12.6).
pub const KIND_CONTAINER_STACK: &str = "container-stack";
/// The environment kind of [`KIND_CONTAINER_STACK`], and the `offered` entry's `kind`.
pub const ENV_CONTAINER: &str = "container";
/// ⭐ RUNNER §3's payload kind for a stack the host runs as itself: `command[0]` a program on the host,
/// no sandbox and never hermetic. A build's image step runs here (BUILD-FILE D3e: the host's own
/// container engine builds the image).
pub const KIND_NATIVE_STACK: &str = "native-stack";
/// The environment kind of [`KIND_NATIVE_STACK`].
pub const ENV_NATIVE: &str = "native";

// ── encoding helpers ──────────────────────────────────────────────────────────────────────────────

pub(crate) fn text(s: &str) -> Value {
    Value::Text(s.to_string())
}

pub(crate) fn hash_value(h: &Hash) -> Value {
    Value::Bytes(h.to_bytes())
}

pub(crate) fn map(entries: Vec<(&str, Value)>) -> Value {
    Value::Map(entries.into_iter().map(|(k, v)| (text(k), v)).collect())
}

pub(crate) fn entity_of(entity_type: &str, value: &Value) -> Result<Entity, String> {
    Entity::new(entity_type, entity_ecf::to_ecf(value)).map_err(|e| format!("{entity_type}: {e}"))
}

pub(crate) fn decode(entity: &Entity, entity_type: &str) -> Result<Vec<(Value, Value)>, String> {
    if entity.entity_type != entity_type {
        return Err(format!(
            "expected a {entity_type}, found a {}",
            entity.entity_type
        ));
    }
    match ciborium::from_reader::<Value, _>(entity.data.as_slice()) {
        Ok(Value::Map(m)) => Ok(m),
        Ok(_) => Err(format!("{entity_type}: data is not a map")),
        Err(e) => Err(format!("{entity_type}: {e}")),
    }
}

pub(crate) fn get<'a>(m: &'a [(Value, Value)], key: &str) -> Option<&'a Value> {
    m.iter()
        .find(|(k, _)| k.as_text() == Some(key))
        .map(|(_, v)| v)
        // A present CBOR null on an optional member is absent (core §1).
        .filter(|v| !v.is_null())
}

pub(crate) fn get_text(m: &[(Value, Value)], key: &str) -> Result<Option<String>, String> {
    match get(m, key) {
        None => Ok(None),
        Some(Value::Text(s)) => Ok(Some(s.clone())),
        Some(_) => Err(format!("`{key}` is not text")),
    }
}

pub(crate) fn req_text(m: &[(Value, Value)], key: &str) -> Result<String, String> {
    get_text(m, key)?.ok_or_else(|| format!("`{key}` is required"))
}

pub(crate) fn get_uint(m: &[(Value, Value)], key: &str) -> Result<Option<u64>, String> {
    match get(m, key) {
        None => Ok(None),
        Some(Value::Integer(i)) => u64::try_from(i128::from(*i))
            .map(Some)
            .map_err(|_| format!("`{key}` is not an unsigned integer")),
        Some(_) => Err(format!("`{key}` is not an unsigned integer")),
    }
}

pub(crate) fn get_hash(m: &[(Value, Value)], key: &str) -> Result<Option<Hash>, String> {
    match get(m, key) {
        None => Ok(None),
        Some(Value::Bytes(b)) => Hash::from_bytes(b)
            .map(Some)
            .map_err(|e| format!("`{key}`: {e}")),
        Some(_) => Err(format!("`{key}` is not a system/hash")),
    }
}

pub(crate) fn req_hash(m: &[(Value, Value)], key: &str) -> Result<Hash, String> {
    get_hash(m, key)?.ok_or_else(|| format!("`{key}` is required"))
}

fn text_map(m: &BTreeMap<String, String>) -> Value {
    Value::Map(m.iter().map(|(k, v)| (text(k), text(v))).collect())
}

fn hash_map(m: &BTreeMap<String, Hash>) -> Value {
    Value::Map(m.iter().map(|(k, v)| (text(k), hash_value(v))).collect())
}

fn decode_text_map(v: &Value, what: &str) -> Result<BTreeMap<String, String>, String> {
    let Value::Map(m) = v else {
        return Err(format!("`{what}` is not a map"));
    };
    m.iter()
        .map(|(k, v)| match (k, v) {
            (Value::Text(k), Value::Text(v)) => Ok((k.clone(), v.clone())),
            _ => Err(format!("`{what}` holds a member that is not text => text")),
        })
        .collect()
}

fn decode_hash_map(v: &Value, what: &str) -> Result<BTreeMap<String, Hash>, String> {
    let Value::Map(m) = v else {
        return Err(format!("`{what}` is not a map"));
    };
    m.iter()
        .map(|(k, v)| match (k, v) {
            (Value::Text(k), Value::Bytes(b)) => Hash::from_bytes(b)
                .map(|h| (k.clone(), h))
                .map_err(|e| format!("`{what}.{k}`: {e}")),
            _ => Err(format!("`{what}` holds a member that is not text => hash")),
        })
        .collect()
}

/// WORKLOAD Am. 15 23.1: what an instance's own segment is never (its runs, its ports, and the
/// runners at `host/workload/offered/`).
pub const INSTANCE_RESERVED: [&str; 3] = ["runs", "ports", "offered"];

/// What a group is never: `offered` (23.1), and **a name `app/builds/` binds beside its groups**
/// (Am. 16 §24): `provenance` (PACKAGE §2), since a group is also a segment of `app/builds/{group}/`
/// and a grant over `app/builds/provenance/*` would read its runs. ⚠ **`runs` and `inputs` only while
/// this host writes the ungrouped index** (§24's relay): drop them with 23.4's ungrouped refusal.
pub const GROUP_RESERVED: [&str; 4] = ["offered", "runs", "inputs", "provenance"];

/// ⭐ **An instance's `name`** (WORKLOAD §3.5, Am. 15 23.1): one io-name, or `{group}/{name}`, one
/// level only. Answers the group, if any, and the instance's own segment, or why the name is not
/// one (`400 invalid_params` at every caller).
pub fn instance_name_parts(name: &str) -> Result<(Option<&str>, &str), String> {
    let (group, own) = match name.split_once('/') {
        Some((g, n)) => (Some(g), n),
        None => (None, name),
    };
    if !is_io_name(own) || group.is_some_and(|g| !is_io_name(g)) {
        return Err(format!(
            "`{name}` is not an instance name: one segment of [a-z0-9]+(-[a-z0-9]+)*, or {{group}}/{{name}}"
        ));
    }
    if INSTANCE_RESERVED.contains(&own) {
        return Err(format!(
            "`{own}` is never an instance's own segment (WORKLOAD 23.1)"
        ));
    }
    if let Some(g) = group.filter(|g| GROUP_RESERVED.contains(g)) {
        return Err(format!("`{g}` is never a group (WORKLOAD 23.1, 23.4)"));
    }
    Ok((group, own))
}

/// WORKLOAD §3.1's `io-name`: `[a-z0-9]+(-[a-z0-9]+)*`.
pub fn is_io_name(s: &str) -> bool {
    !s.is_empty()
        && s.split('-').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        })
}

// ── resources (RUNNER 15.2/15.3, WORKLOAD 11.3's units) ───────────────────────────────────────────

/// `{ ? memory_bytes, ? scratch_bytes, ? cpus }` — a reserve, a ceiling's shape, or `given`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Resources {
    pub memory_bytes: Option<u64>,
    pub scratch_bytes: Option<u64>,
    pub cpus: Option<u64>,
    /// RUNNER 20.4: the most processes a run may hold.
    pub processes: Option<u64>,
}

impl Resources {
    pub fn is_empty(&self) -> bool {
        self.memory_bytes.is_none()
            && self.scratch_bytes.is_none()
            && self.cpus.is_none()
            && self.processes.is_none()
    }

    pub(crate) fn to_value(&self) -> Value {
        let mut e = Vec::new();
        if let Some(c) = self.cpus {
            e.push(("cpus", Value::from(c)));
        }
        if let Some(m) = self.memory_bytes {
            e.push(("memory_bytes", Value::from(m)));
        }
        if let Some(p) = self.processes {
            e.push(("processes", Value::from(p)));
        }
        if let Some(s) = self.scratch_bytes {
            e.push(("scratch_bytes", Value::from(s)));
        }
        map(e)
    }

    pub(crate) fn from_value(v: &Value, what: &str) -> Result<Self, String> {
        let Value::Map(m) = v else {
            return Err(format!("`{what}` is not a map"));
        };
        Ok(Self {
            memory_bytes: get_uint(m, "memory_bytes")?,
            scratch_bytes: get_uint(m, "scratch_bytes")?,
            cpus: get_uint(m, "cpus")?,
            processes: get_uint(m, "processes")?,
        })
    }
}

// ── the stack (RUNNER §3, 12.2, 12.6, 15.1) ──────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MountDir {
    In,
    Out,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    pub dir: MountDir,
    /// An absolute path in the environment (12.2).
    pub at: String,
    /// `is: "file"`: an `out` that is one file, named by its entry's hash.
    pub is_file: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Environment {
    /// 12.6: `{ container: { oci: "sha256:<hex>" } }`.
    ContainerOci(String),
    /// ⭐ BUILD-FILE §5: `{ container: { step, output } }`, the image another step of the build made, as
    /// an OCI image layout in its output `output`. **A plan's form only**: a press resolves it to the
    /// layout's manifest digest before it dispatches, so a runner is never handed it (it refuses it).
    /// The file never writes the digest of an image the build makes (D3e).
    ContainerStep { step: String, output: String },
    /// ⭐ RUNNER §3: `{ native: "<target>" }`, the host itself (PACKAGE §2's target spelling).
    Native(String),
    /// Any other environment, kept by kind so admission can name what is missing.
    Other(String),
}

impl Environment {
    pub fn kind(&self) -> &str {
        match self {
            Environment::ContainerOci(_) | Environment::ContainerStep { .. } => ENV_CONTAINER,
            Environment::Native(_) => ENV_NATIVE,
            Environment::Other(k) => k,
        }
    }

    /// The payload kind a stack on this environment is run as (RUNNER §3: `{kind}-stack`).
    pub fn payload_kind(&self) -> String {
        format!("{}-stack", self.kind())
    }
}

/// ⭐ **The platform this host is, as RUNNER spells it** (`x86_64-linux`, its §3 and §24 examples, and
/// the podman runner's `host_platform`): what a `native` environment must name for this host to run it.
pub fn host_target() -> String {
    format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS)
}

/// Why a stack is refused before any run is written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StackRefusal {
    /// A required member missing, or a known one of the wrong shape: `400 invalid_params`.
    Malformed(String),
    /// ⛔ RUNNER 20.3: a member this runner does not implement, by its place in the stack
    /// (`mounts.src.under`): `400 unsupported_mode`. Never ignored: ignoring part of what to run
    /// runs something else (14.2's `under` would have mounted over the environment).
    Unsupported(String),
}

impl std::fmt::Display for StackRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StackRefusal::Malformed(m) => f.write_str(m),
            StackRefusal::Unsupported(member) => write!(
                f,
                "the stack carries `{member}`, which this runner does not implement (RUNNER 20.3)"
            ),
        }
    }
}

impl From<String> for StackRefusal {
    fn from(m: String) -> Self {
        StackRefusal::Malformed(m)
    }
}

impl From<&str> for StackRefusal {
    fn from(m: &str) -> Self {
        StackRefusal::Malformed(m.to_string())
    }
}

/// RUNNER 20.3: every key of `m` is one of `known`, else the first other is refused by name.
fn closed(m: &[(Value, Value)], known: &[&str], at: &str) -> Result<(), StackRefusal> {
    for (k, _) in m {
        let Some(k) = k.as_text() else {
            return Err(StackRefusal::Malformed(format!("{at}: a key is not text")));
        };
        if !known.contains(&k) {
            return Err(StackRefusal::Unsupported(if at.is_empty() {
                k.to_string()
            } else {
                format!("{at}.{k}")
            }));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stack {
    pub environment: Environment,
    pub command: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub workdir: Option<String>,
    pub mounts: BTreeMap<String, Mount>,
}

/// `sha256:` followed by 64 lowercase hex digits.
pub fn is_oci_digest(s: &str) -> bool {
    s.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

impl Stack {
    pub fn to_entity(&self) -> Result<Entity, String> {
        let environment = match &self.environment {
            Environment::ContainerOci(d) => map(vec![(ENV_CONTAINER, map(vec![("oci", text(d))]))]),
            Environment::ContainerStep { step, output } => map(vec![(
                ENV_CONTAINER,
                map(vec![("output", text(output)), ("step", text(step))]),
            )]),
            Environment::Native(target) => map(vec![(ENV_NATIVE, text(target))]),
            Environment::Other(k) => {
                return Err(format!("a `{k}` environment is not one this crate writes"))
            }
        };
        let mounts = Value::Map(
            self.mounts
                .iter()
                .map(|(name, m)| {
                    let mut e = vec![
                        (
                            "dir",
                            text(match m.dir {
                                MountDir::In => "in",
                                MountDir::Out => "out",
                            }),
                        ),
                        ("at", text(&m.at)),
                    ];
                    if m.is_file {
                        e.push(("is", text("file")));
                    }
                    (text(name), map(e))
                })
                .collect(),
        );
        let mut e = vec![
            ("environment", environment),
            (
                "command",
                Value::Array(self.command.iter().map(|s| text(s)).collect()),
            ),
            ("mounts", mounts),
        ];
        if !self.env.is_empty() {
            e.push(("env", text_map(&self.env)));
        }
        if let Some(w) = &self.workdir {
            e.push(("workdir", text(w)));
        }
        entity_of(TYPE_STACK, &map(e))
    }

    pub fn from_entity(entity: &Entity) -> Result<Self, StackRefusal> {
        let m = decode(entity, TYPE_STACK)?;
        closed(
            &m,
            &["environment", "command", "env", "workdir", "mounts"],
            "",
        )?;
        let environment = match get(&m, "environment") {
            Some(Value::Map(env)) if env.len() == 1 => {
                let (k, v) = &env[0];
                let kind = k.as_text().ok_or("`environment`'s key is not text")?;
                match (kind, v) {
                    (ENV_CONTAINER, Value::Map(c)) => {
                        closed(c, &["oci", "step", "output"], "environment.container")?;
                        match (
                            get_text(c, "oci")?,
                            get_text(c, "step")?,
                            get_text(c, "output")?,
                        ) {
                            // ⛔ D3e: the file never writes the digest of an image the build makes;
                            // beside `step` it would refuse every host whose rebuild differs.
                            (Some(_), Some(_), _) => {
                                return Err(
                                    "`environment.container.oci` beside `step`: the digest of \
                                     an image the build makes is never written (BUILD-FILE D3e)"
                                        .into(),
                                )
                            }
                            (Some(d), None, None) if is_oci_digest(&d) => {
                                Environment::ContainerOci(d)
                            }
                            (Some(d), None, None) => {
                                return Err(format!(
                                    "`environment.container.oci` is not an OCI manifest digest: {d}"
                                )
                                .into())
                            }
                            (None, Some(step), Some(output))
                                if is_io_name(&step) && is_io_name(&output) =>
                            {
                                Environment::ContainerStep { step, output }
                            }
                            (None, Some(_), None) => {
                                return Err("`environment.container.step` needs its `output` \
                                     (BUILD-FILE §5)"
                                    .into())
                            }
                            (None, Some(_), Some(_)) => {
                                return Err("`environment.container`: `step` and `output` are \
                                     io-names"
                                    .into())
                            }
                            (_, None, Some(_)) => {
                                return Err("`environment.container.output`: no `step` (§5)".into())
                            }
                            // `{ container: hash }` (§5) waits on the image document and the bridge.
                            (None, None, None) => {
                                Environment::Other("container (by bundle name)".into())
                            }
                        }
                    }
                    (ENV_CONTAINER, _) => Environment::Other("container (by bundle name)".into()),
                    (ENV_NATIVE, Value::Text(t)) if !t.is_empty() => Environment::Native(t.clone()),
                    (ENV_NATIVE, _) => {
                        return Err("`environment.native` is a platform, as `x86_64-linux` \
                             (RUNNER §3)"
                            .into())
                    }
                    (other, _) => Environment::Other(other.to_string()),
                }
            }
            Some(_) => return Err("`environment` is not a one-member map".into()),
            None => return Err("`environment` is required".into()),
        };
        let command = match get(&m, "command") {
            Some(Value::Array(a)) if !a.is_empty() => a
                .iter()
                .map(|v| v.as_text().map(str::to_string))
                .collect::<Option<Vec<_>>>()
                .ok_or("`command` holds a member that is not text")?,
            _ => return Err("`command` is required: a non-empty array of text".into()),
        };
        let env = match get(&m, "env") {
            Some(v) => decode_text_map(v, "env")?,
            None => BTreeMap::new(),
        };
        let mut mounts = BTreeMap::new();
        match get(&m, "mounts") {
            Some(Value::Map(ms)) => {
                for (k, v) in ms {
                    let name = k.as_text().ok_or("a mount name is not text")?;
                    if !is_io_name(name) {
                        return Err(format!("mount `{name}` is not an io-name").into());
                    }
                    let Value::Map(mm) = v else {
                        return Err(format!("mount `{name}` is not a map (RUNNER 12.2)").into());
                    };
                    // RUNNER 14.2's `under` (beneath a directory the environment fills) is among
                    // what this runner does not implement: mounting AT `at` would cover it.
                    closed(mm, &["dir", "at", "is"], &format!("mounts.{name}"))?;
                    let dir = match req_text(mm, "dir")?.as_str() {
                        "in" => MountDir::In,
                        "out" => MountDir::Out,
                        d => return Err(format!("mount `{name}`: `dir` is `{d}`").into()),
                    };
                    let at = req_text(mm, "at")?;
                    // RUNNER §3: a native mount is a directory under the run's fresh working
                    // directory, so its `at` is relative there and never leaves it.
                    let native = matches!(environment, Environment::Native(_));
                    if native {
                        if !at.split('/').all(entity_entity::is_safe_path_segment) {
                            return Err(format!(
                                "mount `{name}`: a native `at` is a path inside the run's directory"
                            )
                            .into());
                        }
                    } else if !at.starts_with('/') {
                        return Err(format!("mount `{name}`: `at` is not absolute").into());
                    }
                    let is_file = match get_text(mm, "is")?.as_deref() {
                        None => false,
                        Some("file") if dir == MountDir::Out => true,
                        Some(other) => {
                            return Err(format!("mount `{name}`: `is` is `{other}`").into())
                        }
                    };
                    mounts.insert(name.to_string(), Mount { dir, at, is_file });
                }
            }
            Some(_) => return Err("`mounts` is not a map".into()),
            None => return Err("`mounts` is required".into()),
        }
        Ok(Self {
            environment,
            command,
            env,
            workdir: get_text(&m, "workdir")?,
            mounts,
        })
    }

    pub fn inputs(&self) -> impl Iterator<Item = &str> {
        self.mounts
            .iter()
            .filter(|(_, m)| m.dir == MountDir::In)
            .map(|(n, _)| n.as_str())
    }

    pub fn outputs(&self) -> impl Iterator<Item = (&str, &Mount)> {
        self.mounts
            .iter()
            .filter(|(_, m)| m.dir == MountDir::Out)
            .map(|(n, m)| (n.as_str(), m))
    }
}

// ── the description (WORKLOAD §3.1) ───────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Description {
    pub payload_kind: String,
    pub payload: Hash,
    pub reserve: Resources,
    /// `requests` is present (§3: slots and reach); what a supervisor serves of it is its own
    /// judgment, read from the entity.
    pub has_requests: bool,
    /// `requests.reach` as `{connect: "any"}`: the run is given the network (RUNNER 12.4). Written
    /// when `true`; read back as `true` only in that one form.
    pub reach: bool,
}

impl Description {
    pub fn to_entity(&self) -> Result<Entity, String> {
        let mut e = vec![
            ("payload_kind", text(&self.payload_kind)),
            ("payload", hash_value(&self.payload)),
        ];
        if !self.reserve.is_empty() {
            e.push(("resources", map(vec![("reserve", self.reserve.to_value())])));
        }
        if self.reach {
            e.push((
                "requests",
                map(vec![("reach", map(vec![("connect", text("any"))]))]),
            ));
        }
        entity_of(TYPE_DESCRIPTION, &map(e))
    }

    pub fn from_entity(entity: &Entity) -> Result<Self, String> {
        let m = decode(entity, TYPE_DESCRIPTION)?;
        let reserve = match get(&m, "resources") {
            Some(Value::Map(r)) => match get(r, "reserve") {
                Some(v) => Resources::from_value(v, "resources.reserve")?,
                None => Resources::default(),
            },
            Some(_) => return Err("`resources` is not a map".into()),
            None => Resources::default(),
        };
        Ok(Self {
            payload_kind: req_text(&m, "payload_kind")?,
            payload: req_hash(&m, "payload")?,
            reserve,
            has_requests: get(&m, "requests").is_some(),
            reach: matches!(
                get(&m, "requests"),
                Some(Value::Map(r)) if matches!(
                    get(r, "reach"),
                    Some(Value::Map(k)) if matches!(get(k, "connect"), Some(Value::Text(t)) if t == "any")
                )
            ),
        })
    }
}

// ── the instance (WORKLOAD §3.5) ──────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Instance {
    pub description: Hash,
    pub lifecycle: String,
    /// Am. 6 14.2: the request's author — a peer-id, or this peer's own for its own act. It records
    /// who applied and authorizes nothing.
    pub author: String,
    /// The capability it presented; absent on the peer's own act, which presents none.
    pub capability: Option<Hash>,
    pub status: String,
    pub reason: Option<String>,
    pub updated_at: u64,
}

impl Instance {
    pub fn to_entity(&self) -> Result<Entity, String> {
        let mut e = vec![
            ("description", hash_value(&self.description)),
            ("lifecycle", text(&self.lifecycle)),
            ("author", text(&self.author)),
            ("status", text(&self.status)),
            ("updated_at", Value::from(self.updated_at)),
        ];
        if let Some(c) = &self.capability {
            e.push(("capability", hash_value(c)));
        }
        if let Some(r) = &self.reason {
            e.push(("reason", text(r)));
        }
        entity_of(TYPE_INSTANCE, &map(e))
    }

    pub fn from_entity(entity: &Entity) -> Result<Self, String> {
        let m = decode(entity, TYPE_INSTANCE)?;
        Ok(Self {
            description: req_hash(&m, "description")?,
            lifecycle: req_text(&m, "lifecycle")?,
            // An instance this host wrote before Am. 6 named it `owner`; still read, written `author`.
            author: req_text(&m, "author").or_else(|_| req_text(&m, "owner"))?,
            capability: get_hash(&m, "capability")?,
            status: req_text(&m, "status")?,
            reason: get_text(&m, "reason")?,
            updated_at: get_uint(&m, "updated_at")?.unwrap_or(0),
        })
    }
}

// ── the run (WORKLOAD §3.6, 10.4, 11.3; RUNNER 12.1, 12.3, 12.5, 15.3, 15.4) ──────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Isolation {
    pub network: bool,
    pub files: bool,
    pub privilege: bool,
}

impl Isolation {
    /// One encoding, for the run and for the record that copies it verbatim (PACKAGE A6-3).
    pub(crate) fn to_value(&self) -> Value {
        map(vec![
            ("files", Value::Bool(self.files)),
            ("network", Value::Bool(self.network)),
            ("privilege", Value::Bool(self.privilege)),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    pub id: String,
    pub description: Hash,
    pub idempotency_key: String,
    pub attempt: u64,
    pub lifecycle: String,
    /// RUNNER §4's three keys: `{kind}`, `{kind}_stack`, `{kind}_runner`.
    pub runner: BTreeMap<String, Hash>,
    pub system: String,
    /// PACKAGE A1's: what a build tool itself enforced, observed. The host observes none.
    pub sandbox: bool,
    pub hermetic: bool,
    pub isolation: Isolation,
    /// 12.5: `"fresh"` or `"shared"`.
    pub instance: String,
    /// 12.1: the runner presented its inputs by the table (`1`).
    pub presented: u64,
    pub inputs: BTreeMap<String, Hash>,
    pub limit_ms: Option<u64>,
    pub given: Resources,
    pub started_at: u64,
    pub state: String,
    pub ended_at: Option<u64>,
    pub exit_code: Option<i64>,
    pub ended_by: Option<String>,
    pub limit: Option<String>,
    pub outputs: BTreeMap<String, Hash>,
    pub log: Option<Hash>,
    pub reason: Option<String>,
}

impl Run {
    pub fn to_entity(&self) -> Result<Entity, String> {
        let mut e = vec![
            ("id", text(&self.id)),
            ("description", hash_value(&self.description)),
            ("idempotency_key", text(&self.idempotency_key)),
            ("attempt", Value::from(self.attempt)),
            ("lifecycle", text(&self.lifecycle)),
            ("runner", hash_map(&self.runner)),
            ("system", text(&self.system)),
            ("sandbox", Value::Bool(self.sandbox)),
            ("hermetic", Value::Bool(self.hermetic)),
            ("isolation", self.isolation.to_value()),
            ("instance", text(&self.instance)),
            ("presented", Value::from(self.presented)),
            ("started_at", Value::from(self.started_at)),
            ("state", text(&self.state)),
        ];
        if !self.inputs.is_empty() {
            e.push(("inputs", hash_map(&self.inputs)));
        }
        if let Some(l) = self.limit_ms {
            e.push(("limit_ms", Value::from(l)));
        }
        if !self.given.is_empty() {
            e.push(("given", self.given.to_value()));
        }
        if let Some(t) = self.ended_at {
            e.push(("ended_at", Value::from(t)));
        }
        if let Some(c) = self.exit_code {
            e.push(("exit_code", Value::from(c)));
        }
        if let Some(b) = &self.ended_by {
            e.push(("ended_by", text(b)));
        }
        if let Some(l) = &self.limit {
            e.push(("limit", text(l)));
        }
        if !self.outputs.is_empty() {
            e.push(("outputs", hash_map(&self.outputs)));
        }
        if let Some(l) = &self.log {
            e.push(("log", hash_value(l)));
        }
        if let Some(r) = &self.reason {
            e.push(("reason", text(r)));
        }
        entity_of(TYPE_RUN, &map(e))
    }

    pub fn from_entity(entity: &Entity) -> Result<Self, String> {
        let m = decode(entity, TYPE_RUN)?;
        let flag = |k: &str| -> Result<bool, String> {
            match get(&m, k) {
                Some(Value::Bool(b)) => Ok(*b),
                _ => Err(format!("`{k}` is required: a bool")),
            }
        };
        let isolation = match get(&m, "isolation") {
            Some(Value::Map(i)) => {
                let f = |k: &str| matches!(get(i, k), Some(Value::Bool(true)));
                Isolation {
                    network: f("network"),
                    files: f("files"),
                    privilege: f("privilege"),
                }
            }
            _ => return Err("`isolation` is required".into()),
        };
        let exit_code = match get(&m, "exit_code") {
            None => None,
            Some(Value::Integer(i)) => {
                Some(i64::try_from(i128::from(*i)).map_err(|_| "`exit_code` is out of range")?)
            }
            Some(_) => return Err("`exit_code` is not an integer".into()),
        };
        Ok(Self {
            id: req_text(&m, "id")?,
            description: req_hash(&m, "description")?,
            idempotency_key: req_text(&m, "idempotency_key")?,
            attempt: get_uint(&m, "attempt")?.ok_or("`attempt` is required")?,
            lifecycle: req_text(&m, "lifecycle")?,
            runner: match get(&m, "runner") {
                Some(v) => decode_hash_map(v, "runner")?,
                None => return Err("`runner` is required".into()),
            },
            system: req_text(&m, "system")?,
            sandbox: flag("sandbox")?,
            hermetic: flag("hermetic")?,
            isolation,
            instance: req_text(&m, "instance")?,
            presented: get_uint(&m, "presented")?.unwrap_or(0),
            inputs: match get(&m, "inputs") {
                Some(v) => decode_hash_map(v, "inputs")?,
                None => BTreeMap::new(),
            },
            limit_ms: get_uint(&m, "limit_ms")?,
            given: match get(&m, "given") {
                Some(v) => Resources::from_value(v, "given")?,
                None => Resources::default(),
            },
            started_at: get_uint(&m, "started_at")?.ok_or("`started_at` is required")?,
            state: req_text(&m, "state")?,
            ended_at: get_uint(&m, "ended_at")?,
            exit_code,
            ended_by: get_text(&m, "ended_by")?,
            limit: get_text(&m, "limit")?,
            outputs: match get(&m, "outputs") {
                Some(v) => decode_hash_map(v, "outputs")?,
                None => BTreeMap::new(),
            },
            log: get_hash(&m, "log")?,
            reason: get_text(&m, "reason")?,
        })
    }
}

// ── the runner record and its `offered` entry (RUNNER §4, 15.2) ──────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunnerRecord {
    pub name: String,
    pub version: String,
    pub host_platform: String,
}

impl RunnerRecord {
    pub fn to_entity(&self) -> Result<Entity, String> {
        entity_of(
            TYPE_RUNNER,
            &map(vec![
                ("host_platform", text(&self.host_platform)),
                ("name", text(&self.name)),
                ("version", text(&self.version)),
            ]),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offered {
    /// The environment kind it runs (`"container"`).
    pub kind: String,
    /// The runner record's hash: the identity admission compares (§3.2, WL-2).
    pub runner: Hash,
    pub arch: Vec<String>,
    pub capacity: Resources,
    /// 15.1's ceiling, `capacity.time_ms`.
    pub time_ms: Option<u64>,
    /// The no-op run that showed it (15.2's MAY; R-11e-2).
    pub shown_by: Option<Hash>,
}

impl Offered {
    pub fn to_entity(&self) -> Result<Entity, String> {
        let mut capacity = match self.capacity.to_value() {
            Value::Map(m) => m,
            _ => Vec::new(),
        };
        if let Some(t) = self.time_ms {
            capacity.push((text("time_ms"), Value::from(t)));
        }
        let mut e = vec![
            ("kind", text(&self.kind)),
            ("runner", hash_value(&self.runner)),
        ];
        if !self.arch.is_empty() {
            e.push((
                "arch",
                Value::Array(self.arch.iter().map(|a| text(a)).collect()),
            ));
        }
        if !capacity.is_empty() {
            e.push(("capacity", Value::Map(capacity)));
        }
        if let Some(s) = &self.shown_by {
            e.push(("shown_by", hash_value(s)));
        }
        entity_of(TYPE_OFFERED, &map(e))
    }

    pub fn from_entity(entity: &Entity) -> Result<Self, String> {
        let m = decode(entity, TYPE_OFFERED)?;
        let (capacity, time_ms) = match get(&m, "capacity") {
            Some(v @ Value::Map(c)) => (
                Resources::from_value(v, "capacity")?,
                get_uint(c, "time_ms")?,
            ),
            Some(_) => return Err("`capacity` is not a map".into()),
            None => (Resources::default(), None),
        };
        Ok(Self {
            kind: req_text(&m, "kind")?,
            runner: req_hash(&m, "runner")?,
            arch: match get(&m, "arch") {
                Some(Value::Array(a)) => a
                    .iter()
                    .filter_map(|v| v.as_text().map(str::to_string))
                    .collect(),
                _ => Vec::new(),
            },
            capacity,
            time_ms,
            shown_by: get_hash(&m, "shown_by")?,
        })
    }
}

pub fn oci_image_entity(digest: &str) -> Result<Entity, String> {
    entity_of(TYPE_OCI_IMAGE, &map(vec![("oci", text(digest))]))
}

// ── a build step, and `apply`'s params as a caller writes them (WORKLOAD §4.1, 13.3, 16.1) ──────

/// Which inputs a build step's request and source are (PACKAGE A3-3: the plan's to say).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildStep {
    /// The input holding the request: a one-file bundle, whose bytes `request.hash` is over (§2.2).
    /// ⛔ **Absent under a `{kind}-stack` format, and refused present** (WORKLOAD Am. 8 16.1): the
    /// stack is the request. Required under any other format.
    pub request: Option<String>,
    /// The input that is `source_ref` (§3); every other input but the request is `build_inputs`.
    pub source: String,
    pub format: String,
    /// WORKLOAD 13.3's `? target`: the request's (PACKAGE §2.5). Optional on the wire, for a
    /// format whose document states the spelling; no format here does yet, so admission requires
    /// the caller's.
    pub target: Option<String>,
}

/// `apply`'s params, as a caller writes them.
pub fn apply_params(
    description: &Hash,
    lifecycle: &str,
    inputs: &BTreeMap<String, Hash>,
    idempotency_key: &str,
    timeout_ms: Option<u64>,
    build: Option<&BuildStep>,
) -> Result<Entity, String> {
    let mut e = vec![
        ("description", hash_value(description)),
        ("idempotency_key", text(idempotency_key)),
        ("lifecycle", text(lifecycle)),
    ];
    if !inputs.is_empty() {
        e.push((
            "bind",
            map(vec![(
                "inputs",
                Value::Map(
                    inputs
                        .iter()
                        .map(|(k, v)| (text(k), hash_value(v)))
                        .collect(),
                ),
            )]),
        ));
    }
    if let Some(t) = timeout_ms {
        e.push(("timeout_ms", Value::from(t)));
    }
    if let Some(b) = build {
        let mut m = vec![("format", text(&b.format)), ("source", text(&b.source))];
        if let Some(r) = &b.request {
            m.push(("request", text(r)));
        }
        if let Some(t) = &b.target {
            m.push(("target", text(t)));
        }
        e.push(("build", map(m)));
    }
    entity_of(TYPE_APPLY, &map(e))
}

// ── the run's live log (§3.6) ─────────────────────────────────────────────────────────────────────

/// One item of a live log page: `{bytes}`, what the run wrote since the item before it.
pub fn log_item(bytes: &[u8]) -> Value {
    map(vec![("bytes", Value::Bytes(bytes.to_vec()))])
}

/// A live log page as a reader takes it: its number and its items' bytes, joined in order.
pub fn decode_log_page(page: &Entity) -> Result<(u64, Vec<u8>), String> {
    let m = decode(page, TYPE_LOG_PAGE)?;
    let n = get_uint(&m, "page")?.ok_or("`page` is required")?;
    let mut bytes = Vec::new();
    match get(&m, "items") {
        None => {}
        Some(Value::Array(items)) => {
            for item in items {
                let Value::Map(im) = item else {
                    return Err("an item is not a map".into());
                };
                match get(im, "bytes") {
                    Some(Value::Bytes(b)) => bytes.extend_from_slice(b),
                    _ => return Err("an item's `bytes` is required".into()),
                }
            }
        }
        Some(_) => return Err("`items` is not an array".into()),
    }
    Ok((n, bytes))
}

/// The ended live log's `end` (append log rule 6): the run's end fields as its record states them,
/// and the retained log's name, so a reader arriving after the end knows where the whole of it is.
pub fn log_end(run: &Run) -> Value {
    let mut m = vec![("state", text(&run.state))];
    if let Some(c) = run.exit_code {
        m.push(("exit_code", Value::from(c)));
    }
    if let Some(by) = &run.ended_by {
        m.push(("ended_by", text(by)));
    }
    if let Some(l) = &run.log {
        m.push(("log", hash_value(l)));
    }
    map(m)
}
