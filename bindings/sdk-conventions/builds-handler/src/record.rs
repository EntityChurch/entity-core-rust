//! ⭐ **A build in progress, as a record** (`APP-CONVENTION-BUILD-FILE` Am. 1 §9.3, the operation
//! named `build` here, browser-rust `AUDIT-2026-12-17-h` §3): at `app/builds/{H}/started/{id}`, filed
//! under the hash of the repository's absolute versioned prefix (Am. 6 §15.1), written
//! by the host before its first step and after every step, and never removed. A window, a CLI or
//! anything granted the path follows it through the tree (`system/tree` `get`,
//! `system/subscription` `subscribe`); there is no read operation. Pure, so the page links it.

use ciborium::Value;
use entity_entity::Entity;
use entity_hash::Hash;

/// Every build path a host writes is below this, then `{H}/` (Am. 6 §15.1).
pub const BUILDS: &str = "app/builds/";

/// The record's type tag.
pub const TYPE_STARTED: &str = "app/builds/started";

/// The params' type tag: `{repository, version, key}`.
pub const TYPE_BUILD: &str = "app/builds/build";

/// ⭐ `/{host}/app/builds/{h}/started/`: the records of the builds of one repository, `h` its
/// versioned prefix's hash (Am. 6 §15.1), and the resource `build` names.
pub fn started_prefix(host: &str, h: &str) -> String {
    format!("/{host}/{BUILDS}{h}/started/")
}

/// `/{host}/app/builds/{h}/started/{id}`.
pub fn started_path(host: &str, h: &str, id: &str) -> String {
    format!("{}{id}", started_prefix(host, h))
}

/// ⭐ **A repository's record, by absolute path** (Am. 6 §15.2): `/{peer}/app/repos/{repo_id}`, where it
/// is held, the host's own or another peer's it keeps. `build`'s `repository` is this.
pub fn repository_path(peer: &str, repo_id: &str) -> String {
    format!("/{peer}/app/repos/{repo_id}")
}

/// `repository` read back as `(peer, repo_id)`. A peer-relative path is `host`'s own (core §5.4).
pub fn read_repository_path(host: &str, path: &str) -> Result<(String, String), String> {
    let bad = || format!("`{path}` is not a repository's path (`/{{peer}}/app/repos/{{id}}`)");
    let path = path.trim_end_matches('/');
    let (peer, rest) = match path.strip_prefix('/') {
        Some(abs) => abs.split_once('/').ok_or_else(bad)?,
        None => (host, path),
    };
    let id = rest.strip_prefix("app/repos/").ok_or_else(bad)?;
    if peer.is_empty() || id.is_empty() || id.contains('/') {
        return Err(bad());
    }
    Ok((peer.to_string(), id.to_string()))
}

/// ⭐ **The record's id, from who asked and their key** — so a repeat of one key by one caller finds
/// its build, and two callers' keys never meet. 128 bits of a sha-256 over both.
pub fn started_id(by: &str, key: &str) -> String {
    let h = Hash::sha256_over_bytes(format!("{by}\0{key}").as_bytes());
    h.digest()[..16]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Where a build as a whole stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// The host is walking its steps.
    Walking,
    /// Every step succeeded, or was found done.
    Ended,
    /// A step did not succeed, or the host stopped walking (`why` says which).
    Failed,
}

/// Where one step stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepState {
    Pending,
    /// Applied, and its run has not ended (`run` names it).
    Running,
    /// Its run ended and succeeded.
    Ran,
    /// A run that already succeeded with the same stack and inputs stands for it.
    Reused,
    Failed,
}

/// One step of the record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    pub step: String,
    pub state: StepState,
    /// The run that stands for it: `/{host}/host/workload/{instance}/runs/{run}`.
    pub run: Option<String>,
    pub why: Option<String>,
}

/// ⭐ **The record.**
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Started {
    pub id: String,
    /// The repository's record by absolute path (Am. 6 §15.2), and the version built.
    pub repository: String,
    /// ⭐ The `{H}` it is filed under (Am. 6 §15.1): its repository's versioned prefix's hash, which
    /// the record's path names too.
    pub subject: String,
    pub version: Hash,
    pub key: String,
    /// The peer that asked: the host itself for its own act.
    pub by: String,
    /// Milliseconds since the epoch, when the host accepted it.
    pub started_at: u64,
    pub state: State,
    /// Why it failed, in a sentence for a person.
    pub why: Option<String>,
    /// Every step, in the order walked.
    pub steps: Vec<Step>,
}

impl State {
    fn word(self) -> &'static str {
        match self {
            State::Walking => "walking",
            State::Ended => "ended",
            State::Failed => "failed",
        }
    }

    fn read(s: &str) -> Option<Self> {
        Some(match s {
            "walking" => State::Walking,
            "ended" => State::Ended,
            "failed" => State::Failed,
            _ => return None,
        })
    }
}

impl StepState {
    fn word(self) -> &'static str {
        match self {
            StepState::Pending => "pending",
            StepState::Running => "running",
            StepState::Ran => "ran",
            StepState::Reused => "reused",
            StepState::Failed => "failed",
        }
    }

    fn read(s: &str) -> Option<Self> {
        Some(match s {
            "pending" => StepState::Pending,
            "running" => StepState::Running,
            "ran" => StepState::Ran,
            "reused" => StepState::Reused,
            "failed" => StepState::Failed,
            _ => return None,
        })
    }
}

impl Started {
    /// The record's path on `host`.
    pub fn path(&self, host: &str) -> String {
        started_path(host, &self.subject, &self.id)
    }

    /// The step named `name`, to update.
    pub fn step_mut(&mut self, name: &str) -> Option<&mut Step> {
        self.steps.iter_mut().find(|s| s.step == name)
    }

    pub fn to_entity(&self) -> Result<Entity, String> {
        let steps = self
            .steps
            .iter()
            .map(|s| {
                let mut e = vec![("step", text(&s.step)), ("state", text(s.state.word()))];
                if let Some(r) = &s.run {
                    e.push(("run", text(r)));
                }
                if let Some(w) = &s.why {
                    e.push(("why", text(w)));
                }
                map(e)
            })
            .collect();
        let mut e = vec![
            ("id", text(&self.id)),
            ("repository", text(&self.repository)),
            ("version", Value::Bytes(self.version.to_bytes())),
            ("key", text(&self.key)),
            ("by", text(&self.by)),
            ("started_at", Value::Integer(self.started_at.into())),
            ("state", text(self.state.word())),
            ("steps", Value::Array(steps)),
        ];
        if let Some(w) = &self.why {
            e.push(("why", text(w)));
        }
        e.push(("subject", text(&self.subject)));
        entity_of(TYPE_STARTED, &map(e))
    }

    pub fn from_entity(entity: &Entity) -> Result<Self, String> {
        let m = decode(entity, TYPE_STARTED)?;
        let steps = match get(&m, "steps") {
            Some(Value::Array(a)) => a
                .iter()
                .map(|s| {
                    let Value::Map(s) = s else {
                        return Err("a step is not a map".to_string());
                    };
                    Ok(Step {
                        step: req_text(s, "step")?,
                        state: StepState::read(&req_text(s, "state")?)
                            .ok_or("a step's `state` is not one this reader knows")?,
                        run: opt_text(s, "run")?,
                        why: opt_text(s, "why")?,
                    })
                })
                .collect::<Result<Vec<_>, _>>()?,
            _ => return Err("`steps` is required".into()),
        };
        Ok(Started {
            id: req_text(&m, "id")?,
            repository: req_text(&m, "repository")?,
            subject: req_text(&m, "subject")?,
            version: match get(&m, "version") {
                Some(Value::Bytes(b)) => {
                    Hash::from_bytes(b).map_err(|e| format!("`version`: {e}"))?
                }
                _ => return Err("`version` is required".into()),
            },
            key: req_text(&m, "key")?,
            by: req_text(&m, "by")?,
            started_at: match get(&m, "started_at") {
                Some(Value::Integer(i)) => u64::try_from(i128::from(*i))
                    .map_err(|_| "`started_at` is not an unsigned integer")?,
                _ => return Err("`started_at` is required".into()),
            },
            state: State::read(&req_text(&m, "state")?)
                .ok_or("`state` is not one this reader knows")?,
            why: opt_text(&m, "why")?,
            steps,
        })
    }
}

/// The params of `build`: `repository` the record's absolute path ([`repository_path`]).
pub fn build_params(repository: &str, version: &Hash, key: &str) -> Result<Entity, String> {
    entity_of(
        TYPE_BUILD,
        &map(vec![
            ("repository", text(repository)),
            ("version", Value::Bytes(version.to_bytes())),
            ("key", text(key)),
        ]),
    )
}

/// What a `build` asks.
#[derive(Debug, Clone, PartialEq)]
pub struct BuildAsk {
    pub repository: String,
    pub version: Hash,
    pub key: String,
}

/// `build`'s params read back.
pub fn decode_build_params(params: &Entity) -> Result<BuildAsk, String> {
    let m = decode(params, TYPE_BUILD)?;
    let version = match get(&m, "version") {
        Some(Value::Bytes(b)) => Hash::from_bytes(b).map_err(|e| format!("`version`: {e}"))?,
        _ => return Err("`version` is missing".into()),
    };
    let key = req_text(&m, "key")?;
    if key.is_empty() {
        return Err("`key` is empty".into());
    }
    Ok(BuildAsk {
        repository: req_text(&m, "repository")?,
        version,
        key,
    })
}

fn text(s: &str) -> Value {
    Value::Text(s.to_string())
}

fn map(entries: Vec<(&str, Value)>) -> Value {
    Value::Map(entries.into_iter().map(|(k, v)| (text(k), v)).collect())
}

fn entity_of(entity_type: &str, value: &Value) -> Result<Entity, String> {
    Entity::new(entity_type, entity_ecf::to_ecf(value)).map_err(|e| format!("{entity_type}: {e}"))
}

fn decode(entity: &Entity, entity_type: &str) -> Result<Vec<(Value, Value)>, String> {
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

fn get<'a>(m: &'a [(Value, Value)], key: &str) -> Option<&'a Value> {
    m.iter()
        .find(|(k, _)| k.as_text() == Some(key))
        .map(|(_, v)| v)
        .filter(|v| !v.is_null())
}

fn opt_text(m: &[(Value, Value)], key: &str) -> Result<Option<String>, String> {
    match get(m, key) {
        None => Ok(None),
        Some(Value::Text(s)) => Ok(Some(s.clone())),
        Some(_) => Err(format!("`{key}` is not text")),
    }
}

fn req_text(m: &[(Value, Value)], key: &str) -> Result<String, String> {
    opt_text(m, key)?.ok_or_else(|| format!("`{key}` is required"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_record_reads_back_as_it_was_written() {
        let r = Started {
            id: started_id("p", "k"),
            repository: "app".into(),
            subject: "00ab".into(),
            version: Hash::sha256_over_bytes(b"v"),
            key: "k".into(),
            by: "p".into(),
            started_at: 7,
            state: State::Failed,
            why: Some("step `deps` did not succeed".into()),
            steps: vec![
                Step {
                    step: "deps".into(),
                    state: StepState::Failed,
                    run: Some("/h/r".into()),
                    why: Some("exit 1".into()),
                },
                Step {
                    step: "app".into(),
                    state: StepState::Pending,
                    run: None,
                    why: None,
                },
            ],
        };
        assert_eq!(Started::from_entity(&r.to_entity().unwrap()).unwrap(), r);
    }

    #[test]
    fn one_key_from_two_callers_is_two_builds() {
        assert_ne!(started_id("a", "k"), started_id("b", "k"));
        assert_eq!(started_id("a", "k"), started_id("a", "k"));
        assert_eq!(started_id("a", "k").len(), 32);
    }

    /// Am. 6 §15.2: an absolute path names its peer; a peer-relative one is the host's own.
    #[test]
    fn a_repository_is_named_by_its_records_path() {
        assert_eq!(
            read_repository_path("H", "/P/app/repos/hello").unwrap(),
            ("P".to_string(), "hello".to_string())
        );
        assert_eq!(
            read_repository_path("H", "app/repos/hello").unwrap(),
            ("H".to_string(), "hello".to_string())
        );
        assert_eq!(repository_path("P", "hello"), "/P/app/repos/hello");
        assert!(
            read_repository_path("H", "hello").is_err(),
            "an id is not a path"
        );
        assert!(read_repository_path("H", "/P/app/repos/a/b").is_err());
    }
}
