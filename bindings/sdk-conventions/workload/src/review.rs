//! ⭐ **What a reader shows of build records** (PACKAGE §2.5, A4-1–A4-3, A5-1, A6-3): one record's
//! settings decoded, the convergence key it falls under, and the records grouped by key. Pure, on
//! every target, so a verb and a window read one answer.
//!
//! ⛔ **It judges nothing.** No field here says *trusted*, *verified* or *canonical*: what a person
//! accepts is their configuration (A5-1, §7), and a record's settings are shown, never used to drop,
//! discount or hide it (A4-1). Two outputs under one key are a finding about the build — *not
//! deterministic under this key, or an input went unnamed* (A4-2) — never a dispute between builders.
//! `isolation` and `instance` absent are **not stated** (A6-3), never `false`.

use std::collections::{BTreeMap, BTreeSet};

use ciborium::Value;
use entity_hash::Hash;

use crate::client::Recorded;
use crate::records::{get, get_hash, get_text, Isolation};

/// The settings a record was made under (§2 `environment`, A5-1, A6-3), as the record states them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub system: Option<String>,
    pub sandbox: Option<bool>,
    pub hermetic: Option<bool>,
    /// A6-3: `None` is *not stated*.
    pub isolation: Option<Isolation>,
    /// The runner draft 12.5: `"fresh"` or `"shared"`. `None` is *not stated*.
    pub instance: Option<String>,
    /// The runner chain (RUNNER §4): `{kind}`, `{kind}_stack`, `{kind}_runner`.
    pub runner: BTreeMap<String, Hash>,
}

/// One `build-provenance` record, decoded (PACKAGE §2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Provenance {
    /// Where it is bound.
    pub at: String,
    /// The record's own hash.
    pub record: Hash,
    /// The party that made it.
    pub attesting: Hash,
    /// The output's bytes.
    pub attested: Hash,
    /// The output's name in the request.
    pub output: String,
    pub source: Hash,
    pub build_inputs: Vec<Hash>,
    pub format: String,
    pub request: Hash,
    pub target: String,
    pub settings: Settings,
}

/// §2.5's convergence key: the records under one key are predicted to name one output (A4-2).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Key {
    pub format: String,
    pub request: Hash,
    pub output: String,
    pub target: String,
    /// `source_ref.hash` with every `build_inputs` hash, as a set: which one is the source does not
    /// change the key.
    pub inputs: BTreeSet<Hash>,
}

impl Provenance {
    pub fn key(&self) -> Key {
        let mut inputs: BTreeSet<Hash> = self.build_inputs.iter().copied().collect();
        inputs.insert(self.source);
        Key {
            format: self.format.clone(),
            request: self.request,
            output: self.output.clone(),
            target: self.target.clone(),
            inputs,
        }
    }
}

/// Decode a record read by [`crate::client::records_about`]. A record that is not a
/// `build-provenance`, or lacks what the key needs, is refused by name.
pub fn read(r: &Recorded) -> Result<Provenance, String> {
    let p = &r.statement.properties;
    match get_text(p, "kind")?.as_deref() {
        Some("build-provenance") => {}
        other => {
            return Err(format!(
                "{}: not a build-provenance record ({other:?})",
                r.at
            ))
        }
    }
    let content_ref = |v: Option<&Value>, what: &str| -> Result<Hash, String> {
        match v {
            Some(Value::Map(m)) => {
                get_hash(m, "hash")?.ok_or_else(|| format!("`{what}.hash` is required"))
            }
            _ => Err(format!("`{what}` is required")),
        }
    };
    let source = content_ref(get(p, "source_ref"), "source_ref")?;
    let build_inputs = match get(p, "build_inputs") {
        None => Vec::new(),
        Some(Value::Array(a)) => a
            .iter()
            .map(|v| content_ref(Some(v), "build_inputs[]"))
            .collect::<Result<_, _>>()?,
        Some(_) => return Err("`build_inputs` is not an array".into()),
    };
    let (format, request) = match get(p, "request") {
        Some(Value::Map(m)) => (
            get_text(m, "format")?.ok_or("`request.format` is required")?,
            get_hash(m, "hash")?.ok_or("`request.hash` is required")?,
        ),
        _ => return Err("`request` is required".into()),
    };
    let env: &[(Value, Value)] = match get(p, "environment") {
        Some(Value::Map(m)) => m,
        None => &[],
        Some(_) => return Err("`environment` is not a map".into()),
    };
    let flag = |k: &str| match get(env, k) {
        Some(Value::Bool(b)) => Some(*b),
        _ => None,
    };
    // Absent is *not stated* (A6-3); present, its CDDL requires all three members, so a map
    // missing one is malformed, never read as `false` (core-rust `-16-b` R-16b-2).
    let isolation = match get(env, "isolation") {
        Some(Value::Map(i)) => {
            let f = |k: &str| match get(i, k) {
                Some(Value::Bool(b)) => Ok(*b),
                _ => Err(format!(
                    "`environment.isolation.{k}` is required, a bool (A6-3)"
                )),
            };
            Some(Isolation {
                network: f("network")?,
                files: f("files")?,
                privilege: f("privilege")?,
            })
        }
        None => None,
        Some(_) => return Err("`environment.isolation` is not a map".into()),
    };
    let runner = match get(env, "runner") {
        Some(Value::Map(m)) => m
            .iter()
            .filter_map(|(k, v)| match (k, v) {
                (Value::Text(k), Value::Bytes(b)) => {
                    Hash::from_bytes(b).ok().map(|h| (k.clone(), h))
                }
                _ => None,
            })
            .collect(),
        _ => BTreeMap::new(),
    };
    Ok(Provenance {
        at: r.at.clone(),
        record: r.hash,
        attesting: r.statement.attesting,
        attested: r.statement.attested,
        output: get_text(p, "output")?.ok_or("`output` is required")?,
        source,
        build_inputs,
        format,
        request,
        target: get_text(p, "target")?.unwrap_or_default(),
        settings: Settings {
            system: get_text(env, "system")?,
            sandbox: flag("sandbox"),
            hermetic: flag("hermetic"),
            isolation,
            instance: get_text(env, "instance")?,
            runner,
        },
    })
}

/// What the records under one key are evidence of (A4-2's table).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reading {
    /// One output: it does not depend on what differed between the runs, as far as that reaches.
    OneOutput,
    /// Two or more: the build is not deterministic under this key, or an input went unnamed (§3).
    SeveralOutputs,
}

/// The records under one key, by the output each names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnderKey {
    pub key: Key,
    /// Output bytes → the records naming them. Every record is here, whatever its settings (A4-1).
    pub outputs: BTreeMap<Hash, Vec<Provenance>>,
}

impl UnderKey {
    pub fn reading(&self) -> Reading {
        if self.outputs.len() > 1 {
            Reading::SeveralOutputs
        } else {
            Reading::OneOutput
        }
    }

    /// The distinct parties that made the records naming `output` (A4-3's first number).
    pub fn parties(&self, output: &Hash) -> BTreeSet<Hash> {
        self.outputs
            .get(output)
            .into_iter()
            .flatten()
            .map(|p| p.attesting)
            .collect()
    }
}

/// ⭐ **Group records by key** (§2.5), each record once (one bound twice is one record).
pub fn by_key(records: impl IntoIterator<Item = Provenance>) -> Vec<UnderKey> {
    let mut seen = BTreeSet::new();
    let mut keys: BTreeMap<Key, BTreeMap<Hash, Vec<Provenance>>> = BTreeMap::new();
    for p in records {
        if !seen.insert(p.record) {
            continue;
        }
        keys.entry(p.key())
            .or_default()
            .entry(p.attested)
            .or_default()
            .push(p);
    }
    keys.into_iter()
        .map(|(key, outputs)| UnderKey { key, outputs })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::records::{hash_value, map, text};
    use entity_attestation::AttestationData;

    fn h(n: u8) -> Hash {
        Hash::compute("test", &[n])
    }

    fn content(n: u8) -> Value {
        map(vec![
            ("subgraph_type", text("content")),
            ("hash", hash_value(&h(n))),
        ])
    }

    /// A record as the supervisor mints it (`mint_provenance`), with `environment` as given.
    fn recorded(
        at: &str,
        party: u8,
        attested: u8,
        source: u8,
        inputs: &[u8],
        environment: Value,
    ) -> Recorded {
        let properties = match map(vec![
            ("kind", text("build-provenance")),
            ("output", text("out")),
            ("source_ref", content(source)),
            (
                "build_inputs",
                Value::Array(inputs.iter().map(|n| content(*n)).collect()),
            ),
            (
                "request",
                map(vec![
                    ("format", text("container-stack")),
                    ("hash", hash_value(&h(9))),
                ]),
            ),
            ("target", text("")),
            ("environment", environment),
        ]) {
            Value::Map(m) => m,
            _ => unreachable!(),
        };
        let statement = AttestationData {
            attesting: h(100 + party),
            attested: h(200 + attested),
            properties,
            supersedes: None,
            not_before: None,
            expires_at: None,
        };
        Recorded {
            at: at.into(),
            hash: Hash::compute("test", at.as_bytes()),
            statement,
        }
    }

    fn env(hermetic: bool) -> Value {
        map(vec![
            ("system", text("x86_64-linux")),
            ("sandbox", Value::Bool(true)),
            ("hermetic", Value::Bool(hermetic)),
            (
                "isolation",
                map(vec![
                    ("files", Value::Bool(true)),
                    ("network", Value::Bool(true)),
                    ("privilege", Value::Bool(false)),
                ]),
            ),
            ("instance", text("fresh")),
            ("runner", map(vec![("container", hash_value(&h(50)))])),
        ])
    }

    /// PACKAGE A5-1/A6-3: the settings are read as stated, and an absent `isolation`/`instance` is
    /// *not stated*. Falsify: read a missing `isolation` as all-false ⇒ the second assert fails.
    #[test]
    fn settings_are_read_as_stated_and_absent_is_not_false() {
        let p = read(&recorded("/b/1", 1, 1, 7, &[], env(false))).unwrap();
        assert_eq!(p.settings.hermetic, Some(false));
        assert_eq!(
            p.settings.isolation,
            Some(Isolation {
                network: true,
                files: true,
                privilege: false
            })
        );
        assert_eq!(p.settings.instance.as_deref(), Some("fresh"));
        assert_eq!(p.settings.runner.get("container"), Some(&h(50)));
        let bare = read(&recorded("/b/2", 1, 1, 7, &[], map(vec![]))).unwrap();
        assert_eq!(bare.settings.isolation, None);
        assert_eq!(bare.settings.instance, None);
        assert_eq!(bare.settings.hermetic, None);
    }

    /// A6-3: a stated `isolation` carries all three members; one missing is malformed, never
    /// `false` (core-rust `-16-b` R-16b-2). Falsify: read a missing member as `false` ⇒ `Ok`.
    #[test]
    fn an_isolation_missing_a_member_is_malformed_not_false() {
        let partial = map(vec![(
            "isolation",
            map(vec![
                ("files", Value::Bool(true)),
                ("network", Value::Bool(true)),
            ]),
        )]);
        let e = read(&recorded("/b/3", 1, 1, 7, &[], partial)).unwrap_err();
        assert!(e.contains("isolation.privilege"), "{e}");
    }

    /// §2.5: which input is the source does not change the key. Falsify: key over `source` alone.
    #[test]
    fn the_key_is_over_the_input_set_not_which_one_is_the_source() {
        let a = read(&recorded("/b/1", 1, 1, 7, &[8], env(true))).unwrap();
        let b = read(&recorded("/b/2", 2, 1, 8, &[7], env(true))).unwrap();
        assert_eq!(a.key(), b.key());
    }

    /// A4-2: two outputs under one key are SeveralOutputs, every record kept whatever its settings
    /// (A4-1), and one record bound twice counted once. Falsify: drop `hermetic: false` records ⇒
    /// the reading is OneOutput.
    #[test]
    fn two_outputs_under_one_key_are_read_as_several_and_no_record_is_dropped() {
        let records = vec![
            read(&recorded("/b/1", 1, 1, 7, &[], env(true))).unwrap(),
            read(&recorded("/b/2", 2, 1, 7, &[], env(true))).unwrap(),
            read(&recorded("/b/3", 3, 2, 7, &[], env(false))).unwrap(),
            read(&recorded("/b/1", 1, 1, 7, &[], env(true))).unwrap(),
        ];
        let keys = by_key(records);
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].reading(), Reading::SeveralOutputs);
        assert_eq!(keys[0].outputs.values().map(Vec::len).sum::<usize>(), 3);
        assert_eq!(keys[0].parties(&h(201)).len(), 2);
        let one = by_key(vec![
            read(&recorded("/b/1", 1, 1, 7, &[], env(true))).unwrap()
        ]);
        assert_eq!(one[0].reading(), Reading::OneOutput);
    }

    #[test]
    fn a_record_of_another_kind_is_refused_by_name() {
        let mut r = recorded("/b/1", 1, 1, 7, &[], env(true));
        r.statement.properties[0].1 = text("something-else");
        assert!(read(&r).unwrap_err().contains("not a build-provenance"));
    }
}
