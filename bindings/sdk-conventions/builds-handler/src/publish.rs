//! ⭐ **A static publication of this builder's builds** (browser-rust BLD-2's `builds` axis, `B-407`
//! BR-18d-2): exactly what [`crate::published`] reads back, for the repositories named.
//!
//! [`plan`] reads the builds of the repositories a publisher **names**, each by its `{H}` (BUILD-FILE
//! §15.1), and answers the entities a publication binds, by key, and the bodies it serves by hash. It
//! writes nothing and signs nothing: the publisher's own pipeline records them under the root it signs,
//! as [`entity_sdk_repos::publish::plan`] does for the repositories themselves.
//!
//! What one named `{H}` carries:
//! - **bound**: every kept run at `app/builds/{H}/runs/{run_hex}` and its inputs index
//!   `app/builds/{H}/inputs/…`; every `build-provenance` record about an output of those runs,
//!   `app/builds/provenance/{P}/{att}`, with its detached signature at the kernel's invariant pointer.
//! - **by hash**: each run's log, and each **delivered** output's closure (its trie nodes, entries, every
//!   blob and chunk), so its files and bytes read from the content route.
//! - ⛔⛔ **Only what `[deliver]` names is published whole; every other output is its digest only** (the
//!   operator, 12-22 and 12-24; meta `-22-u` MB-22u-1, `-24-a` MB-24a-1). An output is delivered when a
//!   plan run of the same repository names it as its `deliverable` (BUILD-FILE D9,
//!   [`entity_sdk_repos::plan::deliverable_of`]); the rest is named by hash in the runs' records, which
//!   are published, and its bodies stay with the builder. A `cargo vendor` step's output is every crate of
//!   the lockfile (958 MB, 80k files); an image step's is the build image (3.9 GB, a Debian userland and
//!   its toolchains). The rule was *not taken as an input* until `-24-a`: an image is a step's
//!   **environment**, never an input, so it read as final and published whole. ⇒ **It fails closed**: a
//!   file that delivers nothing publishes no output whole, and a new way for one step to read another
//!   cannot make an intermediate public.
//!
//! ⛔ **Only what is named is published.** `app/builds/{H}/started/` is not: a build's record names
//! who asked for it, which is the asker's, not the release's. A run of a repository nobody named, a
//! record about an output no published run made, and the store's root are in no part of the answer.
//! ⛔ **A run whose output is not held is refused**, with the run named: a publication whose pointers
//! fail is not one.

use std::collections::{BTreeMap, HashSet};
use std::fmt;

use entity_entity::Entity;
use entity_hash::Hash;
use entity_local_files::BundleEntry;
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_repos::plan::deliverable_of;
use entity_sdk_workload::records::Run;

use crate::published::{kept_run_key, BUILDS_KEY};

/// What a static publication of some repositories' builds holds.
#[derive(Debug, Clone, Default)]
pub struct Publication {
    /// Bound in the published tree, by **peer-relative** key.
    pub keyed: BTreeMap<String, Entity>,
    /// Served by hash only (the content route).
    pub by_hash: Vec<Entity>,
    /// One per `{H}` named, in the order named.
    pub groups: Vec<Group>,
}

/// What was published of one repository's builds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    pub h: String,
    pub runs: usize,
    /// Every distinct output the group's runs made, final or intermediate.
    pub outputs: usize,
    /// Of [`Group::outputs`], those no plan run delivers: published as their digest only.
    pub digest_only: usize,
    pub records: usize,
}

/// Why a publication of builds was not planned. Nothing is answered with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublishError {
    /// `{H}` is not one segment of a repository's versioned-prefix hash.
    Group(String),
    /// This peer's store did not answer a read.
    Store { at: String, why: String },
    /// Something a published pointer names is not held here.
    NotHeld { what: String, hash: Hash },
    /// A record is not what it is kept as.
    Malformed { at: String, why: String },
}

impl fmt::Display for PublishError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PublishError::Group(h) => write!(f, "`{h}` is not a repository's builds"),
            PublishError::Store { at, why } => write!(f, "{at}: {why}"),
            PublishError::NotHeld { what, hash } => {
                write!(f, "{what} ({}) is not held here", hash.to_hex())
            }
            PublishError::Malformed { at, why } => write!(f, "{at}: {why}"),
        }
    }
}

impl std::error::Error for PublishError {}

/// **The publication of the builds of `groups`** (each a repository's `{H}`,
/// [`entity_sdk_repos::kept::subject_of`]), read from this peer. A group with no runs publishes
/// nothing and is still reported, with zero runs.
pub async fn plan(
    dispatch: &DispatchHandle,
    groups: &[String],
) -> Result<Publication, PublishError> {
    let me = dispatch.local_peer_id();
    let mut out = Publication::default();
    let mut seen: HashSet<Hash> = HashSet::new();
    for h in groups {
        if h.is_empty() || h.contains('/') {
            return Err(PublishError::Group(h.clone()));
        }
        if out.groups.iter().any(|g| &g.h == h) {
            continue;
        }
        let mut group = Group {
            h: h.clone(),
            runs: 0,
            outputs: 0,
            digest_only: 0,
            records: 0,
        };
        let under = format!("/{me}/{BUILDS_KEY}{h}/");
        let bound =
            dispatch
                .bound_paths_under(&under)
                .await
                .map_err(|why| PublishError::Store {
                    at: under.clone(),
                    why,
                })?;
        let mut outputs: Vec<Hash> = Vec::new();
        let mut kept_runs: Vec<(String, String, Entity, Run)> = Vec::new();
        // What some plan run of this repository delivered: the only outputs published whole.
        let mut delivered: HashSet<Hash> = HashSet::new();
        let plan_runs = format!("{BUILDS_KEY}{h}/plan-runs/");
        for (path, _) in bound {
            let key = rel(&me, &path);
            if key.starts_with(&plan_runs) {
                // Read, never bound: a plan run names the build record it was pressed by.
                if let Some(e) = load_at(dispatch, &path).await? {
                    let made = deliverable_of(&e).map_err(|why| PublishError::Malformed {
                        at: path.clone(),
                        why,
                    })?;
                    delivered.extend(made);
                }
                continue;
            }
            let kept = kept_run_key(&key);
            if kept.is_none() && !key.starts_with(&format!("{BUILDS_KEY}{h}/inputs/")) {
                continue; // `started/`: the asker's, not published
            }
            let Some(e) = load_at(dispatch, &path).await? else {
                continue; // unbound between the listing and the read
            };
            let Some((_, kept)) = kept else {
                out.keyed.insert(key, e);
                continue;
            };
            if e.content_hash != kept {
                return Err(PublishError::Malformed {
                    at: path,
                    why: "the entity there is not the run it is kept as".into(),
                });
            }
            let run = Run::from_entity(&e).map_err(|why| PublishError::Malformed {
                at: path.clone(),
                why,
            })?;
            kept_runs.push((path, key, e, run));
        }
        for (path, key, e, run) in kept_runs {
            if let Some(log) = run.log {
                blob_closure(
                    dispatch,
                    &mut out,
                    &mut seen,
                    &log,
                    &format!("{path}'s log"),
                )
                .await?;
            }
            for (name, made) in &run.outputs {
                if !outputs.contains(made) && !delivered.contains(made) {
                    outputs.push(*made);
                    group.digest_only += 1;
                } else if !outputs.contains(made) {
                    output_closure(
                        dispatch,
                        &me,
                        &mut out,
                        &mut seen,
                        made,
                        &format!("{path}'s output {name}"),
                    )
                    .await?;
                    outputs.push(*made);
                }
            }
            out.keyed.insert(key, e);
            group.runs += 1;
        }
        for made in &outputs {
            let prefix = format!("/{me}/{BUILDS_KEY}provenance/{}/", made.to_hex());
            let records =
                dispatch
                    .bound_paths_under(&prefix)
                    .await
                    .map_err(|why| PublishError::Store {
                        at: prefix.clone(),
                        why,
                    })?;
            for (path, _) in records {
                let Some(record) = load_at(dispatch, &path).await? else {
                    continue;
                };
                let sig = entity_hash::invariant_signature_path(&me, &record.content_hash);
                if let Some(s) = load_at(dispatch, &sig).await? {
                    out.keyed.insert(rel(&me, &sig), s);
                }
                out.keyed.insert(rel(&me, &path), record);
                group.records += 1;
            }
        }
        group.outputs = outputs.len();
        out.groups.push(group);
    }
    Ok(out)
}

/// `path` under `me`, peer-relative, as a signed root binds it.
fn rel(me: &str, path: &str) -> String {
    path.trim_start_matches('/')
        .strip_prefix(me)
        .unwrap_or(path)
        .trim_start_matches('/')
        .to_string()
}

async fn load_at(dispatch: &DispatchHandle, path: &str) -> Result<Option<Entity>, PublishError> {
    dispatch
        .load_at(path)
        .await
        .map_err(|e| PublishError::Store {
            at: path.to_string(),
            why: e.to_string(),
        })
}

async fn held(dispatch: &DispatchHandle, hash: &Hash, what: &str) -> Result<Entity, PublishError> {
    dispatch
        .content_load(hash)
        .await
        .map_err(|e| PublishError::Store {
            at: hash.to_hex(),
            why: e.to_string(),
        })?
        .ok_or_else(|| PublishError::NotHeld {
            what: what.to_string(),
            hash: *hash,
        })
}

fn push(out: &mut Publication, seen: &mut HashSet<Hash>, e: Entity) {
    if seen.insert(e.content_hash) {
        out.by_hash.push(e);
    }
}

/// A blob and its chunks.
async fn blob_closure(
    dispatch: &DispatchHandle,
    out: &mut Publication,
    seen: &mut HashSet<Hash>,
    blob: &Hash,
    what: &str,
) -> Result<(), PublishError> {
    if seen.contains(blob) {
        return Ok(());
    }
    let b = held(dispatch, blob, what).await?;
    let chunks = entity_sdk_content_handler::layout::layout(&b)
        .map_err(|why| PublishError::Malformed {
            at: what.to_string(),
            why,
        })?
        .chunks;
    push(out, seen, b);
    for c in chunks {
        if !seen.contains(&c) {
            let chunk = held(dispatch, &c, what).await?;
            push(out, seen, chunk);
        }
    }
    Ok(())
}

/// The output named `made`, as [`crate::published::files`] reads it back: its trie nodes, its entries,
/// every file's blob and chunks. The name is recomputed from the entries held, and a set that does not
/// compute it is refused.
async fn output_closure(
    dispatch: &DispatchHandle,
    me: &str,
    out: &mut Publication,
    seen: &mut HashSet<Hash>,
    made: &Hash,
    what: &str,
) -> Result<(), PublishError> {
    let entries: BTreeMap<String, BundleEntry> =
        entity_sdk_workload::client::held_files(dispatch, me, made)
            .await
            .map_err(|e| PublishError::Store {
                at: what.to_string(),
                why: e.to_string(),
            })?
            .ok_or_else(|| PublishError::NotHeld {
                what: what.to_string(),
                hash: *made,
            })?;
    let bad = |why: String| PublishError::Malformed {
        at: what.to_string(),
        why,
    };
    let (name, nodes) = entity_sdk_file_bundle::name_of(&entries).map_err(bad)?;
    if name != *made {
        return Err(bad(format!("what is held names {}", name.to_hex())));
    }
    for n in nodes {
        push(out, seen, n);
    }
    for (rel, entry) in &entries {
        push(
            out,
            seen,
            entity_sdk_file_bundle::entry_entity(entry).map_err(bad)?,
        );
        if let BundleEntry::File { content, .. } = entry {
            blob_closure(dispatch, out, seen, content, &format!("{what}: {rel}")).await?;
        }
    }
    Ok(())
}
