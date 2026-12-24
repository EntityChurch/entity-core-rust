//! ⭐ **A builder's builds, read from its publication** (browser-rust BLD-3, `B-407` BR-18d-4): the
//! runs it kept, the records about an output, an output's files and their bytes, from a static origin
//! with no peer answering. The same answers the live reads give ([`entity_sdk_workload::client`],
//! [`crate::run_bytes`]), over what the builder's signed root binds and its content route serves.
//!
//! Composed of parts that exist, nothing minted: the signed root's bounded walk and keyed read
//! ([`Published::enumerate`], [`Published::get`]), the content route by hash
//! ([`entity_sdk_repos::bundle::bundle_files_in`], [`Published::blob`]). **Every body is checked
//! against the hash that named it**, a run against the name it is kept under, and an output's files
//! against the output's name, recomputed.
//!
//! ⚠ **What a publication cannot say.** It carries only ended runs, kept under their repository's
//! `{H}` (BUILD-FILE §15.1), so a run's step is not in its path and its instance is `{H}`. A walk is
//! bounded, and says when it stopped short ([`Listed::complete`]). No index leads from a record to
//! its run (APPLICATION A6-2 step 4, arch B-614): [`runs_that_made`] finds the runs that made what
//! a record attests.

use std::collections::BTreeMap;

use entity_attestation::AttestationData;
use entity_hash::Hash;
use entity_local_files::BundleEntry;
use entity_sdk_content_handler::client::ClosureMiss;
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_dispatch::op_error::OpError;
use entity_sdk_published::signed_fetch::EnumerationBudget;
use entity_sdk_repos::source::Published;
use entity_sdk_workload::client::{HostRun, Recorded};
use entity_sdk_workload::records::Run;

/// `app/builds/`: every key of a builder's builds, peer-relative as a signed root binds them.
pub const BUILDS_KEY: &str = "app/builds/";

/// How far a walk of a builder's builds goes before it says it stopped: the kept runs share the
/// prefix with their inputs index, each run indexed under every input it was handed.
pub const WALK: EnumerationBudget = EnumerationBudget {
    max_nodes: 512,
    max_keys: 8192,
};

/// What a bounded walk found, and whether it is all there is.
#[derive(Debug, Clone, PartialEq)]
pub struct Listed<T> {
    pub items: T,
    /// `false`: the walk stopped at [`WALK`], and there are more than these.
    pub complete: bool,
}

/// ⭐ **A kept run's key**: `app/builds/{H}/runs/{run_hex}`, or `app/builds/runs/{run_hex}` for a run
/// kept before builds were grouped (PACKAGE A3-3, WORKLOAD 23.4). The group, and the hash the run
/// is kept under. `None`: not a kept run's key.
pub fn kept_run_key(key: &str) -> Option<(Option<&str>, Hash)> {
    let rest = key.strip_prefix(BUILDS_KEY)?;
    let (group, hex) = match rest.strip_prefix("runs/") {
        Some(hex) => (None, hex),
        None => {
            let (group, hex) = rest.split_once("/runs/")?;
            (!group.is_empty() && !group.contains('/')).then_some(())?;
            (Some(group), hex)
        }
    };
    if hex.contains('/') {
        return None;
    }
    Some((group, entity_sdk_records::entity_ref::hash_from_hex(hex)?))
}

fn failed(e: String) -> OpError {
    OpError::Malformed(e)
}

/// ⭐ **Every run `host` published, newest first**: each kept run its signed root binds, read and
/// checked against the hash it is kept under. Its instance is its group (`{H}`), or `""` for a run
/// kept ungrouped. A key whose entity is not that run is said in the error, never dropped.
pub async fn runs(p: &Published, host: &str) -> Result<Listed<Vec<HostRun>>, OpError> {
    let walked = p
        .enumerate(BUILDS_KEY, WALK)
        .await
        .map_err(|e| failed(e.to_string()))?;
    let mut out = Vec::new();
    for key in &walked.keys {
        let Some((group, kept)) = kept_run_key(key) else {
            continue;
        };
        let Some(e) = p
            .get(key.clone())
            .await
            .map_err(|e| failed(e.to_string()))?
        else {
            continue;
        };
        if e.content_hash != kept {
            return Err(failed(format!(
                "{key}: the entity there is not the run it is kept as"
            )));
        }
        let run = Run::from_entity(&e).map_err(|why| failed(format!("{key}: {why}")))?;
        out.push(HostRun {
            instance: group.unwrap_or_default().to_string(),
            at: format!("/{host}/{key}"),
            run,
        });
    }
    out.sort_by(|a, b| {
        b.run
            .started_at
            .cmp(&a.run.started_at)
            .then_with(|| a.at.cmp(&b.at))
    });
    Ok(Listed {
        items: out,
        complete: walked.complete,
    })
}

/// ⭐ **Every `build-provenance` record `host` published about `output`** (PACKAGE §2,
/// [`entity_sdk_workload::client::records_about`]'s answer from a publication).
pub async fn records_about(
    p: &Published,
    host: &str,
    output: &Hash,
) -> Result<Vec<Recorded>, OpError> {
    let prefix = format!("{BUILDS_KEY}provenance/{}/", output.to_hex());
    let walked = p
        .enumerate(&prefix, WALK)
        .await
        .map_err(|e| failed(e.to_string()))?;
    let mut out = Vec::new();
    for key in walked.keys {
        let at = format!("/{host}/{key}");
        if let Some(e) = p.get(key).await.map_err(|e| failed(e.to_string()))? {
            let statement =
                AttestationData::from_entity(&e).map_err(|err| failed(format!("{at}: {err}")))?;
            out.push(Recorded {
                at,
                hash: e.content_hash,
                statement,
            });
        }
    }
    Ok(out)
}

/// ⭐ **The files of the output named `name`**, from the content route
/// ([`entity_sdk_workload::client::held_files`]'s answer from a publication). `None`: the origin does
/// not serve it.
pub async fn files(
    p: &Published,
    name: &Hash,
) -> Result<Option<BTreeMap<String, BundleEntry>>, OpError> {
    entity_sdk_repos::bundle::bundle_files_in(&p.content(), name)
        .await
        .map_err(|e| failed(e.to_string()))
}

/// Where a builder's builds are read: live through its handlers, as `dispatch`'s peer, or from its
/// publication.
#[derive(Clone)]
pub enum Road {
    Live {
        dispatch: DispatchHandle,
        host: String,
    },
    Published(Published),
}

/// ⭐ **The bytes of `blob`, which `run` (read at `at`) printed or made**, over either road: through
/// the kept run on its host ([`crate::run_bytes`]), or from the publication ([`bytes`]).
pub async fn run_bytes_over(
    road: &Road,
    at: &str,
    run: &Run,
    blob: &Hash,
) -> Result<Vec<u8>, ClosureMiss> {
    match road {
        Road::Live { dispatch, host } => crate::run_bytes(dispatch, host, at, run, blob).await,
        Road::Published(p) => bytes(p, blob).await,
    }
}

/// **The bytes of `blob`** — a run's log, a file of an output — from the content route
/// ([`crate::run_bytes`]'s answer from a publication). An origin serves any blob it holds to anyone,
/// so the run naming it is the reader's check, made where the blob was picked from the run.
pub async fn bytes(p: &Published, blob: &Hash) -> Result<Vec<u8>, ClosureMiss> {
    p.blob(blob)
        .await
        .map_err(|e| ClosureMiss::Failed(e.to_string()))
}

/// ⭐ **The runs that made the output named `made`**, in `runs`' order: a run one of whose outputs is
/// that bundle. What a link to a release's build (`app/builds/provenance/{P_hex}/…`) opens, P being
/// the payload the record attests. No index leads from a record to its run (APPLICATION A6-2 step
/// 4, arch B-614), and a build reused for the same inputs made it once, so this is usually one.
pub fn runs_that_made<'a>(runs: &'a [HostRun], made: &Hash) -> Vec<&'a HostRun> {
    runs.iter()
        .filter(|r| r.run.outputs.values().any(|h| h == made))
        .collect()
}

/// ⭐ **What a path under a builder's `app/builds/` points at**, `rel` beneath it (the link's
/// payload): a kept run, or the output a `build-provenance` record attests
/// (`provenance/{P_hex}/{attestation_hex}`, or the prefix `provenance/{P_hex}` alone). `None`:
/// neither, and the builder's builds are the answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pointed {
    Run { group: Option<String>, run: Hash },
    Made(Hash),
}

pub fn pointed(rel: &str) -> Option<Pointed> {
    let rel = rel.trim_matches('/');
    if let Some(rest) = rel.strip_prefix("provenance/") {
        let p = rest.split('/').next()?;
        return entity_sdk_records::entity_ref::hash_from_hex(p).map(Pointed::Made);
    }
    let key = format!("{BUILDS_KEY}{rel}");
    let (group, run) = kept_run_key(&key)?;
    Some(Pointed::Run {
        group: group.map(str::to_string),
        run,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_kept_runs_key_is_read_grouped_or_flat_and_nothing_else_is() {
        let h = Hash::compute("t", b"run");
        let hex = h.to_hex();
        assert_eq!(
            kept_run_key(&format!("app/builds/ab12/runs/{hex}")),
            Some((Some("ab12"), h))
        );
        assert_eq!(
            kept_run_key(&format!("app/builds/runs/{hex}")),
            Some((None, h))
        );
        // The inputs index, a build's record, the provenance prefix and a run's log are not runs.
        for not in [
            format!("app/builds/ab12/inputs/{hex}/x"),
            format!("app/builds/ab12/started/{hex}"),
            format!("app/builds/provenance/{hex}/{hex}"),
            format!("app/builds/ab12/runs/{hex}/log"),
            format!("app/builds/a/b/runs/{hex}"),
            "app/builds/ab12/runs/not-hex".to_string(),
            format!("app/feed/runs/{hex}"),
        ] {
            assert_eq!(kept_run_key(&not), None, "{not}");
        }
    }

    #[test]
    fn a_link_points_at_a_run_or_at_what_a_record_attests() {
        let (p, a) = (
            Hash::compute("t", b"payload"),
            Hash::compute("t", b"record"),
        );
        let (ph, ah) = (p.to_hex(), a.to_hex());
        assert_eq!(
            pointed(&format!("provenance/{ph}/{ah}")),
            Some(Pointed::Made(p))
        );
        assert_eq!(
            pointed(&format!("/provenance/{ph}")),
            Some(Pointed::Made(p))
        );
        assert_eq!(
            pointed(&format!("ab12/runs/{ah}")),
            Some(Pointed::Run {
                group: Some("ab12".into()),
                run: a
            })
        );
        assert_eq!(
            pointed(&format!("runs/{ah}")),
            Some(Pointed::Run {
                group: None,
                run: a
            })
        );
        for not in ["", "provenance", "provenance/zz", "ab12/started/x"] {
            assert_eq!(pointed(not), None, "{not}");
        }
    }
}
