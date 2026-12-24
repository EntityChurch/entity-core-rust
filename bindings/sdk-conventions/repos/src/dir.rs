//! **Committing a directory, on the peer whose disk holds it** (§2.2: *committing from a working
//! directory is producing a file bundle*). Native: the host lifts the directory
//! (`entity_sdk_workload::bundle::lift_dir`, FILE-BUNDLE §3), binds the bundle under the prefix
//! exactly ([`crate::bundle::bind_bundle`]) and commits ([`crate::create`]).
//!
//! Signed by the peer itself ([`crate::commit::Signer`] for `PeerContext`): what calls this — a verb,
//! a window's call through the host, a test — holds the peer and never its key.
//!
//! ⛔ **The bundle name a commit reports is the lift's, and it is the version's** (§7): the version's
//! trie, its deletion markers removed, binds exactly the bundle. [`crate::bundle::version_files`]
//! recomputes it from the version, which is how a reader that was not here checks it.

use std::path::Path;
use std::sync::Arc;

use entity_hash::Hash;
use entity_sdk::PeerContext;
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;

use crate::bundle::{bind_bundle, Bound};
use crate::create::{self, Committed, RepoActError};
use crate::records::{Repo, RepoId};

/// What committing a directory did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirCommitted {
    pub committed: Committed,
    /// The version's bundle name (FILE-BUNDLE §2.2): what a build input names (§7).
    pub bundle: Hash,
    /// What the bind changed under the prefix.
    pub bound: Bound,
    /// FILE-BUNDLE §3.2's report: each path the lift dropped, refused or lowered. Empty: lossless.
    pub report: Vec<String>,
}

/// **Create `repo` from the directory `dir`**: its files are the first version.
///
/// Refused before the lift when the record would not be conformant or a repository with this id is
/// already here, so a refused create binds nothing under the prefix.
pub async fn create_from_dir(
    ctx: &Arc<PeerContext>,
    repo: &Repo,
    dir: &Path,
    message: Option<&str>,
    now_ms: u64,
) -> Result<DirCommitted, RepoActError> {
    repo.check_writable()?;
    let dispatch = DispatchHandle::Direct(ctx.clone());
    if create::read_repo(&dispatch, &repo.id).await?.is_some() {
        return Err(RepoActError::Exists(repo.id.as_str().to_string()));
    }
    let (bundle, bound, report) = lift_and_bind(ctx, &dispatch, repo, dir).await?;
    let committed = create::create(&dispatch, ctx.as_ref(), repo, message, now_ms).await?;
    Ok(DirCommitted {
        committed,
        bundle,
        bound,
        report,
    })
}

/// **Commit the directory `dir` to this peer's repository `id`**: the new version holds exactly its
/// files, so a file gone from the directory is gone from the version (§2.2, a deletion is a deletion).
pub async fn commit_dir(
    ctx: &Arc<PeerContext>,
    id: &RepoId,
    dir: &Path,
    message: Option<&str>,
    now_ms: u64,
) -> Result<DirCommitted, RepoActError> {
    let dispatch = DispatchHandle::Direct(ctx.clone());
    let repo = create::read_repo(&dispatch, id)
        .await?
        .ok_or_else(|| RepoActError::NotFound(id.as_str().to_string()))?;
    let (bundle, bound, report) = lift_and_bind(ctx, &dispatch, &repo, dir).await?;
    let committed = create::commit(&dispatch, ctx.as_ref(), &repo, message, now_ms).await?;
    Ok(DirCommitted {
        committed,
        bundle,
        bound,
        report,
    })
}

/// What [`sync_dir`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Synced {
    /// The repository was not here: created, its first version the directory.
    Created(DirCommitted),
    /// The files differ from the head version's: a new version.
    Committed(DirCommitted),
    /// The directory is the head version's bundle: no version is made.
    Unchanged { version: Hash, bundle: Hash },
}

/// ⭐ **Keep this peer's repository `repo` in step with the directory `dir`**: created from it when
/// absent, a new version when its files are not the head version's, and nothing when they are.
/// What a host that versions a directory on every start calls, so a restart with nothing changed
/// adds no version to the history.
///
/// *The same* is the bundle name (§7, FILE-BUNDLE §2.2): the lift's against the head version's,
/// recomputed from the version, never from what is bound under the prefix (a bind a stopped commit
/// left there would read as already committed).
pub async fn sync_dir(
    ctx: &Arc<PeerContext>,
    repo: &Repo,
    dir: &Path,
    message: Option<&str>,
    now_ms: u64,
) -> Result<Synced, RepoActError> {
    repo.check_writable()?;
    let dispatch = DispatchHandle::Direct(ctx.clone());
    let Some(held) = create::read_repo(&dispatch, &repo.id).await? else {
        return create_from_dir(ctx, repo, dir, message, now_ms)
            .await
            .map(Synced::Created);
    };
    let (bundle, bound, report) = lift_and_bind(ctx, &dispatch, &held, dir).await?;
    let me = dispatch.local_peer_id();
    let head = crate::read::head(&crate::live::source(&dispatch, &me), &me, &held).await?;
    if let Some(version) = head {
        if crate::bundle::version_files(&dispatch, &version)
            .await?
            .bundle
            == bundle
        {
            return Ok(Synced::Unchanged { version, bundle });
        }
    }
    let committed = create::commit(&dispatch, ctx.as_ref(), &held, message, now_ms).await?;
    Ok(Synced::Committed(DirCommitted {
        committed,
        bundle,
        bound,
        report,
    }))
}

async fn lift_and_bind(
    ctx: &Arc<PeerContext>,
    dispatch: &DispatchHandle,
    repo: &Repo,
    dir: &Path,
) -> Result<(Hash, Bound, Vec<String>), RepoActError> {
    let lifted = entity_sdk_workload::bundle::lift_dir(ctx, dir)
        .await
        .map_err(RepoActError::Lift)?;
    let bound = bind_bundle(dispatch, repo, &lifted.entries).await?;
    Ok((lifted.name, bound, lifted.report))
}
