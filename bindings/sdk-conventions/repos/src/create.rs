//! **Creating a repository, and committing to one, on the peer that holds it** — the composition
//! `APP-CONVENTION-REPOS` §5a says each rule rests on, and nothing more: `revision:commit`, `branch`
//! and `checkout`, puts at the record keys, and the commit record [`crate::commit::mint_commit`]
//! signs.
//!
//! Through a [`DispatchHandle`], so the same verb runs on B and on the page's Direct arm. It signs,
//! so it takes the peer's identity keypair: the Worker arm, which holds no key on the page, does not
//! author commits.
//!
//! What a version holds is whatever is bound under the prefix when it is committed. Binding the
//! files is the caller's: a file-bundle entry per file (§2.2).

use entity_entity::Entity;
use entity_hash::Hash;
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;

use crate::commit::{mint_commit, Signer};
use crate::log;
use crate::records::{
    catalog_key, log_head_key, log_page_key, repo_key, Catalog, CatalogEntry, Commit, LogHead,
    LogPage, Repo, RepoError,
};

/// Where a new catalog says the blobs its repositories name are bound. ⚠ **Ours**: §3.4 asks a catalog to
/// say, and names no default. A catalog that exists keeps its own.
pub const DEFAULT_CONTENT_NAMESPACE: &str = "repos";

/// Why a create or commit did not happen. Nothing here is partial except where it says so.
#[derive(Debug, Clone, PartialEq)]
pub enum RepoActError {
    /// The record would not be conformant, or a stored one does not decode.
    Record(RepoError),
    /// A repository with this id is already here.
    Exists(String),
    /// No repository with this id is here.
    NotFound(String),
    /// The signer is not the peer the dispatch reaches.
    SignerIsNotThisPeer { signer: String, peer: String },
    /// The peer answered the operation with a refusal.
    Refused { op: &'static str, status: u32 },
    /// The dispatch did not complete.
    Dispatch(String),
    /// What was to be bound or read is not a well-formed file bundle (FILE-BUNDLE §2.1, §2.2), or
    /// is not held here.
    Bundle(String),
    /// The directory could not be lifted into a bundle (FILE-BUNDLE §3).
    Lift(String),
}

impl std::fmt::Display for RepoActError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RepoActError::Record(e) => write!(f, "{e}"),
            RepoActError::Exists(id) => write!(f, "a repository called {id} is already here"),
            RepoActError::NotFound(id) => write!(f, "there is no repository called {id} here"),
            RepoActError::SignerIsNotThisPeer { signer, peer } => {
                write!(f, "{signer} cannot sign for {peer}")
            }
            RepoActError::Refused { op, status } => write!(f, "the peer refused {op} ({status})"),
            RepoActError::Dispatch(e) => write!(f, "{e}"),
            RepoActError::Bundle(e) => write!(f, "{e}"),
            RepoActError::Lift(e) => write!(f, "{e}"),
        }
    }
}

impl From<RepoError> for RepoActError {
    fn from(e: RepoError) -> Self {
        RepoActError::Record(e)
    }
}

/// What a create or a commit made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Committed {
    /// The new version (the `system/revision/entry`), or the head when nothing changed.
    pub version: Hash,
    /// The commit record's hash, when one was written.
    pub commit: Option<Hash>,
    /// ⭐ **Nothing changed** (§13d.1, C25): the commit answered the head it already had, and no
    /// record was written for it. A host says so, never *committed*.
    pub unchanged: bool,
}

/// **Create `repo` here** (§3.1, §13.3): commit what is bound under its prefix as the first version,
/// create `default_branch` from it and check it out, so later commits advance it; then write the
/// commit record, the repository record, its catalog row and the first log page.
///
/// Refused before anything is written when the record would not be conformant (§2.1's prefix, the
/// id), the signer is not this peer, or a repository with this id is already here. ⛔ That last check
/// is load-bearing: without it the kernel still refuses the second create (`409` at `branch`), but
/// only after committing a version. ⚠ A refusal after the first commit (the branch, the checkout)
/// leaves that version in the prefix's history and no record names it: a valid version with no
/// author (§3.3.3), and a retry commits again.
pub async fn create(
    dispatch: &DispatchHandle,
    signer: &(impl Signer + ?Sized),
    repo: &Repo,
    message: Option<&str>,
    now_ms: u64,
) -> Result<Committed, RepoActError> {
    repo.check_writable()?;
    let me = this_peer(dispatch, signer)?;
    if load(dispatch, &abs(&me, &repo_key(&repo.id)))
        .await?
        .is_some()
    {
        return Err(RepoActError::Exists(repo.id.as_str().to_string()));
    }
    let prefix = versioned_prefix(&me, repo);

    let version = revision_commit(dispatch, &prefix).await?;
    let branch = repo.default_branch.as_str();
    execute(
        dispatch,
        "branch",
        entity_sdk::revision::build_branch_params(
            prefix.clone(),
            "create",
            Some(branch),
            Some(version),
        ),
    )
    .await?;
    execute(
        dispatch,
        "checkout",
        entity_sdk::revision::build_checkout_branch_params(prefix, branch),
    )
    .await?;

    let commit = annotate(dispatch, signer, &me, version, message, now_ms).await?;
    let record = repo.to_entity()?;
    let record_hash = record.content_hash;
    put(dispatch, abs(&me, &repo_key(&repo.id)), record).await?;

    let catalog = match load(dispatch, &abs(&me, &catalog_key())).await? {
        Some(e) => {
            // A catalog with a row that does not read is not rewritten by a create: rewriting it
            // would drop that row, and with it a repository someone can still reach.
            let (content_namespace, rows) = Catalog::read(&e)?;
            let mut entries = Vec::new();
            for row in rows {
                match row {
                    crate::records::CatalogRow::Entry(e) => entries.push(e),
                    _ => {
                        return Err(RepoError::Malformed(
                            "the catalog has a row that does not read; not rewritten",
                        )
                        .into())
                    }
                }
            }
            Catalog {
                content_namespace,
                entries,
            }
        }
        None => Catalog {
            content_namespace: DEFAULT_CONTENT_NAMESPACE.to_string(),
            entries: Vec::new(),
        },
    };
    let catalog = catalog.with_entry(CatalogEntry {
        id: repo.id.clone(),
        repo: record_hash,
        name: Some(repo.name.clone()),
        description: repo.description.clone(),
    });
    put(dispatch, abs(&me, &catalog_key()), catalog.to_entity()?).await?;

    append_log(dispatch, &me, repo, version, now_ms).await?;
    Ok(Committed {
        version,
        commit,
        unchanged: false,
    })
}

/// **Commit what is bound under `repo`'s prefix now** as a new version on the checked-out branch,
/// with a commit record when there is a message, and put it at the front of the log.
///
/// ⛔ **§13d.1, C25: a commit that changes nothing writes no record.** REVISION answers an unchanged
/// tree with the head it has (§6.2), and a second record at `commit_key(head)` would be a second
/// signed statement about one version that no reader can order. So: [`Committed::unchanged`], and
/// the head's record, if any, stays the one written first.
pub async fn commit(
    dispatch: &DispatchHandle,
    signer: &(impl Signer + ?Sized),
    repo: &Repo,
    message: Option<&str>,
    now_ms: u64,
) -> Result<Committed, RepoActError> {
    let me = this_peer(dispatch, signer)?;
    if load(dispatch, &abs(&me, &repo_key(&repo.id)))
        .await?
        .is_none()
    {
        return Err(RepoActError::NotFound(repo.id.as_str().to_string()));
    }
    let prefix = versioned_prefix(&me, repo);
    let before = revision_head(dispatch, &prefix).await?;
    let version = revision_commit(dispatch, &prefix).await?;
    if before == Some(version) {
        return Ok(Committed {
            version,
            commit: None,
            unchanged: true,
        });
    }
    let commit = annotate(dispatch, signer, &me, version, message, now_ms).await?;
    append_log(dispatch, &me, repo, version, now_ms).await?;
    Ok(Committed {
        version,
        commit,
        unchanged: false,
    })
}

/// Read this peer's repository `id`, if it is here.
pub async fn read_repo(
    dispatch: &DispatchHandle,
    id: &crate::records::RepoId,
) -> Result<Option<Repo>, RepoActError> {
    let me = dispatch.local_peer_id();
    match load(dispatch, &abs(&me, &repo_key(id))).await? {
        Some(e) => Ok(Some(Repo::from_entity(&e)?)),
        None => Ok(None),
    }
}

/// A commit record for `version`, written when there is something to say. §3.3.3: a version with
/// none is valid, with an unknown author and no message, so no record is minted to fill the gap.
async fn annotate(
    dispatch: &DispatchHandle,
    signer: &(impl Signer + ?Sized),
    me: &str,
    version: Hash,
    message: Option<&str>,
    now_ms: u64,
) -> Result<Option<Hash>, RepoActError> {
    let Some(message) = message else {
        return Ok(None);
    };
    // ⛔ §13d.1 [MUST NOT]: a writer never rebinds a version's record key, whatever led here.
    if load(dispatch, &abs(me, &crate::records::commit_key(&version)))
        .await?
        .is_some()
    {
        return Ok(None);
    }
    let minted = mint_commit(
        signer,
        &Commit {
            version,
            author: me.to_string(),
            message: Some(message.to_string()),
            authored_at: Some(now_ms),
        },
    )?;
    for (key, entity) in minted.writes {
        put(dispatch, abs(me, &key), entity).await?;
    }
    Ok(Some(minted.hash))
}

async fn append_log(
    dispatch: &DispatchHandle,
    me: &str,
    repo: &Repo,
    version: Hash,
    now_ms: u64,
) -> Result<(), RepoActError> {
    let head = match load(dispatch, &abs(me, &log_head_key(&repo.id))).await? {
        Some(e) => Some(LogHead::from_entity(&e)?),
        None => None,
    };
    let page = match &head {
        Some(h) => match load(dispatch, &abs(me, &log_page_key(&repo.id, h.current))).await? {
            Some(e) => Some(LogPage::from_entity(&e, h.current)?),
            None => None,
        },
        None => None,
    };
    for (key, entity) in log::append(&repo.id, head.as_ref(), page.as_ref(), version, now_ms)? {
        put(dispatch, abs(me, &key), entity).await?;
    }
    Ok(())
}

/// The prefix's head before a commit (`system/revision:status`); `None` when it has none.
async fn revision_head(
    dispatch: &DispatchHandle,
    prefix: &str,
) -> Result<Option<Hash>, RepoActError> {
    let result = execute(
        dispatch,
        "status",
        entity_sdk::revision::build_prefix_params(
            "system/revision/status-params",
            prefix.to_string(),
        ),
    )
    .await?;
    entity_sdk::revision::decode_status_result(&result)
        .map(|s| s.head)
        .map_err(|e| RepoActError::Dispatch(e.to_string()))
}

async fn revision_commit(dispatch: &DispatchHandle, prefix: &str) -> Result<Hash, RepoActError> {
    let result = execute(
        dispatch,
        "commit",
        entity_sdk::revision::build_prefix_params(
            "system/revision/commit-params",
            prefix.to_string(),
        ),
    )
    .await?;
    entity_sdk::revision::decode_commit_result(&result)
        .map(|c| c.version)
        .map_err(|e| RepoActError::Dispatch(e.to_string()))
}

/// One `system/revision` operation. ⚠ A refusal arrives as an `Ok` with a 4xx status, so the status is
/// checked, not only the `Ok` (`K-19`).
async fn execute(
    dispatch: &DispatchHandle,
    op: &'static str,
    params: Entity,
) -> Result<Entity, RepoActError> {
    let result = dispatch
        .execute(
            "system/revision".into(),
            op.into(),
            params,
            Default::default(),
        )
        .await
        .map_err(|e| RepoActError::Dispatch(e.to_string()))?;
    if result.status >= 400 {
        return Err(RepoActError::Refused {
            op,
            status: result.status,
        });
    }
    Ok(result.result)
}

fn this_peer(
    dispatch: &DispatchHandle,
    signer: &(impl Signer + ?Sized),
) -> Result<String, RepoActError> {
    let (me, signs) = (dispatch.local_peer_id(), signer.peer_id());
    if me != signs {
        return Err(RepoActError::SignerIsNotThisPeer {
            signer: signs,
            peer: me,
        });
    }
    Ok(me)
}

async fn load(dispatch: &DispatchHandle, path: &str) -> Result<Option<Entity>, RepoActError> {
    dispatch
        .load_at(path)
        .await
        .map_err(|e| RepoActError::Dispatch(e.to_string()))
}

async fn put(dispatch: &DispatchHandle, path: String, entity: Entity) -> Result<(), RepoActError> {
    dispatch
        .put(path, entity)
        .await
        .map_err(|e| RepoActError::Dispatch(e.to_string()))
}

/// **The prefix `repo` versions on `peer`, as REVISION names it**: `/{peer}/{prefix}`, the declared
/// prefix kept as written (§3.1.1), so its hash names the same refs at every reader.
pub fn versioned_prefix(peer: &str, repo: &Repo) -> String {
    abs(peer, repo.prefix.trim_start_matches('/'))
}

fn abs(me: &str, key: &str) -> String {
    format!("/{me}/{key}")
}
