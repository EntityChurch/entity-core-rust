//! **Reading a publisher's repositories** — the catalog (§3.4), a repository's head on its default
//! branch (§3.2), and its log with each commit attributed or not (§5.1, §3.3.1). What a window
//! shows and what the `repo` verb prints are these.
//!
//! **Read from the publisher, live** (§3.2), through [`Records`]: [`crate::live::Live`] over the link
//! to them — this peer included — or, through [`Tree`], any source a feed is read through. Keys are
//! the publisher's own, relative to their peer.

use std::future::Future;

use entity_entity::Entity;
use entity_hash::Hash;
use entity_sdk_exchange::tree::TreeSource;

use crate::commit::{read_commit, CommitRead};
use crate::create::RepoActError;
use crate::records::{
    catalog_key, commit_key, log_head_key, log_page_key, repo_key, signature_key, Catalog,
    CatalogRow, LogHead, LogPage, Repo, RepoId,
};

/// **Where a publisher's records are read from**, by peer-relative key. `Ok(None)` is a genuine
/// absence; `Err` is a failure to look, with its sentence (a refusal says *not granted*, never *has
/// none*). [`crate::live::Live`] reads over the link to the publisher; [`Tree`] adapts any
/// [`TreeSource`], the transport a feed is read through.
pub trait Records {
    fn get(&self, key: String) -> impl Future<Output = Result<Option<Entity>, String>>;
}

/// Any [`TreeSource`] as [`Records`].
pub struct Tree<'a, S: TreeSource + ?Sized>(pub &'a S);

impl<S: TreeSource + ?Sized> Records for Tree<'_, S> {
    fn get(&self, key: String) -> impl Future<Output = Result<Option<Entity>, String>> {
        let fut = self.0.get(key);
        async move { fut.await.map_err(|e| e.to_string()) }
    }
}

/// `publisher`'s catalog: where its blobs are bound, and every row as a reader makes of it. `None`:
/// the publisher has none.
pub async fn catalog(
    src: &impl Records,
) -> Result<Option<(String, Vec<CatalogRow>)>, RepoActError> {
    match get(src, catalog_key()).await? {
        Some(e) => Ok(Some(Catalog::read(&e)?)),
        None => Ok(None),
    }
}

/// The publisher's repository record `id`.
pub async fn repo(src: &impl Records, id: &RepoId) -> Result<Option<Repo>, RepoActError> {
    match get(src, repo_key(id)).await? {
        Some(e) => Ok(Some(Repo::from_entity(&e)?)),
        None => Ok(None),
    }
}

/// The version `repo`'s default branch names (§3.2, §13.3), read from `publisher`'s refs. `None`:
/// there is no such branch. ⛔ The log is never asked: it is an index, not the authority (§5.2).
pub async fn head(
    src: &impl Records,
    publisher: &str,
    repo: &Repo,
) -> Result<Option<Hash>, RepoActError> {
    let key = format!(
        "system/revision/{}/branches/{}",
        entity_revision::prefix_hash(&crate::create::versioned_prefix(publisher, repo)),
        repo.default_branch.as_str()
    );
    Ok(get(src, key).await?.map(|e| e.content_hash))
}

/// One version on a log page, and what may be said about who made it.
#[derive(Debug, Clone, PartialEq)]
pub struct LogEntry {
    pub version: Hash,
    /// The commit record under the publisher, read as §3.3.1 says. `None`: there is none, and the
    /// version has an unknown author and no message (§3.3.3).
    pub commit: Option<CommitRead>,
}

/// One page of a repository's log, newest first (§5.1).
#[derive(Debug, Clone, PartialEq)]
pub struct LogView {
    pub head: LogHead,
    pub page: u64,
    pub entries: Vec<LogEntry>,
}

/// Page `page` of `publisher`'s log for `id` (the newest, `head.current`, when `None`). `None`: the
/// publisher keeps no log for it.
pub async fn log(
    src: &impl Records,
    publisher: &str,
    id: &RepoId,
    page: Option<u64>,
) -> Result<Option<LogView>, RepoActError> {
    let Some(head) = get(src, log_head_key(id)).await? else {
        return Ok(None);
    };
    let head = LogHead::from_entity(&head)?;
    let page = page.unwrap_or(head.current);
    let Some(p) = get(src, log_page_key(id, page)).await? else {
        return Ok(Some(LogView {
            head,
            page,
            entries: Vec::new(),
        }));
    };
    let p = LogPage::from_entity(&p, page)?;
    let mut entries = Vec::with_capacity(p.versions.len());
    for version in p.versions {
        let commit = match get(src, commit_key(&version)).await? {
            Some(record) => {
                let sig = get(src, signature_key(publisher, &record.content_hash)).await?;
                Some(read_commit(publisher, &version, &record, sig.as_ref()))
            }
            None => None,
        };
        entries.push(LogEntry { version, commit });
    }
    Ok(Some(LogView {
        head,
        page,
        entries,
    }))
}

/// One peer-relative key. A refusal keeps its sentence: a reader who is not granted the repository
/// reads *why*, never *it has none*.
async fn get(src: &impl Records, key: String) -> Result<Option<Entity>, RepoActError> {
    src.get(key).await.map_err(RepoActError::Dispatch)
}
