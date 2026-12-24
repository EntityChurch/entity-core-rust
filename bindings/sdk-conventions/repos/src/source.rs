//! **Where a publisher's repositories are read from**: live over the link to them, or their static
//! publication (§13.1), with the same ops over either (DX §6.2's order is the caller's: live first).
//!
//! [`Source`] is a [`Records`] for [`crate::read`]'s catalog, record, head and log, and the three reads
//! a browser makes beyond them take it whole: [`version`] (a version's files), [`file_bytes`] (one
//! file's bytes) and [`file_diff`] (one file between two versions). Live, they are [`crate::live`]'s;
//! published, the signed root is read through `entity_sdk_feed::origin::OriginFeedSource` and a version
//! and its bytes through the origin's content route ([`crate::publish::Origin`]), every body checked
//! against the hash that named it.
//!
//! A published version is read whole: a static origin answers no listing, and a §13a listing record has
//! no writer yet.

use std::collections::HashMap;
use std::rc::Rc;

use entity_entity::Entity;
use entity_hash::Hash;
use entity_sdk_feed::origin::OriginFeedSource;
use entity_sdk_port::fetch::BinSource;
use entity_sdk_published::signed_fetch::{Enumeration, EnumerationBudget};

use crate::bundle::{version_files_in, VersionFiles};
use crate::create::RepoActError;
use crate::live::Live;
use crate::publish::Origin;
use crate::read::Records;
use crate::records::Repo;

/// A publisher's static publication: its origin, verified against the publisher's own key.
#[derive(Clone)]
pub struct Published {
    tree: Rc<OriginFeedSource<Rc<dyn BinSource>>>,
    bin: Rc<dyn BinSource>,
    origin: String,
}

impl Published {
    /// `author`'s publication at `origin`, fetched through `bin`. Refused when `author`'s id does not
    /// carry its own key, so its tree could not be verified.
    pub fn new(origin: &str, author: &str, bin: Rc<dyn BinSource>) -> Result<Published, String> {
        let tree = OriginFeedSource::new(origin, author, Rc::new(bin.clone()))?;
        Ok(Published {
            tree: Rc::new(tree),
            bin,
            origin: origin.to_string(),
        })
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// The entity the signed root binds at `key` (peer-relative); `None`: not bound there.
    pub async fn get(&self, key: String) -> Result<Option<Entity>, RepoActError> {
        crate::read::Tree(self.tree.as_ref())
            .get(key)
            .await
            .map_err(RepoActError::Dispatch)
    }

    /// Every key the signed root binds under `prefix` (peer-relative), bounded: read
    /// [`Enumeration::complete`] before taking the keys as all of them.
    pub async fn enumerate(
        &self,
        prefix: &str,
        budget: EnumerationBudget,
    ) -> Result<Enumeration, RepoActError> {
        self.tree
            .enumerate(prefix, budget)
            .await
            .map_err(|e| RepoActError::Dispatch(e.to_string()))
    }

    /// The origin's content route, read by hash, each body checked against it.
    pub fn content(&self) -> Origin<'_> {
        Origin {
            bin: self.bin.as_ref(),
            origin: &self.origin,
        }
    }

    /// **The bytes of `blob`**: it and its chunks from the content route, each checked as it arrives.
    pub async fn blob(&self, blob: &Hash) -> Result<Vec<u8>, RepoActError> {
        let closure =
            entity_sdk_published::http::fetch_blob_closure(self.bin.as_ref(), &self.origin, blob)
                .await
                .map_err(|e| RepoActError::Dispatch(format!("{e:?}")))?;
        let by_hash: HashMap<Hash, Entity> =
            closure.into_iter().map(|e| (e.content_hash, e)).collect();
        entity_sdk_files::blob::reassemble_blob(*blob, |h| by_hash.get(h).cloned())
            .map_err(|e| RepoActError::Bundle(format!("{e:?}")))
    }
}

/// Live over the link, or from the publication.
#[derive(Clone)]
pub enum Source {
    Live(Live),
    Published(Published),
}

impl Source {
    /// Read from a publication: a version is read whole, from the content route.
    pub fn is_published(&self) -> bool {
        matches!(self, Source::Published(_))
    }
}

impl Records for Source {
    async fn get(&self, key: String) -> Result<Option<Entity>, String> {
        match self {
            Source::Live(live) => live.get(key).await,
            Source::Published(p) => crate::read::Tree(p.tree.as_ref()).get(key).await,
        }
    }
}

/// **`v` of `repo`, as the bundle it holds**, its bundle name recomputed by the reader.
pub async fn version(src: &Source, repo: &Repo, v: &Hash) -> Result<VersionFiles, RepoActError> {
    match src {
        Source::Live(live) => {
            crate::live::fetch_version(live.dispatch(), live.author(), repo, v).await
        }
        Source::Published(p) => version_files_in(&p.content(), v).await,
    }
}

/// **The bytes of the file at `rel`**, whose entry names `content`: through the file live (the grant
/// on its path is the authority; `version` names the version whose record it is, else the head's),
/// or the blob and its chunks from the content route, where the version adds nothing.
pub async fn file_bytes(
    src: &Source,
    repo: &Repo,
    rel: &str,
    version: Option<&Hash>,
    content: &Hash,
) -> Result<Vec<u8>, RepoActError> {
    match src {
        Source::Live(live) => {
            crate::live::file_bytes(live.dispatch(), live.author(), repo, rel, version, content)
                .await
        }
        Source::Published(p) => p.blob(content).await.map_err(|e| match e {
            RepoActError::Dispatch(why) => RepoActError::Dispatch(format!("{rel}: {why}")),
            RepoActError::Bundle(why) => RepoActError::Bundle(format!("{rel}: {why}")),
            other => other,
        }),
    }
}

/// One file between two versions, as a reader shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileDiff {
    /// A unified diff ([`crate::diff::unified`]).
    Text(String),
    /// A side is not UTF-8: its size, and no lines compared.
    Binary(usize),
    /// Further apart than [`crate::diff::MAX_EDITS`] lines.
    TooDifferent,
}

/// One side of a compare: the version, and the blob its entry at the path names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Side {
    pub version: Hash,
    pub blob: Hash,
}

/// **The file at `rel` from `from` to `to`**: absent on the side where the file is not (an added file
/// has no `from`, a removed one no `to`). Each side is read at its own version (13f.1).
pub async fn file_diff(
    src: &Source,
    repo: &Repo,
    rel: &str,
    from: Option<Side>,
    to: Option<Side>,
) -> Result<FileDiff, RepoActError> {
    let mut sides: [Option<Vec<u8>>; 2] = [None, None];
    for (bytes, side) in sides.iter_mut().zip([from, to]) {
        if let Some(side) = side {
            *bytes = Some(file_bytes(src, repo, rel, Some(&side.version), &side.blob).await?);
        }
    }
    let mut text: [Option<String>; 2] = [None, None];
    for (t, bytes) in text.iter_mut().zip(sides) {
        if let Some(bytes) = bytes {
            match String::from_utf8(bytes) {
                Ok(s) => *t = Some(s),
                Err(e) => return Ok(FileDiff::Binary(e.into_bytes().len())),
            }
        }
    }
    match crate::diff::unified(text[0].as_deref(), text[1].as_deref()) {
        Ok(d) => Ok(FileDiff::Text(d)),
        Err(_) => Ok(FileDiff::TooDifferent),
    }
}
