//! **Committing a directory, on the peer whose disk holds it** (§2.2: *committing from a working
//! directory is producing a file bundle*). Native: the host lifts the directory
//! (`entity_sdk_workload::bundle::lift_dir`, FILE-BUNDLE §3), binds the bundle under the prefix
//! exactly ([`crate::bundle::bind_bundle`]) and commits ([`crate::create`]).
//!
//! Signed by the peer itself ([`crate::commit::Signer`] for `PeerContext`): what calls this — a verb,
//! a window's call through the host, a test — holds the peer and never its key.
//!
//! **Which files of a directory are versioned** is [`stage`]'s: a git checkout as its git sees it, else
//! every file but what a build writes, copied to a staging directory the lift then takes as it is. And
//! [`repo_id_for`] is the id a directory's name makes (§2's pattern). A host that versions directories
//! (B at start, a publisher's `--repo`) calls both, so two hosts version one directory alike.
//!
//! ⛔ **The bundle name a commit reports is the lift's, and it is the version's** (§7): the version's
//! trie, its deletion markers removed, binds exactly the bundle. [`crate::bundle::version_files`]
//! recomputes it from the version, which is how a reader that was not here checks it.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use entity_hash::Hash;
use entity_sdk::PeerContext;
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;

use crate::bundle::{bind_bundle, Bound};
use crate::create::{self, Committed, RepoActError};
use crate::records::{Repo, RepoId};

/// Never versioned from a directory that is not a git checkout: what a build or a package manager
/// writes, and git's own.
pub const SKIPPED: &[&str] = &[".git", "target", "node_modules"];

/// **The repository id a directory's name makes**: lowercased, each run of anything but `a-z0-9` one
/// `-` (§2's pattern). `None` when nothing is left, or the id is one §13b reserves.
pub fn repo_id_for(name: &str) -> Option<RepoId> {
    let mut id = String::new();
    for c in name.chars().flat_map(char::to_lowercase) {
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            id.push(c);
        } else if !id.is_empty() && !id.ends_with('-') {
            id.push('-');
        }
    }
    RepoId::parse(id.trim_end_matches('-')).ok()
}

/// What [`stage`] copied.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Staged {
    /// Files and links copied.
    pub files: usize,
    /// Paths git listed whose names are not UTF-8: not versioned, since an entity path is strict UTF-8,
    /// and named here so a version is never read as lossless while it lacks them (FILE-BUNDLE §3.2).
    pub refused: Vec<String>,
}

/// **Copy what is versioned of `src` into `dest`**, emptied first: a git checkout's tracked files and
/// the untracked ones its `.gitignore` does not exclude (`git ls-files`), else every file but
/// [`SKIPPED`] and every directory, an empty one included (FILE-BUNDLE §2, REPOS §13c.1; go
/// `R-15j-2`: `a.txt` + `empty/` is two entries at go and was one here); each file with its mode,
/// each link as written. A path listed and gone from the disk is not there to version. A checkout
/// keeps no empty directory, since git tracks none.
pub fn stage(src: &Path, dest: &Path) -> std::io::Result<Staged> {
    let mut staged = Staged::default();
    let (files, dirs) = match as_git_sees_it(src) {
        Some((files, refused)) => {
            staged.refused = refused;
            (files, Vec::new())
        }
        None => walk(src)?,
    };
    if dest.exists() {
        std::fs::remove_dir_all(dest)?;
    }
    std::fs::create_dir_all(dest)?;
    for rel in dirs {
        std::fs::create_dir_all(dest.join(rel))?;
    }
    for rel in files {
        let (from, to) = (src.join(&rel), dest.join(&rel));
        let Ok(meta) = std::fs::symlink_metadata(&from) else {
            continue;
        };
        if let Some(parent) = to.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if meta.file_type().is_symlink() {
            #[cfg(unix)]
            std::os::unix::fs::symlink(std::fs::read_link(&from)?, &to)?;
        } else if meta.is_file() {
            std::fs::copy(&from, &to)?;
        } else {
            continue; // a submodule's directory, a socket: not a file to version
        }
        staged.files += 1;
    }
    Ok(staged)
}

/// The files `dir` holds as its git sees them, relative, and the listed names that are not UTF-8;
/// `None` when it is not a checkout git can read (no `.git`, no git).
fn as_git_sees_it(dir: &Path) -> Option<(Vec<PathBuf>, Vec<String>)> {
    if !dir.join(".git").exists() {
        return None;
    }
    let out = std::process::Command::new("git")
        .args(["-c", "safe.directory=*", "-C"])
        .arg(dir)
        .args([
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
        ])
        .output()
        .ok()
        .filter(|o| o.status.success())?;
    Some(names_of(&out.stdout))
}

/// The paths in `git ls-files -z` output, and those that are not UTF-8 (go `-15-c` G-15c-1).
pub(crate) fn names_of(listed: &[u8]) -> (Vec<PathBuf>, Vec<String>) {
    let (mut out, mut refused) = (Vec::new(), Vec::new());
    for p in listed.split(|b| *b == 0).filter(|p| !p.is_empty()) {
        match std::str::from_utf8(p) {
            Ok(name) => out.push(PathBuf::from(name)),
            Err(_) => refused.push(String::from_utf8_lossy(p).into_owned()),
        }
    }
    (out, refused)
}

/// Every file and every directory under `dir` but [`SKIPPED`], relative: `(files, directories)`.
fn walk(dir: &Path) -> std::io::Result<(Vec<PathBuf>, Vec<PathBuf>)> {
    let (mut out, mut dirs) = (Vec::new(), Vec::new());
    let mut pending = vec![PathBuf::new()];
    while let Some(rel) = pending.pop() {
        for child in std::fs::read_dir(dir.join(&rel))? {
            let child = child?;
            let name = child.file_name();
            if SKIPPED.iter().any(|s| name == *s) {
                continue;
            }
            let child_rel = rel.join(&name);
            if child.file_type()?.is_dir() {
                dirs.push(child_rel.clone());
                pending.push(child_rel);
            } else {
                out.push(child_rel);
            }
        }
    }
    Ok((out, dirs))
}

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
    // ⛔ REPOS 13f.2: these bytes are the host's own read of its own directory (§13c.1), so they are
    // admitted for this repository, before any record naming them is bound.
    let blobs: Vec<Hash> = lifted
        .entries
        .values()
        .filter_map(|e| match e {
            entity_local_files::BundleEntry::File { content, .. } => Some(*content),
            _ => None,
        })
        .collect();
    crate::serve::admit(ctx, &dispatch.local_peer_id(), &repo.id, blobs).await?;
    let bound = bind_bundle(dispatch, repo, &lifted.entries).await?;
    Ok((lifted.name, bound, lifted.report))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_directory_name_becomes_an_id_the_pattern_admits() {
        let id = |s: &str| repo_id_for(s).map(|i| i.as_str().to_string());
        assert_eq!(id("entity-core-rust").as_deref(), Some("entity-core-rust"));
        assert_eq!(id("My_Notes.v2").as_deref(), Some("my-notes-v2"));
        assert_eq!(id("--x--").as_deref(), Some("x"));
        assert_eq!(id("___"), None, "nothing left");
        assert_eq!(id("catalog"), None, "reserved (§13b)");
    }

    #[test]
    fn a_name_that_is_not_utf8_is_refused_and_named_and_the_rest_kept() {
        let (kept, refused) = names_of(b"a.rs\0bad\xff.rs\0src/b.rs\0");
        assert_eq!(kept, vec![PathBuf::from("a.rs"), PathBuf::from("src/b.rs")]);
        assert_eq!(refused, vec!["bad\u{fffd}.rs".to_string()]);
    }
}
