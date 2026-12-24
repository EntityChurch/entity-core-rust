//! `repo <list|log|ls|diff|build|version-of|create|commit>` — a repository (`APP-CONVENTION-REPOS`), on the shell's peer.
//!
//! **Each sub-op calls the SAME typed op a window calls** (D2): `entity_sdk_repos::read` for the
//! catalog, the head and the log, `live::fetch_version` for a version's files and its bundle name,
//! and `dir` for committing a directory. This file parses a line and prints the typed answer.
//!
//! **Any peer's repositories read the same way**, live from that peer (`peer/` before the id; the
//! shell's own peer when none), as a feed or a site is read.
//!
//! ```text
//! repo list [peer]                         a peer's catalog (the shell's peer by default)
//! repo log [peer/]<id> [page]              newest first; who made each version, when it says
//! repo ls [peer/]<id> [version]            the files at a version (the head by default), its bundle name
//! repo diff [peer/]<id> <from> [to]        the paths that differ between two versions (`to`: the head)
//! repo build [peer/]<id> [version] [--key k]  build a version (the head by default) on its peer, from
//!                                          its `.entity/build.toml`, read here and supplied (WORKLOAD §18.1)
//! repo version-of [peer/]<id> <bundle-hex> [--look N]  which version a build was handed: the newest N
//!                                          versions (20 by default) whose bundle name it is
//! repo create <id> <dir> [--prefix p/] [-m message…]
//! repo commit <id> <dir> [-m message…]     the directory's files are the new version, exactly
//! ```
//!
//! ⛔ **`create` and `commit` read a directory on the host that holds the peer**: they run where the
//! shell's handle IS the peer (native, the Direct arm), and refuse anywhere else rather than lift a
//! directory into some other peer. The commit is signed by the peer itself; no key passes here.

use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_repos::commit::CommitRead;
use entity_sdk_repos::live;
use entity_sdk_repos::read;
use entity_sdk_repos::records::{CatalogRow, RepoId};
use tokio::sync::mpsc;

use crate::binding::PeerBinding;
use crate::result::{DispatchChunk, ShellError, VerbOutput};
use crate::runtime::BoxFuture;
use crate::shell::Shell;

const USAGE: &str = "repo: usage: repo <list|log|ls|diff|build|version-of|create|commit> [args...]";

/// The sub-ops, for `help` and the router.
pub const SUB_OPS: &[&str] = &[
    "list",
    "log",
    "ls",
    "diff",
    "build",
    "version-of",
    "create",
    "commit",
];

/// How many versions `version-of` reads when no `--look` is given: each is one version read.
pub const VERSION_OF_LOOK: usize = 20;

/// Verb-parser (§8.1): the sub-op router.
pub fn repo<S>(
    shell: &Shell,
    args: &[&str],
    binding: &dyn PeerBinding,
    spawn: S,
) -> Result<VerbOutput, ShellError>
where
    S: FnOnce(BoxFuture<'static, ()>),
{
    let (sub, rest) = args.split_first().ok_or_else(|| ShellError::usage(USAGE))?;
    let me = shell.peer_id().to_string();
    let handle = binding
        .dispatch_handle(&me)
        .map_err(|e| ShellError::dispatch(format!("repo {sub}: {e}")))?;
    match *sub {
        "list" => {
            let publisher = match rest {
                [] => me,
                [peer] => peer.trim_matches('/').to_string(),
                _ => return Err(ShellError::usage("repo list: usage: repo list [peer]")),
            };
            Ok(streamed(
                format!("repo list {publisher}"),
                Box::pin(list(handle, publisher)),
                spawn,
            ))
        }
        "log" => {
            let ((publisher, id), page) = match rest {
                [id] => (whose(&me, "log", id)?, None),
                [id, page] => (
                    whose(&me, "log", id)?,
                    Some(page.parse::<u64>().map_err(|_| {
                        ShellError::usage(format!("repo log: page '{page}' is not a number"))
                    })?),
                ),
                _ => {
                    return Err(ShellError::usage(
                        "repo log: usage: repo log [peer/]<id> [page]",
                    ))
                }
            };
            Ok(streamed(
                format!("repo log {}", id.as_str()),
                Box::pin(log(handle, publisher, id, page)),
                spawn,
            ))
        }
        "ls" => {
            let ((publisher, id), version) = match rest {
                [id] => (whose(&me, "ls", id)?, None),
                [id, v] => (
                    whose(&me, "ls", id)?,
                    Some(hash_of(v).ok_or_else(|| {
                        ShellError::usage(format!("repo ls: '{v}' is not a version hash"))
                    })?),
                ),
                _ => {
                    return Err(ShellError::usage(
                        "repo ls: usage: repo ls [peer/]<id> [version]",
                    ))
                }
            };
            Ok(streamed(
                format!("repo ls {}", id.as_str()),
                Box::pin(ls(handle, publisher, id, version)),
                spawn,
            ))
        }
        "diff" => {
            let version = |v: &str| {
                hash_of(v).ok_or_else(|| {
                    ShellError::usage(format!("repo diff: '{v}' is not a version hash"))
                })
            };
            let ((publisher, id), from, to) = match rest {
                [id, from] => (whose(&me, "diff", id)?, version(from)?, None),
                [id, from, to] => (whose(&me, "diff", id)?, version(from)?, Some(version(to)?)),
                _ => {
                    return Err(ShellError::usage(
                        "repo diff: usage: repo diff [peer/]<id> <from> [to]",
                    ))
                }
            };
            Ok(streamed(
                format!("repo diff {}", id.as_str()),
                Box::pin(diff(handle, publisher, id, from, to)),
                spawn,
            ))
        }
        "build" => {
            let usage = || {
                ShellError::usage("repo build: usage: repo build [peer/]<id> [version] [--key k]")
            };
            let (words, key) = match rest {
                [words @ .., "--key", k] => (words, Some((*k).to_string())),
                words => (words, None),
            };
            let ((publisher, id), version) = match words {
                [id] => (whose(&me, "build", id)?, None),
                [id, v] => (
                    whose(&me, "build", id)?,
                    Some(hash_of(v).ok_or_else(|| {
                        ShellError::usage(format!("repo build: '{v}' is not a version hash"))
                    })?),
                ),
                _ => return Err(usage()),
            };
            // No key: one is made, so a line typed twice is two builds; random bytes, never the clock.
            let key = key.unwrap_or_else(|| entity_sdk_process::client::fresh_key("shell"));
            Ok(streamed(
                format!("repo build {}", id.as_str()),
                Box::pin(build(handle, publisher, id, version, key)),
                spawn,
            ))
        }
        "version-of" => {
            let usage = || {
                ShellError::usage(
                    "repo version-of: usage: repo version-of [peer/]<id> <bundle-hex> [--look N]",
                )
            };
            let (words, look) = match rest {
                [words @ .., "--look", n] => (
                    words,
                    n.parse::<usize>()
                        .ok()
                        .filter(|n| *n > 0)
                        .ok_or_else(usage)?,
                ),
                words => (words, VERSION_OF_LOOK),
            };
            let [id, hex] = words else {
                return Err(usage());
            };
            let (publisher, id) = whose(&me, "version-of", id)?;
            let bundle = hash_of(hex).ok_or_else(|| {
                ShellError::usage(format!(
                    "repo version-of: '{hex}' is not a bundle name in hex"
                ))
            })?;
            Ok(streamed(
                format!("repo version-of {} {}", id.as_str(), bundle.to_hex()),
                Box::pin(version_of(handle, publisher, id, bundle, look)),
                spawn,
            ))
        }
        "create" | "commit" => {
            let w = write_args(sub, rest)?;
            Ok(streamed(
                format!("repo {sub} {} {}", w.id.as_str(), w.dir),
                write_op(handle, *sub == "create", w),
                spawn,
            ))
        }
        other => Err(ShellError::usage(format!(
            "repo: unknown sub-op '{other}'. Try: {}.",
            SUB_OPS.join(", ")
        ))),
    }
}

/// A content hash from its hex, as `to_hex` writes it.
fn hash_of(hex: &str) -> Option<entity_hash::Hash> {
    if !hex.len().is_multiple_of(2) || !hex.is_ascii() {
        return None;
    }
    let bytes: Option<Vec<u8>> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
        .collect();
    entity_hash::Hash::from_bytes(&bytes?).ok()
}

/// `[peer/]<id>`: whose repository, and which. The shell's peer when no peer is named.
fn whose(me: &str, sub: &str, raw: &str) -> Result<(String, RepoId), ShellError> {
    match raw.trim_start_matches('/').rsplit_once('/') {
        Some((peer, id)) => Ok((peer.to_string(), id_of(sub, id)?)),
        None => Ok((me.to_string(), id_of(sub, raw)?)),
    }
}

fn id_of(sub: &str, raw: &str) -> Result<RepoId, ShellError> {
    RepoId::new(raw).map_err(|e| ShellError::usage(format!("repo {sub}: {e}")))
}

/// `create`/`commit`'s words: `<id> <dir> [--prefix p/] [-m message…]`.
struct WriteArgs {
    id: RepoId,
    dir: String,
    prefix: Option<String>,
    message: Option<String>,
}

fn write_args(sub: &str, rest: &[&str]) -> Result<WriteArgs, ShellError> {
    let usage = || {
        ShellError::usage(if sub == "create" {
            "repo create: usage: repo create <id> <dir> [--prefix p/] [-m message...]"
        } else {
            "repo commit: usage: repo commit <id> <dir> [-m message...]"
        })
    };
    let [id, dir, flags @ ..] = rest else {
        return Err(usage());
    };
    let mut out = WriteArgs {
        id: id_of(sub, id)?,
        dir: (*dir).to_string(),
        prefix: None,
        message: None,
    };
    let mut i = 0;
    while i < flags.len() {
        match flags[i] {
            "-m" => {
                let words = &flags[i + 1..];
                if words.is_empty() {
                    return Err(usage());
                }
                out.message = Some(words.join(" "));
                break;
            }
            "--prefix" if sub == "create" => {
                out.prefix = Some(flags.get(i + 1).ok_or_else(usage)?.to_string());
                i += 2;
            }
            _ => return Err(usage()),
        }
    }
    Ok(out)
}

async fn list(handle: DispatchHandle, publisher: String) -> Result<String, String> {
    let Some((_, rows)) = read::catalog(&live::source(&handle, &publisher))
        .await
        .map_err(|e| e.to_string())?
    else {
        return Ok(format!("{publisher} has no repositories"));
    };
    let lines: Vec<String> = rows
        .iter()
        .map(|row| match row {
            CatalogRow::Entry(e) => match (&e.name, &e.description) {
                (Some(n), Some(d)) => format!("{}  {n} — {d}", e.id.as_str()),
                (Some(n), None) => format!("{}  {n}", e.id.as_str()),
                _ => e.id.as_str().to_string(),
            },
            CatalogRow::Duplicated { id } => format!("{id}  ✗ listed twice; shown as neither"),
            other => format!("✗ a row that does not read: {other:?}"),
        })
        .collect();
    Ok(if lines.is_empty() {
        format!("{publisher}'s catalog lists no repositories")
    } else {
        lines.join("\n")
    })
}

async fn log(
    handle: DispatchHandle,
    publisher: String,
    id: RepoId,
    page: Option<u64>,
) -> Result<String, String> {
    let Some(view) = read::log(&live::source(&handle, &publisher), &publisher, &id, page)
        .await
        .map_err(|e| e.to_string())?
    else {
        return Ok(format!("{publisher} keeps no log for {}", id.as_str()));
    };
    let mut lines = vec![format!(
        "page {} of {}..={}",
        view.page, view.head.oldest, view.head.current
    )];
    for e in view.entries {
        let short = &e.version.to_hex()[..16];
        lines.push(match e.commit {
            Some(CommitRead::Attributed(c)) => format!(
                "{short}  {}  {}",
                short_peer(&c.author),
                c.message.unwrap_or_default()
            ),
            Some(CommitRead::Unattributed(c, _)) => {
                format!("{short}  (unattributed)  {}", c.message.unwrap_or_default())
            }
            Some(CommitRead::Refused(why)) => format!("{short}  ✗ a commit record refused: {why}"),
            None => format!("{short}  (no commit record)"),
        });
    }
    Ok(lines.join("\n"))
}

async fn ls(
    handle: DispatchHandle,
    publisher: String,
    id: RepoId,
    version: Option<entity_hash::Hash>,
) -> Result<String, String> {
    let src = live::source(&handle, &publisher);
    let repo = read::repo(&src, &id)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("{publisher} has no repository called {}", id.as_str()))?;
    let version = match version {
        Some(v) => v,
        None => read::head(&src, &publisher, &repo)
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("{}'s default branch has no version", id.as_str()))?,
    };
    let files = live::fetch_version(&handle, &publisher, &repo, &version)
        .await
        .map_err(|e| e.to_string())?;
    let mut lines = vec![
        format!("version {}", version.to_hex()),
        format!("bundle  {}", files.bundle.to_hex()),
    ];
    for (rel, entry) in &files.entries {
        lines.push(entry_line(rel, entry));
    }
    Ok(lines.join("\n"))
}

/// One entry of a file bundle, as `repo ls` and `workload files` print it: `""` is a bundle whose
/// root is the file or link itself.
pub fn entry_line(rel: &str, entry: &entity_local_files::BundleEntry) -> String {
    use entity_local_files::BundleEntry;
    let rel = if rel.is_empty() {
        "(the bundle is this one entry)"
    } else {
        rel
    };
    match entry {
        BundleEntry::File {
            executable: true, ..
        } => format!("  {rel}  (executable)"),
        BundleEntry::File { .. } => format!("  {rel}"),
        BundleEntry::Link { target } => {
            format!("  {rel} -> {}", String::from_utf8_lossy(target))
        }
        BundleEntry::Directory => format!("  {rel}/"),
    }
}

/// `repo version-of`: the version of the repository a build was handed, by its bundle name.
async fn version_of(
    handle: DispatchHandle,
    publisher: String,
    id: RepoId,
    bundle: entity_hash::Hash,
    look: usize,
) -> Result<String, String> {
    let src = live::source(&handle, &publisher);
    let repo = read::repo(&src, &id)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("{publisher} has no repository called {}", id.as_str()))?;
    let found = entity_sdk_repos::build::version_of(&handle, &publisher, &repo, &bundle, look)
        .await
        .map_err(|e| e.to_string())?;
    Ok(match found {
        Some(e) => {
            let said = match e.commit {
                Some(CommitRead::Attributed(c)) => format!(
                    "  {}  {}",
                    short_peer(&c.author),
                    c.message.unwrap_or_default()
                ),
                Some(CommitRead::Unattributed(c, _)) => {
                    format!("  (unattributed)  {}", c.message.unwrap_or_default())
                }
                Some(CommitRead::Refused(why)) => format!("  ✗ a commit record refused: {why}"),
                None => "  (no commit record)".to_string(),
            };
            format!("version {}\n{said}", e.version.to_hex())
        }
        None => format!(
            "none of the newest {look} versions of {} has the bundle name {} (--look N reads more)",
            id.as_str(),
            bundle.to_hex()
        ),
    })
}

/// `repo build`: the version (the head by default) built on its peer from its build file.
async fn build(
    handle: DispatchHandle,
    publisher: String,
    id: RepoId,
    version: Option<entity_hash::Hash>,
    key: String,
) -> Result<String, String> {
    let src = live::source(&handle, &publisher);
    let repo = read::repo(&src, &id)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("{publisher} has no repository called {}", id.as_str()))?;
    let version = match version {
        Some(v) => v,
        None => read::head(&src, &publisher, &repo)
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("{}'s default branch has no version", id.as_str()))?,
    };
    let s = entity_sdk_repos::build::start(&handle, &publisher, &repo, &version, &key)
        .await
        .map_err(|e| e.to_string())?;
    let said = if s.applied.repeated {
        "already started under this key"
    } else {
        "started"
    };
    let mut out = format!(
        "← {said}: {} (attempt {})\n  version {} · bundle {}",
        s.run_path,
        s.applied.attempt,
        version.to_hex(),
        s.bundle.to_hex()
    );
    if s.steps.len() > 1 {
        for r in &s.steps {
            let how = if r.reused { "done before" } else { "started" };
            out.push_str(&format!("\n  step {}: {how} · {}", r.step, r.run_path));
        }
    }
    for (mount, o) in &s.others {
        out.push_str(&format!(
            "\n  {mount}: {} version {} · bundle {}",
            o.repo.as_str(),
            o.version.to_hex(),
            o.bundle.to_hex()
        ));
    }
    Ok(out)
}

/// `repo diff`: each path whose entry differs from `from` to `to` (the head when none), `+` added, `-`
/// removed, `~` changed, as `entity_sdk_repos::diff::between` answers from the two versions.
async fn diff(
    handle: DispatchHandle,
    publisher: String,
    id: RepoId,
    from: entity_hash::Hash,
    to: Option<entity_hash::Hash>,
) -> Result<String, String> {
    use entity_sdk_repos::diff::{between, Change};
    let src = live::source(&handle, &publisher);
    let repo = read::repo(&src, &id)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("{publisher} has no repository called {}", id.as_str()))?;
    let to = match to {
        Some(v) => v,
        None => read::head(&src, &publisher, &repo)
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("{}'s default branch has no version", id.as_str()))?,
    };
    let (a, b) = (
        live::fetch_version(&handle, &publisher, &repo, &from)
            .await
            .map_err(|e| e.to_string())?,
        live::fetch_version(&handle, &publisher, &repo, &to)
            .await
            .map_err(|e| e.to_string())?,
    );
    let changes = between(&a, &b);
    let mut lines = vec![format!("{} → {}", from.to_hex(), to.to_hex())];
    if changes.is_empty() {
        lines.push("  the same files".to_string());
    }
    for (rel, c) in changes {
        lines.push(match c {
            Change::Added(_) => format!("+ {rel}"),
            Change::Removed(_) => format!("- {rel}"),
            Change::Changed { .. } => format!("~ {rel}"),
        });
    }
    Ok(lines.join("\n"))
}

fn short_peer(peer: &str) -> &str {
    &peer[..peer.len().min(12)]
}

#[cfg(not(target_arch = "wasm32"))]
fn write_op(
    handle: DispatchHandle,
    create: bool,
    w: WriteArgs,
) -> BoxFuture<'static, Result<String, String>> {
    Box::pin(async move {
        let DispatchHandle::Direct(ctx) = handle else {
            return Err(NOT_HERE.to_string());
        };
        let dir = std::path::PathBuf::from(&w.dir);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let done = if create {
            let repo = entity_sdk_repos::records::Repo {
                name: w.id.as_str().to_string(),
                prefix: w
                    .prefix
                    .unwrap_or_else(|| format!("{DEFAULT_PREFIX}{}/", w.id.as_str())),
                id: w.id,
                description: None,
                default_branch: entity_sdk_repos::records::BranchName::parse("main")
                    .map_err(|e| e.to_string())?,
                readme: None,
                license: None,
                upstream: None,
            };
            entity_sdk_repos::dir::create_from_dir(&ctx, &repo, &dir, w.message.as_deref(), now)
                .await
        } else {
            entity_sdk_repos::dir::commit_dir(&ctx, &w.id, &dir, w.message.as_deref(), now).await
        }
        .map_err(|e| e.to_string())?;
        let mut lines = vec![
            // §13d.1: an unchanged directory is said to be one, and no record was written for it.
            if done.committed.unchanged {
                format!(
                    "nothing changed: version {} is the head",
                    done.committed.version.to_hex()
                )
            } else {
                format!("version {}", done.committed.version.to_hex())
            },
            format!("bundle  {}", done.bundle.to_hex()),
            format!(
                "{} bound, {} removed, {} unchanged",
                done.bound.bound, done.bound.removed, done.bound.unchanged
            ),
        ];
        lines.extend(done.report.into_iter().map(|r| format!("  ⚠ {r}")));
        Ok(lines.join("\n"))
    })
}

#[cfg(target_arch = "wasm32")]
fn write_op(
    _handle: DispatchHandle,
    _create: bool,
    _w: WriteArgs,
) -> BoxFuture<'static, Result<String, String>> {
    Box::pin(async { Err(NOT_HERE.to_string()) })
}

/// Where `repo create` versions a repository's files when `--prefix` names none. ⚠ Ours: §3.1.1
/// declares the prefix and names no default.
pub const DEFAULT_PREFIX: &str = "src/";

const NOT_HERE: &str =
    "a directory is committed on the host that holds the peer (its disk); this shell does not";

/// Run `fut` on the embedding's runtime and answer its outcome as one `Dispatch` stream.
fn streamed<S>(
    echo: String,
    fut: BoxFuture<'static, Result<String, String>>,
    spawn: S,
) -> VerbOutput
where
    S: FnOnce(BoxFuture<'static, ()>),
{
    let (tx, rx) = mpsc::channel::<DispatchChunk>(2);
    let _ = tx.try_send(DispatchChunk::Dispatched(format!("→ {echo}")));
    spawn(Box::pin(async move {
        let chunk = match fut.await {
            Ok(text) => DispatchChunk::Complete(text),
            Err(e) => DispatchChunk::Failed(ShellError::dispatch(format!("✗ {echo} → {e}"))),
        };
        let _ = tx.send(chunk).await;
    }));
    VerbOutput::Dispatch(rx)
}
