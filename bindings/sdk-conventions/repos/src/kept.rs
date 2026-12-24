//! ⭐⭐ **A repository kept from its publisher** — keeping §8.5's `repository` kind (K-6; browser-rust
//! `B-408`): the publisher's repository held on this peer **as the publisher's**, at the publisher's
//! address, never re-signed and never a fork (REPOS §4.3). The operator, 12-18: *"I'm not forking it.
//! I'm not publishing on my own. I'm just sharing what they have, signed by them."*
//!
//! | | |
//! |---|---|
//! | the declaration | `app/keep` `keep` of kind `repository`, subject the versioned prefix's `{H}` ([`subject_of`], keep §9.1), from the publisher ([`entity_sdk_keep`]) |
//! | the door | `put` where the pass binds, at the publisher's address on the keeper ([`rule`], keep §9.2) |
//! | one pass | [`keep_current`]: the publisher's record, its default branch's head, the head's commit record and signature, and every entity of the head version with each file's blob and chunks |
//! | the legs | [`Leg::Live`] over the link to the publisher (REPOS §4.1, 13f.3) · [`Leg::Published`] from their static origin, every body checked against its hash (§4.1's refs-walk) |
//! | held | the bodies in the content store, kept; the records bound at `/{publisher}/…` exactly where the publisher binds them; the head bound last |
//! | read back | [`held`]: the same [`crate::read::Records`] every reader takes, over this peer's own store |
//!
//! ⚠ **A pass keeps the head version, not its history** (a snapshot, REPOS §4.2's word): parents
//! are not followed. A version is location-independent, so the head kept here **is** the
//! publisher's version, by hash, and a build of it is a build of theirs.

use std::rc::Rc;

use entity_entity::Entity;
use entity_hash::Hash;
use entity_local_files::BundleEntry;
use entity_sdk::exchange::{LocalBoxFuture, Trigger};
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_exchange::declarations::{Kept, KeptSubject};
use entity_sdk_exchange::kept_current::{HostPorts, KeptKind, Status};
use entity_sdk_keep::{KindRule, Need};
use entity_sdk_port::fetch::BinSource;
use entity_sdk_port::port::HostPeer;

use crate::bundle::Content;
use crate::read::Records;
use crate::records::{commit_key, repo_key, signature_key, Repo, RepoId};

/// The kind's name.
pub const KIND: &str = "repository";

/// ⭐ **The subject a keep of `publisher`'s `repo` names: `{H}`**, the hex hash of its absolute
/// versioned prefix (keep §9.1, `EXTENSION-REVISION` §3.1). A `repo_id` is unique only within its
/// publisher; `{H}` is one tree's at every peer that holds it.
pub fn subject_of(publisher: &str, repo: &Repo) -> String {
    entity_revision::prefix_hash(&crate::create::versioned_prefix(publisher, repo))
}

/// The kept subject for `publisher`'s repository whose subject is `h` ([`subject_of`]).
pub fn kept_subject(publisher: &str, h: &str) -> KeptSubject {
    KeptSubject::new(KIND, h, publisher)
}

/// ⭐ **What `keep` checks a caller covers beyond `keep` itself** (keep §9.2): `system/tree` `put` over
/// every path the pass binds on the keeper, at the publisher's address: the records under
/// `app/repos/` (the repository's own, and the head's commit record beside the others'), the refs
/// under `system/revision/{H}/`, and the publisher's signature over the commit. The pass binds nothing
/// under the versioned prefix itself: a version's entities and bodies go to the content store. *Have
/// this peer hold another's content* is a real permission, and a grant to call `keep` does not carry
/// it. The reads at the source are the source's to judge.
pub fn rule() -> KindRule {
    KindRule {
        kind: KIND,
        needs: |_keeper, h, from| {
            [
                format!("/{from}/{}/*", crate::records::repos_key()),
                format!("/{from}/system/revision/{h}/*"),
                format!("/{from}/system/signature/*"),
            ]
            .into_iter()
            .map(put)
            .collect()
        },
        scope: |_keeper| {
            [
                format!("/*/{}/*", crate::records::repos_key()),
                "/*/system/revision/*".to_string(),
                "/*/system/signature/*".to_string(),
            ]
            .into_iter()
            .map(put)
            .collect()
        },
    }
}

fn put(resource: String) -> Need {
    Need {
        handler: "system/tree".into(),
        operation: "put".into(),
        resource,
    }
}

/// ⭐ Keeping someone's repository: their record, head and version, held on this peer.
pub struct RepositoryKind;

impl KeptKind<HostPorts> for RepositoryKind {
    fn kind(&self) -> &'static str {
        KIND
    }

    fn declaration_prefixes(&self, me: &str) -> Vec<String> {
        vec![entity_sdk_keep::record::kind_prefix(me, KIND)]
    }

    /// The `repository` declarations `keep` wrote. Keeping one's own repository is not a keep.
    fn declared(&self, port: &dyn HostPeer) -> Vec<Kept> {
        let me = port.peer_id();
        entity_sdk_keep::armed(port, KIND)
            .into_iter()
            .filter(|(_, d)| d.from != me)
            .map(|(path, d)| Kept {
                subject: kept_subject(&d.from, &d.subject),
                declared_at: path,
            })
            .collect()
    }

    fn pass(
        &self,
        port: &dyn HostPeer,
        kept: &Kept,
        trigger: Trigger,
        now: f64,
    ) -> Option<LocalBoxFuture<'static, Status>> {
        let dispatch = port.dispatch()?;
        let publisher = kept.subject.peer.clone();
        let h = kept.subject.id.clone();
        let here = held_with(port, &publisher, &h);
        let leg = Leg::of(port, &publisher, trigger);
        Some(Box::pin(async move {
            let found = match here {
                Some(id) => Ok(id),
                None => find(&dispatch, &publisher, &h, &leg).await,
            };
            let (looked, changed, outcome) = match found {
                Err(Missed::CouldNotLook(why)) => (false, false, why),
                Err(Missed::Refused(why)) => (true, false, why),
                Ok(id) => match keep_current(&dispatch, &publisher, &id, leg).await {
                    Ok(k) if subject_of(&publisher, &k.repo) != h => (
                        true,
                        k.changed,
                        format!(
                            "{publisher}'s `{}` moved to another prefix; this keep names the old one",
                            id.as_str()
                        ),
                    ),
                    Ok(k) => (true, k.changed, k.said()),
                    Err(Missed::CouldNotLook(why)) => (false, false, why),
                    Err(Missed::Refused(why)) => (true, false, why),
                },
            };
            Status {
                trigger,
                looked,
                changed,
                work_left: false,
                outcome,
                at: now,
            }
        }))
    }
}

/// ⭐ **`publisher`'s repositories by subject**: each catalog row's record read through `src`, with its
/// `{H}` ([`subject_of`]). What a reader of builds names a run by, since a build's instance is the
/// `{H}` (BUILD-FILE Am. 6 §15.1). A row whose record does not read is left out.
pub async fn subjects(src: &impl Records, publisher: &str) -> Vec<(String, Repo)> {
    let Ok(Some((_, rows))) = crate::read::catalog(src).await else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for row in rows {
        let crate::records::CatalogRow::Entry(e) = row else {
            continue;
        };
        if let Ok(Some(repo)) = crate::read::repo(src, &e.id).await {
            out.push((subject_of(publisher, &repo), repo));
        }
    }
    out
}

/// The id of `publisher`'s repository whose subject is `h`, among the records this peer already holds
/// at the publisher's address.
fn held_with(port: &dyn HostPeer, publisher: &str, h: &str) -> Option<RepoId> {
    let under = format!("/{publisher}/{}/", crate::records::repos_key());
    port.list(&under).into_iter().find_map(|entry| {
        let id = entry.path.strip_prefix(&under)?.strip_suffix("/repo")?;
        let id = RepoId::new(id).ok()?;
        let entity_sdk::body_copy::HeldRead::Ready(e) = port.read(&entry.path) else {
            return None;
        };
        let repo = Repo::from_entity(&e).ok()?;
        (subject_of(publisher, &repo) == h).then_some(id)
    })
}

/// ⭐ **Which of `publisher`'s repositories `h` is**, read from their catalog where `leg` reads them:
/// each row's record, until one's subject is `h`. A keep names `{H}` (§9.1), and only the publisher's
/// own records say which repository that is.
pub async fn find(
    dispatch: &DispatchHandle,
    publisher: &str,
    h: &str,
    leg: &Leg,
) -> Result<RepoId, Missed> {
    match leg {
        Leg::Live { open_only } => {
            let d = if *open_only {
                dispatch.open_only()
            } else {
                dispatch.clone()
            };
            find_in(&crate::live::source(&d, publisher), publisher, h).await
        }
        Leg::Published { origin, bin } => {
            let src = crate::source::Source::Published(
                crate::source::Published::new(origin, publisher, bin.clone())
                    .map_err(Missed::CouldNotLook)?,
            );
            find_in(&src, publisher, h).await
        }
    }
}

async fn find_in(src: &impl Records, publisher: &str, h: &str) -> Result<RepoId, Missed> {
    let look = |e: String| Missed::CouldNotLook(format!("{publisher}: {e}"));
    let rows = crate::read::catalog(src)
        .await
        .map_err(|e| look(e.to_string()))?
        .map(|(_, rows)| rows)
        .unwrap_or_default();
    for row in rows {
        let crate::records::CatalogRow::Entry(entry) = row else {
            continue;
        };
        if let Some(repo) = crate::read::repo(src, &entry.id)
            .await
            .map_err(|e| look(e.to_string()))?
        {
            if subject_of(publisher, &repo) == h {
                return Ok(entry.id);
            }
        }
    }
    Err(Missed::Refused(format!(
        "{publisher} lists no repository whose prefix is {h}"
    )))
}

/// Where one pass reads the publisher from.
pub enum Leg {
    /// Over the link to the publisher (`OpenOnly` on a timer pass: a timer never dials).
    Live { open_only: bool },
    /// Their static origin, through `bin`.
    Published {
        origin: String,
        bin: Rc<dyn BinSource>,
    },
}

impl Leg {
    /// The publisher's own peer when its link is open; else its origin, when this peer knows one and
    /// can fetch; else live, which dials unless the pass is the timer's.
    pub fn of(port: &dyn HostPeer, publisher: &str, trigger: Trigger) -> Leg {
        let open_only = matches!(trigger, Trigger::Timer);
        if port.link_open(publisher) {
            return Leg::Live { open_only };
        }
        match (
            entity_sdk_published::origins::origin_of(port, publisher),
            port.bytes(),
        ) {
            (Some(origin), Some(bin)) => Leg::Published { origin, bin },
            _ => Leg::Live { open_only },
        }
    }
}

/// What a pass kept.
#[derive(Debug, Clone, PartialEq)]
pub struct KeptRepo {
    pub repo: Repo,
    /// The head of the default branch, as the publisher binds it.
    pub version: Hash,
    /// The held copy changed.
    pub changed: bool,
    /// Bodies stored this pass.
    pub bodies: usize,
}

impl KeptRepo {
    fn said(&self) -> String {
        if self.changed {
            format!(
                "kept {} at {} ({} bodies)",
                self.repo.id.as_str(),
                self.version.to_hex(),
                self.bodies
            )
        } else {
            format!(
                "{} is current at {}",
                self.repo.id.as_str(),
                self.version.to_hex()
            )
        }
    }
}

/// Why a pass kept nothing.
#[derive(Debug, Clone, PartialEq)]
pub enum Missed {
    /// The source could not be reached or read: never *current* (DX §6.6).
    CouldNotLook(String),
    /// The source answered, and what it answered cannot be kept (absent, malformed, a body not what
    /// its hash names).
    Refused(String),
}

impl std::fmt::Display for Missed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Missed::CouldNotLook(w) | Missed::Refused(w) => f.write_str(w),
        }
    }
}

/// The key of `repo`'s default branch under `publisher`: what binds the head (§3.2).
pub fn head_key(publisher: &str, repo: &Repo) -> String {
    format!(
        "system/revision/{}/branches/{}",
        subject_of(publisher, repo),
        repo.default_branch.as_str()
    )
}

/// ⭐⭐ **One pass: make `publisher`'s repository `id` current on `dispatch`'s peer, and hold it.** The
/// road the kind's duty, a person's *Keep* and a build all take.
pub async fn keep_current(
    dispatch: &DispatchHandle,
    publisher: &str,
    id: &RepoId,
    leg: Leg,
) -> Result<KeptRepo, Missed> {
    let refused = |w: String| Missed::Refused(format!("{publisher}'s `{}`: {w}", id.as_str()));
    match leg {
        Leg::Live { open_only } => keep_live(dispatch, publisher, id, open_only).await,
        Leg::Published { origin, bin } => {
            let src = crate::source::Source::Published(
                crate::source::Published::new(&origin, publisher, bin.clone())
                    .map_err(Missed::CouldNotLook)?,
            );
            let top = top(&src, publisher, id).await?;
            if let Some(same) = unchanged(dispatch, publisher, &top).await {
                return Ok(same);
            }
            let from = crate::publish::Origin {
                bin: bin.as_ref(),
                origin: &origin,
            };
            let recording = Recording {
                inner: &from,
                seen: Default::default(),
            };
            let files = crate::bundle::version_files_in(&recording, &top.version)
                .await
                .map_err(|e| Missed::CouldNotLook(e.to_string()))?;
            let mut bodies = recording.seen.into_inner();
            for entry in files.entries.values() {
                if let BundleEntry::File { content, .. } = entry {
                    let closure = entity_sdk_published::http::fetch_blob_closure(
                        bin.as_ref(),
                        &origin,
                        content,
                    )
                    .await
                    .map_err(|e| {
                        Missed::CouldNotLook(format!("blob {}: {e:?}", content.to_hex()))
                    })?;
                    bodies.extend(closure);
                }
            }
            hold(dispatch, publisher, top, bodies)
                .await
                .map_err(refused)
        }
    }
}

/// ⭐ [`keep_current`] over [`Leg::Live`]: the publisher's own peer, over the link (`Send` where the
/// dispatch is, so a native verb awaits it).
pub async fn keep_live(
    dispatch: &DispatchHandle,
    publisher: &str,
    id: &RepoId,
    open_only: bool,
) -> Result<KeptRepo, Missed> {
    let refused = |w: String| Missed::Refused(format!("{publisher}'s `{}`: {w}", id.as_str()));
    let d = if open_only {
        dispatch.open_only()
    } else {
        dispatch.clone()
    };
    let src = crate::live::source(&d, publisher);
    let top = top(&src, publisher, id).await?;
    if let Some(same) = unchanged(dispatch, publisher, &top).await {
        return Ok(same);
    }
    let (files, mut bodies) =
        crate::live::fetch_version_entities(&d, publisher, &top.repo, &top.version)
            .await
            .map_err(|e| Missed::CouldNotLook(e.to_string()))?;
    for (rel, entry) in &files.entries {
        if let BundleEntry::File { content, .. } = entry {
            let closure =
                crate::live::file_closure(&d, publisher, &top.repo, rel, &top.version, content)
                    .await
                    .map_err(|e| Missed::CouldNotLook(e.to_string()))?;
            bodies.extend(closure);
        }
    }
    hold(dispatch, publisher, top, bodies)
        .await
        .map_err(refused)
}

/// The publisher's records a pass binds, as read from the source.
struct Top {
    repo: Repo,
    repo_entity: Entity,
    head_key: String,
    head: Entity,
    version: Hash,
    commit: Option<(Entity, Option<Entity>)>,
}

async fn top(src: &impl Records, publisher: &str, id: &RepoId) -> Result<Top, Missed> {
    let look = |e: String| Missed::CouldNotLook(format!("{publisher}: {e}"));
    let repo_entity = src.get(repo_key(id)).await.map_err(look)?.ok_or_else(|| {
        Missed::Refused(format!("{publisher} has no repository `{}`", id.as_str()))
    })?;
    let repo = Repo::from_entity(&repo_entity)
        .map_err(|e| Missed::Refused(format!("{}: {e}", id.as_str())))?;
    let head_key = head_key(publisher, &repo);
    let head = src
        .get(head_key.clone())
        .await
        .map_err(look)?
        .ok_or_else(|| {
            Missed::Refused(format!(
                "`{}` has no `{}` branch at {publisher}",
                id.as_str(),
                repo.default_branch.as_str()
            ))
        })?;
    let version = head.content_hash;
    // The head's commit record and its signature, when the publisher has them: who made it.
    let commit = match src.get(commit_key(&version)).await {
        Ok(Some(c)) => {
            let sig = src
                .get(signature_key(publisher, &c.content_hash))
                .await
                .ok()
                .flatten();
            Some((c, sig))
        }
        _ => None,
    };
    Ok(Top {
        repo,
        repo_entity,
        head_key,
        head,
        version,
        commit,
    })
}

/// `Some` when this peer already holds exactly that record and that head.
async fn unchanged(dispatch: &DispatchHandle, publisher: &str, top: &Top) -> Option<KeptRepo> {
    let at = |key: &str| format!("/{publisher}/{key}");
    let held_head = dispatch.load_at(&at(&top.head_key)).await.ok().flatten()?;
    let held_repo = dispatch
        .load_at(&at(&repo_key(&top.repo.id)))
        .await
        .ok()
        .flatten()?;
    (held_head.content_hash == top.version
        && held_repo.content_hash == top.repo_entity.content_hash)
        .then(|| KeptRepo {
            repo: top.repo.clone(),
            version: top.version,
            changed: false,
            bodies: 0,
        })
}

/// Store every body, then bind the records at the publisher's address: the head last, so no reader
/// finds a head whose version is not all here.
async fn hold(
    dispatch: &DispatchHandle,
    publisher: &str,
    top: Top,
    bodies: Vec<Entity>,
) -> Result<KeptRepo, String> {
    let count = bodies.len();
    for e in bodies {
        dispatch.content_put_kept(e).await?;
    }
    let at = |key: &str| format!("/{publisher}/{key}");
    let put = |path: String, e: Entity| async move {
        dispatch
            .put(path.clone(), e)
            .await
            .map_err(|e| format!("{path}: {e}"))
    };
    put(at(&repo_key(&top.repo.id)), top.repo_entity).await?;
    if let Some((commit, sig)) = top.commit {
        let hash = commit.content_hash;
        put(at(&commit_key(&top.version)), commit).await?;
        if let Some(sig) = sig {
            put(at(&signature_key(publisher, &hash)), sig).await?;
        }
    }
    put(at(&top.head_key), top.head).await?;
    Ok(KeptRepo {
        repo: top.repo,
        version: top.version,
        changed: true,
        bodies: count,
    })
}

/// Every entity a reader loaded: what [`crate::bundle::version_files_in`] read is exactly the
/// version's own entities.
struct Recording<'a, C: Content> {
    inner: &'a C,
    seen: std::cell::RefCell<Vec<Entity>>,
}

impl<C: Content> Content for Recording<'_, C> {
    async fn load(&self, hash: Hash) -> Result<Option<Entity>, String> {
        let got = self.inner.load(hash).await?;
        if let Some(e) = &got {
            self.seen.borrow_mut().push(e.clone());
        }
        Ok(got)
    }
}

/// ⭐ **`publisher`'s records as this peer holds them** — a kept repository read back with no link
/// and no origin: `/{publisher}/{key}` in this peer's own store.
#[derive(Clone)]
pub struct Held {
    dispatch: DispatchHandle,
    publisher: String,
}

/// [`Held`] over `dispatch`'s own store, for `publisher`.
pub fn held(dispatch: &DispatchHandle, publisher: &str) -> Held {
    Held {
        dispatch: dispatch.clone(),
        publisher: publisher.to_string(),
    }
}

impl Records for Held {
    fn get(
        &self,
        key: String,
    ) -> impl std::future::Future<Output = Result<Option<Entity>, String>> {
        let (dispatch, path) = (self.dispatch.clone(), format!("/{}/{key}", self.publisher));
        async move { dispatch.load_at(&path).await.map_err(|e| e.to_string()) }
    }
}

/// ⭐⭐ **Ask `keeper` to keep `publisher`'s repository `repo`, as theirs** — the act a window's *Keep*
/// and a CLI make (`B-408`). The keep names the repository's `{H}` ([`subject_of`]). When the
/// repository was read from a publication at `origin`, `keeper` is first told where that is: a row of
/// its origin registry, as a person's own registration. That is a routing fact `keeper` has no other
/// way to learn, and it trusts nothing for it: every body it fetches from there is checked against its
/// hash, and a published root against its publisher's key. Then `app/keep` `keep`, and the keeper's
/// duty makes the copy and keeps it current.
pub async fn ask_to_keep(
    dispatch: &DispatchHandle,
    keeper: &str,
    publisher: &str,
    repo: &Repo,
    origin: Option<&str>,
) -> Result<(), entity_sdk_dispatch::op_error::OpError> {
    if let Some(origin) = origin {
        use entity_sdk_convention::app_paths::{site_origin_path, CONVENTION_NS};
        use entity_sdk_published::origins::{origin_record, SOURCE_USER};
        let at = site_origin_path(CONVENTION_NS, keeper, publisher);
        let params = entity_sdk::sdk::build_put_params(&origin_record(origin, SOURCE_USER, false))
            .map_err(|e| entity_sdk_dispatch::op_error::OpError::Invalid(e.to_string()))?;
        let r = entity_sdk_dispatch::remote_read::remote_execute(
            dispatch,
            format!("entity://{keeper}/system/tree"),
            "put".into(),
            params,
            entity_sdk_dispatch::remote_read::resource_opts(&at),
        )
        .await
        .map_err(entity_sdk_dispatch::op_error::OpError::Dispatch)?;
        entity_sdk_dispatch::op_error::OpError::ok(r)?;
    }
    let h = subject_of(publisher, repo);
    entity_sdk_keep::keep(dispatch, keeper, KIND, &h, publisher, None).await
}

/// **Ask `keeper` to stop keeping `publisher`'s `repo`.** The copy it holds stays.
pub async fn ask_to_drop(
    dispatch: &DispatchHandle,
    keeper: &str,
    publisher: &str,
    repo: &Repo,
) -> Result<(), entity_sdk_dispatch::op_error::OpError> {
    entity_sdk_keep::drop(
        dispatch,
        keeper,
        KIND,
        &subject_of(publisher, repo),
        publisher,
    )
    .await
}

/// ⭐ **Is `keeper` keeping `publisher`'s `repo`?** The declaration's path on `keeper`: what a window
/// reads to show *kept*.
pub fn declaration_path(keeper: &str, publisher: &str, repo: &Repo) -> String {
    entity_sdk_keep::declaration_path(keeper, KIND, &subject_of(publisher, repo), publisher)
}
