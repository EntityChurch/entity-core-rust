//! ⭐⭐⭐ **Keep a folder current on this peer, from each of its other members** —
//! `APP-CONVENTION-FILES` F-11's *kept current*, as its two legs (`B-122`), on
//! A6-1's model: **one folder, the same id at every member, and no origin.**
//!
//! ## What a run is, and the one rule this module enforces
//!
//! A folder is `files/{id}/`. This peer pulls it from every remote it holds a
//! member record for ([`crate::members`]), and a run for one (folder, remote) is
//! two kernel operations and nothing of ours in between:
//!
//! 1. **`system/revision:pull`** ([`crate::person_files::pull_folder`]) — brings
//!    the folder's RECORDS: names, paths, content hashes, deletions. The local
//!    and remote prefixes are both `files/{id}/` (A7-1).
//! 2. **the byte pass** ([`crate::file_offer::hold_from`]) — makes every
//!    record's bytes held in this peer's own store, fetching only the chunks it
//!    does not already hold.
//!
//! ⛔⛔ **A folder is *kept* only when leg 2 has finished for every file** —
//! [`SyncReport::kept`]. A `pull` that fast-forwards and a listing that shows
//! every name is exactly what *your folder is on this peer* would be rendered
//! from, and it is false about every file the person then opens with the other
//! peer away (`B-122`, measured). The gate for that sentence is bytes in our
//! store, never a merge status.
//!
//! ## Who chooses what is pulled — A7-2
//!
//! **Only the person at this peer**, by a member record their act wrote. Nothing
//! a remote supplies (a share record, an offer, a folder record, another member's
//! audience) ever names a prefix here or makes a pairing. The copy model's
//! follow-back did, and a peer we shared with could graft its own folder into ours
//! (`B-215`); it is gone.
//!
//! ## Conflicts — the kernel records them, the person settles them
//!
//! When both peers changed a file while apart, the merge keeps one side at the
//! path and writes a `system/revision/conflict` naming both records
//! (`merge.rs::store_conflict`). [`conflicts`] reads those entries where the
//! engine wrote them — through the engine's own `prefix_hash`, never a copy of
//! it — and [`resolve`] is `system/revision:resolve`. Nothing here picks a side.

use crate::file_offer::HoldError;
use entity_ecf::{text, to_ecf, Value};
use entity_entity::Entity;
use entity_hash::Hash;
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;

use crate::person_files::{self, FileRecord, PullOutcome, SharedFolder};

/// The folder record's segment. A conflict on it is not the person's to settle,
/// and [`settle_keep_both`] drops a kept-both copy of it.
pub const LABEL: &str = person_files::FOLDER_RECORD;

/// Why [`ask_to_join`] did not land.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AskRefused {
    /// They share a live view only (F-12): the host's `pull` would be refused at
    /// their end, so nothing is asked.
    LiveViewOnly,
    /// The host answered, and said no: its policy gives us no `join` there, or
    /// the ask was refused (a bad id).
    Refused(u32),
    /// It did not reach the host, or did not encode.
    Failed(String),
}

/// ⭐⭐ **Ask `host` to join a folder shared with it: a call, and the host writes
/// its own records** (`DESIGN-2026-11-27-s` §4, [`crate::join_handler`]). The
/// resource is the member record's path at `host`, so the kernel checks the grant
/// against exactly the pairing asked for. **Everything after the record is the
/// host's** (its loop's first run joins), so the asker may close the moment this
/// returns.
///
/// ⚠ `shared` must be a share `host` can pull: one whose audience is `host`.
/// Who it is shared with is the sharer's act, not this function's.
pub async fn ask_to_join(
    dispatch: &DispatchHandle,
    host: &str,
    shared: &SharedFolder,
) -> Result<(), AskRefused> {
    if !shared.versions {
        return Err(AskRefused::LiveViewOnly);
    }
    let path = crate::members::member_path(host, &shared.folder_id, &shared.owner);
    let params = crate::join_handler::join_params(&shared.folder_id, &shared.owner, &shared.label)
        .map_err(AskRefused::Failed)?;
    let opts = entity_handler::ExecuteOptions {
        resource: Some(entity_capability::ResourceTarget {
            targets: vec![path],
            exclude: vec![],
        }),
        ..Default::default()
    };
    match dispatch
        .execute(
            crate::join_handler::handler_uri(host),
            crate::join_handler::JOIN.into(),
            params,
            opts,
        )
        .await
    {
        Ok(result) if result.status < 400 => Ok(()),
        Ok(result) => Err(AskRefused::Refused(result.status)),
        Err(e) => Err(AskRefused::Failed(e.to_string())),
    }
}

/// What one sync did, in the person's terms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncReport {
    /// Leg 1, verbatim.
    pub pull: PullOutcome,
    /// Files in our folder after the pull.
    pub files: usize,
    /// …whose bytes are in our store now.
    pub held: usize,
    /// Chunks leg 2 fetched from the owner, of `chunks` in all.
    pub fetched_chunks: usize,
    pub chunks: usize,
    /// Files whose bytes are not here, and why. Non-empty ⇒ **not kept**.
    pub missing: Vec<(String, HoldError)>,
    /// Paths changed on both peers, waiting for the person ([`conflicts`]).
    pub conflicts: Vec<String>,
    /// Our own folder could not be listed after the pull.
    pub unlisted: Option<String>,
    /// ⭐ The pull answered `remote_empty` **and the remote's folder record is
    /// readable**: they hold the folder and have never versioned it, so there is
    /// nothing to pull. Not *they no longer have it* (`B-214`; workbench-go's
    /// `-27-g` §3 and `-28-e`'s follower, a folder a follow joined with versions off).
    pub remote_unversioned: bool,
}

impl SyncReport {
    /// Every file our folder lists has its bytes here. ⚠ **Vacuous for a folder
    /// nothing has reached yet** — zero files, zero missing — which is why this
    /// alone never says *kept* ([`Status::kept`] needs the folder to have landed).
    pub fn all_held(&self) -> bool {
        self.unlisted.is_none() && self.missing.is_empty() && self.held == self.files
    }

    /// ⛔ Kept **and checked now**: the pull reached the owner and every byte is
    /// here. A refused pull is never *kept* on its own report — whether the
    /// folder is still kept from an earlier sync is [`Status`]'s to say.
    pub fn kept(&self) -> bool {
        self.current() && self.all_held()
    }

    /// Did leg 1 reach the owner and bring us level with them?
    pub fn current(&self) -> bool {
        matches!(
            self.pull,
            PullOutcome::Merged { .. } | PullOutcome::NothingToBringOver { .. }
        )
    }
}

/// ⭐ **Whether one sync honours the followed peer's open conflict**
/// ([`crate::share::Share::unsettled`], `B-136` §3/§5).
///
/// [`Hold::TakeAnyway`] is **the person's escape, never a default**: the hold
/// is unbounded while the other peer is online and does not act, and a person
/// must be able to say *I'll take their version as it stands*. It is one-shot:
/// the next sync honours the mark again, so it never silently becomes *ignore
/// conflicts from now on*. What it costs is on the button, not hidden: the path
/// gets whichever side the other peer's merge left there (`A-144`), and the
/// other side survives in history and in their conflict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hold {
    Respect,
    TakeAnyway,
}

fn refused(why: String) -> SyncReport {
    SyncReport {
        pull: PullOutcome::Refused(why),
        files: 0,
        held: 0,
        fetched_chunks: 0,
        chunks: 0,
        missing: Vec::new(),
        conflicts: Vec::new(),
        unlisted: None,
        remote_unversioned: false,
    }
}

/// ⭐⭐ **One run for a member: pull `files/{folder_id}/` from `remote`, the same id
/// at both ends, then the byte sweep** (`DESIGN-2026-11-27-s`; FILES A6-1, A7-1,
/// A10-1). [`crate::members`] holds the record that says to.
///
/// ⭐ **A join is the first run.** With no folder record here yet, this peer
/// versions the prefix and takes the remote's folder record **verbatim** (the
/// record travels with the folder, F-13), then pulls. A pull into a prefix with
/// no head is `400 no_head`, so the record is what gives it one, and being the
/// remote's own entity it merges with no conflict. Nothing else is written: no
/// share, no new id. A remote whose record is not readable yet leaves nothing
/// here, and the next run tries again (K-5).
pub async fn sync_member<R>(
    dispatch: &DispatchHandle,
    folder_id: &str,
    remote: &str,
    renew: R,
    on_conflict: Hold,
) -> SyncReport
where
    R: std::future::Future<Output = Result<String, String>>,
{
    let mut renew = Some(renew);
    let me = dispatch.local_peer_id();
    let ours = person_files::folder_record_path(&me, folder_id);
    if matches!(
        person_files::read_own_entity(dispatch, &ours).await,
        Ok(None)
    ) {
        if let Some(Err(e)) = match renew.take() {
            Some(r) => Some(r.await),
            None => None,
        } {
            tracing::debug!(folder_id, %e, "folder-sync: renew before a join did not run");
        }
        let theirs = entity_sdk_dispatch::remote_read::read_entity_once(
            dispatch,
            remote,
            &person_files::folder_record_path(remote, folder_id),
        )
        .await
        .ok()
        .flatten()
        .filter(|e| person_files::Folder::from_entity(e).is_ok());
        let Some(theirs) = theirs else {
            return refused(format!(
                "{remote} has no readable record of folder {folder_id} yet"
            )); // i18n-ignore — a diagnostic
        };
        if let person_files::VersioningState::Off(why) =
            person_files::enable_versioning(dispatch, folder_id).await
        {
            return refused(format!("this peer could not version the folder: {why}"));
            // i18n-ignore — a diagnostic
        }
        if let Err(e) = dispatch.put(ours, theirs).await {
            return refused(format!("the folder record was not written: {e}")); // i18n-ignore — a diagnostic
        }
        if let Err(e) = ensure_head(dispatch, folder_id).await {
            return refused(format!("the joined folder has no version: {e}")); // i18n-ignore — a diagnostic
        }
        tracing::info!(folder_id, %remote, "folder-sync: joined the folder");
    }
    pull_and_sweep(dispatch, folder_id, remote, renew, on_conflict).await
}

/// ⭐ **A joined folder has a head before its first pull** — a pull into a prefix
/// with none is `400 no_head`. The record write under the versioned prefix
/// normally mints it (auto-version), and once in two `e2e-webrtc-doc-app` runs
/// it did not (11-28 (f)): the person read *"…when {name} can be reached"* with
/// the peer reachable. The suspected cause is the revision engine's config
/// cache, which a load in flight can write back stale over an invalidation
/// (`extensions/revision` `loaded_auto_version_configs`; core-rust's, routed).
/// So the join does not depend on it: no head after the write ⇒ commit the
/// prefix, the op `resolve` already calls. A head already there costs one read.
pub async fn ensure_head(dispatch: &DispatchHandle, folder_id: &str) -> Result<(), String> {
    if person_files::folder_head(dispatch, folder_id)
        .await
        .is_some()
    {
        return Ok(());
    }
    let prefix = person_files::folder_prefix(&dispatch.local_peer_id(), folder_id);
    tracing::warn!(
        folder_id,
        "folder-sync: the record write minted no version; committing the prefix"
    );
    let committed = dispatch
        .execute(
            "system/revision".into(),
            "commit".into(),
            entity_sdk::revision::build_prefix_params("system/revision/commit-params", prefix),
            Default::default(),
        )
        .await?;
    if committed.status >= 400 {
        return Err(format!("commit status {}", committed.status)); // i18n-ignore — a diagnostic
    }
    match person_files::folder_head(dispatch, folder_id).await {
        Some(_) => Ok(()),
        None => Err("the commit answered and there is still no head".into()), // i18n-ignore — a diagnostic
    }
}

/// The pull from `remote`'s `files/{folder_id}/` into ours, then the byte sweep
/// from the same peer.
async fn pull_and_sweep<R>(
    dispatch: &DispatchHandle,
    folder_id: &str,
    remote: &str,
    renew: Option<R>,
    on_conflict: Hold,
) -> SyncReport
where
    R: std::future::Future<Output = Result<String, String>>,
{
    let head_before = person_files::folder_head(dispatch, folder_id).await;
    let rule = agreed_rule(dispatch, folder_id, remote).await;
    let mut pull = if on_conflict == Hold::Respect
        && their_copy_is_unsettled(dispatch, folder_id, remote).await
    {
        PullOutcome::Held(format!("{remote} has a conflict open on this folder"))
    // i18n-ignore — a diagnostic; the surface's sentence is translated
    } else {
        person_files::pull_folder(dispatch, remote, folder_id, folder_id, &rule).await
    };
    let mut renew = renew;
    if let PullOutcome::Refused(why) = &pull {
        if let Some(renew) = renew.take() {
            match renew.await {
                Ok(_) => {
                    // A renew can be what lets us read their record at all.
                    let rule = agreed_rule(dispatch, folder_id, remote).await;
                    pull = person_files::pull_folder(dispatch, remote, folder_id, folder_id, &rule)
                        .await
                }
                Err(e) => {
                    tracing::debug!(folder_id, %why, %e, "folder-sync: renew did not run; keeping the refusal")
                }
            }
        }
    }
    let head_after = person_files::folder_head(dispatch, folder_id).await;
    match &pull {
        PullOutcome::Merged {
            status,
            changed,
            removed,
            conflicts,
        } => tracing::info!(
            folder_id, from = %remote, %status, changed, removed, conflicts = ?conflicts,
            head_before = ?head_before, head_after = ?head_after, at_ms = person_files::now_ms(),
            "folder-sync: pulled"
        ),
        other => tracing::info!(
            folder_id, from = %remote, outcome = ?other, head_before = ?head_before, head_after = ?head_after, at_ms = person_files::now_ms(),
            "folder-sync: pulled"
        ),
    }
    let conflicts: Vec<String> = pull.conflicts().to_vec();
    // `remote_empty` is two states, and only their record tells them apart.
    let remote_unversioned = matches!(pull, PullOutcome::RemoteEmpty)
        && matches!(
            entity_sdk_dispatch::remote_read::read_entity_once(
                dispatch,
                remote,
                &person_files::folder_record_path(remote, folder_id)
            )
            .await,
            Ok(Some(_))
        );
    if matches!(pull, PullOutcome::Merged { .. }) {
        settle_keep_both(dispatch, folder_id).await;
    }
    let mut report = SyncReport {
        pull,
        files: 0,
        held: 0,
        fetched_chunks: 0,
        chunks: 0,
        missing: Vec::new(),
        conflicts,
        unlisted: None,
        remote_unversioned,
    };
    let listing = match person_files::read_own_folder(dispatch, folder_id).await {
        Ok(listing) => listing,
        Err(e) => {
            report.unlisted = Some(e.to_string());
            return report;
        }
    };
    report.files = listing.files.len();
    let files: Vec<(String, FileRecord)> = listing
        .files
        .iter()
        .map(|f| (f.rel.clone(), f.record.clone()))
        .collect();
    let from = [remote.to_string()];
    let from = &from;
    let sweep = |files: Vec<(String, FileRecord)>| async move {
        byte_pass(&files, HOLD_GIVE_UP_MS, |rel, record, ask| async move {
            if ask {
                hold_verified(
                    dispatch,
                    folder_id,
                    record.clone(),
                    hold(dispatch, from, folder_id, &rel, &record),
                )
                .await
            } else {
                held_here(dispatch, folder_id, &record).await
            }
        })
        .await
    };
    let mut pass = Box::pin(sweep(files.clone())).await;
    // ⭐ **The byte road refused, and this run has not renewed: renew once, and ask
    // again for what was refused.** The session grant is filtered against the
    // handlers the holder advertised when it was minted (the kernel's §3 filter), so
    // a grant minted before the holder served `app/files` has no byte road in it,
    // and nothing after would bring one (measured: `FILES-SWEEP-RETRIES`, a join's
    // renew made while A served no files, then `403` on every later run). The pull
    // leg's rule, one renew a run, so a real refusal stays a refusal.
    if pass.missing.iter().any(|(_, why)| why.is_refused()) {
        if let Some(renew) = renew.take() {
            match renew.await {
                Ok(_) => {
                    let refused: Vec<(String, FileRecord)> = files
                        .iter()
                        .filter(|(rel, _)| pass.missing.iter().any(|(m, _)| m == rel))
                        .cloned()
                        .collect();
                    let again = Box::pin(sweep(refused)).await;
                    pass.held += again.held;
                    pass.fetched_chunks += again.fetched_chunks;
                    pass.chunks += again.chunks;
                    pass.missing = again.missing;
                }
                Err(e) => {
                    tracing::debug!(folder_id, %e, "folder-sync: renew after a refused byte road did not run")
                }
            }
        }
    }
    for (rel, why) in &pass.missing {
        tracing::info!(folder_id, %rel, %why, "folder-sync: not held");
    }
    if !report.conflicts.is_empty() {
        // Boxed: this future is awaited inside every run's, on a host's thread.
        Box::pin(hold_their_sides(dispatch, folder_id, remote)).await;
    }
    report.held = pass.held;
    report.fetched_chunks = pass.fetched_chunks;
    report.chunks = pass.chunks;
    report.missing = pass.missing;
    mark_unsettled(dispatch, folder_id).await;
    report
}

/// ⭐ **Hold the other side of every open conflict now, while `remote` still
/// serves it.** A conflict's other side is displaced from our folder, so the byte
/// pass never holds it, and the moment `remote` moves on its current file is
/// something else and that version is not served (`A-23b-1`). *Keep theirs* and
/// *keep both* then fail on a version sitting in our own history: measured, a
/// two-member folder where the merge order put ours at the path and the other
/// member took our merge before the person chose. Best effort: a side not held
/// here is fetched again when the person picks it.
async fn hold_their_sides(dispatch: &DispatchHandle, folder_id: &str, remote: &str) {
    let me = dispatch.local_peer_id();
    let prefix = conflicts_prefix(&me, folder_id);
    let Ok(keys) = person_files::list_keys(dispatch, None, &prefix).await else {
        return;
    };
    let folder = person_files::folder_prefix(&me, folder_id);
    let from = [remote.to_string()];
    for key in keys.into_iter().filter(|k| !k.is_empty() && k != LABEL) {
        let Ok(Some(entity)) =
            person_files::read_own_entity(dispatch, &format!("{prefix}{key}")).await
        else {
            continue;
        };
        let Ok(conflict) = entity_sdk::RevisionConflict::decode(&entity) else {
            continue;
        };
        let Some(theirs) = conflict.caller_sides("deterministic").theirs else {
            continue;
        };
        let Ok(Some(side)) = side_entity(dispatch, &folder, conflict.version_remote, theirs).await
        else {
            continue;
        };
        let Ok(person_files::Record::File(record)) = person_files::read_record(&side) else {
            continue;
        };
        if let Err(why) = hold(dispatch, &from, folder_id, &key, &record).await {
            tracing::info!(folder_id, path = %key, %why, "folder-sync: the other side of a conflict is not held yet");
        }
    }
}

/// How long ONE file's bytes may take to arrive before the holder is taken to
/// be away for the rest of the pass (`B-200` 1). Sized for the largest file we
/// keep (16 MiB, [`crate::bytes::MAX_OFFER_BYTES`]) at under 1 Mbit/s;
/// a 15 MB file took well under a minute in a browser.
const HOLD_GIVE_UP_MS: u32 = 3 * 60 * 1000;

/// What one byte pass found, file by file.
#[derive(Debug, Default, PartialEq, Eq)]
struct Pass {
    held: usize,
    fetched_chunks: usize,
    chunks: usize,
    missing: Vec<(String, HoldError)>,
}

/// ⭐ **The byte pass: every listed file held, and the holder asked until it is
/// found away** (`B-200` 1, 2).
///
/// `hold(rel, record, ask)` holds one file; with `ask` false it may look only
/// here. **The first file whose hold gives up for want of a path, finds no link
/// open through an open-only handle, or does not finish in `bound_ms`, ends the
/// asking**: every file after it is checked in our own store only. Before this a
/// holder that never answered wedged the pass for the whole sync's give-up, and
/// an unreachable one cost every unheld file its full establish ladder, so about
/// sixty files reached the ten-minute give-up each cycle. What is already here still counts as held, so *kept,
/// not current* survives the holder being away.
///
/// ⭐ **No link open is *did not look*, never *failed*** (`B-352`): a run that may
/// not dial ([`RunCause::may_dial`]) asks through an open-only handle, and a holder
/// it could not ask is [`HoldError::NoOpenLink`] — that file, and every file after
/// it that is not here, so a caller can say *not asked* of the whole pass.
async fn byte_pass<F, Fut>(files: &[(String, FileRecord)], bound_ms: u32, mut hold: F) -> Pass
where
    F: FnMut(String, FileRecord, bool) -> Fut,
    Fut: std::future::Future<Output = Result<crate::file_offer::Held, HoldError>>,
{
    let mut pass = Pass::default();
    let mut away: Option<HoldError> = None;
    for (rel, record) in files {
        let ask = away.is_none();
        // Boxed: a hold is the deepest future in a sync, and inline it overflowed
        // a test thread's stack in a debug build once `within` wrapped it.
        let (answer, wedged) =
            match within(bound_ms, Box::pin(hold(rel.clone(), record.clone(), ask))).await {
                Some(answer) => (answer, false),
                None => (
                    Err(HoldError::Failed {
                        text: format!("its bytes did not arrive within {} s", bound_ms / 1000),
                    }),
                    true,
                ), // i18n-ignore — a diagnostic; the surface's sentence is translated
            };
        match answer {
            Ok(held) => {
                pass.held += 1;
                pass.fetched_chunks += held.fetched;
                pass.chunks += held.total;
            }
            Err(why) => {
                if ask && (wedged || why.is_unreachable() || why.is_no_open_link()) {
                    away = Some(why.clone());
                }
                let why = match (&away, ask) {
                    (Some(first), false) if first.is_no_open_link() => HoldError::NoOpenLink {
                        text: format!(
                            "not asked: no link to the holder was open this sync ({first})"
                        ),
                    }, // i18n-ignore — a diagnostic
                    (Some(first), false) => HoldError::Failed {
                        text: format!("not asked: the holder was away this sync ({first})"),
                    }, // i18n-ignore — a diagnostic
                    _ => why,
                };
                pass.missing.push((rel.clone(), why));
            }
        }
    }
    pass
}

thread_local! {
    /// ⭐ **Blobs this session has walked whole into this peer's store**, by
    /// `(peer, blob)`, with their chunk count (`B-200` 3). A hold of one of these
    /// reads nothing: before this, every sync re-read every held chunk to decide
    /// it was held, so a sync cost the whole folder, as often as the doorbell's
    /// gap allows.
    ///
    /// ⛔ **Why a session's own walk, and not *the manifest is here*:**
    /// `system/content:ingest` stores an envelope's root BEFORE its chunks and
    /// checks no closure, and [`crate::file_offer::ingest_stream`]
    /// sends the manifest with the last batch, so a write that failed half way can
    /// leave a manifest whose tail is not here. A walk is the only proof we have.
    /// It stays true: we never reclaim a kept file's bytes (`B-200`'s design limits),
    /// and a browser that evicts storage evicts the session's store with it.
    ///
    /// ⛔ **Keyed by FOLDER too** (F-6): a blob walked whole for one folder is
    /// not thereby delivered into another, and a hit here asks nobody.
    static VERIFIED: std::cell::RefCell<std::collections::HashMap<(String, String, Hash), usize>> = Default::default();
}

/// [`hold`], or nothing at all if this session already walked `record`'s blob
/// whole here; a hold that succeeds is remembered.
async fn hold_verified(
    dispatch: &DispatchHandle,
    folder_id: &str,
    record: FileRecord,
    hold: impl std::future::Future<Output = Result<crate::file_offer::Held, HoldError>>,
) -> Result<crate::file_offer::Held, HoldError> {
    let key = (
        dispatch.local_peer_id(),
        folder_id.to_string(),
        record.content,
    );
    if let Some(total) = VERIFIED.with(|v| v.borrow().get(&key).copied()) {
        return Ok(crate::file_offer::Held { fetched: 0, total });
    }
    let held = hold.await?;
    VERIFIED.with(|v| v.borrow_mut().insert(key, held.total));
    Ok(held)
}

/// Is `record`'s blob whole in our own store, **and delivered into this
/// folder** (F-6)? Asks nobody else: the walk is a rebind from our namespace
/// into itself, so a chunk not here is reported, never fetched. Remembered as
/// [`hold_verified`] is.
async fn held_here(
    dispatch: &DispatchHandle,
    folder_id: &str,
    record: &FileRecord,
) -> Result<crate::file_offer::Held, HoldError> {
    use crate::file_offer::{hold_into, Holder};
    let ns = person_files::NAMESPACE;
    if !person_files::is_delivered(dispatch, folder_id, &record.content).await {
        return Err(HoldError::Failed {
            text: "its contents never arrived in this folder".into(), // i18n-ignore — a diagnostic
        });
    }
    hold_verified(dispatch, folder_id, record.clone(), async {
        hold_into(dispatch, Holder::Local, ns, ns, &record.content)
            .await
            .map_err(|e| e.reworded(|e| format!("its bytes are not here ({e})")))
        // i18n-ignore — a diagnostic
    })
    .await
}

/// ⭐ **Does the peer we follow have conflicts open on its copy?** Read off its
/// own share record of the folder ([`crate::share::Share::unsettled`]) — the one
/// record a follower is already granted. Any failure to read it reads *no*: the
/// hold is a courtesy, and the pull that follows answers for itself.
/// ⭐ **F-13 for one pull:** our folder record's rule against theirs, read
/// fresh each sync (a rule changed on either device counts from the next round).
/// Their record unread — away, refused — is a disagreement, never the default:
/// guessing their rule is exactly what F-13 forbids.
pub async fn agreed_rule(
    dispatch: &DispatchHandle,
    folder_id: &str,
    remote: &str,
) -> entity_sdk::revision::PerCallMergeRule {
    let me = dispatch.local_peer_id();
    let ours =
        person_files::read_own_entity(dispatch, &person_files::folder_record_path(&me, folder_id))
            .await
            .ok()
            .flatten()
            .and_then(|e| person_files::Folder::from_entity(&e).ok())
            .and_then(|f| f.merge);
    let theirs = entity_sdk_dispatch::remote_read::read_entity_once(
        dispatch,
        remote,
        &person_files::folder_record_path(remote, folder_id),
    )
    .await
    .ok()
    .flatten()
    .and_then(|e| person_files::Folder::from_entity(&e).ok());
    match &theirs {
        Some(f) => person_files::agreed_rule(ours.as_ref(), f.merge.as_ref(), false),
        None => person_files::agreed_rule(ours.as_ref(), None, true),
    }
}

/// ⭐ **After a pull under `keep-both`** (`B-136` §2): two kinds of copy the
/// kernel made are not the person's to settle.
/// - **`.folder.keep-both-…`** — the folder's own record collided. The copy is
///   dropped and the record at the path stays, which the `deterministic` merge
///   chose identically at every member: one folder has no origin (A6-1), so
///   nobody's label outranks anybody's.
/// - **a file copy whose bytes are the original's** — a collision that changed
///   nothing (F-2 makes equal bytes one record, so this is rare): removed.
async fn settle_keep_both(dispatch: &DispatchHandle, folder_id: &str) {
    let Ok(listing) = person_files::read_own_folder(dispatch, folder_id).await else {
        return;
    };
    let me = dispatch.local_peer_id();
    let prefix = person_files::folder_prefix(&me, folder_id);
    for rel in listing
        .unreadable
        .iter()
        .filter(|rel| person_files::keep_both_original(rel) == Some(LABEL))
    {
        let _ = dispatch.remove(format!("{prefix}{rel}")).await;
    }
    for copy in &listing.files {
        let Some(original) = person_files::keep_both_original(&copy.rel) else {
            continue;
        };
        if listing
            .files
            .iter()
            .any(|f| f.rel == original && f.record.content == copy.record.content)
        {
            let _ = dispatch.remove(format!("{prefix}{}", copy.rel)).await;
        }
    }
}

async fn their_copy_is_unsettled(dispatch: &DispatchHandle, folder_id: &str, remote: &str) -> bool {
    let id = crate::share::Share::folder_share_id(remote, folder_id);
    let path = entity_sdk_convention::app_paths::share_path(
        entity_sdk_convention::app_paths::CONVENTION_NS,
        remote,
        &id,
    );
    // One attempt: with the peer away, the pull that follows says so itself.
    match entity_sdk_dispatch::remote_read::read_entity_once(dispatch, remote, &path).await {
        Ok(Some(entity)) => crate::share::decode_share(&entity, remote).is_ok_and(|s| s.unsettled),
        _ => false,
    }
}

/// ⭐ **Say on our own shares of `folder_id` whether we have conflicts open on
/// it** (`B-136` §3), so a peer following us holds its pull until the person
/// here has settled them. Run after every sync and every resolve; writes only
/// when the answer changed, so a settled folder costs no write.
pub(crate) async fn mark_unsettled(dispatch: &DispatchHandle, folder_id: &str) {
    let me = dispatch.local_peer_id();
    let open =
        match person_files::list_keys(dispatch, None, &conflicts_prefix(&me, folder_id)).await {
            Ok(keys) => keys.iter().any(|k| !k.is_empty() && k != LABEL),
            Err(_) => return,
        };
    let prefix = entity_sdk_convention::app_paths::shares_prefix(
        entity_sdk_convention::app_paths::CONVENTION_NS,
        &me,
    );
    let folder = person_files::folder_prefix(&me, folder_id);
    let Ok(keys) = person_files::list_keys(dispatch, None, &prefix).await else {
        return;
    };
    for key in keys
        .into_iter()
        .filter(|k| !k.is_empty() && !k.contains('/'))
    {
        let path = format!("{prefix}{key}");
        let Ok(Some(entity)) = person_files::read_own_entity(dispatch, &path).await else {
            continue;
        };
        let Ok(share) = crate::share::decode_share(&entity, &me) else {
            continue;
        };
        if !matches!(&share.target, crate::share::ShareTarget::Prefix(p) if *p == folder)
            || share.unsettled == open
        {
            continue;
        }
        match crate::share::share_entity(&share.with_unsettled(open)) {
            Ok(entity) => match dispatch.put(path, entity).await {
                Ok(()) => {
                    tracing::info!(folder_id, open, "folder-sync: marked our share's conflicts")
                }
                Err(e) => tracing::warn!(folder_id, %e, "folder-sync: share not marked"),
            },
            Err(e) => tracing::warn!(folder_id, %e, "folder-sync: share did not encode"),
        }
    }
}

/// Hold one file's bytes here, **read through a member's folder** (`B-189`):
/// `get-request` on the file's path in `files/{folder_id}/` at each of `members`
/// in turn — the grant on that path is the authority — into our own store, from
/// the first that serves it. Whatever we already hold is read here and not asked for.
///
/// ⚠ **Their CURRENT file at `rel`.** A version they have moved past is
/// answered `missing`, as not held (`A-23b-1`): the read road serves what the folder holds now, and an older version's
/// bytes are the versions grant's to serve (`FILES` F-14, H-3, not built).
pub async fn hold(
    dispatch: &DispatchHandle,
    members: &[String],
    folder_id: &str,
    rel: &str,
    record: &FileRecord,
) -> Result<crate::file_offer::Held, HoldError> {
    // The record's size first, free: a file over the limit costs no round trip.
    // `hold_into` checks the manifest's own size too, which is the authority.
    crate::file_offer::admit_received(record.size)?;
    if members.is_empty() {
        return held_here(dispatch, folder_id, record).await;
    }
    // ⭐ **Delivered into this folder already** (F-6) — placed here, or fetched
    // before — is our own walk, and asks nobody: the member need not hold it at
    // this path (our own new file, a keep-both copy named here), and asking
    // would only prove what the ledger already says.
    if person_files::is_delivered(dispatch, folder_id, &record.content).await {
        if let Ok(held) = held_here(dispatch, folder_id, record).await {
            return Ok(held);
        }
    }
    let mut last = HoldError::Failed {
        text: String::new(),
    };
    // A member with no link open was not asked (`B-352`): its *not asked* is the
    // answer only while no member has been.
    let mut asked = false;
    for remote in members {
        match hold_from(dispatch, remote, folder_id, rel, record).await {
            Ok(held) => return Ok(held),
            Err(why) if why.is_no_open_link() => {
                if !asked {
                    last = why;
                }
            }
            Err(why) => {
                asked = true;
                last = why;
            }
        }
    }
    Err(last)
}

/// [`hold_from_unmarked`], and on success **the bytes are delivered into
/// `folder_id`** (F-6): the member whose version named them served them.
async fn hold_from(
    dispatch: &DispatchHandle,
    remote: &str,
    folder_id: &str,
    rel: &str,
    record: &FileRecord,
) -> Result<crate::file_offer::Held, HoldError> {
    let held = hold_from_unmarked(dispatch, remote, folder_id, rel, record).await?;
    person_files::mark_delivered(dispatch, folder_id, &record.content).await?;
    Ok(held)
}

async fn hold_from_unmarked(
    dispatch: &DispatchHandle,
    remote: &str,
    folder_id: &str,
    rel: &str,
    record: &FileRecord,
) -> Result<crate::file_offer::Held, HoldError> {
    use crate::file_offer::{hold_into, Holder};
    let path = person_files::file_path(remote, folder_id, rel);
    let source = Holder::File {
        peer: remote,
        path: &path,
        blob: record.content,
    };
    match hold_into(
        dispatch,
        source,
        "",
        person_files::NAMESPACE,
        &record.content,
    )
    .await
    {
        Ok(held) => Ok(held),
        // ⭐ **Our path is not always theirs.** A merge that keeps both sides binds
        // their version under a new name here (`….keep-both-…`), and they may have
        // renamed since. So ask which of THEIR paths holds this blob now, and read
        // it through that one — the grant still decides; nothing is asked by hash.
        Err(why) if why.is_not_served() => {
            let theirs = person_files::read_peer_folder(dispatch, remote, folder_id)
                .await
                .map_err(|_| why.clone())?;
            let Some(at) = theirs
                .files
                .iter()
                .find(|f| f.record.content == record.content)
            else {
                return Err(why);
            };
            let path = person_files::file_path(remote, folder_id, &at.rel);
            let source = Holder::File {
                peer: remote,
                path: &path,
                blob: record.content,
            };
            hold_into(
                dispatch,
                source,
                "",
                person_files::NAMESPACE,
                &record.content,
            )
            .await
        }
        Err(why) => Err(why),
    }
}

// ---------------------------------------------------------------------------
// The last answer, in the tree — so every surface repaints off a subscription
// ---------------------------------------------------------------------------
/// `app/entity-browser/folder-sync-status` — what the last sync of one kept
/// folder found.
pub(crate) const STATUS_TYPE: &str = "app/entity-browser/folder-sync-status";

/// [`SyncReport`], reduced to what a surface says. **Written only when it
/// changes**, so a folder that stays current costs no write per sync — which is
/// why its one time is [`Status::since`], when the state began, and never a
/// *last checked* (one write per sync, every 30 s, per member).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Status {
    /// ⛔ **The only field a surface may say *kept* from**: the folder has
    /// landed at least once and every file it lists has its bytes here.
    pub kept: bool,
    pub current: bool,
    /// Has one pull ever reached the owner? Carried forward, so a folder synced
    /// yesterday with the owner away today is *kept, not current* — and a folder
    /// nothing ever reached is neither.
    pub landed: bool,
    pub files: u64,
    pub held: u64,
    /// Files whose bytes are not here.
    pub missing: Vec<String>,
    /// Why the pull did not bring us level, when it did not (`F3`).
    pub why: Option<String>,
    /// ⭐ The pull was HELD: the peer we follow has conflicts open on its copy
    /// (`B-136` §3). Not *away*, and not *current*.
    pub waiting: bool,
    /// ⭐ The other member was reached, holds the folder, and has never
    /// versioned it, so it has nothing to pull (`B-214`). Not *away*: a person
    /// told *couldn't reach* would look for a network fault that is not there.
    pub unversioned: bool,
    /// ⭐ **When this [`Status::state`] began**, ms since the epoch, this peer's
    /// clock — carried forward while the state stays the same
    /// ([`Status::carried_from`]), so *In sync with Ana since 14:02* and
    /// *Couldn't reach Ana since 14:02* cost no write a sync that changed
    /// nothing would not have made. *Since* is the truthful word: every sync
    /// from then on found the same state, or it would have been reset.
    ///
    /// ⛔ `None` on a record from before the field, and **left `None` while that
    /// state lasts**: the state began at some time we never recorded, and the
    /// first sync after the upgrade is not it. A surface says the sentence
    /// without a time rather than a time that is false.
    pub since: Option<u64>,
    /// ⭐ **Why the last pull did not bring us level, as a kind** (`AUDIT-2026-11-30-c`
    /// W1): *couldn't reach them* was said about a member who was reached and
    /// refused, and about one who no longer holds the folder. `None` when the pull
    /// did not fail, and on a record from before the field — which still reads
    /// *away*, as it always did, until the next sync rewrites it.
    pub failure: Option<Failure>,
}

/// What kind of failure a pull's [`PullOutcome`] was — the one fact each
/// not-level sentence is chosen by. ⛔ **[`Failure::Unreachable`] only on
/// evidence that no answer came back**; an unknown failure is
/// [`Failure::Failed`], whose sentence is true whatever the cause was (`D27`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// No answer: the dial or the remote fetch never landed.
    Unreachable,
    /// They answered, and did not grant this peer the folder (401/403).
    Refused,
    /// They answered that they have no such folder (`remote_empty`).
    Gone,
    /// Anything else, with its reason in [`Status::why`].
    Failed,
}

impl Failure {
    pub fn as_str(self) -> &'static str {
        match self {
            Failure::Unreachable => "unreachable",
            Failure::Refused => "refused",
            Failure::Gone => "gone",
            Failure::Failed => "failed",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        [
            Failure::Unreachable,
            Failure::Refused,
            Failure::Gone,
            Failure::Failed,
        ]
        .into_iter()
        .find(|f| f.as_str() == s)
    }

    /// The kind of one pull's failure, or `None` when it did not fail.
    pub fn of(pull: &PullOutcome, remote_unversioned: bool) -> Option<Self> {
        match pull {
            PullOutcome::Refused(why) => Some(Failure::of_reason(why)),
            PullOutcome::RemoteEmpty if !remote_unversioned => Some(Failure::Gone),
            _ => None,
        }
    }

    /// ⚠ Read off the reason TEXT, because `revision:pull` reports every remote
    /// failure as one `502 remote_fetch_failed` and only its message tells them
    /// apart (`person_files::pull_folder`). The message is
    /// `revision/fetch on {peer}: status={n} {code}` when the remote ANSWERED,
    /// and `revision/fetch on {peer}: {error}` when the fetch never landed
    /// (`entity-core-rust` `extensions/revision` `pull`).
    fn of_reason(why: &str) -> Self {
        let denied = ["status=401", "status=403", "status 401", "status 403"];
        if denied.iter().any(|d| why.contains(d)) {
            Failure::Refused
        } else if entity_sdk_dispatch::remote_read::is_unreachable(why)
            || why
                .split_once("revision/fetch on ")
                .is_some_and(|(_, rest)| !rest.contains("status="))
        {
            Failure::Unreachable
        } else {
            Failure::Failed
        }
    }
}

impl Status {
    /// The one word a line, a gate and [`Status::since`] agree on. ⛔ The
    /// carry and the renderer read the SAME function, so *since* cannot be kept
    /// across a change a person would read as a different state.
    pub fn state(&self) -> &'static str {
        match self {
            // Held before the folder ever landed is still waiting, not missing,
            // when every file it lists is here.
            s if s.waiting && s.missing.is_empty() => "waiting",
            s if !s.kept => "missing",
            // Reached, and nothing to pull: not a network fault (`B-214`).
            s if !s.current && s.unversioned => "unversioned",
            // ⛔ *Away* only when nothing answered — or on an old record that
            // never said (W1).
            s if !s.current => match s.failure {
                Some(Failure::Refused) => "refused",
                Some(Failure::Gone) => "gone",
                Some(Failure::Failed) => "failed",
                Some(Failure::Unreachable) | None => "away",
            },
            _ => "current",
        }
    }

    /// This status, with [`Status::since`] carried from `before` when the state
    /// is the same and set to `now` when it is not (or when nothing came before).
    pub fn carried_from(self, before: Option<&Status>, now: u64) -> Self {
        let since = match before {
            Some(b) if b.state() == self.state() => b.since,
            _ => Some(now),
        };
        Status { since, ..self }
    }

    /// The status after `report`, given the one recorded before it.
    pub fn after(report: &SyncReport, before: Option<&Status>) -> Self {
        let landed = report.current() || before.is_some_and(|b| b.landed);
        Status {
            kept: landed && report.all_held(),
            landed,
            ..Status::of(report)
        }
    }

    fn of(report: &SyncReport) -> Self {
        let why = match &report.pull {
            PullOutcome::Refused(why) => Some(why.clone()),
            PullOutcome::RemoteEmpty if report.remote_unversioned => Some(
                "the other peer has this folder with versions off, so it has nothing to pull"
                    .into(),
            ), // i18n-ignore — a diagnostic carried into a sentence that is translated
            PullOutcome::RemoteEmpty => Some("the other peer no longer has this folder".into()), // i18n-ignore — a diagnostic carried into a sentence that is translated
            PullOutcome::Held(why) => Some(why.clone()),
            _ => report.unlisted.clone(),
        };
        Status {
            kept: report.kept(),
            current: report.current(),
            landed: report.current(),
            files: report.files as u64,
            held: report.held as u64,
            missing: report.missing.iter().map(|(rel, _)| rel.clone()).collect(),
            why,
            waiting: matches!(report.pull, PullOutcome::Held(_)),
            unversioned: report.remote_unversioned,
            since: None,
            failure: Failure::of(&report.pull, report.remote_unversioned),
        }
    }

    pub fn to_entity(&self) -> Result<Entity, String> {
        use entity_ecf::integer;
        let mut fields = vec![
            (text("kept"), Value::Bool(self.kept)),
            (text("held"), integer(self.held as i64)),
            (text("files"), integer(self.files as i64)),
            (text("landed"), Value::Bool(self.landed)),
            (text("current"), Value::Bool(self.current)),
            (
                text("missing"),
                Value::Array(self.missing.iter().map(|m| text(m.clone())).collect()),
            ),
        ];
        if let Some(why) = &self.why {
            fields.push((text("why"), text(why.clone())));
        }
        // Emitted only when true: a record from before the field reads the same.
        if self.waiting {
            fields.push((text("waiting"), Value::Bool(true)));
        }
        if self.unversioned {
            fields.push((text("unversioned"), Value::Bool(true)));
        }
        if let Some(since) = self.since {
            fields.push((text("since"), integer(since as i64)));
        }
        if let Some(failure) = self.failure {
            fields.push((text("failure"), text(failure.as_str())));
        }
        Entity::new(STATUS_TYPE, to_ecf(&Value::Map(fields))).map_err(|e| e.to_string())
    }

    pub fn from_entity(entity: &Entity) -> Option<Self> {
        if entity.entity_type != STATUS_TYPE {
            return None;
        }
        let value: Value = ciborium::from_reader(entity.data.as_slice()).ok()?;
        let map = value.as_map()?;
        let get = |key: &str| {
            map.iter()
                .find(|(k, _)| k.as_text() == Some(key))
                .map(|(_, v)| v)
        };
        let int = |key: &str| {
            get(key)
                .and_then(|v| v.as_integer())
                .and_then(|i| u64::try_from(i128::from(i)).ok())
        };
        Some(Status {
            kept: get("kept")?.as_bool()?,
            current: get("current")?.as_bool()?,
            landed: get("landed").and_then(|v| v.as_bool()).unwrap_or(false),
            files: int("files")?,
            held: int("held")?,
            missing: get("missing")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|m| m.as_text().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default(),
            why: get("why").and_then(|v| v.as_text().map(str::to_string)),
            waiting: get("waiting").and_then(|v| v.as_bool()).unwrap_or(false),
            unversioned: get("unversioned")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            since: int("since"),
            failure: get("failure")
                .and_then(|v| v.as_text())
                .and_then(Failure::parse),
        })
    }
}

/// Where the subscription engine binds each remote subscription to our tree
/// (`EXTENSION-SUBSCRIPTION`; `/{local}/system/subscription/{id}`). Watched, not
/// read: a new one is when a peer started following something of ours.
pub(crate) fn subscribers_prefix(peer_id: &str) -> String {
    format!("/{peer_id}/system/subscription/")
}

/// The prefix a surface subscribes for [`status`] (`D27`).
pub fn status_prefix(peer_id: &str) -> String {
    entity_sdk_convention::app_paths::folder_sync_status_prefix(
        entity_sdk_convention::app_paths::CONVENTION_NS,
        peer_id,
    )
}

/// `fut`, or `None` if `ms` passes first.
pub async fn within<F: std::future::Future>(ms: u32, fut: F) -> Option<F::Output> {
    use std::future::Future as _;
    use std::task::Poll;
    let mut fut = std::pin::pin!(fut);
    let mut timer = std::pin::pin!(entity_sdk_dispatch::dispatch_handle::delay_ms(ms));
    std::future::poll_fn(|cx| {
        if let Poll::Ready(v) = fut.as_mut().poll(cx) {
            return Poll::Ready(Some(v));
        }
        if timer.as_mut().poll(cx).is_ready() {
            return Poll::Ready(None);
        }
        Poll::Pending
    })
    .await
}

/// ⭐ **What a doorbell watches: the other peer's HEAD of the folder** —
/// `system/revision/{H}/head`, FILES F-11's realization row (*"`subscribe` on the
/// other side's `system/revision/{H}/head`"*). It changes once per version, which
/// is exactly when there is something to pull. Our shares grant it beside the
/// prefix (`Share::grants`); a holder following F-11 grants only it, and a
/// doorbell on the prefix was refused there (`crossimpl_workbench_folder`).
pub(crate) fn doorbell_pattern(folder_id: &str, remote: &str) -> String {
    person_files::revision_head_path(remote, &person_files::folder_prefix(remote, folder_id))
}

/// One conflicted path, as the engine recorded it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conflict {
    /// Inside the folder, as a file's name is (F-2).
    pub path: String,
    /// Our record's entity hash, and theirs. `None` is a side that deleted it.
    pub ours: Option<Hash>,
    pub theirs: Option<Hash>,
    /// The folder's revision prefix, and the version each side was read from —
    /// ours our head when we merged (`version_local`), theirs the one merged in.
    /// A side is READ through its version (`B-185`): since A-67 CONTENT
    /// a hash named alone admits nothing, and the side the merge displaced is
    /// bound only in that version's snapshot.
    pub prefix: String,
    pub ours_version: Hash,
    pub theirs_version: Hash,
}

/// Where the engine keeps a folder's open conflicts — through **its own**
/// `prefix_hash`, so this cannot drift from where they were written.
pub fn conflicts_prefix(me: &str, folder_id: &str) -> String {
    let ph = entity_revision::prefix_hash(&person_files::folder_prefix(me, folder_id));
    format!("/{me}/system/revision/{ph}/conflicts/")
}

/// Which version of a conflicted file the person keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Ours,
    Theirs,
    /// ⭐ Ours at the path, theirs written beside it as a conflict copy
    /// ([`conflict_copy_name`]) — `B-136`. Against a delete there is only one
    /// file to keep, so it keeps that one.
    Both,
}

/// ⭐ **The person picked** — `system/revision:resolve` with the chosen side's
/// entity hash, then `commit` (§4.4.5: resolve binds and records no version;
/// *"the caller SHOULD commit"*), so a later pull from us carries the choice.
/// Keeping theirs holds its bytes, so the choice is a file that opens, not a
/// name.
///
/// Both hashes come from the conflict record, and both entities are already in
/// our store — ours was our own binding, theirs arrived with the pull — so
/// nothing is read from the other peer except, for theirs, bytes not held yet.
/// A side that deleted the file (`None`) resolves by unbinding it.
///
/// Returns the conflict copy's name when [`Side::Both`] wrote one. The copy is
/// an ordinary file write, put **before** the commit, so it travels with it.
pub async fn resolve(
    dispatch: &DispatchHandle,
    folder_id: &str,
    members: &[String],
    conflict: &Conflict,
    side: Side,
    copy_label: &str,
) -> Result<Option<String>, String> {
    let me = dispatch.local_peer_id();
    let side = match (side, conflict.ours, conflict.theirs) {
        (Side::Both, None, _) => Side::Theirs,
        (Side::Both, _, None) => Side::Ours,
        (s, _, _) => s,
    };
    let mut copy = None;
    if side == Side::Both {
        let theirs = conflict.theirs.expect("Both keeps two sides");
        let entity = side_entity(dispatch, &conflict.prefix, conflict.theirs_version, theirs)
            .await?
            .ok_or("this peer no longer holds their version")?;
        if let Ok(person_files::Record::File(record)) = person_files::read_record(&entity) {
            hold(dispatch, members, folder_id, &conflict.path, &record).await?;
        }
        let taken: std::collections::BTreeSet<String> =
            person_files::read_own_folder(dispatch, folder_id)
                .await
                .map_err(|e| e.to_string())?
                .files
                .into_iter()
                .map(|f| f.rel)
                .collect();
        let name = conflict_copy_name(&conflict.path, copy_label, |n| taken.contains(n));
        dispatch
            .put(person_files::file_path(&me, folder_id, &name), entity)
            .await?;
        copy = Some(name);
    }
    let chosen = match side {
        Side::Ours | Side::Both => conflict.ours,
        Side::Theirs => conflict.theirs,
    };
    resolve_to(dispatch, folder_id, &conflict.path, chosen).await?;
    if chosen.is_some() {
        let bound = person_files::read_own_entity(
            dispatch,
            &person_files::file_path(&me, folder_id, &conflict.path),
        )
        .await?;
        if let Some(Ok(person_files::Record::File(record))) =
            bound.as_ref().map(person_files::read_record)
        {
            hold(dispatch, members, folder_id, &conflict.path, &record).await?;
        }
    }
    mark_unsettled(dispatch, folder_id).await;
    Ok(copy)
}

/// The name a conflict copy gets: `notes.txt` → `notes (conflict copy).txt`,
/// then `(conflict copy 2)`, … past any name `taken` says is in use. **The
/// extension stays last**, so the copy opens in the same app — the thing the
/// kernel's own `{path}.keep-both-{hex}` breaks (arch `A-147`). A dotfile or a
/// name without one gets the tag at the end.
pub(crate) fn conflict_copy_name(path: &str, label: &str, taken: impl Fn(&str) -> bool) -> String {
    let (dir, file) = match path.rsplit_once('/') {
        Some((d, f)) => (format!("{d}/"), f),
        None => (String::new(), path),
    };
    let (stem, ext) = match file.rfind('.') {
        Some(i) if i > 0 => (&file[..i], &file[i..]),
        _ => (file, ""),
    };
    (1..)
        .map(|n| {
            if n == 1 {
                format!("{dir}{stem} ({label}){ext}")
            } else {
                format!("{dir}{stem} ({label} {n}){ext}")
            }
        })
        .find(|c| !taken(c))
        .expect("an unbounded range finds a free name")
}

/// One side of a conflict, read for comparing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    pub size: u64,
    /// The bytes as text, when they are text and small enough to show.
    pub text: Option<String>,
}

/// Both sides of one conflict, for the person to compare (`B-136`). `None` on
/// a side is a side that deleted the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Comparison {
    pub mine: Option<Version>,
    pub theirs: Option<Version>,
    /// The line diff, folded to its context — present when both sides are text
    /// and the changed middle is within [`crate::line_diff::MAX_CELLS`].
    pub diff: Option<Vec<crate::line_diff::Row>>,
}

/// Text past this is shown by size only.
pub(crate) const MAX_COMPARE_BYTES: u64 = 1 << 20;

/// ⭐ **Read both versions of a conflicted file** — by the hashes the conflict
/// names, from our own store, so it answers on either arm and never depends on
/// which side the merge put at the path. Theirs is HELD first (fetched from the
/// peer we follow if its bytes are not here yet), which is also what *keep
/// theirs* would need.
pub async fn compare(
    dispatch: &DispatchHandle,
    members: &[String],
    conflict: &Conflict,
) -> Result<Comparison, String> {
    let me = dispatch.local_peer_id();
    let folder_id = crate::share::person_folder_id(&conflict.prefix, &me)
        .ok_or("the conflict is not in one of our folders")?;
    let mine = version(
        dispatch,
        None,
        folder_id,
        &conflict.prefix,
        &conflict.path,
        conflict.ours_version,
        conflict.ours,
    )
    .await?;
    let theirs = version(
        dispatch,
        Some(members),
        folder_id,
        &conflict.prefix,
        &conflict.path,
        conflict.theirs_version,
        conflict.theirs,
    )
    .await?;
    let diff = match (
        mine.as_ref().and_then(|v| v.text.as_deref()),
        theirs.as_ref().and_then(|v| v.text.as_deref()),
    ) {
        (Some(a), Some(b)) => {
            crate::line_diff::diff(a, b).map(|d| crate::line_diff::collapse(d, 3))
        }
        _ => None,
    };
    Ok(Comparison { mine, theirs, diff })
}

async fn version(
    dispatch: &DispatchHandle,
    from: Option<&[String]>,
    folder_id: &str,
    prefix: &str,
    rel: &str,
    at: Hash,
    hash: Option<Hash>,
) -> Result<Option<Version>, String> {
    let Some(hash) = hash else { return Ok(None) };
    let entity = side_entity(dispatch, prefix, at, hash)
        .await?
        .ok_or("this peer no longer holds that version")?;
    let person_files::Record::File(record) =
        person_files::read_record(&entity).map_err(|e| e.to_string())?
    else {
        return Err("that version is not a file".into());
    };
    if let Some(members) = from {
        hold(dispatch, members, folder_id, rel, &record).await?;
    }
    version_of(dispatch, folder_id, &record).await.map(Some)
}

/// How far back [`side_entity`] looks for a conflict's version. A conflict names
/// our head when we merged and the version merged in, so both sit at the top of
/// the folder's history unless it was committed this many times since.
const SIDE_DEPTH: usize = 256;

/// ⛔ **One side of a conflict, read through the VERSION that holds it** (`B-185`).
///
/// Was `system/content:get` by the record's hash, which served any hash the store
/// held. Since A-67 CONTENT a hash answers only at a
/// leaf its namespace binds, and a file record is a tree entity: never in a
/// content namespace, and the side the merge displaced is bound nowhere in the
/// live tree. Compare and Keep both answered *no longer holds that version* for a
/// version sitting in our own store.
///
/// The admitted read is `system/revision:fetch-entities` against a **snapshot**
/// the folder's history holds. The snapshot of a version is in its revision
/// entry, which `fetch` carries (`included`) for the versions it walks.
async fn side_entity(
    dispatch: &DispatchHandle,
    prefix: &str,
    at: Hash,
    hash: Hash,
) -> Result<Option<Entity>, String> {
    let fetched = dispatch
        .execute(
            "system/revision".into(),
            "fetch".into(),
            entity_sdk::revision::build_fetch_params(prefix.to_string(), Some(SIDE_DEPTH), None),
            Default::default(),
        )
        .await?;
    if fetched.status >= 400 {
        return Err(format!(
            "the folder's history could not be read: status {}",
            fetched.status
        ));
    }
    let fetched =
        entity_sdk::revision::decode_fetch_result(&fetched.result).map_err(|e| e.to_string())?;
    let Some(entry) = fetched
        .included
        .get(&at)
        .and_then(entity_revision::dag::decode_revision_entry)
    else {
        return Ok(None);
    };
    let found = dispatch
        .execute(
            "system/revision".into(),
            "fetch-entities".into(),
            entity_sdk::revision::build_fetch_entities_params(
                prefix.to_string(),
                entry.root,
                vec![hash],
            ),
            Default::default(),
        )
        .await?;
    if found.status >= 400 {
        return Err(format!(
            "that version could not be read: status {}",
            found.status
        ));
    }
    let mut found = entity_sdk::revision::decode_fetch_entities_result(&found.result)
        .map_err(|e| e.to_string())?;
    Ok(found.included.remove(&hash))
}

async fn version_of(
    dispatch: &DispatchHandle,
    folder_id: &str,
    record: &FileRecord,
) -> Result<Version, String> {
    let text = if record.size <= MAX_COMPARE_BYTES {
        let bytes = person_files::read_bytes(dispatch, folder_id, record).await?;
        String::from_utf8(bytes).ok().filter(|t| !t.contains('\0'))
    } else {
        None
    };
    Ok(Version {
        size: record.size,
        text,
    })
}

// ---------------------------------------------------------------------------
// Keep-both copies (`B-136` §2) — two files where a conflict would have been
// ---------------------------------------------------------------------------
/// `(original, copy)` for every keep-both copy in a folder whose original is
/// still there — what the person is asked to look at. A copy whose original was
/// since deleted or renamed is just a file.
pub fn keep_both_pairs(files: &[person_files::FolderFile]) -> Vec<(String, String)> {
    files
        .iter()
        .filter_map(|f| {
            let original = person_files::keep_both_original(&f.rel)?;
            files
                .iter()
                .any(|o| o.rel == original)
                .then(|| (original.to_string(), f.rel.clone()))
        })
        .collect()
}

/// Both files of a pair, for the person to compare — both are in our own store
/// (the copy is an ordinary binding), so nothing is fetched.
pub async fn compare_copies(
    dispatch: &DispatchHandle,
    folder_id: &str,
    original: &str,
    copy: &str,
) -> Result<Comparison, String> {
    let listing = person_files::read_own_folder(dispatch, folder_id)
        .await
        .map_err(|e| e.to_string())?;
    let record = |rel: &str| {
        listing
            .files
            .iter()
            .find(|f| f.rel == rel)
            .map(|f| f.record.clone())
    };
    let (Some(a), Some(b)) = (record(original), record(copy)) else {
        return Err("one of the two files is no longer here".into());
    };
    let (mine, theirs) = (
        version_of(dispatch, folder_id, &a).await?,
        version_of(dispatch, folder_id, &b).await?,
    );
    let diff = match (mine.text.as_deref(), theirs.text.as_deref()) {
        (Some(x), Some(y)) => {
            crate::line_diff::diff(x, y).map(|d| crate::line_diff::collapse(d, 3))
        }
        _ => None,
    };
    Ok(Comparison {
        mine: Some(mine),
        theirs: Some(theirs),
        diff,
    })
}

/// ⭐ **Keep one file of a pair**: the copy's bytes moved to the original's name
/// (`keep_copy`), or the original kept; either way the copy is removed. Two
/// ordinary versioned writes, so the choice travels to every device.
pub async fn keep_one_copy(
    dispatch: &DispatchHandle,
    folder_id: &str,
    original: &str,
    copy: &str,
    keep_copy: bool,
) -> Result<(), String> {
    let me = dispatch.local_peer_id();
    let copy_path = person_files::file_path(&me, folder_id, copy);
    if keep_copy {
        let entity = person_files::read_own_entity(dispatch, &copy_path)
            .await
            .map_err(|e| e.to_string())?
            .ok_or("the other version is no longer here")?;
        dispatch
            .put(person_files::file_path(&me, folder_id, original), entity)
            .await?;
    }
    dispatch.remove(copy_path).await.map_err(String::from)
}

/// Bind `resolved` at `path` inside the folder (or unbind it for `None`),
/// clear the conflict there, and commit the folder so the choice is a version.
async fn resolve_to(
    dispatch: &DispatchHandle,
    folder_id: &str,
    path: &str,
    resolved: Option<Hash>,
) -> Result<(), String> {
    let me = dispatch.local_peer_id();
    let prefix = person_files::folder_prefix(&me, folder_id);
    let result = dispatch
        .execute(
            "system/revision".into(),
            "resolve".into(),
            entity_sdk::revision::build_resolve_params(prefix.clone(), path.to_string(), resolved),
            Default::default(),
        )
        .await?;
    if result.status >= 400 {
        return Err(format!("resolve refused: status {}", result.status));
    }
    let committed = dispatch
        .execute(
            "system/revision".into(),
            "commit".into(),
            entity_sdk::revision::build_prefix_params("system/revision/commit-params", prefix),
            Default::default(),
        )
        .await?;
    if committed.status >= 400 {
        return Err(format!(
            "the choice was made but not recorded: commit status {}",
            committed.status
        ));
    }
    Ok(())
}

/// Record what `report`, a run with `remote`, means given what was recorded
/// for that member before, and return it. No write when nothing changed.
async fn record(
    dispatch: &DispatchHandle,
    folder_id: &str,
    remote: &str,
    report: &SyncReport,
) -> Status {
    let path = entity_sdk_convention::app_paths::folder_sync_status_path(
        entity_sdk_convention::app_paths::CONVENTION_NS,
        &dispatch.local_peer_id(),
        folder_id,
        remote,
    );
    let before = person_files::read_own_entity(dispatch, &path)
        .await
        .ok()
        .flatten()
        .and_then(|e| Status::from_entity(&e));
    let status = Status::after(report, before.as_ref())
        .carried_from(before.as_ref(), crate::share::now_epoch_ms());
    if before.as_ref() != Some(&status) {
        if let Ok(entity) = status.to_entity() {
            if let Err(e) = dispatch.put(path, entity).await {
                tracing::debug!(folder_id, %e, "folder-sync: status not recorded");
            }
        }
    }
    status
}

// ---------------------------------------------------------------------------
// One sync at a time per folder, whoever asked
// ---------------------------------------------------------------------------
thread_local! {
    static RUNNING: std::cell::RefCell<std::collections::BTreeSet<String>> = Default::default();
    /// Every surface that renders [`is_syncing`] ([`watch_syncing`]).
    static RUNNING_WATCHERS: std::cell::RefCell<Vec<Box<dyn Fn() -> bool>>> = Default::default();
}

/// Is a sync of this folder running now? The *Sync now* control says so rather
/// than starting a second.
///
/// ⛔ **A render that reads this must [`watch_syncing`]** (`D27`): it is memory,
/// not the tree, so no subscription fires when it changes. Measured 2026-11-14
/// (`e2e-webrtc-shared-folder` 12k/13): a doorbell sync that changed files
/// rebuilt B's File Manager mid-sync, the sync then ended with its status
/// unchanged — which writes nothing — and *Syncing…* stayed on a disabled
/// button for good. Before the doorbell nearly every sync was a *Sync now*
/// press, whose own completion repainted, which is what hid it.
pub fn is_syncing(folder_id: &str) -> bool {
    RUNNING.with(|r| r.borrow().contains(folder_id))
}

/// Call `watcher` whenever any folder's sync starts or ends, until it answers
/// `false` (its surface is gone) — the app's `watch_syncing` marks a window
/// with it.
pub fn on_syncing_changed(watcher: impl Fn() -> bool + 'static) {
    RUNNING_WATCHERS.with(|w| w.borrow_mut().push(Box::new(watcher)));
}

/// How many [`on_syncing_changed`] watchers are held — for the app's test that
/// a closed window's is dropped.
#[cfg(any(test, feature = "test-rig"))]
pub fn syncing_watchers() -> usize {
    RUNNING_WATCHERS.with(|w| w.borrow().len())
}

#[cfg(any(test, feature = "test-rig"))]
pub fn set_running_for_test(folder_id: &str, on: bool) -> bool {
    set_running(folder_id, on)
}

fn set_running(folder_id: &str, on: bool) -> bool {
    let changed = RUNNING.with(|r| {
        let mut r = r.borrow_mut();
        if on {
            r.insert(folder_id.to_string())
        } else {
            r.remove(folder_id)
        }
    });
    if changed {
        RUNNING_WATCHERS.with(|w| {
            let mut w = w.borrow_mut();
            w.retain(|still| still());
        });
    }
    changed
}

/// [`sync_member`], **at most one per folder at once**, with its answer recorded:
/// two remotes' pulls into one prefix never overlap.
pub async fn sync_member_once<R>(
    dispatch: &DispatchHandle,
    folder_id: &str,
    remote: &str,
    renew: R,
    hold: Hold,
) -> Option<(SyncReport, Status)>
where
    R: std::future::Future<Output = Result<String, String>>,
{
    guarded(
        dispatch,
        folder_id,
        remote,
        sync_member(dispatch, folder_id, remote, renew, hold),
    )
    .await
}

async fn guarded(
    dispatch: &DispatchHandle,
    folder_id: &str,
    remote: &str,
    run: impl std::future::Future<Output = SyncReport>,
) -> Option<(SyncReport, Status)> {
    if !set_running(folder_id, true) {
        return None;
    }
    // ⛔ **A sync that never finishes must not stop the folder syncing for good.**
    // Measured 2026-11-13 (1000-file gate, after the edits had landed): B's sync
    // awaited something that never answered, the folder read *Syncing…* for
    // 30+ minutes with no traffic, and this guard was never released. Abandoning
    // it is safe: every step is idempotent and the next sync resumes versioning
    // (`person_files::PullVersioning`). The cause is not yet found (`B-123`).
    let Some(report) = within(SYNC_GIVE_UP_MS, run).await else {
        tracing::warn!(
            folder_id,
            give_up_ms = SYNC_GIVE_UP_MS,
            "folder-sync: a sync did not finish; abandoned so the next one can run"
        );
        set_running(folder_id, false);
        return None;
    };
    let status = record(dispatch, folder_id, remote, &report).await;
    set_running(folder_id, false);
    Some((report, status))
}

/// How long one sync of one folder may run before it is abandoned. A first sync
/// of 1000 small files took 16.5 s in a browser and a 15 MB file well under a
/// minute; this is for a sync that is waiting on nothing.
const SYNC_GIVE_UP_MS: u32 = 10 * 60 * 1000;

/// How often a kept folder is synced in the background, and how soon after
/// boot or a new keep. Slow is acceptable (the operator's ruling); a person who
/// wants it now presses *Sync now*. **Since `B-152` this is the FALLBACK**: the
/// doorbell below brings one folder's sync forward when the other side writes,
/// and the timer is what still runs when the doorbell cannot (the Worker arm, a
/// refused or lost subscription, a direction a transport does not deliver).
/// ⛔ **Since `B-320` it never dials** (FILES A13-1): it reaches only a member
/// whose link is open ([`RunCause::Timer`]).
const SYNC_EVERY_MS: f64 = 30_000.0;

/// How soon after boot or a new keep the first background sync runs.
pub const FIRST_SYNC_MS: f64 = 3_000.0;

/// ⭐ **The doorbell's two bounds** (`B-152`). A ring waits `SETTLE` for the
/// writes behind it — one file is several entities, and the first notification
/// arrives before the last is written — and one folder's doorbell syncs start at
/// least `MIN_GAP` apart, however often it rings. Rings in between coalesce into
/// the next one, so a burst of writes is a sync or two, never a storm.
const DOORBELL_SETTLE_MS: f64 = 300.0;

const DOORBELL_MIN_GAP_MS: f64 = 1_500.0;

/// A subscribe that has not answered in this long is given up (and asked again
/// after the next sync that reaches them), so it can never hold a sync back.
const DOORBELL_ASK_GIVE_UP_MS: u32 = 10_000;

/// Where one kept folder's doorbell is.
enum BellState {
    /// Known, not asked: the subscribe needs a connection to them, so it waits
    /// for a sync that reached them.
    Idle,
    /// A sync reached them; the next tick asks.
    Wanted,
    Asking,
    /// Held. Dropping it unsubscribes (`L1SubscriptionHandle`'s `Drop`).
    /// Boxed: the handle is most of the enum's size, and only this variant holds one.
    Ringing {
        _handle: Box<entity_sdk::subscription::L1SubscriptionHandle>,
    },
    /// Refused, failed or lost: asked again after the next sync that reaches
    /// them. The timer covers the gap.
    Deaf,
    /// This arm has no remote subscribe (the Worker arm): the timer alone.
    Unavailable,
}

/// ⭐⭐ **Why a run starts — and so whether it may dial** (FILES Amendment 13,
/// `B-320`). Before, start-up, a member change and the 30 s timer were one
/// `everything()` pass that nothing could tell apart: on the page the reach
/// window refused all three after a reload (D4), and B, with no limit, dialed
/// every member every 30 s (D5).
///
/// - **May dial**, and the host's own limit is lifted for it
///   ([`port::HostPeer::arm_dial`](crate::port::HostPeer::arm_dial)):
///   [`Startup`](Self::Startup), [`Changed`](Self::Changed) — data exchange's
///   triggers (DX §6.6), and *no host limit refuses one* (A13-1's last sentence).
/// - **Over a link already open**: [`ConnectionEvent`](Self::ConnectionEvent)
///   (a member's link just opened), [`Doorbell`](Self::Doorbell) (a subscription
///   rang), [`Timer`](Self::Timer) — which skips any member whose link is not
///   open, and so never dials (A13-1's first sentence).
///
/// ⚠ **Between runs, not inside one** (DX §19-4): a link that drops mid-run is
/// re-dialed by the kernel on the run's next request; no dispatch mode refuses
/// instead yet (`K-82`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RunCause {
    /// The loop's first run on this peer (A10-1's restart rule).
    Startup,
    /// A member record came or went, or a member subscribed to our head.
    Changed,
    /// A member's link opened (the kernel's liveness record).
    ConnectionEvent,
    /// A member's head changed and its doorbell rang.
    Doorbell,
    /// The fallback re-read, over open links only.
    Timer,
}

impl RunCause {
    /// Whether a run with this cause may establish a connection.
    pub(crate) fn may_dial(self) -> bool {
        matches!(self, RunCause::Startup | RunCause::Changed)
    }
}

/// `(our folder id, the peer it is pulled from)`. A member folder has one per
/// remote, so everything the loop tracks is per pair; only [`RUNNING`] is per
/// folder, because two pulls into one prefix must never overlap.
type Pair = (String, String);

struct Bell {
    state: BellState,
}

#[derive(Default)]
struct Bells {
    by_pair: std::collections::BTreeMap<Pair, Bell>,
    /// Pairs whose doorbell trouble has been said once at warn/info; after
    /// that it is debug, so a peer that never grants it is not a log flood.
    said: std::collections::BTreeSet<Pair>,
}

impl Bells {
    /// What one finished sync says about the folder's bell. A sync that reached
    /// them is the moment to ask (the connection exists). A **timer** sync that
    /// brought work over while the bell was held means the bell did not ring for
    /// it — lost on their side (a reload drops their engine's subscriptions) or
    /// on the road — so it is asked for again.
    fn after_sync(&mut self, pair: &Pair, report: &SyncReport, by_doorbell: bool) {
        let folder = &pair.0;
        let Some(bell) = self.by_pair.get_mut(pair) else {
            return;
        };
        if matches!(report.pull, PullOutcome::Refused(_)) {
            return;
        }
        let brought = matches!(&report.pull, PullOutcome::Merged { changed, removed, .. } if *changed > 0 || *removed > 0);
        match bell.state {
            BellState::Idle | BellState::Deaf => bell.state = BellState::Wanted,
            BellState::Ringing { .. } if !by_doorbell && brought => {
                tracing::info!(folder, from = %pair.1, "folder-sync: doorbell: the timer found work the doorbell did not announce; asking again");
                bell.state = BellState::Wanted;
            }
            _ => {}
        }
    }

    /// A subscribe answered. It lands only if the bell is still the one asked
    /// for — a stop while it was in flight drops the handle here.
    fn answered(
        &mut self,
        pair: &Pair,
        result: Option<Result<entity_sdk::subscription::L1SubscriptionHandle, String>>,
    ) {
        let (folder, from) = (&pair.0, &pair.1);
        let Some(bell) = self.by_pair.get_mut(pair) else {
            return;
        };
        if !matches!(bell.state, BellState::Asking) {
            return;
        }
        match result {
            Some(Ok(handle)) => {
                tracing::info!(folder, %from, "folder-sync: doorbell: ringing on their changes");
                bell.state = BellState::Ringing {
                    _handle: Box::new(handle),
                };
            }
            failed => {
                let why = match failed {
                    Some(Err(e)) => e,
                    _ => format!("no answer in {DOORBELL_ASK_GIVE_UP_MS} ms"),
                };
                if self.said.insert(pair.clone()) {
                    tracing::warn!(folder, %from, %why, "folder-sync: doorbell: not subscribed; the folder syncs on the 30 s timer until it is");
                } else {
                    tracing::debug!(folder, %from, %why, "folder-sync: doorbell: still not subscribed");
                }
                bell.state = BellState::Deaf;
            }
        }
    }
}

/// ⭐ **The background half: every (folder, member) this peer pulls, on a timer,
/// whatever window is open** — `device_authorizations`' lesson, that a poll a
/// surface drives is only correct while somebody is looking at it — **and a
/// doorbell per pair, so a change at a member is synced in seconds, not ≤30 s**
/// (`B-152`).
///
/// ⛔ `D27`: it holds its own subscription of [`crate::members::members_prefix`],
/// so the list it syncs is populated on the Worker arm without any window open.
///
/// ⭐ **The doorbell** is a remote subscription on the other peer's copy
/// ([`doorbell_pattern`], [`crate::port::HostPeer::subscribe_remote`]):
/// when it fires, THAT folder's sync is due ([`DOORBELL_SETTLE_MS`],
/// [`DOORBELL_MIN_GAP_MS`]). Nothing rides the notification and nothing is
/// written at their paths — the sync is the same `pull` + byte pass the timer
/// runs. It is dropped when the member record goes, and any failure to hold it
/// is the timer, said once.
/// ⚠ **Direct arm only**: the Worker arm has no remote subscribe and stays on
/// the timer — logged once per folder.
pub struct KeptSync {
    watch: Box<dyn crate::port::Watch>,
    peer_id: String,
    next_at: f64,
    bells: std::rc::Rc<std::cell::RefCell<Bells>>,
    /// Pairs rung since the last tick — written by the subscription
    /// callback, which may run on any thread natively, hence the lock.
    rung: std::sync::Arc<std::sync::Mutex<std::collections::BTreeSet<Pair>>>,
    /// Rung (or its link opened) and not yet served: when, and which —
    /// [`RunCause::Doorbell`] or [`RunCause::ConnectionEvent`].
    pending: std::collections::BTreeMap<Pair, (f64, RunCause)>,
    /// When each pair's last doorbell sync started.
    last_rung_sync: std::collections::BTreeMap<Pair, f64>,
    doorbell: bool,
    /// ⭐ `B-320`: the next full run may dial, and why — start-up until the
    /// first one, then a change to the members. `None`: the next full run is
    /// the timer's.
    dial_due: Option<RunCause>,
    /// A watch on who subscribes to our heads: brings a run forward, never a dial.
    subscribers: Box<dyn crate::port::Watch>,
    /// A watch on our liveness records: dirty on a connection event.
    links: Box<dyn crate::port::Watch>,
    /// The members' remotes whose link was open at the last look; `None`
    /// before the first, which only records (start-up runs anyway).
    open: Option<std::collections::BTreeSet<String>>,
    /// Pairs the timer has skipped for want of an open link, said once each.
    skipped_said: std::collections::BTreeSet<Pair>,
}

/// One background sync's worth of work: subscriptions to ask for, and syncs
/// to run. Built by [`KeptSync::plan`] (which needs the port), run by
/// [`SyncJob::run`] (which must not hold it).
struct SyncJob {
    asks: Vec<(Pair, crate::port::Subscribing)>,
    syncs: Option<Syncs>,
    bells: std::rc::Rc<std::cell::RefCell<Bells>>,
}

struct Syncs {
    dispatch: DispatchHandle,
    /// `(folder, remote, renew, rung)` — `rung`: the doorbell asked for it.
    jobs: Vec<(String, String, crate::port::Renewing, bool)>,
}

impl SyncJob {
    async fn run(self) {
        for (pair, ask) in self.asks {
            let result = within(DOORBELL_ASK_GIVE_UP_MS, ask).await;
            self.bells.borrow_mut().answered(&pair, result);
        }
        let Some(s) = self.syncs else { return };
        for (id, remote, renew, rung) in s.jobs {
            if let Some((report, _)) =
                sync_member_once(&s.dispatch, &id, &remote, renew, Hold::Respect).await
            {
                self.bells
                    .borrow_mut()
                    .after_sync(&(id, remote), &report, rung);
            }
        }
    }
}

impl KeptSync {
    pub fn new(port: &dyn crate::port::HostPeer) -> Self {
        let peer_id = &port.peer_id();
        let watch = port.watch(&[crate::members::members_prefix(peer_id)]);
        // ⭐ `B-152`: a member that joins subscribes to our head (its doorbell),
        // and that record is bound in OUR tree — the first sign it now holds the
        // folder. It brings our own runs forward and nothing else: it names no
        // pairing and no prefix (A7-2). Without it a joiner's FIRST edit waits on
        // our 30 s timer: measured in two browsers, 24.7 s. ⛔ `B-320`: its own
        // watch, because it is not a change to what we keep — the run it brings
        // forward goes over open links (the subscriber's is one) and dials nobody.
        let subscribers = port.watch(&[subscribers_prefix(peer_id)]);
        let links = port.watch(&[crate::port::liveness_prefix(peer_id)]);
        KeptSync {
            watch,
            subscribers,
            peer_id: peer_id.to_string(),
            next_at: 0.0,
            bells: Default::default(),
            rung: Default::default(),
            pending: Default::default(),
            last_rung_sync: Default::default(),
            doorbell: true,
            dial_due: Some(RunCause::Startup),
            links,
            open: None,
            skipped_said: Default::default(),
        }
    }

    /// The peer this loop runs as.
    pub fn peer_id(&self) -> &str {
        &self.peer_id
    }

    /// Called every frame, or on a host's interval. Cheap unless a sync is due.
    /// The job runs on the host's spawner ([`crate::spawn::run_local`]).
    pub fn tick(&mut self, port: &dyn crate::port::HostPeer, now: f64) {
        if let Some(job) = self.plan(port, now) {
            crate::spawn::run_local(job);
        }
    }

    /// ⭐ **What is due at `now`**: the timer's sync of every kept folder, or the
    /// doorbell's sync of the folders that rang, plus any subscription to ask
    /// for, as ONE future that does it and borrows nothing — so the port is
    /// needed to plan and never while it runs. Clock and spawn are the
    /// caller's, so a native test awaits this very decision with a real clock
    /// ([`tick`](Self::tick) spawns it).
    pub fn plan(
        &mut self,
        port: &dyn crate::port::HostPeer,
        now: f64,
    ) -> Option<impl std::future::Future<Output = ()> + 'static> {
        if self.next_at == 0.0 {
            self.next_at = now + FIRST_SYNC_MS;
        }
        // A new member record (or a stop) dirties the prefix: run soon, not in
        // 30 s — and that run may dial (FILES A13-1). The watch starts dirty, so
        // the first look keeps `Startup`.
        if self.watch.take_dirty() {
            self.next_at = self.next_at.min(now + FIRST_SYNC_MS);
            self.dial_due.get_or_insert(RunCause::Changed);
        }
        // A member subscribed to our head: run soon, over open links only.
        if self.subscribers.take_dirty() {
            self.next_at = self.next_at.min(now + FIRST_SYNC_MS);
        }
        if self.links.take_dirty() {
            self.look_at_links(port, now);
        }
        let rung = std::mem::take(&mut *self.rung.lock().unwrap_or_else(|e| e.into_inner()));
        if self.doorbell {
            for id in rung {
                self.pending.entry(id).or_insert((now, RunCause::Doorbell));
            }
        }
        let (syncs, may_dial) = if now >= self.next_at {
            self.next_at = now + SYNC_EVERY_MS;
            let cause = self.dial_due.take().unwrap_or(RunCause::Timer);
            (self.everything(port, cause), cause.may_dial())
        } else {
            (self.what_rang(port, now), false)
        };
        let asks = self.asks(port, may_dial);
        if asks.is_empty() && syncs.is_none() {
            return None;
        }
        Some(
            SyncJob {
                asks,
                syncs,
                bells: self.bells.clone(),
            }
            .run(),
        )
    }

    /// A full run: every (folder, remote) this peer has a member record for —
    /// or, for the [`Timer`](RunCause::Timer), every one whose link is open.
    fn everything(&mut self, port: &dyn crate::port::HostPeer, cause: RunCause) -> Option<Syncs> {
        let pairs = crate::members::list_members(port, &self.peer_id);
        self.keep_bells_for(&pairs);
        if pairs.is_empty() {
            self.pending.clear();
            return None;
        }
        let pairs = self.reachable(port, pairs, cause);
        if pairs.is_empty() {
            return None;
        }
        // ⭐ A run that may not dial holds a handle that cannot (DX §19-4, `B-343`): `reachable`'s
        // `link_open` is a fast path, and a link that drops after it is not re-dialed by any request
        // the run makes, its pull's sub-dispatches included.
        let dispatch = port.dispatch()?;
        let dispatch = if cause.may_dial() {
            dispatch
        } else {
            dispatch.open_only()
        };
        // What rang is served by this sync — unless that folder is mid-sync,
        // in which case the ring is for after it (the change may have landed
        // after that sync read their head). A ring for a pair this run left
        // out stays for its own run.
        let mut rang = std::collections::BTreeSet::new();
        self.pending.retain(|pair, (_, why)| {
            if is_syncing(&pair.0) || !pairs.contains(pair) {
                return true;
            }
            if *why == RunCause::Doorbell {
                rang.insert(pair.clone());
            }
            false
        });
        let jobs = pairs
            .into_iter()
            .map(|pair| {
                let renew = port.renew(&pair.1);
                let by_doorbell = rang.contains(&pair);
                (pair.0, pair.1, renew, by_doorbell)
            })
            .collect();
        Some(Syncs { dispatch, jobs })
    }

    /// The doorbell's sync: only the folders that rang and are due.
    fn what_rang(&mut self, port: &dyn crate::port::HostPeer, now: f64) -> Option<Syncs> {
        if self.pending.is_empty() {
            return None;
        }
        let bells = self.bells.borrow();
        // A ring for a pair no longer pulled is nobody's.
        self.pending
            .retain(|pair, _| bells.by_pair.contains_key(pair));
        let due: Vec<Pair> = self
            .pending
            .iter()
            .filter(|(pair, (rung_at, _))| {
                now >= *rung_at + DOORBELL_SETTLE_MS
                    && self
                        .last_rung_sync
                        .get(*pair)
                        .is_none_or(|last| now >= last + DOORBELL_MIN_GAP_MS)
                    && !is_syncing(&pair.0)
            })
            .map(|(pair, _)| pair.clone())
            .collect();
        drop(bells);
        if due.is_empty() {
            return None;
        }
        // A ring or a link opening: both arrive over an open link, and neither may dial (`may_dial`).
        let dispatch = port.dispatch()?.open_only();
        let jobs = due
            .into_iter()
            .map(|pair| {
                let why = self
                    .pending
                    .remove(&pair)
                    .map_or(RunCause::Doorbell, |(_, why)| why);
                self.last_rung_sync.insert(pair.clone(), now);
                tracing::debug!(folder = %pair.0, from = %pair.1, ?why, "folder-sync: syncing now");
                let renew = port.renew(&pair.1);
                (pair.0, pair.1, renew, why == RunCause::Doorbell)
            })
            .collect();
        Some(Syncs { dispatch, jobs })
    }

    /// ⭐ **What a full run may reach** (FILES A13-1). A run that may dial arms
    /// the host's dial limit for each remote and keeps every pair; the timer
    /// keeps only the pairs whose link is open and says the rest once each.
    /// `link_open` is asked once per remote.
    fn reachable(
        &mut self,
        port: &dyn crate::port::HostPeer,
        pairs: Vec<Pair>,
        cause: RunCause,
    ) -> Vec<Pair> {
        if cause.may_dial() {
            let remotes: std::collections::BTreeSet<&str> =
                pairs.iter().map(|p| p.1.as_str()).collect();
            for remote in remotes {
                port.arm_dial(remote);
            }
            tracing::debug!(
                ?cause,
                pairs = pairs.len(),
                "folder-sync: a run that may dial"
            );
            return pairs;
        }
        let mut remotes = std::collections::BTreeMap::new();
        let (open, skipped): (Vec<Pair>, Vec<Pair>) = pairs.into_iter().partition(|pair| {
            *remotes
                .entry(pair.1.clone())
                .or_insert_with(|| port.link_open(&pair.1))
        });
        for pair in &skipped {
            if self.skipped_said.insert(pair.clone()) {
                tracing::info!(folder = %pair.0, from = %pair.1, "folder-sync: the timer does not dial; no link is open to this member, so it syncs at start-up, on a change, or when the link opens (FILES A13-1)");
            } else {
                tracing::debug!(folder = %pair.0, from = %pair.1, "folder-sync: timer: still no open link");
            }
        }
        for pair in &open {
            self.skipped_said.remove(pair);
        }
        open
    }

    /// ⭐ **A connection event** (DX §6.6): a member whose link was not open at
    /// the last look and is now gets a run, as a ring does — over the link that
    /// just opened. The first look only records: start-up runs anyway.
    fn look_at_links(&mut self, port: &dyn crate::port::HostPeer, now: f64) {
        let pairs = crate::members::list_members(port, &self.peer_id);
        let remotes: std::collections::BTreeSet<String> =
            pairs.iter().map(|p| p.1.clone()).collect();
        let open: std::collections::BTreeSet<String> =
            remotes.into_iter().filter(|r| port.link_open(r)).collect();
        if let Some(before) = &self.open {
            for pair in pairs
                .iter()
                .filter(|p| open.contains(&p.1) && !before.contains(&p.1))
            {
                tracing::info!(folder = %pair.0, from = %pair.1, "folder-sync: a member's link opened; syncing over it");
                self.pending
                    .entry(pair.clone())
                    .or_insert((now, RunCause::ConnectionEvent));
            }
        }
        self.open = Some(open);
    }

    /// One bell per (folder, remote) pulled now. A pair no longer pulled loses its
    /// bell, and the handle's `Drop` unsubscribes.
    fn keep_bells_for(&mut self, pairs: &[Pair]) {
        let mut bells = self.bells.borrow_mut();
        bells.by_pair.retain(|pair, bell| {
            let still = pairs.contains(pair);
            if !still && matches!(bell.state, BellState::Ringing { .. }) {
                tracing::info!(folder = %pair.0, from = %pair.1, "folder-sync: doorbell: no longer pulled; unsubscribed");
            }
            still
        });
        for pair in pairs {
            bells.by_pair.entry(pair.clone()).or_insert_with(|| Bell {
                state: BellState::Idle,
            });
        }
    }

    /// Build the subscribe for every bell that wants one.
    /// ⭐ **A doorbell's subscribe is a request of this tick, so it dials only if the tick may**
    /// (DX §19-4, `B-343`): otherwise it is asked open-only, and only of a member whose link is open
    /// (the fast path). A refused one is `Deaf`, asked again after the next sync that reaches them.
    fn asks(
        &mut self,
        port: &dyn crate::port::HostPeer,
        may_dial: bool,
    ) -> Vec<(Pair, crate::port::Subscribing)> {
        if !self.doorbell {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut bells = self.bells.borrow_mut();
        let Bells { by_pair, said } = &mut *bells;
        for (pair, bell) in by_pair.iter_mut() {
            if !matches!(bell.state, BellState::Wanted) {
                continue;
            }
            if !may_dial && !port.link_open(&pair.1) {
                continue;
            }
            let rung = self.rung.clone();
            let ours = pair.clone();
            let ring = move |_path: Option<String>| {
                rung.lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(ours.clone());
            };
            match port.subscribe_remote(
                &pair.1,
                doorbell_pattern(&pair.0, &pair.1),
                Box::new(ring),
                !may_dial,
            ) {
                Some(ask) => {
                    bell.state = BellState::Asking;
                    out.push((pair.clone(), ask));
                }
                None => {
                    bell.state = BellState::Unavailable;
                    if said.insert(pair.clone()) {
                        tracing::info!(folder = %pair.0, from = %pair.1, "folder-sync: doorbell: this arm has no remote subscribe; the folder syncs on the 30 s timer");
                    }
                }
            }
        }
        out
    }

    /// How many doorbells are held now.
    #[cfg(any(test, feature = "test-rig"))]
    pub fn ringing(&self) -> usize {
        self.bells
            .borrow()
            .by_pair
            .values()
            .filter(|b| matches!(b.state, BellState::Ringing { .. }))
            .count()
    }

    /// The control arm: no doorbell, the timer alone (what shipped before `B-152`).
    #[cfg(any(test, feature = "test-rig"))]
    pub fn without_doorbell(mut self) -> Self {
        self.doorbell = false;
        self
    }

    #[cfg(any(test, feature = "test-rig"))]
    pub fn next_timer_sync_at(&self) -> f64 {
        self.next_at
    }
}

#[cfg(test)]
mod within_tests {
    #[tokio::test]
    async fn a_future_that_never_finishes_is_given_up_and_one_that_does_is_kept() {
        assert_eq!(super::within(20, std::future::pending::<u8>()).await, None);
        assert_eq!(super::within(5_000, async { 7u8 }).await, Some(7));
    }

    fn files(n: usize) -> Vec<(String, super::FileRecord)> {
        (0..n)
            .map(|i| {
                let (blob, _) =
                    crate::file_offer::chunk_bytes(format!("file {i}").as_bytes()).unwrap();
                (
                    format!("f{i}"),
                    super::FileRecord {
                        content: blob.content_hash,
                        size: 6,
                        media_type: None,
                        modified_at: None,
                    },
                )
            })
            .collect()
    }

    /// ⭐ `B-200` 1: **a hold that never returns costs one bound, and the
    /// holder is not asked again this pass.** Before, it held the whole sync to
    /// its ten-minute give-up. File 0 is held here; file 1 wedges; file 2 is
    /// held here and must still count; file 3 is not.
    #[tokio::test]
    async fn a_hold_that_never_returns_ends_the_asking_and_what_is_here_still_counts() {
        use crate::file_offer::Held;
        let asked = std::cell::RefCell::new(Vec::new());
        let pass = super::byte_pass(&files(4), 50, |rel, _, ask| {
            asked.borrow_mut().push((rel.clone(), ask));
            async move {
                match (rel.as_str(), ask) {
                    ("f0", _) | ("f2", false) => Ok(Held {
                        fetched: 0,
                        total: 1,
                    }),
                    ("f1", true) => std::future::pending().await,
                    _ => Err("its bytes are not here".to_string().into()),
                }
            }
        })
        .await;
        assert_eq!(pass.held, 2, "{pass:?}");
        assert_eq!(
            asked.into_inner(),
            [("f0", true), ("f1", true), ("f2", false), ("f3", false)]
                .map(|(r, a)| (r.to_string(), a))
                .to_vec()
        );
        assert!(
            pass.missing[0].1.text().contains("did not arrive within"),
            "{:?}",
            pass.missing
        );
        assert!(
            pass.missing[1].1.text().starts_with("not asked"),
            "{:?}",
            pass.missing
        );
    }

    /// The other way the asking ends: a give-up for want of a path. A refusal
    /// is an answer, and the holder is asked about the next file.
    ///
    /// ⛔ **And it is the VARIANT that ends it, never the sentence** (`CR-09g-5`):
    /// f0 is a fault whose text quotes the give-up phrase, f1 a refusal, and
    /// both are asked past; only f2's typed give-up stops the asking.
    #[tokio::test]
    async fn an_unreachable_holder_ends_the_asking_and_a_refusal_does_not() {
        use crate::file_offer::HoldError;
        let quoting = format!(
            "x (gave up after 10 attempts — {})",
            entity_sdk_dispatch::remote_read::NO_PATH
        );
        let asked = std::cell::RefCell::new(Vec::new());
        let pass = super::byte_pass(&files(4), 5_000, |rel, _, ask| {
            asked.borrow_mut().push(ask);
            let quoting = quoting.clone();
            async move {
                match rel.as_str() {
                    "f0" => Err(HoldError::Failed { text: quoting }),
                    "f1" => Err(HoldError::Refused {
                        text: "get-request refused: status 403".into(),
                    }),
                    "f2" => Err(HoldError::Unreachable {
                        text: "no path".into(),
                    }),
                    _ => Err("its bytes are not here".to_string().into()),
                }
            }
        })
        .await;
        assert_eq!(asked.into_inner(), [true, true, true, false]);
        assert_eq!(pass.missing.len(), 4);
        assert!(pass.missing[1].1.is_refused(), "{:?}", pass.missing);
        assert!(!pass.missing[0].1.is_refused(), "{:?}", pass.missing);
    }

    /// ⭐ `B-352` (b): **a pass that may not dial, with no link open to the holder,
    /// asked nobody, and says *did not look* — never *failed*.** A real peer, an
    /// [open-only](DispatchHandle::open_only) handle and a holder it has no session
    /// with: the kernel answers the byte walk's `get-request` with `503
    /// no_open_connection`, the first file is [`HoldError::NoOpenLink`], the asking
    /// ends there, and every file after it is *not asked* too. Before, all three were
    /// `Failed` and every one asked again. Falsify: drop `fetch_into`'s
    /// `HoldError::of_result` for `answered`.
    #[tokio::test]
    async fn an_open_only_pass_with_no_link_open_did_not_look_and_never_failed() {
        use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
        let peer = |seed: u8| {
            std::sync::Arc::new(
                entity_sdk::PeerContextBuilder::new()
                    .keypair(entity_crypto::Keypair::from_seed([seed; 32]))
                    .build()
                    .expect("the peer builds"),
            )
        };
        let dispatch = DispatchHandle::Direct(peer(1)).open_only();
        let members = [peer(2).peer_id().to_string()];
        let (dispatch, members) = (&dispatch, &members[..]);
        let asked = std::cell::RefCell::new(Vec::new());
        let pass = super::byte_pass(&files(3), 5_000, |rel, record, ask| {
            asked.borrow_mut().push(ask);
            async move {
                if ask {
                    super::hold(dispatch, members, "folder", &rel, &record).await
                } else {
                    super::held_here(dispatch, "folder", &record).await
                }
            }
        })
        .await;
        assert_eq!(
            asked.into_inner(),
            [true, false, false],
            "a holder nobody could ask is asked once a pass: {:?}",
            pass.missing
        );
        assert_eq!(pass.held, 0);
        assert_eq!(pass.missing.len(), 3);
        for (rel, why) in &pass.missing {
            assert!(why.is_no_open_link(), "{rel}: did not look, never {why:?}");
            assert!(!why.is_unreachable(), "{rel}: nobody tried to reach them");
        }
    }
}

#[cfg(test)]
mod copy_name_tests {
    use super::conflict_copy_name;

    #[test]
    fn a_conflict_copy_keeps_its_extension_and_finds_a_free_name() {
        let none = |_: &str| false;
        assert_eq!(
            conflict_copy_name("notes.txt", "conflict copy", none),
            "notes (conflict copy).txt"
        );
        assert_eq!(
            conflict_copy_name("a/b/report.final.docx", "conflict copy", none),
            "a/b/report.final (conflict copy).docx"
        );
        assert_eq!(
            conflict_copy_name("Makefile", "conflict copy", none),
            "Makefile (conflict copy)"
        );
        assert_eq!(
            conflict_copy_name(".bashrc", "conflict copy", none),
            ".bashrc (conflict copy)"
        );
        let taken =
            |n: &str| n == "notes (conflict copy).txt" || n == "notes (conflict copy 2).txt";
        assert_eq!(
            conflict_copy_name("notes.txt", "conflict copy", taken),
            "notes (conflict copy 3).txt"
        );
    }
}
