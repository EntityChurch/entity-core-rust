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
//! ## Conflicts — the kernel records them in the folder, the person settles them
//!
//! When both peers changed a file while apart, the merge leaves the file's
//! frontier open: the path shows one edit, under `keep-both` the other sits
//! beside it as a kept copy, and a `system/revision/conflict` record sits at
//! `.conflicts/{path}` **inside the folder** (`EXTENSION-REVISION` 4.0 §2.2,
//! FILES A20-1). The record is in the version, so every member holding it shows
//! the conflict, and a settlement is a write that travels like any other: no
//! member carries another's choice and no member holds its pull for one.
//! [`open_conflicts`] reads the records at [`conflicts_prefix`], and
//! [`resolve`] is `system/revision:resolve` and a commit. Nothing here picks a
//! side for a person's file.

use crate::file_offer::HoldError;
use entity_ecf::{text, to_ecf, Value};
use entity_entity::Entity;
use entity_hash::Hash;
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;

use crate::person_files::{self, FileRecord, PullOutcome, Refusal, SharedFolder};

/// The folder record's segment. A conflict on it is not the person's to settle,
/// and [`settle_keep_both`] drops a kept-both copy of it.
pub const LABEL: &str = person_files::FOLDER_RECORD;

/// The folder's own records at its top — the label and the rule record (`B-362`
/// R3) — which a person never settles: a conflict or a kept copy at either is
/// the folder's, not a file's.
pub fn is_record(rel: &str) -> bool {
    rel == LABEL || rel == person_files::MERGE_RULE
}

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

    /// ⭐ **Nobody was asked** (`B-352` (a)): the pass may not dial and no link
    /// to the owner was open, so `pull` answered the dispatcher's own `503
    /// no_open_connection` (H-14 keeps it as itself). Nothing was learned about
    /// them, so nothing about them may be recorded.
    pub fn asked_nobody(&self) -> bool {
        matches!(&self.pull, PullOutcome::Refused(r)
            if r.code.as_deref() == Some(entity_handler::CODE_NO_OPEN_CONNECTION))
    }
}

/// Whether one sync honoured the followed peer's open conflict (`B-136` §3/§5).
///
/// ⛔ **Since `EXTENSION-REVISION` 4.0 both variants pull.** A conflict is a
/// record in the folder's own version (§2.2), so pulling a member with one open
/// brings the conflict here too, and FILES A20-2 (`FILES-CONFLICT-ON-EVERY-DEVICE-1`)
/// needs every member to show it after one pull. A hold would keep a third
/// member from ever seeing it until a person acted. The share still says
/// [`crate::share::Share::unsettled`]; no sync reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hold {
    Respect,
    TakeAnyway,
}

fn refused(why: String) -> SyncReport {
    SyncReport {
        pull: PullOutcome::Refused(Refusal::here(why)),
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
/// no head fast-forwards from the empty trie (`EXTENSION-REVISION` 3.17 §4.4.4,
/// core-rust R1), and the record, being the remote's own entity, merges with no
/// conflict either way. Nothing else is written: no share, no new id. A remote whose record is not readable yet leaves nothing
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
        tracing::info!(folder_id, %remote, "folder-sync: joined the folder");
    }
    pull_and_sweep(dispatch, folder_id, remote, renew, on_conflict).await
}

/// The pull from `remote`'s `files/{folder_id}/` into ours, then the byte sweep
/// from the same peer.
async fn pull_and_sweep<R>(
    dispatch: &DispatchHandle,
    folder_id: &str,
    remote: &str,
    renew: Option<R>,
    _on_conflict: Hold,
) -> SyncReport
where
    R: std::future::Future<Output = Result<String, String>>,
{
    let head_before = person_files::folder_head(dispatch, folder_id).await;
    let head_before_hash = folder_head_hash(dispatch, folder_id).await;
    let mut pull = person_files::pull_folder(dispatch, remote, folder_id, folder_id).await;
    let mut renew = renew;
    if let PullOutcome::Refused(why) = &pull {
        if let Some(renew) = renew.take() {
            match renew.await {
                Ok(_) => {
                    pull = person_files::pull_folder(dispatch, remote, folder_id, folder_id).await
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
    // The folder's own records are never the person's to settle ([`settle_records`]).
    let conflicts: Vec<String> = pull
        .conflicts()
        .iter()
        .filter(|p| !is_record(p))
        .cloned()
        .collect();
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
        note_my_sides(dispatch, folder_id, head_before_hash).await;
        settle_keep_both(dispatch, folder_id).await;
        if pull.conflicts().iter().any(|p| is_record(p)) {
            settle_records(dispatch, folder_id).await;
        }
    }
    // `B-362` R3: a folder from before R3 gets its rule record once it is in
    // step with this member, never before the pull (a join takes theirs).
    if matches!(
        pull,
        PullOutcome::Merged { .. } | PullOutcome::NothingToBringOver { .. }
    ) {
        match person_files::ensure_rule_record(dispatch, folder_id).await {
            Ok(true) => tracing::info!(folder_id, "folder-sync: wrote the folder's rule record"),
            Ok(false) => {}
            Err(e) => {
                tracing::warn!(folder_id, %e, "folder-sync: the folder's rule record was not written")
            }
        }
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
                    hold(dispatch, from, folder_id, &rel, &record, None),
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

/// ⭐ **Hold the other edit of every open conflict now, while `remote` still
/// serves it.** Under a rule other than `keep-both` the other edit is bound at no
/// path of ours, so the byte pass never holds it, and the moment `remote` moves on
/// its current file is something else and that version is not served (`A-23b-1`).
/// *Keep theirs* then fails on a version sitting in our own history. Best effort:
/// an edit not held here is fetched again when the person picks it.
async fn hold_their_sides(dispatch: &DispatchHandle, folder_id: &str, remote: &str) {
    let me = dispatch.local_peer_id();
    let folder = person_files::folder_prefix(&me, folder_id);
    let from = [remote.to_string()];
    for conflict in open_conflicts(dispatch, folder_id).await {
        let Some(theirs) = conflict.theirs else {
            continue;
        };
        let Ok(Some(side)) = side_entity(dispatch, &folder, conflict.theirs_version, theirs).await
        else {
            continue;
        };
        let Ok(person_files::Record::File(record)) = person_files::read_record(&side) else {
            continue;
        };
        if let Err(why) = hold(
            dispatch,
            &from,
            folder_id,
            &conflict.path,
            &record,
            Some(conflict.theirs_version),
        )
        .await
        {
            tracing::info!(folder_id, path = %conflict.path, %why, "folder-sync: the other edit of a conflict is not held yet");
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
/// not dial (the timer's, [`crate::kept::FolderKind`]) asks through an open-only handle, and a holder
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

/// ⭐ **After a pull under `keep-both`** (`B-136` §2): two kinds of copy the
/// kernel made are not the person's to settle.
/// - **`.folder.keep-both-…` or `.merge-rule.keep-both-…`** — one of the
///   folder's own records collided ([`is_record`]). The copy is dropped and the
///   record at the path stays, which the `deterministic` merge chose
///   identically at every member: one folder has no origin (A6-1), so nobody's
///   label outranks anybody's. ⚠ Since R3 the rule record merges these field
///   by field and makes no copy; one still arrives from a merge whose base held
///   no rule record (a folder's first round after R3, or another host).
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
        .filter(|rel| person_files::keep_both_original(rel).is_some_and(|o| is_record(&o)))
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

/// ⭐ **A conflict at one of the folder's own records is settled as the merge
/// shows it** (`B-362` R3): the label, or `.merge-rule` left open by two devices
/// changing one member of the rule two ways (`EXTENSION-REVISION` 4.1 §2.3a, where
/// the default rule decides every file until it is settled). What the path shows
/// is the same at every member (§2.2), so two members settling it at once write
/// one entity, which is no conflict (§3.5); resolving to it commits.
async fn settle_records(dispatch: &DispatchHandle, folder_id: &str) {
    let me = dispatch.local_peer_id();
    let Ok(keys) = person_files::list_keys(dispatch, None, &conflicts_prefix(&me, folder_id)).await
    else {
        return;
    };
    for rel in keys.iter().filter(|k| is_record(k)) {
        let at =
            person_files::read_own_entity(dispatch, &person_files::file_path(&me, folder_id, rel))
                .await
                .ok()
                .flatten()
                .map(|e| e.content_hash);
        if let Err(e) = resolve_to(dispatch, folder_id, rel, at).await {
            tracing::warn!(folder_id, rel, %e, "folder-sync: a conflict at the folder's own record was not settled");
        }
    }
}

/// This folder's head here, whole (`person_files::folder_head` is its log form).
async fn folder_head_hash(dispatch: &DispatchHandle, folder_id: &str) -> Option<Hash> {
    let me = dispatch.local_peer_id();
    person_files::read_own_entity(
        dispatch,
        &person_files::revision_head_path(&me, &person_files::folder_prefix(&me, folder_id)),
    )
    .await
    .ok()
    .flatten()
    .map(|e| e.content_hash)
}

/// ⭐ **Say on our own shares of `folder_id` whether we have conflicts open on
/// it** (`B-136` §3), so a peer following us holds its pull until the person
/// here has settled them. Run after every sync and every resolve; writes only
/// when the answer changed, so a settled folder costs no write.
pub(crate) async fn mark_unsettled(dispatch: &DispatchHandle, folder_id: &str) {
    let me = dispatch.local_peer_id();
    let open =
        match person_files::list_keys(dispatch, None, &conflicts_prefix(&me, folder_id)).await {
            Ok(keys) => keys.iter().any(|k| !k.is_empty() && !is_record(k)),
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
    let head = folder_head_hash(dispatch, folder_id).await;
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
        // Settled now: say at which head, so a member carries only this settlement.
        let settled_at = if open { None } else { head };
        match crate::share::share_entity(&share.with_unsettled(open).with_settled_at(settled_at)) {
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
/// ⭐ **Their current file at `rel` first, then the record in `version`** (`B-371`,
/// FILES A18-1). `get-request` serves what the folder holds now (A5-1), so a side
/// a merge displaced — bound at the path in no member's current tree — is read
/// through `get-version-request` at the version that named it, under the
/// versions grant. `None` where no version is known: the byte pass, which holds
/// what is bound now.
pub async fn hold(
    dispatch: &DispatchHandle,
    members: &[String],
    folder_id: &str,
    rel: &str,
    record: &FileRecord,
    version: Option<Hash>,
) -> Result<crate::file_offer::Held, HoldError> {
    // The record's size first, free: a file over the limit costs no round trip.
    // `hold_into` checks the manifest's own size too, which is the authority —
    // and the only check for a bundle entry, which carries no size (A14-1).
    if let Some(size) = record.size {
        crate::file_offer::admit_received(size)?;
    }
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
        match hold_from(dispatch, remote, folder_id, rel, record, version).await {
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
    version: Option<Hash>,
) -> Result<crate::file_offer::Held, HoldError> {
    let held = hold_from_unmarked(dispatch, remote, folder_id, rel, record, version).await?;
    person_files::mark_delivered(dispatch, folder_id, &record.content).await?;
    Ok(held)
}

async fn hold_from_unmarked(
    dispatch: &DispatchHandle,
    remote: &str,
    folder_id: &str,
    rel: &str,
    record: &FileRecord,
    version: Option<Hash>,
) -> Result<crate::file_offer::Held, HoldError> {
    use crate::file_offer::{hold_into, Holder};
    let path = person_files::file_path(remote, folder_id, rel);
    let source = Holder::file(remote, &path, record.content);
    let why = match hold_into(
        dispatch,
        source,
        "",
        person_files::NAMESPACE,
        &record.content,
    )
    .await
    {
        Ok(held) => return Ok(held),
        Err(why) if why.is_not_served() => why,
        Err(why) => return Err(why),
    };
    // ⭐ **Our path is not always theirs.** A merge that keeps both sides binds
    // their version under a new name here (`….keep-both-…`), and they may have
    // renamed since. So ask which of THEIR paths holds this blob now, and read
    // it through that one — the grant still decides; nothing is asked by hash.
    if let Ok(theirs) = person_files::read_peer_folder(dispatch, remote, folder_id).await {
        if let Some(at) = theirs
            .files
            .iter()
            .find(|f| f.record.content == record.content)
        {
            let path = person_files::file_path(remote, folder_id, &at.rel);
            let source = Holder::file(remote, &path, record.content);
            return hold_into(
                dispatch,
                source,
                "",
                person_files::NAMESPACE,
                &record.content,
            )
            .await;
        }
    }
    // ⭐ **`B-371`: bound at no path of theirs now — the version that named it.**
    // A refusal there is a share without the versions grant (A18-2), and to the
    // person that is still *not served*: the first answer stands.
    let Some(version) = version else {
        return Err(why);
    };
    let source = Holder::file_at(remote, &path, record.content, version);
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
        Err(later) if later.is_refused() => {
            tracing::debug!(folder_id, %rel, %later, "folder-sync: the version road was refused");
            Err(why)
        }
        Err(later) => Err(later),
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
            PullOutcome::Refused(r) => Some(Failure::of_refusal(r)),
            PullOutcome::RemoteEmpty if !remote_unversioned => Some(Failure::Gone),
            _ => None,
        }
    }

    /// ⭐ **Decided by the CODES, never the sentence** (H-14, arch's `B-519`
    /// ruling; `B-362` R4). ⛔ [`Failure::Refused`] only when the REMOTE
    /// answered 401/403 (`remote_refused` with its own status): a `403` of the
    /// pull's own is this peer refusing itself (KEPT §3p.2, *remedy a grant
    /// here*), and *they did not grant it* would name the wrong party (`D27`).
    /// ⚠ This peer's outbound gate still arrives shaped like the remote's
    /// refusal until core-rust's dispatcher tells the two apart (their known
    /// limit, `REV-PULL-OWN-GATE`).
    fn of_refusal(r: &Refusal) -> Self {
        use entity_handler::{CODE_CONNECTION_BROKEN, CODE_NO_OPEN_CONNECTION, CODE_RECV_TIMEOUT};
        match r.code.as_deref() {
            // No session, or the transport failed before an answer (§3o.1).
            Some(
                "service_unavailable"
                | CODE_CONNECTION_BROKEN
                | CODE_RECV_TIMEOUT
                | CODE_NO_OPEN_CONNECTION,
            ) => Failure::Unreachable,
            Some("remote_refused") if matches!(r.remote_status, Some(401 | 403)) => {
                Failure::Refused
            }
            _ => Failure::Failed,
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
            PullOutcome::Refused(r) => Some(r.why.clone()),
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

/// The prefix a surface subscribes for [`status`] (`D27`).
pub fn status_prefix(peer_id: &str) -> String {
    entity_sdk_convention::app_paths::folder_sync_status_prefix(
        entity_sdk_convention::app_paths::CONVENTION_NS,
        peer_id,
    )
}

/// `fut`, or `None` if `ms` passes first (the dispatch floor's, re-exported at its old path).
pub use entity_sdk_dispatch::dispatch_handle::within;

/// ⭐ **What a doorbell watches: the other peer's HEAD of the folder** —
/// `system/revision/{H}/head`, FILES F-11's realization row (*"`subscribe` on the
/// other side's `system/revision/{H}/head`"*). It changes once per version, which
/// is exactly when there is something to pull. Our shares grant it beside the
/// prefix (`Share::grants`); a holder following F-11 grants only it, and a
/// doorbell on the prefix was refused there (`crossimpl_workbench_folder`).
pub(crate) fn doorbell_pattern(folder_id: &str, remote: &str) -> String {
    person_files::revision_head_path(remote, &person_files::folder_prefix(remote, folder_id))
}

/// One conflicted path, as the folder's record shows it.
///
/// ⛔ **`EXTENSION-REVISION` 4.0 names no caller's side** (§2.2): a record lists
/// the path's frontier writes and the one the folder shows, and *which write is
/// mine is the reader's, and is computed*: a write reachable from the head this
/// peer held before it went in. This crate computes it when a sync goes in and
/// notes it ([`conflict_sides_path`]). So `ours` is this peer's own write, and
/// `theirs` the other one (`B-135` §4: *keep mine* keeps mine, whichever edit
/// the folder shows at the name). Where neither write is this peer's (a conflict
/// that arrived already open), `ours` is the edit the folder shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conflict {
    /// Inside the folder, as a file's name is (F-2).
    pub path: String,
    /// The shown edit's entity hash, and the other write's. `None` is a write
    /// that deleted the file.
    pub ours: Option<Hash>,
    pub theirs: Option<Hash>,
    /// The folder's revision prefix, and the version that wrote each side. A
    /// side is READ through its version (`B-185`): since A-67 CONTENT a hash
    /// named alone admits nothing, and an edit the folder does not show is bound
    /// only in that version's snapshot.
    pub prefix: String,
    pub ours_version: Hash,
    pub theirs_version: Hash,
}

impl Conflict {
    /// The conflict a 4.0 record states, for the folder at `prefix`. `mine` is
    /// the frontier versions this peer noted as its own ([`decode_conflict_sides`]):
    /// `ours` is the first of them in the frontier, else the shown write, and
    /// `theirs` the first write binding something else. `None` for a record
    /// whose frontier holds one binding, which is no conflict (§3.5).
    pub fn from_record(
        prefix: String,
        record: &entity_sdk::RevisionConflictRecord,
        mine: &[Hash],
    ) -> Option<Self> {
        let shown = record
            .frontier
            .iter()
            .find(|(v, _)| mine.contains(v))
            .or_else(|| {
                record
                    .frontier
                    .iter()
                    .find(|(_, e)| record.shown.is_some() && *e == record.shown)
            })
            .or_else(|| record.frontier.first())?;
        let other = record.frontier.iter().find(|(_, e)| *e != shown.1)?;
        Some(Self {
            path: record.path.clone(),
            ours: shown.1,
            theirs: other.1,
            prefix,
            ours_version: shown.0,
            theirs_version: other.0,
        })
    }
}

/// ⭐ **Where a folder's open conflicts are: `.conflicts/` at its top, inside the
/// folder** (`EXTENSION-REVISION` 4.0 §2.2, FILES A20-1), named by the merge's
/// own constant so this cannot drift from where they are written. The live tree
/// transcribes the head's records; a `commit` keeps it in step.
pub fn conflicts_prefix(me: &str, folder_id: &str) -> String {
    format!(
        "{}{}",
        person_files::folder_prefix(me, folder_id),
        entity_revision::perfile::CONFLICTS_DIR
    )
}

/// ⭐ **The folder's open conflicts, at the person's files**: every record at
/// [`conflicts_prefix`] but the folder's own ([`is_record`]), in path order. A
/// record that does not decode is skipped.
pub async fn open_conflicts(dispatch: &DispatchHandle, folder_id: &str) -> Vec<Conflict> {
    let me = dispatch.local_peer_id();
    let prefix = conflicts_prefix(&me, folder_id);
    let Ok(keys) = person_files::list_keys(dispatch, None, &prefix).await else {
        return Vec::new();
    };
    let folder = person_files::folder_prefix(&me, folder_id);
    let mut out = Vec::new();
    for key in keys.into_iter().filter(|k| !k.is_empty() && !is_record(k)) {
        let Ok(Some(entity)) =
            person_files::read_own_entity(dispatch, &format!("{prefix}{key}")).await
        else {
            continue;
        };
        let Ok(record) = entity_sdk::RevisionConflictRecord::from_entity(&entity) else {
            continue;
        };
        let mine = person_files::read_own_entity(
            dispatch,
            &conflict_sides_path(&me, folder_id, &record.path),
        )
        .await
        .ok()
        .flatten()
        .map(|e| decode_conflict_sides(&e))
        .unwrap_or_default();
        if let Some(c) = Conflict::from_record(folder.clone(), &record, &mine) {
            out.push(c);
        }
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

/// The type of [`conflict_sides_path`]'s note: `{mine: [version]}`, the
/// frontier versions at one open conflict that are this peer's own writes.
pub const CONFLICT_SIDES_TYPE: &str = "app/files/conflict-sides";

/// Where this peer notes which writes of the open conflict at `path`, in
/// `folder_id`, are its own. Peer-local; read with [`decode_conflict_sides`].
pub fn conflict_sides_path(me: &str, folder_id: &str, path: &str) -> String {
    format!(
        "{}{path}",
        entity_sdk_convention::app_paths::conflict_sides_prefix(
            entity_sdk_convention::app_paths::CONVENTION_NS,
            me,
            folder_id
        )
    )
}

/// The versions a [`conflict_sides_path`] note names. Anything else reads as none.
pub fn decode_conflict_sides(entity: &Entity) -> Vec<Hash> {
    if entity.entity_type != CONFLICT_SIDES_TYPE {
        return Vec::new();
    }
    let Ok(Value::Map(m)) = ciborium::from_reader::<Value, _>(entity.data.as_slice()) else {
        return Vec::new();
    };
    m.iter()
        .find(|(k, _)| k.as_text() == Some("mine"))
        .and_then(|(_, v)| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_bytes().and_then(|b| Hash::from_bytes(b).ok()))
                .collect()
        })
        .unwrap_or_default()
}

/// ⭐ **Note, for each open conflict this sync left, which writes are this
/// peer's own**: those reachable from `head_before`, the head it held before it
/// went in (REVISION 4.0 §2.2, informative). Computed when the conflict first
/// shows here and kept while its frontier holds what it names: a later head
/// descends from every write in the frontier.
/// A conflict none of whose writes is ours (it arrived open) gets no note. A
/// note whose conflict closed is removed.
async fn note_my_sides(dispatch: &DispatchHandle, folder_id: &str, head_before: Option<Hash>) {
    let me = dispatch.local_peer_id();
    let records = conflicts_prefix(&me, folder_id);
    let sides = entity_sdk_convention::app_paths::conflict_sides_prefix(
        entity_sdk_convention::app_paths::CONVENTION_NS,
        &me,
        folder_id,
    );
    let open: Vec<String> = person_files::list_keys(dispatch, None, &records)
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|k| !k.is_empty() && !is_record(k))
        .collect();
    for noted in person_files::list_keys(dispatch, None, &sides)
        .await
        .unwrap_or_default()
    {
        if !noted.is_empty() && !open.contains(&noted) {
            let _ = dispatch.remove(format!("{sides}{noted}")).await;
        }
    }
    let Some(head_before) = head_before else {
        return;
    };
    let mut reached: Option<std::collections::BTreeSet<Hash>> = None;
    for path in open {
        let note = format!("{sides}{path}");
        let Ok(Some(entity)) =
            person_files::read_own_entity(dispatch, &format!("{records}{path}")).await
        else {
            continue;
        };
        let Ok(record) = entity_sdk::RevisionConflictRecord::from_entity(&entity) else {
            continue;
        };
        // A note is this conflict's while every version it names is in the
        // frontier; one left from an earlier conflict at the path is not.
        let noted = person_files::read_own_entity(dispatch, &note)
            .await
            .ok()
            .flatten()
            .map(|e| decode_conflict_sides(&e))
            .unwrap_or_default();
        if !noted.is_empty()
            && noted
                .iter()
                .all(|v| record.frontier.iter().any(|(f, _)| f == v))
        {
            continue;
        }
        if reached.is_none() {
            reached = Some(versions_under(dispatch, folder_id, head_before).await);
        }
        let Some(reached) = reached.as_ref() else {
            continue;
        };
        let mine: Vec<Hash> = record
            .frontier
            .iter()
            .map(|(v, _)| *v)
            .filter(|v| reached.contains(v))
            .collect();
        if mine.is_empty() || mine.len() == record.frontier.len() {
            if !noted.is_empty() {
                let _ = dispatch.remove(note).await;
            }
            continue;
        }
        let data = to_ecf(&Value::Map(vec![(
            text("mine"),
            Value::Array(
                mine.iter()
                    .map(|h| Value::Bytes(h.to_bytes().to_vec()))
                    .collect(),
            ),
        )]));
        match Entity::new(CONFLICT_SIDES_TYPE, data) {
            Ok(e) => {
                if let Err(e) = dispatch.put(note, e).await {
                    tracing::warn!(folder_id, %path, %e, "folder-sync: which side is ours was not noted");
                }
            }
            Err(e) => {
                tracing::warn!(folder_id, %path, %e, "folder-sync: the side note did not encode")
            }
        }
    }
}

/// `head` and the versions under it in the folder's history, to [`SIDE_DEPTH`].
async fn versions_under(
    dispatch: &DispatchHandle,
    folder_id: &str,
    head: Hash,
) -> std::collections::BTreeSet<Hash> {
    let prefix = person_files::folder_prefix(&dispatch.local_peer_id(), folder_id);
    let mut out = std::collections::BTreeSet::from([head]);
    let Ok(r) = dispatch
        .execute(
            "system/revision".into(),
            "log".into(),
            entity_sdk::revision::build_log_params(prefix, Some(SIDE_DEPTH), Some(head)),
            Default::default(),
        )
        .await
    else {
        return out;
    };
    if r.status < 400 {
        if let Ok(log) = entity_sdk::revision::decode_log_result(&r.result) {
            out.extend(log.versions);
        }
    }
    out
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
/// entity hash, then `commit` (§4.4.5: resolve binds and records no version), so
/// the choice is a write in the next version and closes the conflict at every
/// member that receives it (§2.2). Keeping theirs holds its bytes, so the choice
/// is a file that opens, not a name.
///
/// ⚠ **`resolve` admits only what the unit shows** (§4.4.5): the name, or a kept
/// copy under `keep-both`. Under another rule only one edit is shown, so keeping
/// the other (*keep theirs*, or *keep mine* where the folder shows theirs) is
/// §2.2's other act, *bind it at the path*: a `put` of that entity, read through
/// the version that wrote it, then the same commit.
///
/// Both hashes come from the conflict record, and both entities are in our
/// history, so nothing is read from the other peer except, for theirs, bytes
/// not held yet. A side that deleted the file (`None`) resolves by unbinding it.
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
            hold(
                dispatch,
                members,
                folder_id,
                &conflict.path,
                &record,
                Some(conflict.theirs_version),
            )
            .await?;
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
    match resolve_to(dispatch, folder_id, &conflict.path, chosen).await {
        Err(Unresolved::NotShown) => {
            let at = match side {
                Side::Ours | Side::Both => conflict.ours_version,
                Side::Theirs => conflict.theirs_version,
            };
            take(dispatch, folder_id, conflict, chosen, at).await?
        }
        other => other.map_err(String::from)?,
    }
    if chosen.is_some() {
        let bound = person_files::read_own_entity(
            dispatch,
            &person_files::file_path(&me, folder_id, &conflict.path),
        )
        .await?;
        if let Some(Ok(person_files::Record::File(record))) =
            bound.as_ref().map(person_files::read_record)
        {
            // Theirs, chosen, is bound here now and at no path of theirs if their
            // merge kept the other side: its version is the road (`B-371`).
            let version = (side == Side::Theirs).then_some(conflict.theirs_version);
            hold(
                dispatch,
                members,
                folder_id,
                &conflict.path,
                &record,
                version,
            )
            .await?;
        }
    }
    mark_unsettled(dispatch, folder_id).await;
    Ok(copy)
}

/// The name a conflict copy gets: `notes.txt` → `notes (conflict copy).txt`,
/// then `(conflict copy 2)`, … past any name `taken` says is in use. **The
/// extension stays last**, so the copy opens in the same app — the thing the
/// kernel's `{path}.keep-both-{hex}` broke until H-8 item 4 (arch `A-147`;
/// KEPT §3d.3: `{stem}.keep-both-{hex}{ext}` now). A dotfile or a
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
        hold(dispatch, members, folder_id, rel, &record, Some(at)).await?;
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
    let as_text = |bytes: Vec<u8>| String::from_utf8(bytes).ok().filter(|t| !t.contains('\0'));
    let (size, text) = match record.size {
        Some(size) if size > MAX_COMPARE_BYTES => (size, None),
        Some(size) => (
            size,
            as_text(person_files::read_bytes(dispatch, folder_id, record).await?),
        ),
        // A bundle entry carries no size (A14-1): one bounded read answers both
        // the size and, when it is small enough, the text.
        None => {
            let (bytes, size) =
                person_files::read_range(dispatch, folder_id, record, 0, MAX_COMPARE_BYTES + 1)
                    .await?;
            (
                size,
                (size <= MAX_COMPARE_BYTES)
                    .then(|| as_text(bytes))
                    .flatten(),
            )
        }
    };
    Ok(Version { size, text })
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
                .then(|| (original, f.rel.clone()))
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
    dispatch.remove(copy_path).await.map_err(String::from)?;
    // Deleting a kept copy closes its conflict in the version (§2.2); the commit
    // brings the live tree's record in step, so the folder stops showing it.
    commit_folder(dispatch, folder_id).await
}

/// Why [`resolve_to`] did not close a conflict.
#[derive(Debug)]
enum Unresolved {
    /// `404 resolved_not_found`: the entity is not one the unit shows (§4.4.5).
    NotShown,
    Failed(String),
}

impl std::fmt::Display for Unresolved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Unresolved::NotShown => {
                f.write_str("resolve refused: that edit is not one the folder shows")
            }
            Unresolved::Failed(why) => f.write_str(why),
        }
    }
}

impl From<Unresolved> for String {
    fn from(u: Unresolved) -> Self {
        u.to_string()
    }
}

/// Bind `resolved` at `path` inside the folder (or unbind it for `None`),
/// clear the conflict there, and commit the folder so the choice is a version.
async fn resolve_to(
    dispatch: &DispatchHandle,
    folder_id: &str,
    path: &str,
    resolved: Option<Hash>,
) -> Result<(), Unresolved> {
    let me = dispatch.local_peer_id();
    let prefix = person_files::folder_prefix(&me, folder_id);
    let result = dispatch
        .execute(
            "system/revision".into(),
            "resolve".into(),
            entity_sdk::revision::build_resolve_params(prefix, path.to_string(), resolved),
            Default::default(),
        )
        .await
        .map_err(|e| Unresolved::Failed(e.to_string()))?;
    let code = entity_handler::decode_error_entity(&result.result).and_then(|(code, _)| code);
    if result.status == 404 && code.as_deref() == Some("resolved_not_found") {
        return Err(Unresolved::NotShown);
    }
    if result.status >= 400 {
        return Err(Unresolved::Failed(format!(
            "resolve refused: status {}",
            result.status
        )));
    }
    commit_folder(dispatch, folder_id)
        .await
        .map_err(Unresolved::Failed)
}

/// *Take the other one* where the folder does not show it (§2.2): bind the
/// chosen edit at the path, read through `version`, the version that wrote it,
/// and commit. A write to the path supersedes the frontier, so the version
/// closes the conflict.
async fn take(
    dispatch: &DispatchHandle,
    folder_id: &str,
    conflict: &Conflict,
    chosen: Option<Hash>,
    version: Hash,
) -> Result<(), String> {
    let me = dispatch.local_peer_id();
    let at = person_files::file_path(&me, folder_id, &conflict.path);
    match chosen {
        Some(chosen) => {
            let entity = side_entity(dispatch, &conflict.prefix, version, chosen)
                .await?
                .ok_or("this peer no longer holds that version")?;
            dispatch.put(at, entity).await?;
        }
        None => dispatch.remove(at).await.map_err(String::from)?,
    }
    commit_folder(dispatch, folder_id).await
}

/// `commit` the folder: records what the live tree holds, and keeps its
/// `.conflicts/` in step with the version it answers (§2.2), moved or not.
async fn commit_folder(dispatch: &DispatchHandle, folder_id: &str) -> Result<(), String> {
    let prefix = person_files::folder_prefix(&dispatch.local_peer_id(), folder_id);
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
    // ⛔ A pass that asked nobody writes nothing (`B-352` (a)): *away* or
    // *failed* over a member last seen current would be a claim no answer made.
    if report.asked_nobody() {
        if let Some(before) = before {
            return before;
        }
    }
    let status = Status::after(report, before.as_ref())
        .carried_from(before.as_ref(), crate::share::now_epoch_ms());
    if report.asked_nobody() {
        return status;
    }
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
    // it is safe: every step is idempotent, and a pull no longer suspends
    // versioning (`B-362` R5; the next one resumes any an older one left off,
    // `PullVersioning::resume_if_left_off`). The cause is not yet found (`B-123`).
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
                        size: Some(6),
                        executable: false,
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
                    super::hold(dispatch, members, "folder", &rel, &record, None).await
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
mod asked_nobody_tests {
    use super::*;
    use crate::person_files::Refusal;
    use entity_sdk_dispatch::dispatch_handle::DispatchHandle;

    fn peer(seed: u8) -> std::sync::Arc<entity_sdk::PeerContext> {
        std::sync::Arc::new(
            entity_sdk::PeerContextBuilder::new()
                .keypair(entity_crypto::Keypair::from_seed([seed; 32]))
                .build()
                .expect("the peer builds"),
        )
    }

    /// A folder on peer `seed`, kept from peer `seed + 1`.
    async fn kept_from(seed: u8) -> (DispatchHandle, String, String) {
        let direct = DispatchHandle::Direct(peer(seed));
        let member = peer(seed + 1).peer_id().to_string();
        let made = person_files::create_folder(&direct, "Notes")
            .await
            .expect("a folder");
        crate::members::add_member(&direct, &made.id, &member, "Notes")
            .await
            .expect("kept from the member");
        (direct, made.id, member)
    }

    /// ⭐ `B-352` (a), `B-362` R4: **a report that asked nobody records nothing
    /// about them.** `pull`'s `503 no_open_connection` (H-14 keeps the
    /// dispatcher's code as itself) leaves a member last seen *current* as it
    /// was, in the tree and in the answer. Falsify: drop `record`'s
    /// `asked_nobody` return (red: the member is written *away*).
    #[tokio::test]
    async fn a_pass_that_asked_nobody_leaves_the_members_status_as_it_was() {
        let (direct, folder, member) = kept_from(31).await;
        let path = entity_sdk_convention::app_paths::folder_sync_status_path(
            entity_sdk_convention::app_paths::CONVENTION_NS,
            &direct.local_peer_id(),
            &folder,
            &member,
        );
        let seen = Status {
            current: true,
            landed: true,
            kept: true,
            since: Some(7),
            ..Status::default()
        };
        direct
            .put(path.clone(), seen.to_entity().expect("encodes"))
            .await
            .expect("the earlier status is written");
        let report = SyncReport {
            pull: PullOutcome::Refused(Refusal {
                why: "status 503 no_open_connection".into(),
                status: Some(503),
                code: Some(entity_handler::CODE_NO_OPEN_CONNECTION.into()),
                ..Refusal::default()
            }),
            ..refused(String::new())
        };
        assert!(report.asked_nobody());
        assert_eq!(record(&direct, &folder, &member, &report).await, seen);
        let stored = person_files::read_own_entity(&direct, &path)
            .await
            .ok()
            .flatten()
            .and_then(|e| Status::from_entity(&e));
        assert_eq!(
            stored,
            Some(seen),
            "a pass that asked nobody rewrote the member"
        );
    }

    /// ⛔ `REV-PULL-OPEN-ONLY-FIRST` (KEPT §3r.2; open-only Am. 2, A-11b-1). A
    /// pull through a handle that may not dial, with no link open, was not
    /// attempted: the kernel reads the option BEFORE this peer's own outbound
    /// gate (PD-2), so the answer is `503 no_open_connection` as itself, never
    /// the gate's refusal shaped as the remote's `403`. Flipped by core-rust
    /// with the dispatcher change (it was this seat's tripwire until then).
    #[tokio::test]
    async fn an_open_only_pull_with_no_link_open_was_not_attempted() {
        let (direct, folder, member) = kept_from(33).await;
        let pull = person_files::pull_folder(&direct.open_only(), &member, &folder, &folder).await;
        let PullOutcome::Refused(r) = &pull else {
            panic!("a pull with no link open was not refused: {pull:?}")
        };
        assert_eq!(
            (r.status, r.code.as_deref(), r.remote_status),
            (Some(503), Some("no_open_connection"), None),
            "nothing was attempted, whatever this peer's own gate says: {r:?}"
        );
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
