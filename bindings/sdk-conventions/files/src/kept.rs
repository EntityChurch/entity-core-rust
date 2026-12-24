//! ⭐ **A kept folder is a kept subject** — its [`KeptKind`], the same on every host
//! (`DESIGN-2026-12-08-j` §3). A kept conversation is `chat-host`'s since `B-341` 2c.
//!
//! ⭐⭐ **Its pass is the folder's sync, under the duty every kind runs under** (`B-358`, arch `-10-o`
//! ask 4): [`crate::folder_sync::sync_member_once`] — the pull, then the byte pass — for one
//! `(folder, member)`, with the duty's triggers, spacing and connection events. `KeptSync`, the folder's
//! own duty with its own timer, doorbell and connection events, retired with it.
//!
//! - **Whether a pass may dial is the walker's rule** (`entity_sdk::exchange`'s `dial_mode`, DX §19-4,
//!   FILES A13-1): the timer never dials; every other trigger is a declared one and may, the host's own
//!   limit lifted for it (`arm_dial`). ⚠ `KeptSync` also kept a ring and a connection event open-only;
//!   both arrive over a link that was open a moment ago, and a folder now dials as a conversation does.
//! - **The timer skips a member whose link is not open** before anything runs, as `KeptSync` did, so an
//!   offline member costs no pull and writes no status (the open-only handle still enforces it, K-82).
//! - **The doorbell is every kind's** ([`entity_sdk_exchange::doorbell`]), on the member's revision
//!   head ([`crate::folder_sync`]'s `doorbell_pattern`, F-11).
//! - **A folder already syncing** (*Sync now*, or another member of it in the same pass: two pulls into
//!   one prefix never overlap) is not a failure: the pass says it did not look and left work, and the
//!   subject is raised again at the first look after the folder is free.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use entity_sdk::exchange::{LocalBoxFuture, Trigger};
use entity_sdk_convention::app_paths::{self, CONVENTION_NS};
use entity_sdk_exchange::declarations::{Kept, KeptSubject};
use entity_sdk_exchange::doorbell::Doorbells;
use entity_sdk_exchange::kept_current::{HostPorts, KeptKind, Status};
use entity_sdk_port::port::HostPeer;

use crate::folder_sync::{self, Hold};
use crate::person_files::PullOutcome;

/// The folder kind's name.
pub const FOLDER: &str = "folder";

/// The kept subject for `folder`, pulled from `member`.
pub fn folder_subject(folder: &str, member: &str) -> KeptSubject {
    KeptSubject::new(FOLDER, format!("{folder}/{member}"), member)
}

/// A folder, pulled from each of its members: FILES, shared. Hold one per duty: it holds the bells.
pub struct FolderKind {
    bells: Doorbells,
    /// Subjects whose pass found their folder already syncing, with the trigger they ran with: raised
    /// again at the first look after the folder is free.
    deferred: Rc<RefCell<BTreeMap<KeptSubject, Trigger>>>,
}

impl Default for FolderKind {
    fn default() -> Self {
        Self::new()
    }
}

impl FolderKind {
    pub fn new() -> Self {
        FolderKind {
            bells: Doorbells::default(),
            deferred: Rc::default(),
        }
    }

    /// The control arm: no doorbell, the duty's own triggers alone (what shipped before `B-152`).
    pub fn without_doorbell() -> Self {
        FolderKind {
            bells: Doorbells::off(),
            deferred: Rc::default(),
        }
    }

    /// How many doorbells are held now (a gate's reading).
    pub fn ringing(&self) -> usize {
        self.bells.ringing()
    }
}

impl KeptKind<HostPorts> for FolderKind {
    fn kind(&self) -> &'static str {
        FOLDER
    }

    fn declaration_prefixes(&self, me: &str) -> Vec<String> {
        vec![app_paths::folder_members_prefix(CONVENTION_NS, me)]
    }

    /// Every member record: one subject per `(folder, member)`.
    fn declared(&self, port: &dyn HostPeer) -> Vec<Kept> {
        let me = port.peer_id();
        let kept: Vec<Kept> = crate::members::list_members(port, &me)
            .into_iter()
            .map(|(folder, member)| Kept {
                subject: folder_subject(&folder, &member),
                declared_at: app_paths::folder_member_path(CONVENTION_NS, &me, &folder, &member),
            })
            .collect();
        // What is kept is what rings: a stopped folder's bell unsubscribes here.
        let subjects: std::collections::BTreeSet<&KeptSubject> =
            kept.iter().map(|k| &k.subject).collect();
        self.bells.keep_only(&subjects);
        self.deferred
            .borrow_mut()
            .retain(|s, _| subjects.contains(s));
        kept
    }

    /// The folder's sync from one member, after its doorbell is asked for when the link is open and the
    /// bell is not held over it.
    fn pass(
        &self,
        port: &dyn HostPeer,
        kept: &Kept,
        trigger: Trigger,
        now: f64,
    ) -> Option<LocalBoxFuture<'static, Status>> {
        let (folder, member) = kept.subject.id.split_once('/')?;
        let status = |looked: bool, work_left: bool, outcome: &str| Status {
            trigger,
            looked,
            changed: false,
            work_left,
            outcome: outcome.to_string(),
            at: now,
        };
        // `dial_mode`'s rule: only the timer is open-only.
        let may_dial = trigger != Trigger::Timer;
        if !may_dial && !port.link_open(member) {
            tracing::debug!(folder, from = %member, "folder: the timer does not dial; no link is open to this member (FILES A13-1)");
            let skipped = status(false, false, "no open link");
            return Some(Box::pin(async move { skipped }));
        }
        let dispatch = port.dispatch()?;
        let dispatch = if may_dial {
            port.arm_dial(member);
            dispatch
        } else {
            // ⭐ A pass that may not dial holds a handle that cannot (DX §19-4, `B-343`): `link_open` is a
            // fast path, and a link that drops after it is not re-dialed by any request the pass makes,
            // its pull's sub-dispatches included.
            dispatch.open_only()
        };
        let renew = port.renew(member);
        let mut bell = self.bells.for_pass(
            port,
            &kept.subject,
            folder_sync::doorbell_pattern(folder, member),
        );
        let busy = status(false, true, "the folder is syncing");
        let abandoned = status(false, true, "the sync did not finish");
        let deferred = self.deferred.clone();
        let subject = kept.subject.clone();
        let (folder, member) = (folder.to_string(), member.to_string());
        Some(Box::pin(async move {
            bell.ask().await;
            if folder_sync::is_syncing(&folder) {
                tracing::debug!(%folder, from = %member, "folder: already syncing; this member's pass runs after it");
                deferred.borrow_mut().entry(subject).or_insert(trigger);
                return busy;
            }
            let Some((report, recorded)) =
                folder_sync::sync_member_once(&dispatch, &folder, &member, renew, Hold::Respect)
                    .await
            else {
                return abandoned;
            };
            // ⚠ Read off the reason TEXT (`Failure::of_reason`'s caveat): `revision:pull` reports its
            // fetch's open-only refusal inside one `502` (`K-87`, `B-352`).
            let looked = !matches!(&report.pull, PullOutcome::Refused(why) if why.contains("no_open_connection"));
            let mut status = Status {
                trigger,
                looked,
                changed: matches!(&report.pull, PullOutcome::Merged { changed, removed, .. } if *changed > 0 || *removed > 0)
                    || report.fetched_chunks > 0,
                work_left: looked && !report.kept(),
                outcome: recorded.state().to_string(),
                at: now,
            };
            bell.after(&mut status);
            status
        }))
    }

    /// The subjects a doorbell rang for since the last look, each for a [`Trigger::Need`] pass, and the
    /// ones a busy folder deferred, once the folder is free.
    fn take_raised(&self) -> Vec<(KeptSubject, Trigger)> {
        let mut out = self.bells.take_raised();
        self.deferred.borrow_mut().retain(|subject, trigger| {
            let folder = subject.id.split_once('/').map_or("", |(f, _)| f);
            if folder_sync::is_syncing(folder) {
                return true;
            }
            out.push((subject.clone(), *trigger));
            false
        });
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
    use entity_sdk_port::port::DirectPeer;
    use std::sync::Arc;

    fn peer(seed: u8) -> Arc<entity_sdk::PeerContext> {
        Arc::new(
            entity_sdk::PeerContextBuilder::new()
                .keypair(entity_crypto::Keypair::from_seed([seed; 32]))
                .build()
                .expect("the peer builds"),
        )
    }

    /// A folder kept from a member no link is open to, on a peer of its own.
    async fn kept_folder(seed: u8) -> (DirectPeer, Kept, String) {
        let (me, member) = (peer(seed), peer(seed + 1));
        let d = DispatchHandle::Direct(me.clone());
        let made = crate::person_files::create_folder(&d, "Notes")
            .await
            .expect("a folder");
        crate::members::add_member(&d, &made.id, member.peer_id(), "Notes")
            .await
            .expect("kept from the member");
        let port = DirectPeer::new(me);
        let kept = FolderKind::new().declared(&port);
        assert_eq!(kept.len(), 1, "one (folder, member)");
        (port, kept[0].clone(), made.id)
    }

    /// ⭐ **`B-358`: a folder already syncing defers the pass, and raises it once the folder is free.**
    /// Two pulls into one prefix never overlap, so a member's pass that finds the folder busy (*Sync
    /// now*, or another member in the same pass) did not look and left work, and runs at the first look
    /// after the guard is released, never on the timer and never while it is still held. Falsifiers:
    /// `take_raised` not reading `deferred` (red: nothing raised once free); dropping its
    /// `is_syncing` check (red: raised while still syncing).
    #[tokio::test]
    async fn a_folder_already_syncing_defers_its_pass_until_the_folder_is_free() {
        let (port, kept, folder) = kept_folder(21).await;
        let kind = FolderKind::new();
        assert!(folder_sync::set_running_for_test(&folder, true));
        let status = kind
            .pass(&port, &kept, Trigger::Need, 1.0)
            .expect("a pass")
            .await;
        assert!(
            !status.looked && status.work_left && !status.changed,
            "{status:?}"
        );
        assert!(
            kind.take_raised().is_empty(),
            "raised while the folder is still syncing"
        );
        assert!(folder_sync::set_running_for_test(&folder, false));
        assert_eq!(
            kind.take_raised(),
            vec![(kept.subject.clone(), Trigger::Need)],
            "the deferred pass, with its own trigger"
        );
        assert!(kind.take_raised().is_empty(), "raised once");
    }

    /// ⭐ **The timer skips a member no link is open to** (FILES A13-1): no pull, no status record, and
    /// *did not look*, which is never *failed*. Falsifier: drop the `link_open` fast path (red: a
    /// status record is written for a pull the open-only handle refused).
    #[tokio::test]
    async fn the_timer_skips_a_member_with_no_open_link_and_records_nothing() {
        let (port, kept, folder) = kept_folder(23).await;
        let status = FolderKind::new()
            .pass(&port, &kept, Trigger::Timer, 1.0)
            .expect("a pass")
            .await;
        assert!(!status.looked && !status.work_left, "{status:?}");
        assert_eq!(status.outcome, "no open link");
        let me = port.peer_id();
        assert!(
            port.list(&folder_sync::status_prefix(&me)).is_empty(),
            "the timer wrote a status for folder {folder}"
        );
    }
}
