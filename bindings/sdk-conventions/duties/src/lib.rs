//! ⭐⭐ **What a peer keeps doing, whatever window is open — the roster, written once**
//! (`DESIGN-2026-12-08-j` §3, `B-341` 1c).
//!
//! Until 12-08 (j) each host assembled the list by hand — the page's `PeerDuties`, B's
//! `folder_loop::start` — and each host's keeper matched on the kind, so the feed's arm was built twice
//! and drifted. Now a host holds one [`Duties`] for its peer and ticks it from its own clock:
//!
//! | duty | package | what |
//! |---|---|---|
//! | `ShareSync` | `files-host` | re-authors the share policy and finishes a withdrawal (`B-164`) |
//! | `KeptCurrent` over [`standard_kinds`] | `exchange-host` + each kind's package | keeps every kept subject current (DX §6.0): a followed feed, a kept folder (`B-122`, FILES Am. 10; its own `KeptSync` until `B-358`), a kept conversation, a kept repository (`B-408`) |
//!
//! ⭐ **A host adds a kind only as a NAMED extra** ([`Duties::new`]'s `extra`), and the page has exactly
//! one: adopted apps' catalogs, whose records are still the app crate's (`B-341` step 3 moves them).
//! **B has none.** `the_page_and_b_run_the_same_standard_kinds` (the page's) holds that line.

/// ⭐ A native host's loop: the roster on the port's duty thread.
#[cfg(not(target_arch = "wasm32"))]
pub mod native;

use std::rc::Rc;

use entity_sdk_exchange::declarations::KeptSubject;
use entity_sdk_exchange::kept_current::{HostPorts, KeptCurrent, KeptKind, Status};
use entity_sdk_files::share::reconcile::ShareSync;
use entity_sdk_port::port::HostPeer;

/// ⭐ **The kinds every host keeps**: a followed feed, a kept folder, a kept conversation, a
/// repository kept from its publisher (`B-408`, keeping §8.5), and a named room followed from each
/// connected holder (the lobby room, `B-415`, CHAT §6a.3).
pub fn standard_kinds() -> Vec<Rc<dyn KeptKind<HostPorts>>> {
    vec![
        Rc::new(entity_sdk_feed::kept::FeedKind),
        Rc::new(entity_sdk_files::kept::FolderKind::new()),
        Rc::new(entity_sdk_chat::kept::ConversationKind::new()),
        Rc::new(entity_sdk_repos::kept::RepositoryKind),
        Rc::new(entity_sdk_chat::lobby::FollowKind::new()),
    ]
}

/// ⭐ **The kinds `app/keep` declares** (K-6, keeping §8.4): those whose declaration is the one keep
/// record. ⚠ The feed, folder and conversation kinds still read their own declarations (§8.6, §8.7);
/// each joins this list when it moves onto the record.
pub fn keep_rules() -> Vec<entity_sdk_keep::KindRule> {
    vec![entity_sdk_repos::kept::rule()]
}

/// Register `app/keep` on `ctx` with [`keep_rules`]. **Hold the handle for the peer's lifetime.**
/// `marks`: where the keeps survive a restart (`entity_sdk_keep::FileMarks` on a native host); `None`,
/// and after a restart nothing arms until it is kept again (keep §9.4).
pub async fn install_keep(
    ctx: &std::sync::Arc<entity_sdk::PeerContext>,
    marks: Option<std::sync::Arc<dyn entity_sdk_keep::MarkStore>>,
) -> Result<entity_sdk::register_handler::RegisteredHandler, entity_sdk_dispatch::op_error::OpError>
{
    entity_sdk_keep::install_on(ctx, keep_rules(), marks).await
}

/// The duties of one peer.
pub struct Duties {
    share: ShareSync,
    current: KeptCurrent,
}

impl Duties {
    /// Subscribe everything the duties watch, on `port`'s peer: the standard kinds plus a host's
    /// named `extra`. Each watch starts dirty, so the first [`tick`](Self::tick) is the boot pass
    /// (which is what finishes a withdrawal a crash interrupted).
    pub fn new(port: &dyn HostPeer, extra: Vec<Rc<dyn KeptKind<HostPorts>>>) -> Self {
        let mut kinds = standard_kinds();
        kinds.extend(extra);
        Duties {
            share: ShareSync::new(port),
            current: KeptCurrent::new(port, kinds),
        }
    }

    /// ⭐ **This host has no other writer of the peer's `default` policy entry**, so the share reconcile
    /// keeps it — at least the standing floor that lets every peer that connects read this peer's name
    /// (`entity_sdk_files::share::policy::standing_grants`). The page says so; B writes its own.
    pub fn owning_default(mut self) -> Self {
        self.share = self.share.owning_default();
        self
    }

    /// ⭐ **Run whatever is due at `now`**, on the host's spawner (`host-port::spawn`). Cheap when
    /// nothing is: each duty is one flag check unless a watch went dirty or a pass is due, and each
    /// guards its own in-flight pass, so two clocks never start two passes.
    pub fn tick(&mut self, port: &dyn HostPeer, now: f64) {
        self.share.tick(port);
        if let Some(pass) = self.current.plan(port, now) {
            entity_sdk_port::spawn::run_local(pass);
        }
    }

    /// The kinds this peer keeps current, standard first.
    pub fn kinds(&self) -> Vec<&'static str> {
        self.current.kinds()
    }

    /// ⭐ **Queue one kept subject for a pass now** (DX §6.6's *a consumer's need*): a surface that needs it
    /// (a conversation opened, a message sent, *Reconnect*) asks here and never runs a pass beside the duty.
    /// It runs at the next [`tick`](Self::tick), after a pass already running over it (`KeptCurrent::raise`).
    pub fn raise(&mut self, subject: KeptSubject, trigger: entity_sdk::exchange::Trigger) {
        self.current.raise(subject, trigger);
    }

    /// Every kept subject's last pass, for a surface.
    pub fn status(&self) -> std::collections::BTreeMap<KeptSubject, Status> {
        self.current.status()
    }

    /// The peer whose duties these are.
    pub fn peer_id(&self) -> &str {
        self.share.peer_id()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The standard kinds, by name and in order: what every host keeps.
    #[test]
    fn the_standard_kinds_are_feed_folder_conversation_repository_and_named_room_follow() {
        let names: Vec<&str> = standard_kinds().iter().map(|k| k.kind()).collect();
        assert_eq!(
            names,
            [
                "feed",
                "folder",
                "conversation",
                "repository",
                "named-room-follow"
            ]
        );
    }
}
