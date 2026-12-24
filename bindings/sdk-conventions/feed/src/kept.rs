//! ⭐⭐ **A followed feed is a kept subject** — the feed's [`KeptKind`], the same on every host
//! (`DESIGN-2026-12-08-j` §3; `DESIGN-2026-12-07-g` §13.1 put it here and 4e/4f built it per host).
//!
//! What is the feed's own: a follow declares it, and one pass is [`keep_pass`] over the author's
//! [`route`]. What is not: when a pass runs and whether it may dial (`KeptCurrent`, the SDK's walker),
//! and where the author publishes (`published-host::origins::origin_of`, through the port).

use entity_sdk::body_copy::HeldRead;
use entity_sdk::exchange::{LocalBoxFuture, Trigger};
use entity_sdk_convention::app_paths::{self, CONVENTION_NS};
use entity_sdk_convention::feed::FEED_FOLLOW_TYPE;
use entity_sdk_exchange::declarations::{Kept, KeptSubject};
use entity_sdk_exchange::kept_current::{HostPorts, KeptKind, Status};
use entity_sdk_port::port::HostPeer;

use crate::current::{keep_pass, route};

/// The kind's name.
pub const KIND: &str = "feed";

/// The kept subject for following `author`: owned by the author, kept from them.
pub fn kept_subject(author: &str) -> KeptSubject {
    KeptSubject::new(KIND, author, author)
}

/// ⭐ Following someone: their feed, kept current and held in this peer's tree.
pub struct FeedKind;

impl KeptKind<HostPorts> for FeedKind {
    fn kind(&self) -> &'static str {
        KIND
    }

    fn declaration_prefixes(&self, me: &str) -> Vec<String> {
        vec![app_paths::feed_follows_prefix(CONVENTION_NS, me)]
    }

    /// Every follow in the port's own tree: a `FEED_FOLLOW_TYPE` record at `feed-follows/{author}`.
    /// Following oneself is not a follow.
    fn declared(&self, port: &dyn HostPeer) -> Vec<Kept> {
        let me = port.peer_id();
        let follows = app_paths::feed_follows_prefix(CONVENTION_NS, &me);
        port.list(&follows)
            .into_iter()
            .filter_map(|entry| {
                let author = entry.path.strip_prefix(&follows)?;
                if author.is_empty() || author.contains('/') || author == me {
                    return None;
                }
                let HeldRead::Ready(e) = port.read(&entry.path) else {
                    return None;
                };
                (e.entity_type == FEED_FOLLOW_TYPE).then(|| Kept {
                    subject: kept_subject(author),
                    declared_at: entry.path.clone(),
                })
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
        let author = &kept.subject.id;
        let dispatch = port.dispatch()?;
        Some(keep_pass(
            dispatch,
            author.clone(),
            kept.declared_at.clone(),
            route(port, author),
            trigger,
            now,
        ))
    }
}
