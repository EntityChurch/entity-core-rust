//! ⭐ **A kept conversation is a kept subject** — its [`KeptKind`], the same on every host
//! (`DESIGN-2026-12-08-j` §3, §7). Declared by a conversation keep (`B-333`), never by a share; its pass
//! is [`crate::current`]; ⭐ its doorbell, what makes a message arrive at ring latency rather than at the
//! next timer pass, is every kind's ([`entity_sdk_exchange::doorbell`], `B-294`), on the member's messages.

use entity_sdk::exchange::{LocalBoxFuture, Trigger};
use entity_sdk_convention::app_paths::{self, conversation_messages_prefix, CONVENTION_NS};
use entity_sdk_convention::chat::CONVERSATION_KEEP_TYPE;
use entity_sdk_exchange::declarations::{Kept, KeptSubject};
use entity_sdk_exchange::doorbell::Doorbells;
use entity_sdk_exchange::kept_current::{HostPorts, KeptKind, Status};
use entity_sdk_files::share::{Audience, Share, ShareTarget};
use entity_sdk_port::port::HostPeer;

/// The conversation kind's name.
pub const CONVERSATION: &str = "conversation";

/// The kept subject for `other`'s side of `conversation`.
pub fn conversation_subject(conversation: &str, other: &str) -> KeptSubject {
    KeptSubject::new(CONVERSATION, format!("{conversation}/{other}"), other)
}

/// What a bell watches: every message of `member`'s in `conversation`, at the member. Our shares grant
/// the watch on exactly this (`Share::grants`, `{prefix}*`).
fn doorbell_pattern(conversation: &str, member: &str) -> String {
    format!("{}*", conversation_messages_prefix(member, conversation))
}

/// The other member's side of a conversation: CHAT, one owned leg per member. Declared by a
/// conversation keep (`B-333`), never by a share: *a share is not a keep* (DX §20-6).
///
/// ⭐ **It holds a doorbell per kept member** ([`entity_sdk_exchange::doorbell`]): a ring raises that one subject
/// ([`KeptKind::take_raised`]), so the duty runs its pass now. Hold one per duty.
#[derive(Default)]
pub struct ConversationKind {
    bells: Doorbells,
}

impl ConversationKind {
    pub fn new() -> Self {
        Self::default()
    }

    /// How many doorbells are held now (a gate's reading).
    pub fn ringing(&self) -> usize {
        self.bells.ringing()
    }
}

impl KeptKind<HostPorts> for ConversationKind {
    fn kind(&self) -> &'static str {
        CONVERSATION
    }

    fn declaration_prefixes(&self, me: &str) -> Vec<String> {
        vec![app_paths::conversation_keeps_prefix(CONVENTION_NS, me)]
    }

    /// Every `CONVERSATION_KEEP_TYPE` record at `conversation-keeps/{conversation}/{other}`.
    fn declared(&self, port: &dyn HostPeer) -> Vec<Kept> {
        let me = port.peer_id();
        let keeps = app_paths::conversation_keeps_prefix(CONVENTION_NS, &me);
        let kept: Vec<Kept> = port
            .list(&keeps)
            .into_iter()
            .filter_map(|entry| {
                let (conversation, other) = entry.path.strip_prefix(&keeps)?.split_once('/')?;
                if conversation.is_empty()
                    || conversation.contains('/')
                    || other.is_empty()
                    || other.contains('/')
                    || other == me
                {
                    return None;
                }
                port.read(&entry.path)
                    .entity()
                    .is_some_and(|e| e.entity_type == CONVERSATION_KEEP_TYPE)
                    .then(|| Kept {
                        subject: conversation_subject(conversation, other),
                        declared_at: entry.path.clone(),
                    })
            })
            .collect();
        // What is kept is what rings: a withdrawn keep's bell unsubscribes here.
        self.bells
            .keep_only(&kept.iter().map(|k| &k.subject).collect());
        kept
    }

    /// The member's side, made current through the one entry point ([`crate::current`], step 2), after
    /// its doorbell is asked for when the link is open and the bell is not held over it.
    fn pass(
        &self,
        port: &dyn HostPeer,
        kept: &Kept,
        trigger: Trigger,
        now: f64,
    ) -> Option<LocalBoxFuture<'static, Status>> {
        let (conversation, member) = kept.subject.id.split_once('/')?;
        let pass = crate::current::pass_over(
            port,
            conversation,
            member,
            kept.declared_at.clone(),
            trigger,
            now,
        )?;
        let mut bell =
            self.bells
                .for_pass(port, &kept.subject, doorbell_pattern(conversation, member));
        Some(Box::pin(async move {
            bell.ask().await;
            let mut status = pass.await;
            bell.after(&mut status);
            status
        }))
    }

    /// The subjects a doorbell rang for since the last look, each for a [`Trigger::Need`] pass.
    fn take_raised(&self) -> Vec<(KeptSubject, Trigger)> {
        self.bells.take_raised()
    }
}

/// The conversation and its other members, when `share` (decoded) is `me`'s share of that
/// conversation's messages: what kept a conversation before `B-333`, and what its one-shot migration
/// seeds keeps from. A public or self-only share names nobody.
pub fn conversation_shares(share: &Share, me: &str) -> Option<(String, Vec<String>)> {
    let ShareTarget::Prefix(target) = &share.target else {
        return None;
    };
    let conversation = app_paths::conversation_of_messages_prefix(me, target)?;
    let Audience::Direct(members) = &share.audience else {
        return None;
    };
    let others: Vec<String> = members
        .iter()
        .filter(|m| m.grantee != me)
        .map(|m| m.grantee.clone())
        .collect();
    (!others.is_empty()).then(|| (conversation.to_string(), others))
}
