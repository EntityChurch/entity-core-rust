//! ⭐ **A kept conversation is a kept subject** — its [`KeptKind`], the same on every host
//! (`DESIGN-2026-12-08-j` §3, §7). Declared by a conversation keep (`B-333`), never by a share; its pass
//! is [`crate::current`].

use entity_sdk::exchange::{LocalBoxFuture, Trigger};
use entity_sdk_convention::app_paths::{self, CONVENTION_NS};
use entity_sdk_convention::chat::CONVERSATION_KEEP_TYPE;
use entity_sdk_exchange::declarations::{Kept, KeptSubject};
use entity_sdk_exchange::kept_current::{HostPorts, KeptKind, Status};
use entity_sdk_files::share::{Audience, Share, ShareTarget};
use entity_sdk_port::port::HostPeer;

/// The conversation kind's name.
pub const CONVERSATION: &str = "conversation";

/// The kept subject for `other`'s side of `conversation`.
pub fn conversation_subject(conversation: &str, other: &str) -> KeptSubject {
    KeptSubject::new(CONVERSATION, format!("{conversation}/{other}"), other)
}

/// The other member's side of a conversation: CHAT, one owned leg per member. Declared by a
/// conversation keep (`B-333`), never by a share: *a share is not a keep* (DX §20-6).
pub struct ConversationKind;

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
        port.list(&keeps)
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
            .collect()
    }

    /// The member's side, made current through the one entry point ([`crate::current`], step 2).
    fn pass(
        &self,
        port: &dyn HostPeer,
        kept: &Kept,
        trigger: Trigger,
        now: f64,
    ) -> Option<LocalBoxFuture<'static, Status>> {
        let (conversation, member) = kept.subject.id.split_once('/')?;
        crate::current::pass_over(
            port,
            conversation,
            member,
            kept.declared_at.clone(),
            trigger,
            now,
        )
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
