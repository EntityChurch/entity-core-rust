//! ⭐ **Keeping one member's side of a conversation current on this peer** (`B-341` step 2,
//! `DESIGN-2026-12-08-j` §7). The pass [`ConversationKind`](crate::kept::ConversationKind) runs for each
//! kept `(conversation, member)`: the SDK's one entry point (`exchange::ensure_current`, DX §6.0) over
//! the member's own tree, the one owned leg CHAT §13 names per member, so a person's messages arrive
//! on whichever of their peers runs (B with no page, the page with no Chat window).
//!
//! **What is the kind's and nothing else's:** where a member's messages are
//! ([`conversation_messages_prefix`]), how one is verified (its type tag, and the key it is bound at
//! is its content hash, recomputed), how two copies compare (an add-only set: a message is never
//! rewritten or withdrawn, so a superset is newer and two sets that each hold what the other lacks are
//! joined), and where it is held: **at the author's own path, in this peer's store** — the
//! foreign-namespace mirror the Chat window already reads (`load_messages`) and its poller already
//! writes, so the window shows what the duty brought with no change to it. Reaching the member is the
//! shared transport ([`PeerTreeSource`]): one renew on a refusal while a link is open, one attempt when
//! none is.
//!
//! ⚠ **The witness is the full sorted key list.** Exact and small for a conversation; a prefix
//! fingerprint would replace it, and that is arch's map item 7 (register LK-61), not ours to mint.

use std::cell::RefCell;
use std::collections::BTreeSet;

use entity_entity::Entity;
use entity_sdk::exchange::{
    self, Asked, Authority, DialMode, Endpoint, Held, Intent, LocalBoxFuture, Model, NotAttempted,
    NotServed, Order, Outcome, Reach, Resume, Source, SourceId, Subject, Trigger, Unusable,
    Verified, Witness,
};
use entity_sdk_convention::app_paths::conversation_messages_prefix;
use entity_sdk_convention::chat::CHAT_MESSAGE_TYPE;
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_exchange::kept_current::Status;
use entity_sdk_exchange::tree::{PeerTreeSource, SourceError, TreeSource};
use entity_sdk_port::port::{HostPeer, Renewing};

/// The subject: `member`'s messages in `conversation`, owned by the member (CHAT §13: N owned legs).
pub(crate) fn subject(conversation: &str, member: &str) -> Subject {
    Subject {
        id: conversation_messages_prefix(member, conversation),
        kind: crate::kept::CONVERSATION.to_string(),
        authority: Authority::Owned {
            writer: member.to_string(),
        },
    }
}

/// The keys of `member`'s messages this peer holds, at the author's own path.
pub(crate) fn held_keys(port: &dyn HostPeer, conversation: &str, member: &str) -> BTreeSet<String> {
    let prefix = conversation_messages_prefix(member, conversation);
    port.list(&prefix)
        .into_iter()
        .filter_map(|e| {
            e.path
                .strip_prefix(&prefix)
                .filter(|k| !k.is_empty() && !k.contains('/'))
                .map(str::to_string)
        })
        .collect()
}

fn witness_of<'a>(keys: impl IntoIterator<Item = &'a String>) -> Witness {
    let mut keys: Vec<&String> = keys.into_iter().collect();
    keys.sort();
    keys.dedup();
    Witness(
        keys.iter()
            .map(|k| k.as_str())
            .collect::<Vec<_>>()
            .join("\n")
            .into_bytes(),
    )
}

fn keys_of(w: &Witness) -> BTreeSet<String> {
    String::from_utf8_lossy(&w.0)
        .split('\n')
        .filter(|k| !k.is_empty())
        .map(str::to_string)
        .collect()
}

/// What one ask of a member's tree brought: what this peer held when it asked, and the messages it
/// did not hold, keyed.
pub(crate) struct Fetched {
    held: BTreeSet<String>,
    fetched: Vec<(String, Entity)>,
}

/// The member's own peer: the one leg.
pub(crate) struct MemberLeg {
    dispatch: DispatchHandle,
    member: String,
    conversation: String,
    held: BTreeSet<String>,
    link_open: bool,
    renew: RefCell<Option<Renewing>>,
}

impl MemberLeg {
    pub(crate) fn new(
        dispatch: DispatchHandle,
        member: &str,
        conversation: &str,
        held: BTreeSet<String>,
        link_open: bool,
        renew: Option<Renewing>,
    ) -> Self {
        Self {
            dispatch,
            member: member.to_string(),
            conversation: conversation.to_string(),
            held,
            link_open,
            renew: RefCell::new(renew),
        }
    }

    /// ⭐ By the variant, never the sentence (`CR-09g-5`).
    fn not_served(why: SourceError) -> Asked<Fetched> {
        // The link went between the check and the listing, and the open-only handle opened none.
        if why.is_no_open_link() {
            return Asked::NotAttempted(NotAttempted::NoOpenLink);
        }
        if why.is_unreachable() {
            Asked::NotServed(NotServed::Unheard)
        } else {
            Asked::NotServed(NotServed::Faulted(why.to_string()))
        }
    }
}

impl Source<Fetched> for MemberLeg {
    fn id(&self) -> SourceId {
        SourceId::live(Endpoint::peer(&self.member))
    }

    fn ask<'a>(
        &'a self,
        _: &'a Subject,
        _: Option<&'a Held>,
        _: Option<&'a Resume>,
        dial: DialMode,
    ) -> LocalBoxFuture<'a, Asked<Fetched>> {
        Box::pin(async move {
            if dial == DialMode::OpenOnly && !self.link_open {
                return Asked::NotAttempted(NotAttempted::NoOpenLink);
            }
            // ⭐ Under `OpenOnly` every read is marked (DX §19-4, `B-343`): `link_open` is a fast path.
            let dispatch = if dial == DialMode::OpenOnly {
                self.dispatch.open_only()
            } else {
                self.dispatch.clone()
            };
            let src = match self.renew.borrow_mut().take() {
                Some(r) => PeerTreeSource::with_renew(dispatch, self.member.clone(), r),
                None => PeerTreeSource::new(dispatch, self.member.clone()),
            };
            // No link open: this read is a dial, and a dial is one attempt.
            let src = if self.link_open { src } else { src.dialing() };
            let prefix = conversation_messages_prefix(&self.member, &self.conversation);
            let relative = prefix
                .trim_start_matches('/')
                .split_once('/')
                .map(|(_, rest)| rest)
                .unwrap_or_default()
                .to_string();
            let listed = match src.list(relative.clone()).await {
                Ok(Some(keys)) => keys,
                Ok(None) => return Asked::NotServed(NotServed::Unheard),
                Err(why) => return Self::not_served(why),
            };
            let listed: BTreeSet<String> = listed
                .into_iter()
                .map(|k| {
                    k.trim_start_matches(&relative)
                        .trim_end_matches('/')
                        .to_string()
                })
                .filter(|k| !k.is_empty() && !k.contains('/'))
                .collect();
            if listed.is_empty() {
                // Answering with nothing is not serving, and never removes what is held (B-17).
                return Asked::NotServed(NotServed::Absent);
            }
            let mut fetched = Vec::new();
            let mut cut = false;
            for key in listed.difference(&self.held) {
                match src.get(format!("{relative}{key}")).await {
                    Ok(Some(e)) => fetched.push((key.clone(), e)),
                    // Listed, then gone: a message is never withdrawn, so this is the listing racing a write.
                    Ok(None) => cut = true,
                    Err(why) => {
                        tracing::debug!(member = %self.member, %key, %why, "conversation: a message did not arrive; the next pass resumes");
                        cut = true;
                    }
                }
            }
            // Something listed did not arrive: the pass made progress and left work (DX §6.3.4a, §19-3).
            let resume = cut.then(|| Resume(b"unfetched".to_vec()));
            Asked::Answered {
                raw: Fetched {
                    held: self.held.clone(),
                    fetched,
                },
                resume,
            }
        })
    }
}

/// CHAT's messages as DX's model: an add-only set per author.
pub(crate) struct ChatModel;

impl Model for ChatModel {
    type Raw = Fetched;
    type Value = Vec<(String, Entity)>;

    /// Every fetched message carries CHAT's type tag and is bound at its own content hash,
    /// recomputed. A substitution refuses the whole answer; a foreign entity under the prefix is
    /// skipped, as the window's reader skips it.
    fn verify(
        &self,
        _: &Subject,
        from: &SourceId,
        raw: Fetched,
    ) -> Result<Verified<Self::Value>, Unusable> {
        let mut value = Vec::new();
        for (key, e) in raw.fetched {
            let rebuilt = Entity::new(&e.entity_type, e.data.clone())
                .map_err(|err| Unusable::Unreadable(format!("{key}: {err:?}")))?;
            if rebuilt.content_hash.to_string() != key {
                return Err(Unusable::Unreadable(format!(
                    "{from:?} served {} at {key}",
                    rebuilt.content_hash
                )));
            }
            if e.entity_type == CHAT_MESSAGE_TYPE {
                value.push((key, e));
            }
        }
        let witness = witness_of(raw.held.iter().chain(value.iter().map(|(k, _)| k)));
        Ok(Verified {
            value: Some(value),
            witness,
        })
    }

    fn compare(&self, _: &Subject, held: Option<&Held>, offered: (&SourceId, &Witness)) -> Order {
        let offered = keys_of(offered.1);
        let held = held.map(|h| keys_of(&h.witness)).unwrap_or_default();
        match (offered.is_superset(&held), held.is_superset(&offered)) {
            (true, true) => Order::Same,
            (true, false) => Order::Newer,
            (false, true) => Order::Older,
            (false, false) => Order::Diverged,
        }
    }

    /// Two sets that each hold what the other lacks are joined: a message is never withdrawn.
    fn reconcile(
        &self,
        _: &Subject,
        held: Option<&Held>,
        offered: &Verified<Self::Value>,
    ) -> Option<Verified<Self::Value>> {
        let mut keys = held.map(|h| keys_of(&h.witness)).unwrap_or_default();
        keys.extend(keys_of(&offered.witness));
        Some(Verified {
            value: offered.value.clone(),
            witness: witness_of(keys.iter()),
        })
    }
}

/// A peer is never dialed for an undeclared read; a kept conversation is declared, and the walker lets
/// a declared trigger dial without asking this (as the feed's duty).
struct NoDialing;

impl Reach for NoDialing {
    fn may_dial(&self, endpoint: &Endpoint, _: &Intent, _: Trigger) -> bool {
        endpoint.as_peer().is_none()
    }
}

/// ⭐ **One kept conversation side's pass**, as the duty runs it on every host: declared by the keep
/// record at `declared_at`, so a declared trigger may dial the member.
pub(crate) fn keep_pass(
    dispatch: DispatchHandle,
    leg: MemberLeg,
    declared_at: String,
    trigger: Trigger,
    now: f64,
) -> LocalBoxFuture<'static, Status> {
    Box::pin(async move {
        let subject = subject(&leg.conversation, &leg.member);
        let held = (!leg.held.is_empty()).then(|| Held {
            from: leg.id(),
            witness: witness_of(leg.held.iter()),
        });
        let intent = Intent::Declared(declared_at);
        let sources: Vec<&dyn Source<Fetched>> = vec![&leg];
        let report = exchange::ensure_current(
            &subject,
            &intent,
            trigger,
            held.as_ref(),
            &sources,
            &Default::default(),
            &ChatModel,
            &NoDialing,
        )
        .await;
        let work_left = report.work_left();
        let (outcome, changed) = match report.outcome {
            Outcome::Updated {
                value: Some(messages),
                ..
            } => {
                let mut held_any = false;
                for (key, e) in messages {
                    let path = format!("{}{key}", subject.id);
                    match dispatch.put(path, e).await {
                        Ok(()) => held_any = true,
                        Err(why) => {
                            tracing::warn!(member = %leg.member, %key, %why, "conversation: a verified message was not held")
                        }
                    }
                }
                ("updated", held_any)
            }
            Outcome::Updated { value: None, .. } | Outcome::Current(_) => ("current", false),
            Outcome::Unavailable => ("unavailable", false),
        };
        Status {
            trigger,
            looked: report.looked,
            changed,
            work_left,
            outcome: outcome.to_string(),
            at: now,
        }
    })
}

/// The pass for one kept `(conversation, member)`, built from the port: the member's link as the
/// host reads it, one renew while it is open, and what this peer already holds.
pub(crate) fn pass_over(
    port: &dyn HostPeer,
    conversation: &str,
    member: &str,
    declared_at: String,
    trigger: Trigger,
    now: f64,
) -> Option<LocalBoxFuture<'static, Status>> {
    let dispatch = port.dispatch()?;
    let link_open = port.link_open(member);
    let leg = MemberLeg::new(
        dispatch.clone(),
        member,
        conversation,
        held_keys(port, conversation, member),
        link_open,
        link_open.then(|| port.renew(member)),
    );
    Some(keep_pass(dispatch, leg, declared_at, trigger, now))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(keys: &[&str]) -> Witness {
        witness_of(
            keys.iter()
                .map(|k| k.to_string())
                .collect::<Vec<_>>()
                .iter(),
        )
    }

    fn held(keys: &[&str]) -> Held {
        Held {
            from: SourceId::live(Endpoint::peer("m")),
            witness: w(keys),
        }
    }

    #[test]
    fn an_add_only_set_orders_by_inclusion_and_joins_what_diverged() {
        let s = subject("c", "m");
        let from = SourceId::live(Endpoint::peer("m"));
        assert_eq!(
            ChatModel.compare(&s, Some(&held(&["a"])), (&from, &w(&["a", "b"]))),
            Order::Newer
        );
        assert_eq!(
            ChatModel.compare(&s, Some(&held(&["a", "b"])), (&from, &w(&["b", "a"]))),
            Order::Same
        );
        assert_eq!(
            ChatModel.compare(&s, Some(&held(&["a", "b"])), (&from, &w(&["a"]))),
            Order::Older
        );
        assert_eq!(
            ChatModel.compare(&s, Some(&held(&["a"])), (&from, &w(&["b"]))),
            Order::Diverged
        );
        assert_eq!(
            ChatModel.compare(&s, None, (&from, &w(&["a"]))),
            Order::Newer
        );
        let joined = ChatModel
            .reconcile(
                &s,
                Some(&held(&["a"])),
                &Verified {
                    value: Some(vec![]),
                    witness: w(&["b"]),
                },
            )
            .expect("joined");
        assert_eq!(
            keys_of(&joined.witness),
            ["a", "b"].iter().map(|k| k.to_string()).collect()
        );
    }

    #[test]
    fn a_message_is_held_only_at_its_own_hash() {
        let e = Entity::new(
            CHAT_MESSAGE_TYPE,
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![])),
        )
        .expect("encodes");
        let key = e.content_hash.to_string();
        let from = SourceId::live(Endpoint::peer("m"));
        let ok = ChatModel
            .verify(
                &subject("c", "m"),
                &from,
                Fetched {
                    held: BTreeSet::new(),
                    fetched: vec![(key.clone(), e.clone())],
                },
            )
            .expect("a message at its own hash verifies");
        assert_eq!(ok.value.map(|v| v.len()), Some(1));
        assert_eq!(keys_of(&ok.witness), [key].into_iter().collect());
        let substituted = ChatModel.verify(
            &subject("c", "m"),
            &from,
            Fetched {
                held: BTreeSet::new(),
                fetched: vec![("not-its-hash".into(), e)],
            },
        );
        assert!(
            matches!(substituted, Err(Unusable::Unreadable(_))),
            "a message bound at another key was accepted"
        );
    }

    /// ⭐ `CR-09g-5`: the branch is the variant's, never the sentence's. A failure whose text merely
    /// QUOTES the no-open-link sentence or the ladder's give-up phrase is a fault; the typed outcomes
    /// keep their branches. Red under the text classifiers this replaced (the first two arms).
    #[test]
    fn a_member_leg_branches_on_the_variant_never_the_sentence() {
        use entity_sdk_dispatch::dispatch_handle::DispatchError;
        use entity_sdk_dispatch::remote_read::{RemoteReadError, NO_PATH};
        let quoting_no_link = RemoteReadError::NoOpenLink { peer: "m".into() }.to_string();
        assert!(matches!(
            MemberLeg::not_served(SourceError::Other(quoting_no_link)),
            Asked::NotServed(NotServed::Faulted(_))
        ));
        assert!(matches!(
            MemberLeg::not_served(SourceError::Other(format!("relay said: {NO_PATH}"))),
            Asked::NotServed(NotServed::Faulted(_))
        ));
        assert!(matches!(
            MemberLeg::not_served(RemoteReadError::NoOpenLink { peer: "m".into() }.into()),
            Asked::NotAttempted(NotAttempted::NoOpenLink)
        ));
        let gave_up = RemoteReadError::Unreachable {
            detail: DispatchError::Unreachable {
                attempts: 10,
                last: Box::new(DispatchError::worker("closed".into())),
            },
        };
        assert!(matches!(
            MemberLeg::not_served(gave_up.into()),
            Asked::NotServed(NotServed::Unheard)
        ));
        // One failed attempt (a dial) is a fault, as it was: only the ladder's give-up is unheard.
        let once = RemoteReadError::Unreachable {
            detail: DispatchError::worker("closed".into()),
        };
        assert!(matches!(
            MemberLeg::not_served(once.into()),
            Asked::NotServed(NotServed::Faulted(_))
        ));
    }
}
