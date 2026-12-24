//! ⭐ **A group conversation — a room: held, shared, found and joined** (`B-415`; CHAT §6 `closed`).
//!
//! A room is a [`Conversation`] genesis with N members ([`Conversation::room`]). Its messages are
//! exactly a 1:1's (each member's own prefix, the §1.4 union), and so are its keeps and its
//! messages-shares: one per other member ([`crate::keep::apply_default_to`]). What a 1:1 never needed
//! and a room does is **a way for a member to learn the room exists**: a 1:1's id is derived by both
//! sides ([`crate::records::wellknown_one_to_one_id`]), a room's is the hash of a genesis somebody
//! authored.
//!
//! ⚠ **CHAT §2 says the creator *shares* the genesis and does not say where it lives.** This module
//! answers it the way a shared folder is found, and the answer is ours until arch rules on it
//! (`docs/SPEC-AMBIGUITIES.md`, browser-rust `B-415`):
//! - **Every member holds the genesis** at `/{member}/app/chat/{conversation_id}/genesis/{conversation_id}`
//!   ([`genesis_path`]), beside the `head` CHAT §2 places at `/{member}/app/chat/{conversation_id}/head`.
//! - **Every member shares it with the others**: a share record whose target is the genesis prefix
//!   and whose audience is every other member ([`genesis_share`]). A share grants the shares prefix
//!   to list, so the record is what a member discovers.
//! - **A member finds a room by asking a person what they shared with it** ([`rooms_shared_with`]),
//!   as [`entity_sdk_files::person_files::folders_shared_with`] finds a folder. Any member who holds
//!   the room answers, not only its creator.
//!
//! ⛔ **What is read from another peer is verified, never trusted**: the genesis must hash to the id
//! it is held under, be `closed`, and name both the reader and the peer it was read from. `invite` and
//! `open` rest on `EXTENSION-ROLE` (CHAT §6) and are refused here.

use entity_entity::Entity;
use entity_sdk_convention::app_paths::{self, CONVENTION_NS};
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_dispatch::error::DispatchError;
use entity_sdk_dispatch::op_error::OpError;
use entity_sdk_dispatch::remote_read::{list_keys_at, read_entity_at, RemoteReadError};
use entity_sdk_files::share::{
    decode_share, share_entity, Audience, AudienceMember, Share, ShareTarget,
};
use entity_sdk_port::port::HostPeer;
use entity_sdk_port::write::{rewrite_awaited, Rewrite};

use crate::records::{Conversation, POLICY_CLOSED};

/// Where `holder` keeps its copy of a room's genesis. Trailing slash: the share's target.
///
/// `/{holder}/app/chat/{conversation_id}/genesis/`
pub fn genesis_prefix(holder: &str, conversation_id: &str) -> String {
    format!("/{holder}/app/chat/{conversation_id}/genesis/")
}

/// The genesis itself, keyed by its own hash: `{genesis_prefix}{conversation_id}`.
pub fn genesis_path(holder: &str, conversation_id: &str) -> String {
    format!(
        "{}{conversation_id}",
        genesis_prefix(holder, conversation_id)
    )
}

/// The conversation id [`genesis_prefix`] built `prefix` from; `None` for anything else.
pub fn conversation_of_genesis_prefix<'a>(holder: &str, prefix: &'a str) -> Option<&'a str> {
    let id = prefix
        .strip_prefix(&format!("/{holder}/app/chat/"))?
        .strip_suffix("/genesis/")?;
    (!id.is_empty() && !id.contains('/')).then_some(id)
}

/// The room's members other than `me`, in roster order.
pub fn others<'a>(room: &'a Conversation, me: &str) -> Vec<&'a str> {
    room.initial_participants
        .iter()
        .map(String::as_str)
        .filter(|p| *p != me)
        .collect()
}

/// ⭐ `holder`'s share of its copy of the genesis: every other member may read it. The title is the
/// room's, so a member's Sharing window names the room as its creator did.
pub fn genesis_share(holder: &str, room: &Conversation, now: u64) -> Share {
    let conversation_id = room.conversation_id();
    Share {
        // i18n-ignore — a wire value when untitled, as `Share::conversation`'s.
        title: room
            .title
            .clone()
            .unwrap_or_else(|| format!("conversation {conversation_id}")),
        target: ShareTarget::Prefix(genesis_prefix(holder, &conversation_id)),
        audience: Audience::Direct(
            others(room, holder)
                .into_iter()
                .map(|o| AudienceMember::direct(o, now))
                .collect(),
        ),
        note: None,
        created_at: now,
        size: None,
        from: holder.to_string(),
        unsettled: false,
        settled_at: None,
    }
}

/// The genesis `entity` is, when it is a room `reader` may hold as `conversation_id`: it hashes to
/// that id, it is `closed`, and it names `reader`. `None` otherwise.
pub fn verify(entity: &Entity, conversation_id: &str, reader: &str) -> Option<Conversation> {
    // Recomputed from the bytes, never taken from the record.
    let hash = Entity::new(&entity.entity_type, entity.data.clone())
        .ok()?
        .content_hash;
    if hash.to_string() != conversation_id {
        return None;
    }
    let room = Conversation::from_entity(entity)?;
    (room.policy == POLICY_CLOSED && room.initial_participants.iter().any(|p| p == reader))
        .then_some(room)
}

/// Why a room was not held.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// Only `closed` rooms are held today (CHAT §6: `invite`/`open` need `EXTENSION-ROLE`).
    NotClosed,
    /// The genesis does not name the peer asked to hold it.
    NotAMember,
    /// Nobody else is in it.
    NoOtherMember,
    /// [`join`]: the peer asked has not shared that room with us (or its genesis did not verify).
    NotShared,
    /// [`join`]: the peer asked did not answer; the read's kind ([`RemoteReadError::kind`]).
    NotAnswered(&'static str),
    /// A write was refused or did not complete; logged. The genesis and its share are creates, so
    /// holding the room again finishes them; the per-member default is claimed once, as a 1:1's is.
    NotWritten(&'static str),
}

/// ⭐⭐ **Hold a room on `me`'s peer** — the op behind *New group* (`me` is the creator) and behind
/// opening a room somebody shared (`me` is a member). The same three writes either way, each a create:
/// 1. the genesis at [`genesis_path`] (so this peer lists the room, and any member can find it here);
/// 2. [`genesis_share`] (so the others may read it);
/// 3. the conversation's default for every other member: our messages shared, theirs kept
///    ([`crate::keep::apply_default_to`]).
///
/// Returns the conversation id.
pub async fn hold(
    writer: DispatchHandle,
    me: String,
    room: Conversation,
    now: u64,
) -> Result<String, Refusal> {
    if room.policy != POLICY_CLOSED {
        return Err(Refusal::NotClosed);
    }
    if !room.initial_participants.contains(&me) {
        return Err(Refusal::NotAMember);
    }
    let others: Vec<String> = others(&room, &me).into_iter().map(str::to_string).collect();
    if others.is_empty() {
        return Err(Refusal::NoOtherMember);
    }
    let genesis = room.to_entity();
    let conversation_id = genesis.content_hash.to_string();
    if !created(&writer, genesis_path(&me, &conversation_id), genesis).await {
        return Err(Refusal::NotWritten("the genesis"));
    }
    let share = genesis_share(&me, &room, now);
    let Ok(share_record) = share_entity(&share) else {
        return Err(Refusal::NotWritten("the genesis share would not encode"));
    };
    let share_at = app_paths::share_path(CONVENTION_NS, &me, &share.id());
    if !created(&writer, share_at, share_record).await {
        return Err(Refusal::NotWritten("the genesis share"));
    }
    if !crate::keep::apply_default_to(writer, me, conversation_id.clone(), others, now).await {
        return Err(Refusal::NotWritten("the messages share or a keep"));
    }
    Ok(conversation_id)
}

/// ⭐ **Join a room `from` shared with `me`** — the op behind opening an invitation: [`rooms_shared_with`]
/// at `from`, the room named `conversation_id`, then [`hold`]. Returns the room.
pub async fn join(
    writer: DispatchHandle,
    from: String,
    me: String,
    conversation_id: String,
    now: u64,
) -> Result<Conversation, Refusal> {
    let room = rooms_shared_with(&writer, &from, &me)
        .await
        .map_err(|e| Refusal::NotAnswered(e.kind()))?
        .into_iter()
        .find(|s| s.conversation_id == conversation_id)
        .ok_or(Refusal::NotShared)?
        .room;
    hold(writer, me, room.clone(), now).await?;
    Ok(room)
}

/// A create: what is there is left. `false` = refused or not completed, logged by the write.
pub(crate) async fn created(writer: &DispatchHandle, path: String, entity: Entity) -> bool {
    !matches!(
        rewrite_awaited(writer.clone(), path, move |now| now
            .is_none()
            .then(|| entity.clone()))
        .await,
        Rewrite::NotYet | Rewrite::Refused
    )
}

/// The room `me` holds as `conversation_id`, verified; `None` for a 1:1 or a room not held here.
pub fn held(port: &dyn HostPeer, me: &str, conversation_id: &str) -> Option<Conversation> {
    let entity = port.read(&genesis_path(me, conversation_id)).entity()?;
    verify(&entity, conversation_id, me)
}

/// Every room `me` holds that it also keeps, by conversation id — what a conversation list shows.
/// Read from the keeps (one per conversation and other member), so a room nobody is kept in is not
/// listed.
pub fn held_rooms(port: &dyn HostPeer, me: &str) -> Vec<(String, Conversation)> {
    let keeps = app_paths::conversation_keeps_prefix(CONVENTION_NS, me);
    let mut ids: Vec<String> = port
        .list(&keeps)
        .into_iter()
        .filter_map(|e| Some(e.path.strip_prefix(&keeps)?.split_once('/')?.0.to_string()))
        .collect();
    ids.sort();
    ids.dedup();
    ids.into_iter()
        .filter_map(|id| held(port, me, &id).map(|room| (id, room)))
        .collect()
}

/// [`held_rooms`], read awaited through `me`'s own handle (a client that holds no port: a shell).
pub async fn held_rooms_awaited(
    handle: &DispatchHandle,
    me: &str,
) -> Result<Vec<(String, Conversation)>, OpError> {
    // This peer's own store did not answer: the read's failure, as the SDK reports it.
    let peer = |text: String| {
        OpError::Dispatch(DispatchError::Peer {
            status: None,
            code: None,
            text,
        })
    };
    let keeps = app_paths::conversation_keeps_prefix(CONVENTION_NS, me);
    let mut ids: Vec<String> = handle
        .bound_paths_under(&keeps)
        .await
        .map_err(peer)?
        .into_iter()
        .filter_map(|(path, _)| Some(path.strip_prefix(&keeps)?.split_once('/')?.0.to_string()))
        .collect();
    ids.sort();
    ids.dedup();
    let mut out = Vec::new();
    for id in ids {
        let held = handle
            .load_at(&genesis_path(me, &id))
            .await
            .map_err(|e| peer(e.to_string()))?;
        if let Some(room) = held.and_then(|e| verify(&e, &id, me)) {
            out.push((id, room));
        }
    }
    Ok(out)
}

/// A room another peer shared with us.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedRoom {
    /// Who shared it: the namespace its share and genesis were read from.
    pub from: String,
    pub conversation_id: String,
    pub room: Conversation,
}

/// ⭐ **Which rooms `owner` shared with `me`** — through `owner`'s share records, as a shared folder
/// is found. A record that is refused, does not name `me`, or whose genesis does not verify
/// ([`verify`]; it must also name `owner`) is skipped; only the listing's refusal is an error.
pub async fn rooms_shared_with(
    dispatch: &DispatchHandle,
    owner: &str,
    me: &str,
) -> Result<Vec<SharedRoom>, RemoteReadError> {
    let prefix = app_paths::shares_prefix(CONVENTION_NS, owner);
    let mut out = Vec::new();
    for key in list_keys_at(dispatch, owner, &prefix).await? {
        if key.is_empty() || key.contains('/') {
            continue;
        }
        let Ok(Some(record)) = read_entity_at(dispatch, owner, &format!("{prefix}{key}")).await
        else {
            continue;
        };
        let Ok(share) = decode_share(&record, owner) else {
            continue;
        };
        let ShareTarget::Prefix(target) = &share.target else {
            continue;
        };
        let Some(conversation_id) = conversation_of_genesis_prefix(owner, target) else {
            continue;
        };
        if !share.grantees().contains(&me) {
            continue;
        }
        let Ok(Some(genesis)) =
            read_entity_at(dispatch, owner, &genesis_path(owner, conversation_id)).await
        else {
            continue;
        };
        let Some(room) = verify(&genesis, conversation_id, me) else {
            continue;
        };
        if !room.initial_participants.iter().any(|p| p == owner) {
            continue;
        }
        out.push(SharedRoom {
            from: owner.to_string(),
            conversation_id: conversation_id.to_string(),
            room,
        });
    }
    out.sort_by(|a, b| a.conversation_id.cmp(&b.conversation_id));
    Ok(out)
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn peer() -> (DispatchHandle, Arc<entity_sdk::PeerContext>, String) {
        let ctx = Arc::new(
            entity_sdk::PeerContextBuilder::new()
                .generate_keypair()
                .build()
                .expect("peer"),
        );
        let me = ctx.peer_id().to_string();
        (DispatchHandle::Direct(ctx.clone()), ctx, me)
    }

    fn room(creator: &str) -> Conversation {
        Conversation::room(creator, ["PB", "PC"], 1_700_000_000_000).titled("Weekend")
    }

    #[test]
    fn a_genesis_prefix_reads_back_to_its_id_and_nothing_else_does() {
        let p = genesis_prefix("PA", "c0ffee");
        assert_eq!(conversation_of_genesis_prefix("PA", &p), Some("c0ffee"));
        assert_eq!(conversation_of_genesis_prefix("PB", &p), None);
        assert_eq!(
            conversation_of_genesis_prefix(
                "PA",
                &app_paths::conversation_messages_prefix("PA", "c0ffee")
            ),
            None
        );
        assert_eq!(
            conversation_of_genesis_prefix("PA", "/PA/app/chat//genesis/"),
            None
        );
        assert_eq!(
            conversation_of_genesis_prefix("PA", "/PA/app/chat/a/b/genesis/"),
            None
        );
    }

    /// ⛔ A genesis is verified against the id it was asked for, its policy and the reader.
    #[test]
    fn a_genesis_verifies_only_as_its_own_id_closed_and_naming_the_reader() {
        let r = room("PA");
        let e = r.to_entity();
        let id = r.conversation_id();
        assert_eq!(verify(&e, &id, "PB"), Some(r.clone()));
        assert_eq!(
            verify(&e, "not-its-hash", "PB"),
            None,
            "held under another id"
        );
        assert_eq!(verify(&e, &id, "PZ"), None, "the reader is not in it");
        let mut open = r.clone();
        open.policy = "open".into();
        assert_eq!(
            verify(&open.to_entity(), &open.conversation_id(), "PB"),
            None
        );
    }

    #[test]
    fn the_genesis_share_names_every_other_member_and_the_room_s_title() {
        let r = room("PA");
        let s = genesis_share("PA", &r, 5);
        assert_eq!(s.title, "Weekend");
        assert_eq!(s.grantees(), vec!["PB", "PC"]);
        assert_eq!(
            s.target,
            ShareTarget::Prefix(genesis_prefix("PA", &r.conversation_id()))
        );
    }

    /// ⭐ Holding a room writes the genesis, its share, and the default for EVERY other member — the
    /// keep and the messages share per member, not only the first (`apply_default`'s one marker per
    /// conversation would have stopped at one). Holding it again changes nothing.
    #[tokio::test(flavor = "current_thread")]
    async fn holding_a_room_keeps_and_shares_with_every_other_member() {
        let (writer, ctx, me) = peer();
        let r = Conversation::room(me.clone(), ["PB", "PC"], 1).titled("Weekend");
        let id = hold(writer.clone(), me.clone(), r.clone(), 2)
            .await
            .expect("held");
        assert_eq!(id, r.conversation_id());
        let port = entity_sdk_port::port::DirectPeer::new(ctx.clone());
        assert_eq!(held(&port, &me, &id), Some(r.clone()));
        assert_eq!(held_rooms(&port, &me), vec![(id.clone(), r.clone())]);
        assert_eq!(
            held_rooms_awaited(&writer, &me).await,
            Ok(vec![(id.clone(), r.clone())])
        );
        for other in ["PB", "PC"] {
            assert!(
                port.hash_at(&crate::keep::keep_path(&me, &id, other))
                    .is_some(),
                "kept {other}"
            );
            assert!(
                port.hash_at(&entity_sdk_files::share::conversation::share_path(
                    &me, &id, other
                ))
                .is_some(),
                "shared with {other}"
            );
        }
        let share_at = app_paths::share_path(CONVENTION_NS, &me, &genesis_share(&me, &r, 2).id());
        let before = port.hash_at(&share_at).expect("the genesis share");
        assert_eq!(hold(writer, me.clone(), r, 9).await, Ok(id));
        assert_eq!(
            port.hash_at(&share_at),
            Some(before),
            "a create: left as it was"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_room_is_not_held_by_a_stranger_alone_or_open() {
        let (writer, _ctx, me) = peer();
        assert_eq!(
            hold(writer.clone(), me.clone(), room("PA"), 1).await,
            Err(Refusal::NotAMember)
        );
        assert_eq!(
            hold(
                writer.clone(),
                me.clone(),
                Conversation::room(me.clone(), Vec::<String>::new(), 1),
                1
            )
            .await,
            Err(Refusal::NoOtherMember)
        );
        let mut open = Conversation::room(me.clone(), ["PB"], 1);
        open.policy = "open".into();
        assert_eq!(hold(writer, me, open, 1).await, Err(Refusal::NotClosed));
    }
}
