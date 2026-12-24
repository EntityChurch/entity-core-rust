//! ⭐⭐ **The lobby room — a named `open` conversation, and how it travels** (CHAT DRAFT 3 §6a, `B-415`;
//! arch `ROUTING-2026-12-19-i`).
//!
//! - **The id is computed from the name** ([`named_genesis`], [`lobby_room_id`]): a genesis of exactly
//!   `{policy: "open", title}`, so every peer agrees on it with nobody to ask (§6a.1). *Lobby room*, never
//!   *lobby*: SIGNALING §3.2's `lobby` is how peers meet, this is where admitted peers talk.
//! - **Joining is a self-add** ([`join`]): a `membership-op` with `subject == actor` in `me`'s own
//!   namespace, bound into `me`'s **roster binding** too (§6a.3a), so a newcomer reading us finds it.
//! - **The bound is a read grant** ([`grant_share`]): `/*/app/chat/{id}/*` to the peers `me` admitted
//!   (§6a.4). A share of that pattern is what writes it (`ShareTarget::Prefix`, the shares reconcile).
//! - **Following a holder** ([`catch_up`]): its roster binding, folded; then each member's messages
//!   *at that holder*; each entry checked and stored at its author's path, create-only (§6a.3 steps 1, 3).
//!   A peer in the middle forwards because it reads: its followers read what it stored.
//!
//! ⭐⭐ **Every entry is signed by its author and checked against that signature wherever it is read**
//! (CHAT DRAFT 4 §6a.3 step 3, §6a.4; arch `-20-e` A-20e-1, ruling browser-rust's `SPEC-AMBIGUITIES` 10).
//! [`join`] signs the self-add and a message is [`crate::records::compose_signed`]; each signature binds
//! at its author's own pointer, `/{author}/system/signature/{hex}`. [`catch_up`] fetches it **from the
//! holder, at that same pointer**, refuses an entry it does not attribute to its author, and keeps the
//! signature at that pointer beside its copy, so the holder after it can check too. The grant reaches it
//! (`/*/system/signature/*`, `get`: [`entity_sdk_files::share`]'s signature half for a `/*/` prefix). A
//! peer in the middle can omit an entry, never write one in another member's name.

use std::collections::BTreeSet;

use entity_entity::Entity;
use entity_hash::invariant_signature_path;
use entity_sdk::exchange::{LocalBoxFuture, Trigger};
use entity_sdk_convention::app_paths::{self, conversation_messages_prefix, CONVENTION_NS};
use entity_sdk_convention::chat::CHAT_MESSAGE_TYPE;
use entity_sdk_dispatch::dispatch_handle::{DispatchHandle, Over};
use entity_sdk_dispatch::remote_read::{list_keys_at, read_entity_at, RemoteReadError};
use entity_sdk_exchange::declarations::{Kept, KeptSubject};
use entity_sdk_exchange::doorbell::Doorbells;
use entity_sdk_exchange::kept_current::{HostPorts, KeptKind, Status};
use entity_sdk_files::share::{share_entity, Audience, AudienceMember, Share, ShareTarget};
use entity_sdk_port::port::HostPeer;
use entity_sdk_records::attribution::attribute;
use entity_sdk_records::signer::{detached, Signer};

use crate::records::{ChatMessage, MembershipChange, MembershipOp, CONVERSATION_TYPE};

/// The lobby room's title (CHAT §6a.1 `[MUST]`): the named conversation every host joins by default.
pub const LOBBY_ROOM_TITLE: &str = "lobby";

/// CHAT §6 `open`: anyone may add themselves; a named conversation is always `open`.
pub const POLICY_OPEN: &str = "open";

/// ⭐ **A named conversation's genesis** (CHAT §2, DRAFT 3): exactly `{policy: "open", title}`, no
/// other field, canonical ECF. A third field would be a different conversation, never a malformed
/// named one.
pub fn named_genesis(title: &str) -> Entity {
    let map = vec![
        (
            ciborium::Value::Text("policy".into()),
            ciborium::Value::Text(POLICY_OPEN.into()),
        ),
        (
            ciborium::Value::Text("title".into()),
            ciborium::Value::Text(title.into()),
        ),
    ];
    let buf = entity_ecf::to_ecf(&ciborium::Value::Map(map));
    Entity::new(CONVERSATION_TYPE, buf).expect("named genesis well-formed")
}

/// The id of the named conversation titled `title`: the hash of [`named_genesis`].
pub fn named_id(title: &str) -> String {
    named_genesis(title).content_hash.to_string()
}

/// ⭐ The lobby room's id, computed (CHAT-LOBBY-ID).
pub fn lobby_room_id() -> String {
    named_id(LOBBY_ROOM_TITLE)
}

/// The title of the named conversation `entity` is, when it is one held as `conversation_id`: it
/// hashes to that id and carries exactly `policy: "open"` and `title`.
pub fn verify_named(entity: &Entity, conversation_id: &str) -> Option<String> {
    if recomputed(entity)? != conversation_id || entity.entity_type != CONVERSATION_TYPE {
        return None;
    }
    let value: ciborium::Value = ciborium::from_reader(entity.data.as_slice()).ok()?;
    let map = value.as_map()?;
    if map.len() != 2 {
        return None;
    }
    let text = |name: &str| {
        map.iter()
            .find(|(k, _)| k.as_text() == Some(name))
            .and_then(|(_, v)| v.as_text())
    };
    (text("policy")? == POLICY_OPEN).then(|| text("title").map(str::to_string))?
}

/// Where `author` authors its membership ops: `/{author}/app/chat/{id}/membership/`.
pub fn membership_prefix(author: &str, conversation_id: &str) -> String {
    format!("/{author}/app/chat/{conversation_id}/membership/")
}

/// ⭐ `holder`'s roster binding (CHAT §6a.3a): every membership op it holds for the conversation,
/// whatever the actor. `/{holder}/app/chat/{id}/roster/`.
pub fn roster_prefix(holder: &str, conversation_id: &str) -> String {
    format!("/{holder}/app/chat/{conversation_id}/roster/")
}

/// Where `holder` keeps the named genesis, as a room's is kept ([`crate::room::genesis_path`]).
pub fn genesis_path(holder: &str, conversation_id: &str) -> String {
    crate::room::genesis_path(holder, conversation_id)
}

/// The grant pattern's prefix: every author's entries in the conversation (CHAT §6a.4).
pub fn any_author_prefix(conversation_id: &str) -> String {
    format!("/*/app/chat/{conversation_id}/")
}

/// The hash of `entity`'s bytes, recomputed — never taken from the record.
fn recomputed(entity: &Entity) -> Option<String> {
    Entity::new(&entity.entity_type, entity.data.clone())
        .ok()
        .map(|e| e.content_hash.to_string())
}

/// `me` adding itself to `conversation_id` at `at` (CHAT §6a.2).
pub fn self_add(me: &str, conversation_id: &str, at: u64) -> MembershipOp {
    MembershipOp {
        conversation_id: conversation_id.to_string(),
        op: MembershipChange::Add,
        subject: me.to_string(),
        actor: me.to_string(),
        at,
        prev: None,
    }
}

/// The op `entity` is, when it may be held under `key` in an `open` conversation `conversation_id`:
/// bound at its own hash, of the type, for this conversation, and acting on its own actor only (an
/// `open` conversation's floor: a self-add or a self-remove).
///
/// ⚠ A participant adding another is also `open` (§6); [`crate::records::fold_roster`] folds only
/// self-acts today, so this refuses the rest rather than store what the fold would ignore.
pub fn verify_op(entity: &Entity, key: &str, conversation_id: &str) -> Option<MembershipOp> {
    if recomputed(entity)? != key {
        return None;
    }
    let op = MembershipOp::from_entity(entity)?;
    (op.conversation_id == conversation_id && op.actor == op.subject).then_some(op)
}

/// The message `entity` is, when it may be held as `author`'s under `key` in `conversation_id`:
/// bound at its own hash, of CHAT's type, for this conversation, and naming `author` (CHAT §9:
/// `author` equals the namespace it is under). The signature is [`attributed_at`]'s.
pub fn verify_message(
    entity: &Entity,
    key: &str,
    conversation_id: &str,
    author: &str,
) -> Option<ChatMessage> {
    if entity.entity_type != CHAT_MESSAGE_TYPE || recomputed(entity)? != key {
        return None;
    }
    let message = ChatMessage::from_entity(entity)?;
    (message.conversation_id == conversation_id && message.author == author).then_some(message)
}

/// The membership ops `me`'s roster binding holds for `conversation_id`, each verified.
pub fn held_ops(port: &dyn HostPeer, me: &str, conversation_id: &str) -> Vec<MembershipOp> {
    let prefix = roster_prefix(me, conversation_id);
    port.list(&prefix)
        .into_iter()
        .filter_map(|e| {
            let key = e.path.strip_prefix(&prefix)?.to_string();
            let entity = port.read(&e.path).entity()?;
            verify_op(&entity, &key, conversation_id)
        })
        .collect()
}

/// ⭐ **The roster of an `open` named conversation, as `me` holds it**: the fold (CHAT §6) of every op
/// in `me`'s roster binding, starting empty (a named conversation's roster grows by self-adds).
pub fn roster(port: &dyn HostPeer, me: &str, conversation_id: &str) -> Vec<String> {
    fold_open(conversation_id, &held_ops(port, me, conversation_id))
}

/// CHAT §6's fold for an `open` named conversation: no genesis roster, self-acts only, in the
/// deterministic `(at, op hash)` order [`crate::records::fold_roster`] uses.
pub fn fold_open(conversation_id: &str, ops: &[MembershipOp]) -> Vec<String> {
    let mut ordered: Vec<(String, &MembershipOp)> = ops
        .iter()
        .filter(|o| o.conversation_id == conversation_id && o.actor == o.subject)
        .map(|o| (o.to_entity().content_hash.to_string(), o))
        .collect();
    ordered.sort_by(|a, b| a.1.at.cmp(&b.1.at).then_with(|| a.0.cmp(&b.0)));
    let mut roster: Vec<String> = Vec::new();
    for (_, op) in ordered {
        match op.op {
            MembershipChange::Add if !roster.contains(&op.subject) => {
                roster.push(op.subject.clone())
            }
            MembershipChange::Add => {}
            MembershipChange::Remove => roster.retain(|p| p != &op.subject),
        }
    }
    roster
}

/// Whether `me` is in the named conversation, as `me` holds it.
pub fn joined(port: &dyn HostPeer, me: &str, conversation_id: &str) -> bool {
    roster(port, me, conversation_id).iter().any(|p| p == me)
}

/// Why the lobby room was not joined.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// A write was refused or did not complete (logged by the write). Each is a create, so joining
    /// again finishes it.
    NotWritten(&'static str),
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            // i18n-ignore — an SDK diagnostic; a surface renders its own copy.
            Refusal::NotWritten(what) => write!(f, "not written: {what}"),
        }
    }
}

/// ⭐⭐ **Join the named conversation titled `title`** (CHAT §6a.2), as `signer` — the op behind the
/// lobby room's default and behind joining a named room. Four creates, in `signer`'s own namespace:
/// 1. the named genesis at [`genesis_path`] (so a list of what this peer holds names it);
/// 2. a self-add at [`membership_prefix`], keyed by its hash, and
/// 3. its signature at `signer`'s own pointer (§6a.3 step 3: what every reader checks it against);
/// 4. the same op in `signer`'s roster binding ([`roster_prefix`]), which is what a newcomer reads.
///
/// Already in the roster `signer` holds ⇒ only a signature missing over one of its own ops is written
/// (an op written before entries were signed, which no reader would otherwise take). Returns the
/// conversation id.
pub async fn join(
    writer: DispatchHandle,
    signer: &(impl Signer + ?Sized),
    title: &str,
    now: u64,
) -> Result<String, Refusal> {
    let me = signer.peer_id();
    let genesis = named_genesis(title);
    let id = genesis.content_hash.to_string();
    if !crate::room::created(&writer, genesis_path(&me, &id), genesis).await {
        return Err(Refusal::NotWritten("the genesis"));
    }
    if roster_awaited(&writer, &me, &id).await.contains(&me) {
        return signed_own_ops(&writer, signer, &id).await.map(|()| id);
    }
    let op = self_add(&me, &id, now).to_entity();
    let key = op.content_hash.to_string();
    let authored = format!("{}{key}", membership_prefix(&me, &id));
    if !crate::room::created(&writer, authored, op.clone()).await {
        return Err(Refusal::NotWritten("the self-add"));
    }
    if !signed(&writer, signer, &op).await {
        return Err(Refusal::NotWritten("the self-add's signature"));
    }
    let bound = format!("{}{key}", roster_prefix(&me, &id));
    if !crate::room::created(&writer, bound, op).await {
        return Err(Refusal::NotWritten("the roster binding"));
    }
    Ok(id)
}

/// Bind `signer`'s detached signature over `entity` at its own pointer (a create). `false` = refused.
async fn signed(writer: &DispatchHandle, signer: &(impl Signer + ?Sized), entity: &Entity) -> bool {
    match detached(signer, entity) {
        Ok((at, signature)) => crate::room::created(writer, at, signature).await,
        Err(why) => {
            tracing::warn!("lobby room: {why}");
            false
        }
    }
}

/// Sign each of `signer`'s own ops in its roster binding that carries no signature yet.
async fn signed_own_ops(
    writer: &DispatchHandle,
    signer: &(impl Signer + ?Sized),
    conversation_id: &str,
) -> Result<(), Refusal> {
    let me = signer.peer_id();
    let prefix = roster_prefix(&me, conversation_id);
    for key in held_keys(writer, &prefix).await {
        let Ok(Some(entity)) = writer.load_at(&format!("{prefix}{key}")).await else {
            continue;
        };
        let mine = verify_op(&entity, &key, conversation_id).is_some_and(|op| op.actor == me);
        let at = invariant_signature_path(&me, &entity.content_hash);
        if mine
            && matches!(writer.load_at(&at).await, Ok(None))
            && !signed(writer, signer, &entity).await
        {
            return Err(Refusal::NotWritten("a self-add's signature"));
        }
    }
    Ok(())
}

/// ⭐ **`me`'s grant of the conversation's read to `peers`** (CHAT §6a.4): a share of
/// [`any_author_prefix`], so the shares reconcile writes `get` and `subscribe` over
/// `/*/app/chat/{id}/*` for each of them. Who is in `peers` is `me`'s choice; for the lobby room, the
/// peers `me` admitted.
///
/// ⚠ A share's prefix is *on our own peer* in its doc; this one names every author's entries **held
/// here**, which is what core §6.3 *Peers vs resources* makes a resource path under another peer's id
/// mean. Ours, recorded (`SPEC-AMBIGUITIES` 10).
pub fn grant_share(
    me: &str,
    conversation_id: &str,
    title: &str,
    peers: &[String],
    now: u64,
) -> Share {
    Share {
        title: title.to_string(),
        target: ShareTarget::Prefix(any_author_prefix(conversation_id)),
        audience: Audience::Direct(
            peers
                .iter()
                .filter(|p| p.as_str() != me)
                .map(|p| AudienceMember::direct(p.clone(), now))
                .collect(),
        ),
        note: None,
        created_at: now,
        size: None,
        from: me.to_string(),
        unsettled: false,
        settled_at: None,
    }
}

/// ⭐ **Write [`grant_share`]**, replacing what `me` shared before: the audience is exactly `peers`.
/// `false` = refused or not completed (logged by the write).
pub async fn grant(
    writer: DispatchHandle,
    me: &str,
    conversation_id: &str,
    title: &str,
    peers: &[String],
    now: u64,
) -> bool {
    let share = grant_share(me, conversation_id, title, peers, now);
    let Ok(record) = share_entity(&share) else {
        return false;
    };
    let at = app_paths::share_path(CONVENTION_NS, me, &share.id());
    !matches!(
        entity_sdk_port::write::rewrite_awaited(writer, at, move |now| {
            (now.map(|e| e.content_hash) != Some(record.content_hash)).then(|| record.clone())
        })
        .await,
        entity_sdk_port::write::Rewrite::NotYet | entity_sdk_port::write::Rewrite::Refused
    )
}

/// The peers `me` grants the conversation's read to, as its grant share says (awaited).
pub async fn granted_to(handle: &DispatchHandle, me: &str, conversation_id: &str) -> Vec<String> {
    let id = grant_share(me, conversation_id, "", &[], 0).id();
    let at = app_paths::share_path(CONVENTION_NS, me, &id);
    let Ok(Some(record)) = handle.load_at(&at).await else {
        return Vec::new();
    };
    entity_sdk_files::share::decode_share(&record, me)
        .map(|s| s.grantees().into_iter().map(str::to_string).collect())
        .unwrap_or_default()
}

/// The holders `me` follows in the conversation (awaited).
pub async fn followed(handle: &DispatchHandle, me: &str, conversation_id: &str) -> Vec<String> {
    let prefix = format!(
        "{}{conversation_id}/",
        app_paths::named_room_follows_prefix(CONVENTION_NS, me)
    );
    held_keys(handle, &prefix).await.into_iter().collect()
}

/// What one [`catch_up`] brought.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Caught {
    /// Membership ops newly held (bound into `me`'s roster binding).
    pub ops: usize,
    /// Messages newly held, at their authors' paths.
    pub messages: usize,
    /// Listed at the holder and refused by a check, or listed and not read: skipped, never stored.
    pub skipped: usize,
    /// Of [`Self::skipped`], those whose author's signature the holder did not serve or that did not
    /// attribute the entry to its author (§6a.3 step 3): a holder omitting a signature, or a forgery.
    pub unattributed: usize,
}

/// The keys bound directly under `prefix` in `me`'s own store, read awaited (both arms).
async fn held_keys(handle: &DispatchHandle, prefix: &str) -> BTreeSet<String> {
    handle
        .bound_paths_under(prefix)
        .await
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(path, _)| {
            path.strip_prefix(prefix)
                .filter(|k| !k.is_empty() && !k.contains('/'))
                .map(str::to_string)
        })
        .collect()
}

/// ⭐ [`roster`], read awaited through `me`'s own handle (a client that holds no port: a shell, a pass).
pub async fn roster_awaited(
    handle: &DispatchHandle,
    me: &str,
    conversation_id: &str,
) -> Vec<String> {
    let prefix = roster_prefix(me, conversation_id);
    let mut ops = Vec::new();
    for key in held_keys(handle, &prefix).await {
        if let Ok(Some(entity)) = handle.load_at(&format!("{prefix}{key}")).await {
            ops.extend(verify_op(&entity, &key, conversation_id));
        }
    }
    fold_open(conversation_id, &ops)
}

/// ⭐ **`author`'s signature over `entity`, fetched from `holder` at the author's own pointer** and
/// checked ([`attribute`], CHAT §9): `Some` the signature to keep beside the copy, `None` when the holder
/// serves none or it does not attribute `entity` to `author`.
pub async fn attributed_at(
    dispatch: &DispatchHandle,
    holder: &str,
    author: &str,
    entity: &Entity,
) -> Option<(String, Entity)> {
    let at = invariant_signature_path(author, &entity.content_hash);
    let signature = read_entity_at(dispatch, holder, &at).await.ok().flatten()?;
    attribute(author, &entity.content_hash, Some(&signature))
        .may_name_the_author()
        .then_some((at, signature))
}

/// ⭐⭐ **Catch up on `conversation_id` from `holder`** (CHAT §6a.3 step 1, with step 3's store), as
/// `me`, through `me`'s own handle:
/// 1. `holder`'s roster binding, each op checked ([`verify_op`]) and held: at its actor's
///    [`membership_prefix`] and in `me`'s roster binding;
/// 2. the roster, folded from everything `me` now holds;
/// 3. each member's messages **at `holder`**, each one `me` lacks checked ([`verify_message`]) and held
///    at its author's path.
///
/// ⛔ **Each entry is held only with its author's signature** ([`attributed_at`], fetched from `holder`),
/// and the signature is held too, at the author's pointer, so whoever reads `me` can check it (§6a.3
/// step 3). The entry is written first: a signature bound to bytes not there is a dangling record.
///
/// Every store is a create: a copy that arrives twice is left, so a ring settles (§6a.3). Only the
/// roster listing's refusal is an error; a member's listing that is refused is skipped.
pub async fn catch_up(
    dispatch: &DispatchHandle,
    me: &str,
    holder: &str,
    conversation_id: &str,
) -> Result<Caught, RemoteReadError> {
    let mut caught = Caught::default();
    let theirs = roster_prefix(holder, conversation_id);
    let held = held_keys(dispatch, &roster_prefix(me, conversation_id)).await;
    for key in list_keys_at(dispatch, holder, &theirs).await? {
        if key.is_empty() || key.contains('/') || held.contains(&key) {
            continue;
        }
        let Ok(Some(entity)) = read_entity_at(dispatch, holder, &format!("{theirs}{key}")).await
        else {
            caught.skipped += 1;
            continue;
        };
        let Some(op) = verify_op(&entity, &key, conversation_id) else {
            caught.skipped += 1;
            continue;
        };
        let Some((sig_at, signature)) = attributed_at(dispatch, holder, &op.actor, &entity).await
        else {
            caught.skipped += 1;
            caught.unattributed += 1;
            continue;
        };
        let authored = format!("{}{key}", membership_prefix(&op.actor, conversation_id));
        let bound = format!("{}{key}", roster_prefix(me, conversation_id));
        if crate::room::created(dispatch, authored, entity.clone()).await
            && crate::room::created(dispatch, sig_at, signature).await
            && crate::room::created(dispatch, bound, entity).await
        {
            caught.ops += 1;
        }
    }
    for member in roster_awaited(dispatch, me, conversation_id).await {
        if member == me {
            continue;
        }
        let prefix = conversation_messages_prefix(&member, conversation_id);
        let have = held_keys(dispatch, &prefix).await;
        let Ok(listed) = list_keys_at(dispatch, holder, &prefix).await else {
            continue;
        };
        for key in listed {
            if key.is_empty() || key.contains('/') || have.contains(&key) {
                continue;
            }
            let Ok(Some(entity)) =
                read_entity_at(dispatch, holder, &format!("{prefix}{key}")).await
            else {
                caught.skipped += 1;
                continue;
            };
            if verify_message(&entity, &key, conversation_id, &member).is_none() {
                caught.skipped += 1;
                continue;
            }
            let Some((sig_at, signature)) = attributed_at(dispatch, holder, &member, &entity).await
            else {
                caught.skipped += 1;
                caught.unattributed += 1;
                continue;
            };
            if crate::room::created(dispatch, format!("{prefix}{key}"), entity).await
                && crate::room::created(dispatch, sig_at, signature).await
            {
                caught.messages += 1;
            }
        }
    }
    Ok(caught)
}

// ---------------------------------------------------------------------------
// Following: the kept kind (CHAT §6a.3 step 2)
// ---------------------------------------------------------------------------

/// The follow kind's name.
pub const FOLLOW: &str = "named-room-follow";

/// Where `me` declares it follows `holder` in `conversation_id`: one record per (room, holder), its
/// presence the whole content, as a conversation keep is (`B-333`). Host-local.
pub fn follow_path(me: &str, conversation_id: &str, holder: &str) -> String {
    format!(
        "{}{conversation_id}/{holder}",
        app_paths::named_room_follows_prefix(CONVENTION_NS, me)
    )
}

/// The follow record.
pub fn follow_entity() -> Entity {
    Entity::new(
        entity_sdk_convention::chat::NAMED_ROOM_FOLLOW_TYPE,
        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![])),
    )
    .expect("follow record well-formed")
}

/// ⭐ **Follow each of `holders` in `conversation_id`** (a create each; one already there is left), and
/// stop following anyone else `me` followed in it. `false` = a write refused or not completed.
pub async fn follow_only(
    writer: DispatchHandle,
    me: &str,
    conversation_id: &str,
    holders: &[String],
) -> bool {
    let prefix = format!(
        "{}{conversation_id}/",
        app_paths::named_room_follows_prefix(CONVENTION_NS, me)
    );
    let mut ok = true;
    for gone in held_keys(&writer, &prefix).await {
        if !holders.contains(&gone) {
            let path = format!("{prefix}{gone}");
            ok &= match writer.load_at(&path).await {
                Ok(None) => true,
                Ok(Some(held)) => matches!(
                    writer.remove_over(path, held.content_hash).await,
                    Ok(Over::Bound)
                ),
                Err(_) => false,
            };
        }
    }
    for holder in holders.iter().filter(|h| h.as_str() != me) {
        ok &= crate::room::created(
            &writer,
            follow_path(me, conversation_id, holder),
            follow_entity(),
        )
        .await;
    }
    ok
}

/// ⭐⭐ **The lobby room's default on one host** (CHAT §6a.4): [`join`] it as `signer`, [`grant`] its read
/// to exactly `admitted`, and [`follow_only`] exactly them. The one op a host's default and `chat lobby` both call.
/// `Ok(id)` once all three landed; a [`Refusal`] names the first that did not, and running it again
/// finishes it (each write is a create or a replace to the same bytes).
pub async fn join_granting_and_following(
    writer: DispatchHandle,
    signer: &(impl Signer + ?Sized),
    admitted: &[String],
    now: u64,
) -> Result<String, Refusal> {
    let me = signer.peer_id();
    let id = join(writer.clone(), signer, LOBBY_ROOM_TITLE, now).await?;
    if !grant(writer.clone(), &me, &id, "Lobby room", admitted, now).await {
        return Err(Refusal::NotWritten("the grant"));
    }
    if !follow_only(writer, &me, &id, admitted).await {
        return Err(Refusal::NotWritten("a follow"));
    }
    Ok(id)
}

/// The kept subject for following `holder` in `conversation_id`.
pub fn follow_subject(conversation_id: &str, holder: &str) -> KeptSubject {
    KeptSubject::new(FOLLOW, format!("{conversation_id}/{holder}"), holder)
}

/// ⭐⭐ **A followed holder is a kept subject** (CHAT §6a.3 step 2, §13 *the data-exchange entry point
/// with the connected peers as sources*): declared by a follow record, kept by [`catch_up`] from that
/// holder, rung by a doorbell on `/*/app/chat/{id}/*` AT the holder, so a message any author wrote that
/// the holder stores rings here.
///
/// ⛔ **It never dials** (§6a.4: a host follows the peers it is connected to): a holder with no open
/// link is not looked at, so a holder who is away costs nothing and holds no other pass behind a dial
/// ladder (`B-417`).
#[derive(Default)]
pub struct FollowKind {
    bells: Doorbells,
}

impl FollowKind {
    pub fn new() -> Self {
        Self::default()
    }
}

impl KeptKind<HostPorts> for FollowKind {
    fn kind(&self) -> &'static str {
        FOLLOW
    }

    fn declaration_prefixes(&self, me: &str) -> Vec<String> {
        vec![app_paths::named_room_follows_prefix(CONVENTION_NS, me)]
    }

    fn declared(&self, port: &dyn HostPeer) -> Vec<Kept> {
        let me = port.peer_id();
        let prefix = app_paths::named_room_follows_prefix(CONVENTION_NS, &me);
        let kept: Vec<Kept> = port
            .list(&prefix)
            .into_iter()
            .filter_map(|entry| {
                let (conversation, holder) = entry.path.strip_prefix(&prefix)?.split_once('/')?;
                if conversation.is_empty()
                    || holder.is_empty()
                    || holder.contains('/')
                    || holder == me
                {
                    return None;
                }
                port.read(&entry.path)
                    .entity()
                    .is_some_and(|e| {
                        e.entity_type == entity_sdk_convention::chat::NAMED_ROOM_FOLLOW_TYPE
                    })
                    .then(|| Kept {
                        subject: follow_subject(conversation, holder),
                        declared_at: entry.path.clone(),
                    })
            })
            .collect();
        self.bells
            .keep_only(&kept.iter().map(|k| &k.subject).collect());
        kept
    }

    fn pass(
        &self,
        port: &dyn HostPeer,
        kept: &Kept,
        trigger: Trigger,
        now: f64,
    ) -> Option<LocalBoxFuture<'static, Status>> {
        let (conversation, holder) = kept.subject.id.split_once('/')?;
        let (conversation, holder) = (conversation.to_string(), holder.to_string());
        let me = port.peer_id();
        let status = move |looked: bool, changed: bool, work_left: bool, outcome: &str| Status {
            trigger,
            looked,
            changed,
            work_left,
            outcome: outcome.to_string(),
            at: now,
        };
        if !port.link_open(&holder) {
            let idle = status(false, false, false, "not connected");
            return Some(Box::pin(async move { idle }));
        }
        let dispatch = port.dispatch()?.open_only();
        let mut bell = self.bells.for_pass(
            port,
            &kept.subject,
            format!("{}*", any_author_prefix(&conversation)),
        );
        Some(Box::pin(async move {
            bell.ask().await;
            let mut status = match catch_up(&dispatch, &me, &holder, &conversation).await {
                Ok(caught) => {
                    let changed = caught.ops + caught.messages > 0;
                    status(
                        true,
                        changed,
                        caught.skipped > 0,
                        if changed { "changed" } else { "current" },
                    )
                }
                Err(e) if e.is_unreachable() || e.is_no_open_link() => {
                    status(false, false, false, "unreachable")
                }
                Err(_) => status(true, false, false, "refused"),
            };
            bell.after(&mut status);
            status
        }))
    }

    fn take_raised(&self) -> Vec<(KeptSubject, Trigger)> {
        self.bells.take_raised()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ⭐ **CHAT-LOBBY-ID**: the lobby room's id is the hash of `{policy: "open", title: "lobby"}`,
    /// computed, stable, and a different id from any created conversation. The value is pinned so a
    /// second host's harness can agree with it (arch: *"the ID's hash is yours and a second host's to
    /// agree"*).
    #[test]
    fn the_lobby_room_id_is_computed_from_its_name_alone() {
        let id = lobby_room_id();
        assert_eq!(id, named_id("lobby"));
        assert_ne!(
            id,
            named_id("Lobby"),
            "the title is the coordinate, byte for byte"
        );
        assert_eq!(
            verify_named(&named_genesis(LOBBY_ROOM_TITLE), &id).as_deref(),
            Some(LOBBY_ROOM_TITLE)
        );
        // The bytes: a two-entry canonical map, `policy` before `title` (ECF orders keys).
        let value: ciborium::Value =
            ciborium::from_reader(named_genesis("lobby").data.as_slice()).unwrap();
        assert_eq!(value.as_map().unwrap().len(), 2);
        eprintln!("[CHAT-LOBBY-ID] {id}");
        assert_eq!(
            id, LOBBY_ROOM_ID_PINNED,
            "the lobby room's id moved: a second host would disagree"
        );
    }

    /// The id as this host computes it, for a second host's harness to agree with (CHAT-LOBBY-ID).
    const LOBBY_ROOM_ID_PINNED: &str =
        "ecfv1-sha256:6cdcfa5ae7c2902afb4ea219e49a161c88f7238b14764a7300b37cc2b2c2b882";

    #[test]
    fn a_genesis_with_a_third_field_is_not_the_named_one() {
        let created = crate::records::Conversation {
            creator: "2KAlice".into(),
            created_at: 0,
            policy: POLICY_OPEN.into(),
            initial_participants: vec!["2KAlice".into()],
            title: Some("lobby".into()),
        }
        .to_entity();
        let id = created.content_hash.to_string();
        assert_ne!(id, lobby_room_id());
        assert_eq!(verify_named(&created, &id), None);
    }

    #[test]
    fn the_open_fold_starts_empty_and_takes_self_acts_only() {
        let id = lobby_room_id();
        let a = self_add("A", &id, 1);
        let b = self_add("B", &id, 2);
        let a_adds_c = MembershipOp {
            subject: "C".into(),
            ..self_add("A", &id, 3)
        };
        let b_leaves = MembershipOp {
            op: MembershipChange::Remove,
            ..self_add("B", &id, 4)
        };
        let elsewhere = self_add("D", "another", 1);
        assert_eq!(fold_open(&id, &[]), Vec::<String>::new());
        assert_eq!(
            fold_open(&id, &[b.clone(), a.clone(), a_adds_c.clone(), elsewhere]),
            vec!["A", "B"]
        );
        assert_eq!(fold_open(&id, &[b_leaves, a, b]), vec!["A"]);
        assert!(verify_op(
            &a_adds_c.to_entity(),
            &a_adds_c.to_entity().content_hash.to_string(),
            &id
        )
        .is_none());
    }

    #[test]
    fn a_message_is_held_only_under_its_own_hash_its_conversation_and_its_author() {
        let id = lobby_room_id();
        let m = ChatMessage::new("A", &id, "hi", 1).to_entity();
        let key = m.content_hash.to_string();
        assert!(verify_message(&m, &key, &id, "A").is_some());
        assert!(
            verify_message(&m, &key, &id, "B").is_none(),
            "held as another author's"
        );
        assert!(
            verify_message(&m, "ecfv1-other", &id, "A").is_none(),
            "under another key"
        );
        assert!(
            verify_message(&m, &key, "another", "A").is_none(),
            "for another conversation"
        );
    }

    #[test]
    fn the_grant_names_every_author_held_here_and_not_me() {
        let share = grant_share(
            "A",
            "L",
            "Lobby room",
            &["A".into(), "B".into(), "C".into()],
            5,
        );
        assert_eq!(share.target, ShareTarget::Prefix("/*/app/chat/L/".into()));
        assert_eq!(share.grantees(), vec!["B", "C"]);
        assert!(share
            .grants("A")
            .iter()
            .any(|g| { format!("{g:?}").contains("/*/app/chat/L/*") }));
    }

    /// ⭐ **CHAT DRAFT 4 §6a.4: the grant reaches every author's signature, by `get` alone.** Falsify: the
    /// share's signature half back to the owner's pointers (`/A/system/signature/*`) ⇒ red.
    #[test]
    fn the_grant_reaches_every_authors_signature_by_get_alone() {
        let share = grant_share("A", "L", "Lobby room", &["B".into()], 5);
        let grants = share.grants("A");
        let signatures: Vec<_> = grants
            .iter()
            .filter(|g| format!("{:?}", g.resources).contains("system/signature"))
            .collect();
        assert_eq!(signatures.len(), 1, "{grants:?}");
        let resources = format!("{:?}", signatures[0].resources);
        assert!(
            resources.contains("\"/*/system/signature/*\""),
            "{resources}"
        );
        assert!(!resources.contains("/A/system/signature"), "{resources}");
        let operations = format!("{:?}", signatures[0].operations);
        assert!(
            operations.contains("\"get\"") && !operations.contains("list"),
            "{operations}"
        );
    }
}
