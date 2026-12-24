//! **A conversation's share, authored once** (`B-193` R7).
//!
//! Talking to somebody grants them read of our side of the room
//! ([`Share::conversation`]), and opening the conversation is the act that says
//! so. Until 11-25 every open re-published the share, so **taking it back in
//! Sharing lasted until the chat was next opened**: a withdrawal the person made
//! was undone, silently, by an act that never said *share again*. That is the
//! shape `domain::feed::feed_disclosure` (the app) already refuses for the feed,
//! and the same one-shot marker answers it here.
//!
//! ⚠ **The marker is NOT "this conversation is shared".** It is *"the default
//! has been applied to this conversation"*. The state is the share, and the
//! person changes it in Sharing (take back) or in Chat (share again).

use entity_entity::Entity;
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_port::port::HostPeer;
use entity_sdk_port::write::{rewrite_awaited, Rewrite};

use super::{share_entity, Share};

/// `app/state/conversation-shared` — the one-shot marker. Local state about this
/// peer's side of one conversation, never read by a counterpart.
pub const MARKER_TYPE: &str = "app/state/conversation-shared";

/// Every conversation's marker, for a window that renders from them.
pub fn markers_prefix(owner: &str) -> String {
    entity_sdk_convention::app_paths::settings_path(
        entity_sdk_convention::app_paths::CONVENTION_NS,
        owner,
        "conversation-shared/",
    )
}

/// Where one conversation's marker lives: the owner's tree, beside the share.
pub fn marker_path(owner: &str, conversation_id: &str) -> String {
    format!("{}{conversation_id}", markers_prefix(owner))
}

// ⭐ **Authoring** (`-09-h` step 3, its §4 C row *the app encodes, the SDK decodes*): the marker's and the
// share's writes, moved from browser-rust's `domain/share/conversation.rs` with the decoders above.

/// The marker entity. Its **presence** is the whole content.
pub fn marker_entity() -> Result<Entity, String> {
    Entity::new(
        MARKER_TYPE,
        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![])),
    )
    .map_err(|e| e.to_string())
}

/// Where `owner`'s share of its side of `conversation_id` with `other` lives.
pub fn share_path(owner: &str, conversation_id: &str, other: &str) -> String {
    entity_sdk_convention::app_paths::share_path(
        entity_sdk_convention::app_paths::CONVENTION_NS,
        owner,
        &Share::conversation(owner, conversation_id, other, 0).id(),
    )
}

/// **Share it again** — the person's act, from a chat client. A create: a share that is there is left
/// as it is. `false` = refused, logged.
pub async fn publish(
    writer: DispatchHandle,
    owner: String,
    conversation_id: String,
    other: String,
    now: u64,
) -> bool {
    let share = Share::conversation(&owner, &conversation_id, &other, now);
    let entity = match share_entity(&share) {
        Ok(e) => e,
        Err(e) => {
            tracing::warn!(error = %e, "conversation share: the share would not encode");
            return false;
        }
    };
    let path = share_path(&owner, &conversation_id, &other);
    !matches!(
        rewrite_awaited(writer, path, move |now| now
            .is_none()
            .then(|| entity.clone()))
        .await,
        Rewrite::NotYet | Rewrite::Refused
    )
}

/// ⭐ **The person took it back**: the default was applied to this conversation and its share is not
/// there. Not *not shared yet* — before the marker lands, this is `false`. A window asking this
/// subscribes [`markers_prefix`] and the shares prefix (D27).
pub fn taken_back(port: &dyn HostPeer, conversation_id: &str, other: &str) -> bool {
    let owner = &port.peer_id();
    port.hash_at(&marker_path(owner, conversation_id)).is_some()
        && port
            .hash_at(&share_path(owner, conversation_id, other))
            .is_none()
}
