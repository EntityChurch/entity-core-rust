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
