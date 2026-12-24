//! **What this peer declares about the conversations it keeps** (`B-333`).

/// ⭐ `app/entity-browser/conversation-keep` — *I keep this conversation current,
/// from this member* (DX §20-6, arch `-08-m` `A-08g-5`): this reader's own
/// declaration, with its own withdrawal act (removing it), at
/// [`crate::app_paths::conversation_keep_path`]. Presence is the whole content.
///
/// ⛔ **Not the share, and not the genesis.** The share over our messages is a
/// grant (*they may read me*); keeping is *I read them*, and the two are
/// withdrawn separately. A genesis is the subject, shared and immutable, and
/// storing it declares nothing. The portable shape is the keep-record draft's
/// K-6; until it is designed, this record under our own app id is the
/// declaration, as the folder-member record is for a folder.
pub const CONVERSATION_KEEP_TYPE: &str = "app/entity-browser/conversation-keep";

/// CHAT's message type tag (`APP-CONVENTION-CHAT` §3): one message, bound at its content hash under
/// its author's `app/chat/{conversation}/messages/`.
pub const CHAT_MESSAGE_TYPE: &str = "app/chat/message";
