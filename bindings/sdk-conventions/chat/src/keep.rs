//! ⭐ **Keeping a conversation, authored** (`B-333`; `-09-h` step 3, its §4 C row *the app encodes, the
//! SDK decodes*). The keep record [`crate::kept::ConversationKind`] declares from, written here; and the
//! default an open applies (a share and a keep). Moved from browser-rust's `domain/share/conversation.rs`.

use entity_entity::Entity;
use entity_sdk_convention::app_paths::{self, CONVENTION_NS};
use entity_sdk_convention::chat::CONVERSATION_KEEP_TYPE;
use entity_sdk_dispatch::dispatch_handle::{DispatchHandle, Over};
use entity_sdk_files::share::conversation::{marker_entity, marker_path, publish};
use entity_sdk_port::write::{rewrite_awaited, Rewrite};

/// The keep record. Its **presence** is the whole content (`B-333`).
pub fn keep_entity() -> Result<Entity, String> {
    Entity::new(
        CONVERSATION_KEEP_TYPE,
        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![])),
    )
    .map_err(|e| e.to_string())
}

/// Where `owner`'s keep of `other`'s side of `conversation_id` lives.
pub fn keep_path(owner: &str, conversation_id: &str, other: &str) -> String {
    app_paths::conversation_keep_path(CONVENTION_NS, owner, conversation_id, other)
}

/// **Apply the default, once** — from the act of opening the conversation.
///
/// ⛔ The marker is the claim, and it is a create; the share follows only the claim that won. A
/// conversation opened before keeps whatever its share set says, so a take-back is never overruled.
/// ⛔ The share is a create too: an open never re-authors a share that is there (a fresh `created_at`
/// on every open re-dirtied the reconcile, and would reset any per-share edit).
///
/// ⭐ **The default is two declarations, not one** (`B-333`, DX §20-6): the share (*they may read our
/// side*) and the keep (*we keep their side current*). Each is withdrawn on its own; taking the share
/// back leaves the keep.
///
/// Read awaited, so a cold store is not *nothing there* (`B-161`). `false` = the marker, the share or
/// the keep was refused, logged.
pub async fn apply_default(
    writer: DispatchHandle,
    owner: String,
    conversation_id: String,
    other: String,
    now: u64,
) -> bool {
    apply_default_to(writer, owner, conversation_id, vec![other], now).await
}

/// [`apply_default`] for a conversation with several other members (a room, `B-415`): ONE claim for
/// the conversation, then the share and the keep for each member. Called once per member instead, the
/// second call finds the claim and stops, so every member after the first is neither shared with nor
/// kept.
pub async fn apply_default_to(
    writer: DispatchHandle,
    owner: String,
    conversation_id: String,
    others: Vec<String>,
    now: u64,
) -> bool {
    let Ok(marker) = marker_entity() else {
        tracing::warn!("conversation share: the marker would not encode");
        return false;
    };
    let path = marker_path(&owner, &conversation_id);
    match rewrite_awaited(writer.clone(), path, move |now| {
        now.is_none().then(|| marker.clone())
    })
    .await
    {
        Rewrite::Wrote | Rewrite::Sent => {
            let mut all = true;
            for other in others {
                let shared = publish(
                    writer.clone(),
                    owner.clone(),
                    conversation_id.clone(),
                    other.clone(),
                    now,
                )
                .await;
                let kept = keep(
                    writer.clone(),
                    owner.clone(),
                    conversation_id.clone(),
                    other,
                )
                .await;
                all &= shared && kept;
            }
            all
        }
        // Applied before: the share set is the person's answer now.
        Rewrite::Left => true,
        Rewrite::NotYet | Rewrite::Refused => false,
    }
}

/// ⭐ **Keep `other`'s side of this conversation current** (`B-333`). A create: a keep that is there is
/// left as it is. `false` = refused, logged.
pub async fn keep(
    writer: DispatchHandle,
    owner: String,
    conversation_id: String,
    other: String,
) -> bool {
    let entity = match keep_entity() {
        Ok(e) => e,
        Err(e) => {
            tracing::warn!(error = %e, "conversation keep: the record would not encode");
            return false;
        }
    };
    let path = keep_path(&owner, &conversation_id, &other);
    !matches!(
        rewrite_awaited(writer, path, move |now| now
            .is_none()
            .then(|| entity.clone()))
        .await,
        Rewrite::NotYet | Rewrite::Refused
    )
}

/// ⭐ **Stop keeping it** — withdraw the keep (`B-333`), and nothing else: the share, *whether they may
/// read us*, is untouched. Removes what it read, awaited. `true` when no keep remains.
pub async fn stop_keeping(
    writer: DispatchHandle,
    owner: String,
    conversation_id: String,
    other: String,
) -> bool {
    let path = keep_path(&owner, &conversation_id, &other);
    match writer.load_at(&path).await {
        Ok(None) => true,
        Ok(Some(held)) => {
            match writer.remove_over(path, held.content_hash).await {
                Ok(Over::Bound) => true,
                // Rewritten between the read and the removal: nothing was removed.
                Ok(Over::Moved) => {
                    tracing::warn!("conversation keep: the keep moved while it was withdrawn; nothing was removed");
                    false
                }
                Err(e) => {
                    tracing::warn!(error = %e, "conversation keep: the withdrawal was refused");
                    false
                }
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "conversation keep: could not read the keep to withdraw it");
            false
        }
    }
}
