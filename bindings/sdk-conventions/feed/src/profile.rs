//! ⭐ **A peer names itself** — its alias for itself, core's `system/peer/alias` `{name, peer_id}` with
//! `peer_id` the peer, at `/{peer}/system/peer/self/alias` (core `PROPOSAL-POST-0.8.5-A`, DRAFT 1, §1;
//! arch `-22-h`; browser-rust `B-441`).
//!
//! **No new type and no new operation**: core §3.13's alias, bound at the path a reader holding only the
//! key can find. The peer writes its own ([`name_self`]); a reader reads it **from that peer**
//! ([`read_profile`]) and takes it only when its `peer_id` is that peer ([`self_name`]).
//!
//! ⛔ **The name is not feed content**; this module stays in `entity-sdk-feed` only because its callers
//! already name it here. Nothing in it reads or writes anything under `app/feed/`.
//!
//! ⛔ **The draft's MUSTs that are the caller's, and this module gives it nothing to break**: a self-name is
//! returned as a string for a view to show as the peer's own claim, told apart from the reader's own name
//! for it. Nothing here binds it as a name, resolves by it, or writes it anywhere but the subject's own
//! path.
//!
//! ⭐ **Who may READ it is the grant layer's, and it grants it**: the share reconcile writes one
//! `system/tree` `get` on [`profile_path`] into every policy entry it writes, share or no share
//! (`entity_sdk_files::share::policy::standing_grants`). One path, `get` only.

use entity_ecf::{text, to_ecf, Value};
use entity_entity::Entity;
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_dispatch::remote_read::{self, RemoteReadError};
use entity_sdk_port::write::{self, Rewrite};

/// Core §3.13's alias type.
pub const ALIAS_TYPE: &str = "system/peer/alias";

/// The pinned path, relative to the peer (core `-A` §1).
pub const PROFILE_REL: &str = "system/peer/self/alias";

/// A self-name is shown at most this many characters long. The peer chooses its own name, so a reader
/// bounds what it draws; the record itself is the peer's and is never rewritten by a reader.
pub const SHOWN_CHARS: usize = 64;

/// `/{peer}/system/peer/self/alias` — the convention crate's, so the share policy that grants every
/// admitted peer `get` on it (`entity_sdk_files::share::policy::standing_grants`) names the same path.
pub fn profile_path(peer: &str) -> String {
    entity_sdk_convention::peer::self_alias_path(peer)
}

/// `me`'s alias for itself, `name` as given.
fn alias(me: &str, name: &str) -> Entity {
    let data = Value::Map(vec![
        (text("name"), text(name)),
        (text("peer_id"), text(me)),
    ]);
    Entity::new(ALIAS_TYPE, to_ecf(&data)).expect("a two-text map is an entity")
}

/// `(name, peer_id)` of an alias entity; `None` for anything else.
fn fields(e: &Entity) -> Option<(String, String)> {
    if e.entity_type != ALIAS_TYPE {
        return None;
    }
    let value: Value = ciborium::from_reader(e.data.as_slice()).ok()?;
    let map = value.as_map()?;
    let get = |k: &str| {
        map.iter()
            .find(|(key, _)| key.as_text() == Some(k))
            .and_then(|(_, v)| v.as_text())
            .map(str::to_string)
    };
    Some((get("name")?, get("peer_id")?))
}

/// **What [`name_self`] writes over `existing`**, or `None` when nothing changes: the same name, or an
/// empty one (a peer that clears its name keeps the last one it published). An alias that does not
/// decode, or that names another peer, is replaced.
pub fn derive(existing: Option<&Entity>, me: &str, name: &str) -> Option<Entity> {
    let name = name.trim();
    if name.is_empty() {
        return None;
    }
    let held = existing.and_then(fields);
    if held.is_some_and(|(n, p)| n == name && p == me) {
        return None;
    }
    Some(alias(me, name))
}

/// ⭐ **Name this peer**: write (or rename) `me`'s alias for itself. Called when a peer is named.
pub async fn name_self(writer: DispatchHandle, me: &str, name: &str, _now: u64) -> Rewrite {
    let (me_owned, name) = (me.to_string(), name.to_string());
    write::rewrite_awaited(writer, profile_path(me), move |held| {
        derive(held, &me_owned, &name)
    })
    .await
}

/// The name `of` gives itself, as a view may show it: trimmed, control characters dropped, at most
/// [`SHOWN_CHARS`] characters. `None` for an entity that is not an alias, has no name left to show, or
/// whose `peer_id` is not `of` (core `-A` §1: any other binding found there is ignored).
pub fn self_name(alias: &Entity, of: &str) -> Option<String> {
    let (name, peer_id) = fields(alias)?;
    if peer_id != of {
        return None;
    }
    let shown: String = name
        .chars()
        .filter(|ch| !ch.is_control())
        .collect::<String>()
        .trim()
        .chars()
        .take(SHOWN_CHARS)
        .collect();
    let shown = shown.trim().to_string();
    (!shown.is_empty()).then_some(shown)
}

/// ⭐ **`of`'s alias for itself, read from `of`** (core `-A` §1: only as read from the subject, or under its
/// signed root, which a static reader checks on its own road). One attempt and no establish ladder: a
/// caller that must never dial passes an open-only handle. `Ok(None)`: nothing there. A reader keeps the
/// entity it got at [`profile_path`] in its own tree, as cached remote data (core §1.4), and shows it as
/// `of`'s last-known name until `of` is read again.
pub async fn read_profile(
    dispatch: &DispatchHandle,
    of: &str,
) -> Result<Option<Entity>, RemoteReadError> {
    remote_read::read_entity_once(dispatch, of, &profile_path(of)).await
}

/// The name `of` gives itself, read from `of` ([`read_profile`], then [`self_name`]).
pub async fn read_self_name(
    dispatch: &DispatchHandle,
    of: &str,
) -> Result<Option<String>, RemoteReadError> {
    Ok(read_profile(dispatch, of)
        .await?
        .as_ref()
        .and_then(|e| self_name(e, of)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_alias_is_at_its_pinned_path() {
        assert_eq!(profile_path("2KAbc"), "/2KAbc/system/peer/self/alias");
    }

    #[test]
    fn a_first_name_is_cores_alias_naming_the_peer_itself() {
        let e = derive(None, "2KMe", "  home laptop ").expect("a first name is written");
        assert_eq!(e.entity_type, "system/peer/alias");
        assert_eq!(fields(&e), Some(("home laptop".into(), "2KMe".into())));
        assert_eq!(
            self_name(&e, "2KMe").as_deref(),
            Some("home laptop"),
            "a space is a name"
        );
    }

    #[test]
    fn the_same_name_writes_nothing_and_an_empty_one_keeps_the_last() {
        let held = alias("2KMe", "laptop");
        assert!(derive(Some(&held), "2KMe", "laptop").is_none());
        assert!(derive(Some(&held), "2KMe", "   ").is_none());
        let renamed = derive(Some(&held), "2KMe", "desk").unwrap();
        assert_eq!(self_name(&renamed, "2KMe").as_deref(), Some("desk"));
    }

    #[test]
    fn an_alias_naming_another_peer_is_ignored_and_replaced() {
        let other = alias("2KSomeoneElse", "laptop");
        assert_eq!(
            self_name(&other, "2KMe"),
            None,
            "ALIAS-S5: peer_id is not the subject"
        );
        let fixed = derive(Some(&other), "2KMe", "laptop").expect("rewritten to name itself");
        assert_eq!(self_name(&fixed, "2KMe").as_deref(), Some("laptop"));
    }

    #[test]
    fn something_that_does_not_decode_is_replaced() {
        let junk = Entity::new(ALIAS_TYPE, vec![0xa0]).unwrap();
        assert_eq!(self_name(&junk, "2KMe"), None);
        assert!(derive(Some(&junk), "2KMe", "desk").is_some());
    }

    #[test]
    fn a_shown_self_name_is_bounded_and_drops_control_characters() {
        let long = format!("a\u{7}b{}", "x".repeat(200));
        let shown = self_name(&alias("2KMe", &long), "2KMe").unwrap();
        assert!(
            shown.starts_with("abx") && shown.chars().count() == SHOWN_CHARS,
            "{shown:?}"
        );
        assert_eq!(
            self_name(&alias("2KMe", "\u{1b}  "), "2KMe"),
            None,
            "nothing shown is no name"
        );
    }

    #[test]
    fn something_that_is_not_an_alias_names_nobody() {
        let e = Entity::new("app/feed/collection", vec![0xa0]).unwrap();
        assert_eq!(self_name(&e, "2KMe"), None);
    }
}
