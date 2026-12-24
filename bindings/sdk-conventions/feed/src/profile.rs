//! ⭐ **A peer names itself** — the feed profile at `/{peer}/app/feed/profile` (arch's
//! `PROPOSAL-APP-CONVENTION-FEED-A-PEER-NAMES-ITSELF-AT-ONE-PATH-EVERY-READER-SHOWS-IT-AND-THE-NAME-NEVER-RESOLVES`,
//! DRAFT 1 §2.1; browser-rust `B-441`).
//!
//! **No new type and no new operation**: the profile is an `app/feed/collection` (FEED §5) bound at one
//! pinned path, whose `title` is the name the peer gives itself. A peer that only names itself publishes
//! `members: []`. The peer writes its own ([`name_self`]); a reader reads it **from that peer**
//! ([`read_self_name`], R-P3) and keeps nothing here about what to call it.
//!
//! ⛔ **R-P1 is the caller's, and this module gives it nothing to break**: a self-name is returned as a
//! string for a view to show beside the peer's key. Nothing here binds it as a name, resolves by it, or
//! writes it anywhere but the subject's own profile.
//!
//! ⭐ **Who may READ the profile is the grant layer's, and it grants it** (draft §2.1: *the peers it
//! admits*): the share reconcile writes one `system/tree` `get` on [`profile_path`] into every policy
//! entry it writes, share or no share (`entity_sdk_files::share::policy::standing_grants`). One path,
//! `get` only: not the feed, not a listing, not the picture.

use crate::records::FeedCollection;
use entity_entity::Entity;
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_dispatch::remote_read::{self, RemoteReadError};
use entity_sdk_port::write::{self, Rewrite};

/// The pinned path, relative to the peer (draft §2.1: FEED §4.2's third pinned path).
pub const PROFILE_REL: &str = "app/feed/profile";

/// A self-name is shown at most this many characters long. The peer chooses its own title, so a reader
/// bounds what it draws; the record itself is the peer's and is never rewritten by a reader.
pub const SHOWN_CHARS: usize = 64;

/// `/{peer}/app/feed/profile` — the convention crate's, so the share policy that grants every admitted
/// peer `get` on it (`entity_sdk_files::share::policy::standing_grants`) names the same path.
pub fn profile_path(peer: &str) -> String {
    entity_sdk_convention::feed::profile_path(peer)
}

/// **What [`name_self`] writes over `existing`**, or `None` when nothing changes: the same title, or an
/// empty name (a peer that clears its name keeps the last one it published, rather than a profile with
/// no title, which FEED §5 does not admit). An existing profile keeps its `members`, `note`, `cover` and
/// `created_at`; one that does not decode is replaced.
pub fn derive(existing: Option<&Entity>, name: &str, now: u64) -> Option<Entity> {
    let name = name.trim();
    if name.is_empty() {
        return None;
    }
    let held = existing.and_then(|e| FeedCollection::from_entity(e).ok());
    if held.as_ref().is_some_and(|c| c.title == name) {
        return None;
    }
    let profile = match held {
        Some(mut c) => {
            c.title = name.to_string();
            c.updated_at = now.max(c.created_at);
            c
        }
        None => FeedCollection::new(name, now),
    };
    profile.to_entity().ok()
}

/// ⭐ **Name this peer**: write (or rename) `me`'s profile. Called when a peer is created or renamed.
pub async fn name_self(writer: DispatchHandle, me: &str, name: &str, now: u64) -> Rewrite {
    let name = name.to_string();
    write::rewrite_awaited(writer, profile_path(me), move |held| {
        derive(held, &name, now)
    })
    .await
}

/// The self-name a profile entity carries, as a view may show it: trimmed, control characters dropped,
/// at most [`SHOWN_CHARS`] characters. `None` for an entity that is not a collection or has no title.
pub fn self_name(profile: &Entity) -> Option<String> {
    let c = FeedCollection::from_entity(profile).ok()?;
    let shown: String = c
        .title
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

/// ⭐ **`of`'s profile, read from `of`** (R-P3: only as read from the subject, or under its signed root,
/// which a static reader checks on its own road). One attempt and no establish ladder: a caller that
/// must never dial passes an open-only handle. `Ok(None)`: no profile there. A reader keeps the entity
/// it got at [`profile_path`] in its own tree, as cached remote data (core §1.4), and shows it as `of`'s
/// last-known name until `of` is read again.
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
        .and_then(self_name))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn title_of(e: &Entity) -> String {
        FeedCollection::from_entity(e).unwrap().title
    }

    #[test]
    fn the_profile_is_at_its_pinned_path() {
        assert_eq!(profile_path("2KAbc"), "/2KAbc/app/feed/profile");
    }

    #[test]
    fn a_first_name_is_an_empty_collection_titled_with_it() {
        let e = derive(None, "  laptop ", 7).expect("a first name is written");
        assert_eq!(e.entity_type, "app/feed/collection");
        let c = FeedCollection::from_entity(&e).unwrap();
        assert_eq!(
            (
                c.title.as_str(),
                c.members.len(),
                c.created_at,
                c.updated_at
            ),
            ("laptop", 0, 7, 7)
        );
        assert_eq!(self_name(&e).as_deref(), Some("laptop"));
    }

    #[test]
    fn a_rename_keeps_what_the_profile_held_and_the_same_name_writes_nothing() {
        let mut held = FeedCollection::new("laptop", 5);
        held.note = Some("the one on the desk".into());
        let held = held.to_entity().unwrap();
        assert!(
            derive(Some(&held), "laptop", 9).is_none(),
            "the same name is not rewritten"
        );
        assert!(
            derive(Some(&held), "   ", 9).is_none(),
            "an empty name keeps the last one"
        );
        let renamed = derive(Some(&held), "home laptop", 9).unwrap();
        let c = FeedCollection::from_entity(&renamed).unwrap();
        assert_eq!(
            (
                c.title.as_str(),
                c.note.as_deref(),
                c.created_at,
                c.updated_at
            ),
            ("home laptop", Some("the one on the desk"), 5, 9)
        );
    }

    #[test]
    fn a_profile_that_does_not_decode_is_replaced() {
        let junk = Entity::new("app/feed/collection", vec![0xa0]).unwrap();
        assert_eq!(title_of(&derive(Some(&junk), "desk", 3).unwrap()), "desk");
    }

    #[test]
    fn a_shown_self_name_is_bounded_and_drops_control_characters() {
        let long = format!("a\u{7}b{}", "x".repeat(200));
        let e = FeedCollection::new(long, 1).to_entity().unwrap();
        let shown = self_name(&e).unwrap();
        assert!(
            shown.starts_with("abx") && shown.chars().count() == SHOWN_CHARS,
            "{shown:?}"
        );
        let blank = FeedCollection::new("\u{1b}  ", 1).to_entity().unwrap();
        assert_eq!(
            self_name(&blank),
            None,
            "a title of nothing shown is no name"
        );
    }

    #[test]
    fn something_that_is_not_a_collection_names_nobody() {
        let e = Entity::new("app/feed/entry", vec![0xa0]).unwrap();
        assert_eq!(self_name(&e), None);
    }
}
