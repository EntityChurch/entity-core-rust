//! The FEED convention's one address a share names (`APP-CONVENTION-FEED`).
//! The rest of the feed's paths stay in the app's `domain::feed`.

/// ⭐ **A peer's whole feed subtree — `/{peer}/app/feed/`.** The coordinate a
/// share over *my feed* names, and what a reader's walk touches: the index head,
/// its pages, and every entry.
///
/// **One expression, because two sides have to meet on it.** It was spelled by
/// hand at three sites in `feed_peer` (two of them in a test helper, one in a
/// doc comment), and a share whose prefix does not cover the read is a 403 that
/// looks like an outage. `B-110`.
pub fn feed_prefix(peer_id: &str) -> String {
    format!("/{peer_id}/app/feed/")
}

/// ⭐ **Where a peer names itself — `/{peer}/app/feed/profile`** (arch's FEED F-6 draft, §2.1): an
/// `app/feed/collection` whose `title` is the peer's self-name. Here, beside [`feed_prefix`], because
/// two crates meet on it: the feed's reader and writer (`entity_sdk_feed::profile`), and the share
/// policy that grants every admitted peer `get` on it (`entity_sdk_files::share::policy`).
pub fn profile_path(peer_id: &str) -> String {
    format!("/{peer_id}/app/feed/profile") // = entity_sdk_feed::profile::PROFILE_REL
}

/// The type tag of a reader's follow record, `{prefix}{subject}` under
/// [`crate::app_paths::feed_follows_prefix`]. Here so a host with no window can
/// tell a follow from anything else under that prefix (`B-323`); the codec stays
/// the app's `domain::feed::Follow`, which re-exports this.
pub const FEED_FOLLOW_TYPE: &str = "app/feed/follow";
