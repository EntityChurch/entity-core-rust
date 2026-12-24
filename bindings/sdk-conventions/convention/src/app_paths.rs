//! ⭐ **The convention records' addresses** — where the kinds keep what they keep (follows,
//! conversation keeps, folder members, sync status, origins, supersessions) and where two peers
//! meet on what one shares or offers the other (shares, offers).
//!
//! Every builder takes the namespace as its first argument (`GUIDE-PEER-CONCERNS-AND-NAMESPACES`
//! §4.3). **Pass [`CONVENTION_NS`]**: for shares and offers another peer reads, the namespace is a
//! wire fact the two agree on, so it cannot be the name of whatever host links this
//! (`DESIGN-2026-12-09-f` §3). The app's own window, workspace and settings paths are not here;
//! they stay in the app (`base::app_paths`), under its own name.

/// ⭐ **The namespace segment these conventions were first published under**, and public surface
/// since: a share or an offer is read by another peer at `/{peer}/app/{CONVENTION_NS}/…`, and a
/// kept record is read back by every host on this peer at the same address. **Not the identity of
/// the host that links this crate**: that is the host's own constant (the browser's `APP_ID`, equal
/// today and meaning something else). Renaming it is a migration of stored and exchanged records,
/// decided as one (`DESIGN-2026-12-09-f` §3).
pub const CONVENTION_NS: &str = "entity-browser";

/// Build a path under the app settings namespace.
/// e.g., `settings_path(CONVENTION_NS, pid, "ui")` → `"/{pid}/app/entity-browser/settings/ui"`
pub fn settings_path(app_id: &str, peer_id: &str, suffix: &str) -> String {
    format!("/{}/app/{}/settings/{}", peer_id, app_id, suffix)
}

/// Prefix for the site-origin registry — a bootstrap/override cache of
/// `target_peer_id → static HTTP origin` for fetching another peer's
/// published content sites over HTTP-poll. App-tier (frontend) state,
/// stored under OUR peer. NOT canonical discovery (that is the target
/// peer's advertised transport profile); see `content_site::origins`.
/// e.g. `site_origins_prefix(CONVENTION_NS, pid)` →
/// `"/{pid}/app/entity-browser/site-origins/"`
pub fn site_origins_prefix(app_id: &str, peer_id: &str) -> String {
    format!("/{}/app/{}/site-origins/", peer_id, app_id)
}

/// Registry entry for one target peer's HTTP origin.
/// e.g. `site_origin_path(CONVENTION_NS, pid, "PEERB")` →
/// `"/{pid}/app/entity-browser/site-origins/PEERB"`
pub fn site_origin_path(app_id: &str, peer_id: &str, target_peer_id: &str) -> String {
    format!("{}{}", site_origins_prefix(app_id, peer_id), target_peer_id)
}

/// Prefix for the **feed follow** registry — `subject peer id → an
/// `app/feed/follow` record`. Flat, one level, the same shape as the
/// site-origin registry above (so the same immediate-children listing read is
/// correct for it).
///
/// ⚠ **App-scoped, NOT window-scoped, and that is a modelling decision rather
/// than convenience.** Who a person follows is a property of their profile: two
/// Feed windows open at once must agree, and closing one must not unfollow
/// anybody. Putting it under `workspace/windows/{id}/state` would make the
/// answer depend on which window you asked — and would inherit the reused-slot
/// hazard (AP42) for state that has nothing to do with a slot.
///
/// `APP-CONVENTION-FEED` §2.4 makes a follow record **the reader's private
/// data** that nothing publishes, so the path is ours to choose and no
/// cross-impl consumer depends on it.
/// e.g. `"/{pid}/app/entity-browser/feed-follows/"`
pub fn feed_follows_prefix(app_id: &str, peer_id: &str) -> String {
    format!("/{}/app/{}/feed-follows/", peer_id, app_id)
}

/// One follow record, keyed by the peer being followed.
/// e.g. `feed_follow_path(CONVENTION_NS, pid, "PEERB")` →
/// `"/{pid}/app/entity-browser/feed-follows/PEERB"`
pub fn feed_follow_path(app_id: &str, peer_id: &str, subject_peer_id: &str) -> String {
    format!(
        "{}{}",
        feed_follows_prefix(app_id, peer_id),
        subject_peer_id
    )
}

/// Prefix for the **gatherer** registry — peers this profile will read OTHER
/// authors through (`APP-CONVENTION-FEED` §6). e.g.
/// `"/{pid}/app/entity-browser/feed-gatherers/"`
///
/// ⚠ **Separate from `feed-follows/` because it is a different relationship**,
/// not a flag on the same one: you *follow* Alice to read Alice, and you name
/// Greg to be able to read **anybody** through Greg's mirrors. A gatherer need
/// not be followed and a followed peer need not gather.
///
/// It is ours and local, for §2.4's reason one convention over — a follow record
/// is *"the reader's private data"* that nothing publishes, and so is this. §6
/// names no path for it because it names **no discovery mechanism at all**: a
/// reader has no way to learn a gatherer exists, which is why this is a list
/// somebody types rather than one anything infers.
pub fn feed_gatherers_prefix(app_id: &str, peer_id: &str) -> String {
    format!("/{}/app/{}/feed-gatherers/", peer_id, app_id)
}

/// One gatherer record, keyed by the gatherer's peer id.
pub fn feed_gatherer_path(app_id: &str, peer_id: &str, gatherer_peer_id: &str) -> String {
    format!(
        "{}{}",
        feed_gatherers_prefix(app_id, peer_id),
        gatherer_peer_id
    )
}

/// Prefix for the peer-supersession registry — `retired_peer_id → the peer that
/// replaced it`. Flat, one level, same shape as the site-origin registry (so the
/// same `tree_children_async` immediate-children read is correct for it, on
/// both arms — `B-93`(2)'s converse half).
/// e.g. `"/{pid}/app/entity-browser/peer-supersessions/"`
pub fn peer_supersessions_prefix(app_id: &str, peer_id: &str) -> String {
    format!("/{}/app/{}/peer-supersessions/", peer_id, app_id)
}

/// One supersession record.
/// e.g. `peer_supersession_path(CONVENTION_NS, pid, "PEERA")` →
/// `"/{pid}/app/entity-browser/peer-supersessions/PEERA"`
pub fn peer_supersession_path(app_id: &str, peer_id: &str, retired_peer_id: &str) -> String {
    format!(
        "{}{}",
        peer_supersessions_prefix(app_id, peer_id),
        retired_peer_id
    )
}

/// Prefix for the **file offers** this peer is serving — one manifest entity
/// per offered file (`domain::files::file_offer` (the app)). A counterpart *lists this prefix on
/// our tree*, so unlike most app-tier state it is read by strangers: it is the
/// browser's answer to the native peer's `local/files` share, and the reason a
/// browser can be the serving side of a transfer at all.
///
/// The bytes themselves live in `system/content` (hash-addressed, chunked);
/// these entities are what give a hash a filename.
///
/// e.g. `offers_prefix(CONVENTION_NS, me)` → `"/{me}/app/entity-browser/offers/"`
pub fn offers_prefix(app_id: &str, peer_id: &str) -> String {
    format!("/{}/app/{}/offers/", peer_id, app_id)
}

/// Path for one offer, keyed by the **hex of its blob hash** — already a safe
/// single segment, and content-derived, so re-offering identical bytes is an
/// idempotent overwrite rather than a duplicate row for one file.
pub fn offer_path(app_id: &str, peer_id: &str, offer_id: &str) -> String {
    format!("{}{}", offers_prefix(app_id, peer_id), offer_id)
}

/// Prefix for the **shares** this peer publishes — the generalization of
/// [`offers_prefix`] to any kind of published thing (`domain::share` (the app)). Like
/// offers, a counterpart lists this prefix *on our tree*, so it is app-tier
/// state read by strangers.
///
/// **This path is provisional and lives here alone on purpose.** The design
/// argues a share belongs in a system namespace — a share only one app's
/// namespace can name is not shareable, and `entity-workbench-go` put its
/// equivalent at `system/config/local/files/*`. But inventing a `system/`
/// convention unilaterally is what AGENTS-STANDARD forbids, so it stays app-tier
/// until arch rules (`ROUTING-2026-08-16-g` Q2). Keeping both helpers as the
/// only construction sites makes that migration one edit.
pub fn shares_prefix(app_id: &str, peer_id: &str) -> String {
    format!("/{}/app/{}/shares/", peer_id, app_id)
}

/// Path for one share. `share_id` is `domain::share::Share::id` (the app) — the blob hex
/// for a content share, a prefix slug for a subtree share; both already safe
/// single segments, and both content/target-derived so a re-share is an
/// idempotent overwrite rather than a duplicate row.
pub fn share_path(app_id: &str, peer_id: &str, share_id: &str) -> String {
    format!("{}{}", shares_prefix(app_id, peer_id), share_id)
}

/// The share reconcile's ledger: one record per `system/capability` policy key
/// it authored — what it wrote there, and what it is withdrawing and has not
/// yet seen revoked (`B-164`, `domain::share::LedgerRecord` (the app)). Beside the shares
/// rather than under them, so a listing of the shares is only shares.
pub fn share_policy_ledger_prefix(app_id: &str, peer_id: &str) -> String {
    format!("/{}/app/{}/share-policy/", peer_id, app_id)
}

/// One ledger record. `policy_key` is a hex identity, a Base58 PeerID or
/// `default` — each a safe single segment.
pub fn share_policy_ledger_path(app_id: &str, peer_id: &str, policy_key: &str) -> String {
    format!(
        "{}{}",
        share_policy_ledger_prefix(app_id, peer_id),
        policy_key
    )
}

/// Every conversation this peer keeps current (`B-333`, DX §20-6): one record
/// per conversation and other member, `{conversation_id}/{other}`, of type
/// [`crate::chat::CONVERSATION_KEEP_TYPE`]. Host-local, like the folder members.
pub fn conversation_keeps_prefix(app_id: &str, peer_id: &str) -> String {
    format!("/{}/app/{}/conversation-keeps/", peer_id, app_id)
}

/// Every named room this peer follows a holder in (`B-415`): one record per room and holder,
/// `{conversation_id}/{holder}`, of type [`crate::chat::NAMED_ROOM_FOLLOW_TYPE`]. Host-local.
pub fn named_room_follows_prefix(app_id: &str, peer_id: &str) -> String {
    format!("/{}/app/{}/named-room-follows/", peer_id, app_id)
}

/// One keep: this peer keeps `other`'s side of `conversation_id` current.
pub fn conversation_keep_path(
    app_id: &str,
    peer_id: &str,
    conversation_id: &str,
    other: &str,
) -> String {
    format!(
        "{}{}/{}",
        conversation_keeps_prefix(app_id, peer_id),
        conversation_id,
        other
    )
}

/// The peers this peer pulls each of its folders from (`DESIGN-2026-11-27-s` §3): one
/// record per `(folder, remote)` at `{prefix}{folder_id}/{remote_peer_id}`. ⭐ **Both
/// prefixes are `files/{folder_id}/`**, the local one here and the same id at the remote
/// (FILES A7-1), so a record names no prefix and none can be steered (A7-2).
///
/// Host-local and off the folder (F-14, A10-1). Provisional: Q10's K-1 rules out any one
/// host's `app/{app-id}/`, and DRAFT 1 names the portable path.
pub fn folder_members_prefix(app_id: &str, peer_id: &str) -> String {
    format!("/{}/app/{}/folder-members/", peer_id, app_id)
}

/// One member record: this peer pulls `files/{folder_id}/` from `remote_peer_id`.
pub fn folder_member_path(
    app_id: &str,
    peer_id: &str,
    folder_id: &str,
    remote_peer_id: &str,
) -> String {
    format!(
        "{}{}/{}",
        folder_members_prefix(app_id, peer_id),
        folder_id,
        remote_peer_id
    )
}

/// Where THIS peer's copy of `folder_id` came from: written when the person
/// joins a folder someone shared, absent for a folder made here. Host-local,
/// off the folder: the convention gives a folder no origin (A6-1), and this
/// decides no label and no merge — only what the window says and offers.
pub fn folder_origin_path(app_id: &str, peer_id: &str, folder_id: &str) -> String {
    format!("{}{}", folder_origin_prefix(app_id, peer_id), folder_id)
}

/// Every [`folder_origin_path`] of a peer.
pub fn folder_origin_prefix(app_id: &str, peer_id: &str) -> String {
    format!("/{}/app/{}/folder-origin/", peer_id, app_id)
}

/// What the last sync of a kept folder found — **one record per (folder, member)**,
/// written only when the answer changes. A cache of an observation, never a choice:
/// losing it costs one sync. Per member because each member's run is its own
/// observation: keyed by folder alone, the last run to end overwrote the others',
/// and a panel with two members could not say which one was away (`B-216` item 2).
/// Where this peer notes, per open conflict in one of its folders, which of the
/// conflict's writes are its own (`/{peer}/app/{app}/conflict-sides/{folder_id}/`).
/// Peer-local: REVISION 4.0 records no caller's side, so the reader computes it.
pub fn conflict_sides_prefix(app_id: &str, peer_id: &str, folder_id: &str) -> String {
    format!("/{}/app/{}/conflict-sides/{}/", peer_id, app_id, folder_id)
}

pub fn folder_sync_status_prefix(app_id: &str, peer_id: &str) -> String {
    format!("/{}/app/{}/folder-sync/", peer_id, app_id)
}

pub fn folder_sync_status_path(
    app_id: &str,
    peer_id: &str,
    folder_id: &str,
    remote_peer_id: &str,
) -> String {
    format!(
        "{}{}/{}",
        folder_sync_status_prefix(app_id, peer_id),
        folder_id,
        remote_peer_id
    )
}

/// Prefix under an author's namespace holding their messages for one
/// conversation. Trailing slash — a subscribe/list prefix.
///
/// `/{author}/app/chat/{conversation_id}/messages/`
pub fn conversation_messages_prefix(author: &str, conversation_id: &str) -> String {
    format!("/{}/app/chat/{}/messages/", author, conversation_id)
}

/// The conversation id [`conversation_messages_prefix`] built `prefix` from, for
/// `author`; `None` for any other path. Its one inverse, so a reader of a
/// conversation share never re-spells the layout (`B-323`).
pub fn conversation_of_messages_prefix<'a>(author: &str, prefix: &'a str) -> Option<&'a str> {
    let id = prefix
        .strip_prefix('/')?
        .strip_prefix(author)?
        .strip_prefix("/app/chat/")?
        .strip_suffix("/messages/")?;
    (!id.is_empty() && !id.contains('/')).then_some(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_conversation_prefix_reads_back_to_its_id_and_nothing_else_does() {
        let p = conversation_messages_prefix("PA", "c0ffee");
        assert_eq!(conversation_of_messages_prefix("PA", &p), Some("c0ffee"));
        assert_eq!(
            conversation_of_messages_prefix("PB", &p),
            None,
            "another author's prefix"
        );
        assert_eq!(
            conversation_of_messages_prefix("PA", "/PA/app/chat/c0ffee/"),
            None
        );
        assert_eq!(
            conversation_of_messages_prefix("PA", "/PA/app/chat/a/b/messages/"),
            None
        );
        assert_eq!(
            conversation_of_messages_prefix("PA", "/PA/app/chat//messages/"),
            None
        );
    }

    #[test]
    fn settings_path_builds_correctly() {
        let path = settings_path(CONVENTION_NS, "PEER1", "ui");
        assert_eq!(path, "/PEER1/app/entity-browser/settings/ui");
    }
}
