//! ⭐⭐ **A folder's members, as this peer pulls them** — `DESIGN-2026-11-27-s` §3, on
//! `PROPOSAL-APP-CONVENTION-FILES` A6-1, A7-1 and A7-2.
//!
//! **A folder is `files/{id}/`, the same id at every member, and no member is its
//! origin.** This peer keeps it current by pulling it from each peer it has a record
//! for here: `/{me}/app/entity-browser/folder-members/{id}/{remote}`, one record per
//! pair. The local prefix is `files/{id}/` and so is the remote one (A7-1), so a record
//! carries no prefix, and nothing a remote supplies can choose one (A7-2).
//!
//! ⛔ **Written only by an act of the person at THIS peer**, or by a call this peer
//! grants for it: sharing a folder to sync with a peer, joining one, stopping.
//! **Never derived** from a share record, an offer, another member's audience, or a
//! matching id or label (A7-2's last sentence). Nothing records membership on the
//! wire, and these records are host-local, off the folder (F-14, A10-1).

use entity_entity::Entity;
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;

use crate::person_files;

/// `app/entity-browser/folder-member` — this peer pulls the folder named by the
/// path from the peer named by the path. The data is empty: the path is the record.
pub(crate) const MEMBER_TYPE: &str = "app/entity-browser/folder-member";

/// Every member record this peer holds is under here.
pub fn members_prefix(me: &str) -> String {
    entity_sdk_convention::app_paths::folder_members_prefix(
        entity_sdk_convention::app_paths::CONVENTION_NS,
        me,
    )
}

/// This peer pulls `files/{folder_id}/` from `remote`.
pub fn member_path(me: &str, folder_id: &str, remote: &str) -> String {
    entity_sdk_convention::app_paths::folder_member_path(
        entity_sdk_convention::app_paths::CONVENTION_NS,
        me,
        folder_id,
        remote,
    )
}

/// The record. Empty data, so every record is one entity (dedup), and its presence
/// is the whole fact.
pub fn member_entity() -> Entity {
    Entity::new(
        MEMBER_TYPE,
        entity_ecf::to_ecf(&entity_ecf::Value::Map(Vec::new())),
    )
    .expect("an empty map encodes")
}

/// `app/entity-browser/folder-origin` — this peer's copy of the folder came from
/// `from`, by the person joining it (11-29). ⚠ **Not an owner.** Every member
/// still pulls every other (A6-1); this is only *who shared it with you*, so the
/// window can say so and not offer you their role, or *stop sharing* with them.
pub(crate) const ORIGIN_TYPE: &str = "app/entity-browser/folder-origin";

fn origin_entity(from: &str) -> Result<Entity, String> {
    let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
        entity_ecf::text("from"),
        entity_ecf::text(from),
    )]));
    Entity::new(ORIGIN_TYPE, data).map_err(|e| e.to_string())
}

/// Who shared `folder_id` with this peer, or `None` for a folder made here (and
/// one joined before 11-29, which never recorded it). ⚠ **For what a window
/// SAYS**: a synchronous read is `None` before it is read, too, so an act that
/// decides on it awaits [`origin_of_async`] instead (`AP96`).
pub fn origin_of(port: &dyn crate::port::HostPeer, me: &str, folder_id: &str) -> Option<String> {
    origin_from(&port.read(&origin_path(me, folder_id)).entity()?, me)
}

/// [`origin_of`], awaited from the tree — the read an act may decide on. `Err`
/// is a read that failed, never *made here*.
pub async fn origin_of_async(
    dispatch: &DispatchHandle,
    folder_id: &str,
) -> Result<Option<String>, String> {
    let me = dispatch.local_peer_id();
    Ok(
        person_files::read_own_entity(dispatch, &origin_path(&me, folder_id))
            .await?
            .and_then(|e| origin_from(&e, &me)),
    )
}

fn origin_path(me: &str, folder_id: &str) -> String {
    entity_sdk_convention::app_paths::folder_origin_path(
        entity_sdk_convention::app_paths::CONVENTION_NS,
        me,
        folder_id,
    )
}

fn origin_from(entity: &Entity, me: &str) -> Option<String> {
    use entity_ecf::ValueExt;
    if entity.entity_type != ORIGIN_TYPE {
        return None;
    }
    let value: entity_ecf::Value = ciborium::from_reader(entity.data.as_slice()).ok()?;
    value
        .get("from")?
        .as_text()
        .map(str::to_string)
        .filter(|from| !from.is_empty() && from != me)
}

/// Every `(folder id, remote peer)` this peer pulls, sorted. A path that is not a
/// valid folder id over a peer id, or an entity of another type, is skipped: it
/// cannot be pulled, and it must not hide the others.
pub fn list_members(port: &dyn crate::port::HostPeer, me: &str) -> Vec<(String, String)> {
    let prefix = members_prefix(me);
    let mut out: Vec<(String, String)> = port
        .list(&prefix)
        .into_iter()
        .filter_map(|entry| {
            let (folder, remote) = entry.path.strip_prefix(&prefix)?.split_once('/')?;
            if !person_files::valid_folder_id(folder)
                || remote.is_empty()
                || remote.contains('/')
                || remote == me
            {
                return None;
            }
            (port.read(&entry.path).entity()?.entity_type == MEMBER_TYPE)
                .then(|| (folder.to_string(), remote.to_string()))
        })
        .collect();
    out.sort();
    out
}

/// The remotes this peer pulls `folder_id` from, sorted.
pub fn members_of(port: &dyn crate::port::HostPeer, me: &str, folder_id: &str) -> Vec<String> {
    list_members(port, me)
        .into_iter()
        .filter(|(f, _)| f == folder_id)
        .map(|(_, r)| r)
        .collect()
}

/// This peer's share of `folder_id`, read where it is written: one per folder
/// (its id is derived from the prefix). `None` when there is none or it does not decode.
async fn own_folder_share(
    dispatch: &DispatchHandle,
    folder_id: &str,
) -> Result<(String, Option<crate::share::Share>), String> {
    let me = dispatch.local_peer_id();
    let path = share_path(&me, &crate::share::Share::folder_share_id(&me, folder_id));
    let entity = person_files::read_own_entity(dispatch, &path).await?;
    Ok((
        path,
        entity.and_then(|e| crate::share::decode_share(&e, &me).ok()),
    ))
}

fn share_path(me: &str, id: &str) -> String {
    entity_sdk_convention::app_paths::share_path(
        entity_sdk_convention::app_paths::CONVENTION_NS,
        me,
        id,
    )
}

/// ⭐ **Share `folder_id` with `remote` to sync, and pull it from them** — the person's
/// act at this peer (`DESIGN-2026-11-27-s` §3, rows 1 and 2). Two writes, both ours:
/// our share of the folder gains `remote` with versions on (F-12), and the member
/// record says this peer pulls from them. Nothing is written at `remote`: they pull
/// from us only when their own person acts. Idempotent.
///
/// `label` titles a share this creates. An existing share keeps its own.
/// ⭐ The role is `remote`'s alone (11-29 (b)): everyone else on the share keeps
/// theirs. Until then versions was one flag per share and this widened them all.
pub async fn add_member(
    dispatch: &DispatchHandle,
    folder_id: &str,
    remote: &str,
    label: &str,
) -> Result<(), String> {
    let me = dispatch.local_peer_id();
    if remote == me
        || remote.is_empty()
        || remote.contains('/')
        || !person_files::valid_folder_id(folder_id)
    {
        return Err("a folder is synced with another peer, by a valid id".into());
        // i18n-ignore — a diagnostic
    }
    let now = crate::share::now_epoch_ms();
    let (path, existing) = own_folder_share(dispatch, folder_id).await?;
    let share = match existing {
        Some(s) if s.versions_for(remote) => None,
        // ⛔ `remote`'s role and nobody else's: this was `.with_versions(true)` over
        // the whole share, and one member joining widened every other member to the
        // versions grant (`a_member_who_joins_to_edit_widens_nobody_else`).
        Some(s) => Some(
            s.with_member(remote, now)?
                .with_member_versions(remote, true)?,
        ),
        None => {
            let label = if label.trim().is_empty() {
                folder_id
            } else {
                label
            };
            let member = crate::share::AudienceMember::direct(remote, now).with_versions(true);
            Some(crate::share::Share::folder(
                &me,
                folder_id,
                label,
                vec![member],
                now,
            ))
        }
    };
    if let Some(share) = share {
        dispatch
            .put(path, crate::share::share_entity(&share)?)
            .await?;
    }
    dispatch
        .put(member_path(&me, folder_id, remote), member_entity())
        .await
        .map_err(String::from)
}

/// ⭐ **Join a folder `remote` shared with us** — the same act as [`add_member`],
/// from the side that does not hold the folder yet. The folder itself arrives on
/// the first run (`folder_sync::sync_member`), at the **same id**: no new id is
/// minted, and no prefix is taken from anything `remote` supplied (A7-1, A7-2).
pub async fn join(
    dispatch: &DispatchHandle,
    shared: &person_files::SharedFolder,
) -> Result<(), JoinRefused> {
    if !shared.versions {
        return Err(JoinRefused::LiveViewOnly);
    }
    let me = dispatch.local_peer_id();
    // ⛔ **A folder already here keeps the origin it has** (11-30 (i)). The folder
    // is one id at every member, so a share of it can come back round to a peer
    // that holds it: the one that made it, or one that joined it from someone
    // else first. *Add* from that share is a second road to pull from, not a new
    // folder, and writing `shared.owner` here told the folder's maker it was a
    // guest in its own folder (*Leave* where *Stop sharing* was). An unreadable
    // record is refused rather than guessed at either way.
    let held = person_files::read_own_entity(
        dispatch,
        &person_files::folder_record_path(&me, &shared.folder_id),
    )
    .await
    .map_err(JoinRefused::Failed)?
    .is_some();
    if !held {
        let origin = origin_path(&me, &shared.folder_id);
        dispatch
            .put(
                origin,
                origin_entity(&shared.owner).map_err(JoinRefused::Failed)?,
            )
            .await
            .map_err(|e| JoinRefused::Failed(e.to_string()))?;
    }
    add_member(dispatch, &shared.folder_id, &shared.owner, &shared.label)
        .await
        .map_err(JoinRefused::Failed)
}

/// Why [`join`] did not run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JoinRefused {
    /// They share a live view only, with no versions grant (F-12), so a `pull`
    /// would be refused at their end. *They* have to allow it.
    LiveViewOnly,
    Failed(String),
}

/// ⭐ **Stop syncing `folder_id` with `remote`**: the member record goes, and
/// `remote` leaves our share of the folder (SHARE §3.1: the policy write, then the
/// revoke, which `ShareSync` derives). The last member leaving withdraws the share.
/// **The folder and its files stay**: what was synced is the person's now.
pub(crate) async fn remove_member(
    dispatch: &DispatchHandle,
    folder_id: &str,
    remote: &str,
) -> Result<(), String> {
    let me = dispatch.local_peer_id();
    dispatch.remove(member_path(&me, folder_id, remote)).await?;
    let (path, existing) = own_folder_share(dispatch, folder_id).await?;
    let Some(share) = existing.filter(|s| s.grantees().contains(&remote)) else {
        return Ok(());
    };
    let rest = share.without_member(remote)?;
    if rest.grantees().is_empty() {
        dispatch.remove(path).await.map_err(String::from)
    } else {
        dispatch
            .put(path, crate::share::share_entity(&rest)?)
            .await
            .map_err(String::from)
    }
}

/// [`remove_member`] for every member of `folder_id` this peer has.
pub async fn stop_syncing(
    dispatch: &DispatchHandle,
    remotes: &[String],
    folder_id: &str,
) -> Result<(), String> {
    for remote in remotes {
        remove_member(dispatch, folder_id, remote).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_member_record_names_its_folder_and_remote_by_its_path_alone() {
        let p = member_path("me", "f0", "them");
        assert!(p.starts_with(&members_prefix("me")));
        assert_eq!(p.strip_prefix(&members_prefix("me")), Some("f0/them"));
        assert_eq!(
            member_entity(),
            member_entity(),
            "one record, whatever wrote it"
        );
    }
}
