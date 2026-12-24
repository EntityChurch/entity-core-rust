//! ⭐ **The ops on a person's notifications** — every write one goes through: raise, see, dismiss, delete, and a
//! producer's mark. Each is bound to what it read (`entity_sdk_port::write`, `B-178`): a record another front end
//! changed in between is read again and the change applied to it, never written over.
//!
//! The acts that take many records ([`mark_seen`], [`dismiss`], [`delete`]) take the addresses the caller is showing,
//! so a person's *mark all as read* covers what they saw — never a record that arrived after they looked.

use std::collections::BTreeSet;

use entity_entity::Entity;
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_port::write::{change_from, rewrite_awaited, Change, Rewrite};

use crate::records::{self, Delivery, NoticeRecord, Raise, NOTICE_TYPE};

/// A record's address: its kind and its key.
pub type Address = (String, String);

/// Why an op wrote nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refused {
    /// A kind or key that is not one path segment.
    NotAnAddress(String),
    /// The store refused, or the path kept moving (logged by the write).
    Store(String),
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refused::NotAnAddress(a) => write!(f, "not a notice address: {a}"),
            Refused::Store(p) => write!(f, "the store refused the write at {p}"),
        }
    }
}

fn path(peer: &str, kind: &str, key: &str) -> Result<String, Refused> {
    records::record_path(peer, kind, key)
        .ok_or_else(|| Refused::NotAnAddress(format!("{kind}/{key}")))
}

fn answered(rewrite: Rewrite, at: &str) -> Result<(), Refused> {
    match rewrite {
        Rewrite::Refused => Err(Refused::Store(at.to_string())),
        Rewrite::Wrote | Rewrite::Sent | Rewrite::Left | Rewrite::NotYet => Ok(()),
    }
}

/// ⭐ **Raise a notification** (§6b item 4) — the one op a producer calls. Over what is there: the same address
/// raised again is one record, counted, new again (unless `r.seen`).
///
/// ⭐ **The person's choice for the kind is applied HERE** (§6 item 5), read from [`records::delivery_path`]; with
/// none made, `default` — the kind's, which its producer declares. Off writes nothing; listed only writes it seen.
/// So a producer never reads a setting, and none can forget to.
pub async fn raise(
    d: &DispatchHandle,
    peer: &str,
    r: Raise,
    default: Delivery,
    now_ms: u64,
) -> Result<(), Refused> {
    let at = path(peer, &r.kind, &r.key)?;
    let chosen = delivery(d, peer, &r.kind).await.unwrap_or(default);
    let (kind, key) = (r.kind.clone(), r.key.clone());
    let Some(r) = r.delivered(chosen) else {
        tracing::debug!(kind = %kind, key = %key, "notices: the kind is off; not raised");
        return Ok(());
    };
    tracing::info!(kind = %r.kind, key = %r.key, count = r.count, seen = r.seen, delivery = chosen.key(), "notices: raise");
    let rewrite = rewrite_awaited(d.clone(), at.clone(), move |prev| {
        let prev = prev.and_then(NoticeRecord::from_entity);
        Some(NoticeRecord::raised(prev.as_ref(), &r, now_ms).to_entity())
    })
    .await;
    answered(rewrite, &at)
}

/// Change one record that is there; nothing when it is not (an act on a record another front end deleted is not a
/// new record).
async fn change(
    d: &DispatchHandle,
    peer: &str,
    address: &Address,
    f: fn(&mut NoticeRecord),
) -> Result<(), Refused> {
    let at = path(peer, &address.0, &address.1)?;
    let rewrite = rewrite_awaited(d.clone(), at.clone(), move |now| {
        let mut r = now.and_then(NoticeRecord::from_entity)?;
        f(&mut r);
        Some(r.to_entity())
    })
    .await;
    answered(rewrite, &at)
}

/// The person saw these (the drop-down opened, *Mark all as read*, or the place one is about is on screen).
pub async fn mark_seen(
    d: &DispatchHandle,
    peer: &str,
    addresses: &[Address],
) -> Result<(), Refused> {
    for a in addresses {
        change(d, peer, a, |r| r.seen = true).await?;
    }
    Ok(())
}

/// Acknowledged: kept in the history, out of what is new.
pub async fn dismiss(d: &DispatchHandle, peer: &str, addresses: &[Address]) -> Result<(), Refused> {
    for a in addresses {
        change(d, peer, a, |r| {
            r.dismissed = true;
            r.seen = true;
        })
        .await?;
    }
    Ok(())
}

/// Gone from the history — the person's *Delete*, and a producer's **retract** (§6 item 6). Only a notice record is
/// removed: something else bound at the address is left.
pub async fn delete(d: &DispatchHandle, peer: &str, addresses: &[Address]) -> Result<(), Refused> {
    for (kind, key) in addresses {
        let at = path(peer, kind, key)?;
        let read = d
            .load_at(&at)
            .await
            .map_err(|_| Refused::Store(at.clone()))?;
        let rewrite = change_from(
            d.clone(),
            at.clone(),
            read.as_ref(),
            |now: Option<&Entity>| {
                now.filter(|e| e.entity_type == NOTICE_TYPE)
                    .map(|_| Change::Remove)
            },
        )
        .await;
        answered(rewrite, &at)?;
    }
    Ok(())
}

/// A producer's mark: what it has accounted for about `key` (§6b item 5). Written whole; a producer owns its marks.
pub async fn set_mark(
    d: &DispatchHandle,
    peer: &str,
    kind: &str,
    key: &str,
    keys: BTreeSet<String>,
) -> Result<(), Refused> {
    let at = records::mark_path(peer, kind, key)
        .ok_or_else(|| Refused::NotAnAddress(format!("{kind}/{key}")))?;
    let rewrite = rewrite_awaited(d.clone(), at.clone(), move |_| {
        Some(records::mark_to_entity(&keys))
    })
    .await;
    answered(rewrite, &at)
}

/// The person's choice for `kind`, if they made one (`None`: the kind's default applies). A read the store refuses is
/// no choice, said in the log.
pub async fn delivery(d: &DispatchHandle, peer: &str, kind: &str) -> Option<Delivery> {
    let at = records::delivery_path(peer, kind)?;
    match d.load_at(&at).await {
        Ok(e) => e.as_ref().and_then(records::delivery_from_entity),
        Err(_) => {
            tracing::warn!(at = %at, "notices: the delivery choice did not read; the kind's default applies");
            None
        }
    }
}

/// ⭐ **The person chooses how a kind reaches them** (§6 item 5) — Settings' rows, and any face's. A SET, never a
/// cycle, so a choice another face made meanwhile is not undone by a stale one.
pub async fn set_delivery(
    d: &DispatchHandle,
    peer: &str,
    kind: &str,
    choice: Delivery,
) -> Result<(), Refused> {
    let at = records::delivery_path(peer, kind)
        .ok_or_else(|| Refused::NotAnAddress(format!("delivery/{kind}")))?;
    let rewrite = rewrite_awaited(d.clone(), at.clone(), move |_| {
        Some(records::delivery_to_entity(choice))
    })
    .await;
    answered(rewrite, &at)
}
