//! Reading a gatherer's mirror (`APP-CONVENTION-FEED` §6), moved from the app's `feed_mirror`
//! (B-324 slice 4c). Planning and writing a mirror stays in the app, beside the publisher.

use std::future::Future;
use std::pin::Pin;

use entity_entity::Entity;
use entity_hash::Hash;

use entity_sdk_records::entity_ref::EntityRef;

use crate::read::{finish_entry, recomputed_hash, ReadEntry, TreeSource};
use crate::records::{entry_key, FeedError, FeedMirror, MirrorSubject};
use entity_sdk_exchange::tree::SourceError;

// ---------------------------------------------------------------------------
// Reading a mirror
// ---------------------------------------------------------------------------

/// A source that can be asked about **any** peer at one place.
///
/// [`TreeSource`] is this trait scoped to one peer, and that scoping is exactly
/// right for a feed — a feed is one author's. A mirror is not: §6.2's whole point
/// is that *a conversation spans publishers*, so one record names entries by
/// several authors and every one of them is served by the **gatherer's** origin
/// under that author's segment.
///
/// Shaped like [`TreeSource`] — a boxed `!Send` future, owned arguments — for the
/// same reason it is: the production implementation wraps an HTTP fetch or an L1
/// dispatch and cannot borrow `self` into the future.
pub trait MirrorSource {
    fn get(
        &self,
        peer: String,
        relative_key: String,
    ) -> Pin<Box<dyn Future<Output = Result<Option<Entity>, String>>>>;
}

/// One peer's view of a [`MirrorSource`] — the adapter that makes the scoping
/// relationship above **one expression** rather than two similar traits.
struct Scoped<'a, M: ?Sized> {
    src: &'a M,
    peer: String,
}

impl<M: MirrorSource + ?Sized> TreeSource for Scoped<'_, M> {
    fn get(
        &self,
        relative_key: String,
    ) -> Pin<Box<dyn Future<Output = Result<Option<Entity>, SourceError>>>> {
        let read = self.src.get(self.peer.clone(), relative_key);
        Box::pin(async move { read.await.map_err(SourceError::from) })
    }
}

/// Why reading a mirror stopped.
#[derive(Debug, Clone, PartialEq)]
pub enum MirrorReadError {
    /// No mirror of this subject at the gatherer's derivable key. **An ordinary
    /// fact**, and distinct from the next one: *this gatherer has not gathered
    /// this* is not *we could not reach them*.
    NoMirror { key: String },
    /// We could not look.
    Unreachable { key: String, detail: String },
    /// The record does not decode, or is not the gatherer's own.
    Malformed { key: String, source: FeedError },
    /// The mirror names an entry and its bytes hash to something else. §6.1 rule
    /// 2 — **a mirror can omit but never substitute** — so this is fatal where a
    /// missing entry is merely a shorter view.
    Substituted { named: Hash, served: Hash },
}

impl std::fmt::Display for MirrorReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MirrorReadError::NoMirror { key } => {
                write!(f, "this peer has published no mirror at {key}")
            }
            MirrorReadError::Unreachable { key, detail } => {
                write!(f, "could not read {key}: {detail}")
            }
            MirrorReadError::Malformed { key, source } => write!(f, "{key}: {source}"),
            MirrorReadError::Substituted { named, served } => write!(
                f,
                "the mirror names {} and the bytes served hash to {} — \
                 a mirror may omit an entry, never substitute one",
                named.to_hex(),
                served.to_hex()
            ),
        }
    }
}

/// Read `gatherer`'s mirror of `subject`, from `src`.
///
/// ⭐ **Every entry goes through the same `finish_entry` a direct feed read
/// uses** — decode, fetch the author's detached signature, attribute — so an
/// entry that arrives via a stranger is verified exactly as one that arrives from
/// its author, with no branch and no weaker path. *That is the closure property
/// where it is checkable.*
///
/// **An entry the mirror names and the origin does not serve is skipped**, not
/// fatal: §1.3 makes a partial view short rather than wrong, and a gatherer whose
/// origin lost one body must not become unreadable. A **substituted** body is
/// fatal, for §6.1 rule 2's reason.
pub async fn read_mirror<M: MirrorSource + ?Sized>(
    src: &M,
    gatherer: &str,
    subject: &MirrorSubject,
    limit: usize,
) -> Result<Vec<ReadEntry>, MirrorReadError> {
    // **The reader COMPUTES the address; it never discovers it** (§6.0.1). That
    // is the whole of what makes a mirror usable as a source: a reader holding
    // the subject needs no index, no query and no prior hop to know where to ask.
    let key = subject.key();
    let entity = match src.get(gatherer.to_string(), key.clone()).await {
        Err(detail) => return Err(MirrorReadError::Unreachable { key, detail }),
        Ok(None) => return Err(MirrorReadError::NoMirror { key }),
        Ok(Some(e)) => e,
    };
    let record = FeedMirror::from_entity(&entity, gatherer).map_err(|source| {
        MirrorReadError::Malformed {
            key: key.clone(),
            source,
        }
    })?;

    // ── §6.0a: read DOWN from `current`, and stop ────────────────────────────
    //
    // The head names the page range; nothing here assumes a page size
    // (`FEED-R12`, over the object §6.0a extends it to). Descending is the
    // direction the convention specifies, because the reader's question is
    // *"what do you have that I have not seen?"* and in gather order that is
    // read-down-and-stop. Without a cursor we stop on `limit` instead — so what
    // this returns is **the most recently GATHERED `limit`**, which is not the
    // author's newest `limit`. §6.0a names that cost and calls it the right
    // trade: a reader who wants the author's order has the author's own index,
    // which is authoritative for it and one signed-root check away.
    let mut references: Vec<EntityRef> = Vec::new();
    let mut page = record.current;
    loop {
        let page_key = subject.page_key(page);
        match src.get(gatherer.to_string(), page_key.clone()).await {
            // **A page the head names and the origin does not serve is skipped**,
            // for the same reason a named entry that does not resolve is: §1.3
            // makes a partial view short rather than wrong, and a gatherer whose
            // origin lost one page must not become unreadable.
            Err(_) | Ok(None) => {}
            Ok(Some(e)) => {
                let decoded =
                    crate::records::MirrorPage::from_entity(&e, Some(page)).map_err(|source| {
                        MirrorReadError::Malformed {
                            key: page_key,
                            source,
                        }
                    })?;
                // Within a page, gather order is append order, so the newest
                // gathered is last — reverse to keep the whole walk descending.
                references.extend(decoded.entries.into_iter().rev());
            }
        }
        if references.len() >= limit || page == record.oldest || page == 0 {
            break;
        }
        page -= 1;
    }

    let mut out = Vec::new();
    for reference in &references {
        if out.len() >= limit {
            break;
        }
        // §2.2 makes `entries` pinned-only and `from_entity` already refused
        // anything else, so this is a pin and its hash is the entry's identity.
        let EntityRef::Pinned {
            peer: author, hash, ..
        } = reference
        else {
            continue;
        };
        let scoped = Scoped {
            src,
            peer: author.clone(),
        };
        let entry_at = entry_key(hash);
        let Ok(Some(body)) = scoped.get(entry_at.clone()).await else {
            continue;
        };

        let served = recomputed_hash(&body).map_err(|_| MirrorReadError::Substituted {
            named: *hash,
            served: *hash,
        })?;
        if served != *hash {
            return Err(MirrorReadError::Substituted {
                named: *hash,
                served,
            });
        }
        // The identical consumer. Not a mirror-flavoured copy of it.
        match finish_entry(&scoped, author, *hash, &entry_at, body).await {
            Ok(row) => out.push(row),
            // A row that does not decode is skipped for `read_by_enumeration`'s
            // reason: a stranger's tree may hold anything, and one bad body must
            // not hide the rest of a conversation.
            Err(_) => continue,
        }
    }
    // The walk SELECTS newest-gathered-first (§6.0a) and returns in gather
    // order, which is the order the flat record used to come back in and the
    // order this reader's only consumer renders.
    //
    // ⚠ **Selection and presentation are different questions and only the first
    // is the convention's.** §6.0a names the cost — *"a reader wanting the
    // author's newest 50 from a mirror must read and sort, because gather order
    // is not post order"* — and **nothing in this crate pays it**: no consumer
    // of these rows sorts by `created_at`, so a mirror panel shows the
    // gatherer's order and calls it the author's. Pre-existing, unchanged here,
    // and not silently papered over by reversing the list: sorting is the
    // consumer's job and belongs where the rows are rendered.
    out.reverse();
    Ok(out)
}

// ---------------------------------------------------------------------------
