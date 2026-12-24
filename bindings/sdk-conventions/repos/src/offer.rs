//! **§3.2.1 — descent, not recency: *different, not newer*.** A consumer holding version *V* and
//! offered a head *W*, by any route, asks whether *W* descends from *V*. If not, *W* is different, and
//! is never presented as an update or taken as one silently. A publication time is not evidence.
//!
//! The question is the revision DAG's (`EXTENSION-REVISION` §3.4), answered by its own
//! [`check_relationship`]; this module only says what each answer means to a person holding *V*.

use entity_hash::Hash;
use entity_revision::dag::{check_relationship, Relationship, RelationshipAnswer};
use entity_store::{ContentStore, StoreError};

/// What an offered head is to the version a consumer holds (C4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Offered {
    /// The offer is the version held.
    Held,
    /// The offer descends from the version held: an update.
    Newer,
    /// The offer is an ancestor of the version held: already integrated, and **not a rollback to
    /// take** (§3.2.1; `EXTENSION-REVISION` §7.2).
    AlreadyHeld,
    /// Neither descends from the other: **different, not newer.** Shown as another line of history.
    Different,
    /// The walk reached a version whose parents are not held before it could tell. Fetch deeper and
    /// ask again; never read as any of the above.
    CannotTell { boundary: Hash },
}

impl Offered {
    /// Whether the offer may be presented as an update. Spelled positively.
    pub fn is_update(&self) -> bool {
        matches!(self, Offered::Newer)
    }
}

/// Judge `offered` against `held`, over the versions `store` holds (C4).
pub async fn judge(
    store: &dyn ContentStore,
    held: Hash,
    offered: Hash,
) -> Result<Offered, StoreError> {
    Ok(match check_relationship(store, held, offered).await? {
        RelationshipAnswer::Found(Relationship::InSync) => Offered::Held,
        // The held version is behind the offer: the offer descends from it.
        RelationshipAnswer::Found(Relationship::Behind) => Offered::Newer,
        RelationshipAnswer::Found(Relationship::Ahead) => Offered::AlreadyHeld,
        RelationshipAnswer::Found(Relationship::Diverged) => Offered::Different,
        RelationshipAnswer::Shallow(boundary) => Offered::CannotTell { boundary },
    })
}
