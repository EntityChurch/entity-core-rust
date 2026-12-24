//! ⛔ **A pick is a person's write, and leaves nothing open** (per-file DRAFT
//! 10 §18.3; arch A-18i-3). `cherry-pick` and `revert` mint a version whose one
//! parent is the local head: a writing version, and every binding it makes
//! that differs from the head is the caller's write. Nothing a pick reads is
//! concurrent with anything, so it computes no conflict, **binds no record and
//! writes no kept copy**; the peer-local store 3.21's pick wrote is retired
//! (§6.1), and `cherry_picked_with_conflicts` / `reverted_with_conflicts` with
//! it.
//!
//! - **A path needs the caller's decision** when the pick would write it and
//!   either the local head wrote it since the picked change's ancestor, to an
//!   entity other than the one the pick would bind, or **the head holds an
//!   open conflict there**: writing it writes the unit and closes the conflict
//!   (§4), and a pick closes nothing it was not asked to.
//! - **`strategy`** decides: `source-wins` binds what the pick applies and
//!   closes an open unit there; `target-wins` leaves the head's binding, and an
//!   open conflict stays open. No other value (`400 invalid_strategy`).
//! - **No `strategy` and such a path: nothing written**, `200 undecided`, no
//!   `version`, in `conflicts` the paths the principal may read, absent where
//!   it may read none (DRAFT 11 §19.4; the peer's own act names every path).
//!   One act, one version (§4.4.4), or none.
//! - **A pick that writes no path mints nothing** (§19.5): head unmoved, its
//!   applied word, no `version` — every path already bound as the pick would
//!   bind it, or every decision `target-wins`.
//! - **No rule record is read and no handler runs** (3.21 §5.1 step 0): a rule
//!   decides a frontier, and a pick makes none.
//!
//! The version's records are the head's less the units it writes
//! ([`super::writer::writer_records`], §12.3): the marker at a closed unit's
//! record. ⚠ **A closed unit's kept copies end** (§11.3), as `resolve` ends
//! them (DRAFT 11 §19.3, ruling `PF-PICK-COPIES`). A record or copy the picked
//! change carries is not applied: it is not the caller's write here. A file
//! only shaped like a copy is (§19.2, `PF-PICK-COPY-SHAPE`).
//!
//! Built from §18.3's text; go's `perfile_pick.go` (`34cd30ed`) was read for
//! the reading, so the two are cohort-consistent, not independent.

use std::collections::{BTreeMap, BTreeSet};

use entity_entity::{canonical_deletion_marker_hash, Entity};
use entity_handler::{HandlerContext, HandlerError, HandlerResult};
use entity_hash::Hash;
use entity_tree::trie;

use super::writer::{unit_of, writer_records};
use super::{copy_owner, decide::Record, keep_both_copy, CONFLICTS_DIR};
use crate::dag::{build_revision_entry, RevisionEntryData};
use crate::{PickOp, RevError, RevisionHandler, Transcribed, STALE_LOCAL_HEAD_RETRY};

/// The caller's decision a pick admits (§18.3), and nothing else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PickStrategy {
    /// Bind what the pick applies; an open unit there closes.
    SourceWins,
    /// Leave the head's binding; an open conflict there stays open.
    TargetWins,
}

impl PickStrategy {
    /// The call's `strategy`, validated as `merge`'s is: `Err` is `400
    /// invalid_strategy`, its reason.
    pub fn from_call(s: Option<&str>) -> Result<Option<Self>, String> {
        match s {
            None => Ok(None),
            Some("source-wins") => Ok(Some(Self::SourceWins)),
            Some("target-wins") => Ok(Some(Self::TargetWins)),
            Some(other) => Err(format!(
                "a pick admits strategy source-wins or target-wins, not '{other}'"
            )),
        }
    }
}

/// What a pick computed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Picked {
    /// The paths that need the caller's decision, sorted: nothing is written.
    Undecided(Vec<String>),
    /// What the pick's version binds.
    Bindings(BTreeMap<String, Hash>),
}

/// ⛔ **The pick** (module doc), over bindings: the change from `base` to
/// `theirs` applied over `local`, the head's. For `cherry-pick`, `base` is the
/// picked version's parent and `theirs` the picked version; for `revert`, the
/// reverse. `Err(h)`: a record the head binds is not held, which is no answer
/// (§13.1), never *no record*.
pub fn pick(
    base: &BTreeMap<String, Hash>,
    theirs: &BTreeMap<String, Hash>,
    local: &BTreeMap<String, Hash>,
    strategy: Option<PickStrategy>,
    get: &dyn Fn(&Hash) -> Option<Entity>,
) -> Result<Picked, Hash> {
    let marker = canonical_deletion_marker_hash();
    // A delete is the marker; the marker reads as unbound.
    let at = |m: &BTreeMap<String, Hash>, q: &str| m.get(q).copied().filter(|h| *h != marker);
    let paths: BTreeSet<&String> = base.keys().chain(theirs.keys()).collect();
    let (mut writes, mut undecided) = (Vec::new(), Vec::new());
    for q in paths {
        // A record or a kept copy is a display, never the caller's write. ⚠
        // A copy is one only while it is its unit's (binding the frontier
        // entity its name was made from) in the ancestor or the picked
        // version: a file merely SHAPED like one (a person's edited copy, an
        // ordinary file) is a write, and skipping it dropped the change and
        // answered `cherry_picked` (py SA-PY-190, `PF-PICK-COPY-SHAPE`).
        if q.starts_with(CONFLICTS_DIR) || is_a_units_copy(base, theirs, q, get)? {
            continue;
        }
        let (b, t, l) = (at(base, q), at(theirs, q), at(local, q));
        // No change here, or the head already binds what the pick would.
        if b == t || l == t {
            continue;
        }
        let open = open_record(local, q, get)?;
        if l != b || open.is_some() {
            match strategy {
                Some(PickStrategy::SourceWins) => {}
                Some(PickStrategy::TargetWins) => continue,
                None => {
                    undecided.push(q.clone());
                    continue;
                }
            }
        }
        writes.push((q.clone(), t, open));
    }
    if !undecided.is_empty() {
        return Ok(Picked::Undecided(undecided));
    }
    let mut version = local.clone();
    for (q, t, open) in writes {
        // The unit it closes: its kept copies end (§11.3, `PF-PICK-COPIES`).
        for (_, e) in open.iter().flat_map(|r| r.frontier.iter()) {
            let Some(e) = e else { continue };
            if open.as_ref().and_then(|r| r.shown) == Some(*e) {
                continue;
            }
            let c = keep_both_copy(&q, e);
            if local.get(&c) == Some(e) {
                version.remove(&c);
            }
        }
        match t {
            Some(t) => {
                version.insert(q, t);
            }
            None if local.contains_key(&q) => {
                version.insert(q, marker);
            }
            None => {}
        }
    }
    writer_records(local, version, get).map(Picked::Bindings)
}

/// Whether `q` is a kept copy of a unit `base` or `theirs` holds (§4), not
/// only shaped like one. `Err(h)`: a record either binds is not held.
fn is_a_units_copy(
    base: &BTreeMap<String, Hash>,
    theirs: &BTreeMap<String, Hash>,
    q: &str,
    get: &dyn Fn(&Hash) -> Option<Entity>,
) -> Result<bool, Hash> {
    if copy_owner(q).is_none() {
        return Ok(false);
    }
    for side in [base, theirs] {
        if matches!(unit_of(side, q, get)?, Some((p, _)) if p != q) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The conflict the head holds open at `q`: its record, or `None` (the marker,
/// or nothing). `Err(h)`: the record is not held.
fn open_record(
    local: &BTreeMap<String, Hash>,
    q: &str,
    get: &dyn Fn(&Hash) -> Option<Entity>,
) -> Result<Option<Record>, Hash> {
    let marker = canonical_deletion_marker_hash();
    let Some(h) = local
        .get(&format!("{CONFLICTS_DIR}{q}"))
        .copied()
        .filter(|h| *h != marker)
    else {
        return Ok(None);
    };
    get(&h).map(|e| Record::from_entity(&e).ok()).ok_or(h)
}

impl RevisionHandler {
    /// ⛔ **The pick's act under per-file** (module doc): compute it, then
    /// answer `undecided`, or check every path it writes (§9.5, before the
    /// first write), mint the one version and transcribe it (H-11).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn perfile_pick(
        &self,
        ctx: &HandlerContext,
        prefix: &str,
        ph: &str,
        op: PickOp,
        named: Hash,
        local_head: Hash,
        local: &BTreeMap<String, Hash>,
        base: &BTreeMap<String, Hash>,
        theirs: &BTreeMap<String, Hash>,
        strategy: Option<PickStrategy>,
    ) -> Result<HandlerResult, RevError> {
        let picked = entity_store::load_for_sync_walk(
            self.content_store.as_ref(),
            &Default::default(),
            |read| pick(base, theirs, local, strategy, read),
        )
        .await?
        .map_err(|missing| {
            entity_store::StoreError::Internal(format!(
                "the conflict record {missing} the local head binds is not held"
            ))
        })?;
        let bindings = match picked {
            // §19.4: only what the principal may read is named; none, and
            // `conflicts` is absent. The peer's own act reads every path.
            Picked::Undecided(paths) => {
                let reader = self.path_reader(ctx, prefix);
                let shown: Vec<String> = paths.into_iter().filter(|p| reader.may_read(p)).collect();
                return crate::pick_result(op, named, "undecided", None, &[], &shown);
            }
            Picked::Bindings(b) => b,
        };
        // §19.5: a pick that writes no path mints nothing; the head stays.
        if bindings == *local {
            return crate::pick_result(op, named, op.applied(), None, &[], &[]);
        }
        if let Err(refusal) = self
            .authorize_snapshot_diff(ctx, prefix, local, &bindings)
            .await
        {
            return refusal.into_answer(op.name());
        }
        let marker = canonical_deletion_marker_hash();
        if bindings.values().any(|h| *h == marker) {
            self.content_store
                .put(entity_entity::canonical_deletion_marker_entity())
                .map_err(|e| HandlerError::Internal(e.to_string()))?;
        }
        let root = trie::build_trie(self.content_store.as_ref(), &bindings)
            .map_err(HandlerError::Internal)?;
        let entry = build_revision_entry(&RevisionEntryData {
            root,
            parents: vec![local_head],
        })
        .map_err(HandlerError::Internal)?;
        let version = self
            .content_store
            .put(entry)
            .map_err(|e| HandlerError::Internal(e.to_string()))?;
        match self
            .transcribe(ctx, prefix, ph, Some(local_head), local, &bindings, version)
            .await?
        {
            Ok(Transcribed::Applied(w)) => {
                crate::pick_result(op, named, op.applied(), Some(version), &w, &[])
            }
            Ok(Transcribed::Stale) => {
                crate::pick_result(op, named, STALE_LOCAL_HEAD_RETRY, None, &[], &[])
            }
            Err(refusal) => refusal.into_answer(op.name()),
        }
    }
}
