//! ⛔ **Going in under per-file** (§3, §9.2, §10.3, §12.4, §13.1): a `merge`
//! with no per-call value is a sync merge. It checks what it goes in to,
//! places the two heads by their covers, mints the derived version when the
//! cover has two or more members, and transcribes it.
//!
//! A merge a person asks for with a per-call value (§5) is the sync merge and
//! then the caller's decisions ([`super::asked`]): [`RevisionHandler::perfile_asked_merge`].

use std::collections::{BTreeMap, HashMap};

use entity_entity::Entity;
use entity_handler::{HandlerContext, HandlerError, HandlerResult, STATUS_CONFLICT};
use entity_hash::Hash;

use super::sync::Mismatch;
use super::{derived_entry, PfResult, PfStop, PfWalk};
use crate::admit::Supplied;
use crate::dag::{check_relationship, Relationship, RelationshipAnswer};
use crate::merge::PerCallRule;
use crate::{
    error_entity_with, incomplete_walk_result, merge_status_result, shallow_history_result,
    RevError, RevisionHandler, Transcribed, STALE_LOCAL_HEAD_RETRY,
};

/// ⛔ **`409 derived_mismatch`** (§9.2, §10.4, §12.3): a version that does not
/// recompute, named, with the first path in byte order where the two differ
/// when one can be read (`PF-MISMATCH-PATH`).
pub(crate) fn derived_mismatch_result(m: &Mismatch) -> Result<HandlerResult, HandlerError> {
    let mut members = vec![(
        entity_ecf::text("version"),
        entity_ecf::Value::Bytes(m.version.to_bytes().to_vec()),
    )];
    if let Some(p) = &m.path {
        members.push((entity_ecf::text("path"), entity_ecf::text(p)));
    }
    let entity = error_entity_with(
        "derived_mismatch",
        &format!(
            "the version {} does not recompute{}",
            m.version,
            m.path
                .as_deref()
                .map(|p| format!(" at `{p}`"))
                .unwrap_or_default()
        ),
        members,
    )?;
    Ok(HandlerResult::error(STATUS_CONFLICT, entity))
}

/// ⛔ **The word a merge answers, from what its version leaves open**
/// (`EXTENSION-REVISION` 3.21 §4.4.4, which per-file §3 step 4 does not
/// replace; go G-17h-1): a written merge is `merged`, or
/// `merged_with_conflicts` where a conflict stays open; a dry run is
/// `would_merge` / `would_conflict` by the same test. Every other word passes
/// through. One function for both answers, so the dry run and the write agree.
fn merge_word(status: &'static str, open: &[String], dry_run: bool) -> &'static str {
    match (status, open.is_empty(), dry_run) {
        ("merged", true, true) => "would_merge",
        ("merged", false, true) => "would_conflict",
        ("merged", false, false) => "merged_with_conflicts",
        (other, _, _) => other,
    }
}

impl RevisionHandler {
    /// ⛔ **One per-file walk over what this operation holds** (`carried`,
    /// then the store), run under the read-ahead, **kept only when it
    /// answered** (§13.1). Returns the answer and what the walk computed
    /// (trie nodes, records, field-merged entities), for the caller to store.
    pub(crate) async fn pf_walk<T>(
        &self,
        carried: &Supplied,
        f: impl Fn(&mut PfWalk<'_>) -> PfResult<T>,
    ) -> Result<(PfResult<T>, HashMap<Hash, Entity>), RevError> {
        let kept = &self.pf_kept;
        let (answer, made, keep) =
            entity_store::load_for_sync_walk(self.content_store.as_ref(), carried, |read| {
                let mut w = PfWalk::new(read, Some(kept));
                let answer = f(&mut w);
                let keep = w.keepable();
                (answer, std::mem::take(&mut w.made), keep)
            })
            .await?;
        if answer.is_ok() {
            kept.absorb(keep);
        }
        Ok((answer, made))
    }

    /// A walk's stop as the operation's answer: a read it could not make is
    /// `502 incomplete_walk`, a shallow history `409 shallow_history`.
    fn pf_stop_result(op: &str, stop: PfStop) -> Result<HandlerResult, HandlerError> {
        match stop {
            PfStop::Incomplete(w) => incomplete_walk_result(op, &w),
            PfStop::Shallow(v) => shallow_history_result(v),
        }
    }

    /// ⛔ **The sync merge as an operation** (§3): `merge` with no per-call
    /// value, and the `pull` that wraps it. Called under the prefix lock,
    /// with `remote` admitted.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn perfile_merge(
        &self,
        ctx: &HandlerContext,
        prefix: &str,
        ph: &str,
        local_head: Option<Hash>,
        remote: Hash,
        supplied: Option<&Supplied>,
        dry_run: bool,
    ) -> Result<HandlerResult, RevError> {
        let none = Supplied::new();
        let carried = supplied.unwrap_or(&none);

        // §9.2: before going in, by merge or by fast-forward, every version
        // in the history not yet checked is checked, oldest first. A check
        // short of history leaves the version unchecked (§10.3).
        let (checked, _) = self.pf_walk(carried, |w| w.check_history(remote)).await?;
        match checked {
            Ok(Some(m)) => return Ok(derived_mismatch_result(&m)?),
            Ok(None) | Err(PfStop::Shallow(_)) => {}
            Err(stop) => return Ok(Self::pf_stop_result("merge", stop)?),
        }

        // Where the two heads stand, placed by their covers (§3.4, §14.3).
        let mut made = HashMap::new();
        let mut open: Vec<String> = Vec::new();
        let (target, status) = match local_head {
            None => (remote, "fast_forward"),
            Some(local) => {
                let rel =
                    match check_relationship(self.content_store.as_ref(), local, remote).await? {
                        RelationshipAnswer::Found(rel) => rel,
                        RelationshipAnswer::Shallow(v) => return Ok(shallow_history_result(v)?),
                    };
                match rel {
                    Relationship::InSync => {
                        return Ok(merge_status_result("already_in_sync", None, &[], 0, 0, &[]))
                    }
                    Relationship::Ahead => {
                        return Ok(merge_status_result("already_ahead", None, &[], 0, 0, &[]))
                    }
                    Relationship::Behind => (remote, "fast_forward"),
                    Relationship::Diverged => {
                        let (merged, m_made) = self
                            .pf_walk(carried, |w| w.sync_merge(&[local, remote]))
                            .await?;
                        let merged = match merged {
                            Ok(m) => m,
                            Err(stop) => return Ok(Self::pf_stop_result("merge", stop)?),
                        };
                        open = merged.open.clone();
                        match merged.cover.as_slice() {
                            // §3 step 3: one member is the version; a writing
                            // version both hold, so a fast-forward to it.
                            [one] if *one == local => {
                                return Ok(merge_status_result(
                                    "already_ahead",
                                    None,
                                    &[],
                                    0,
                                    0,
                                    &[],
                                ))
                            }
                            [one] => (*one, "fast_forward"),
                            cover => {
                                let root = merged.root.ok_or_else(|| {
                                    HandlerError::Internal(
                                        "a sync merge of two heads has no root".into(),
                                    )
                                })?;
                                let entry = derived_entry(root, cover);
                                let v = entry.content_hash;
                                made = m_made;
                                made.insert(v, entry);
                                if Some(v) == local_head {
                                    return Ok(merge_status_result(
                                        "already_in_sync",
                                        None,
                                        &[],
                                        0,
                                        0,
                                        &[],
                                    ));
                                }
                                (v, "merged")
                            }
                        }
                    }
                }
            }
        };

        if dry_run {
            let s = merge_word(status, &open, true);
            return Ok(merge_status_result(
                s,
                Some(target).filter(|_| s == "fast_forward"),
                &open,
                0,
                0,
                &[],
            ));
        }
        for e in made.into_values() {
            self.content_store
                .put(e)
                .map_err(|e| HandlerError::Internal(e.to_string()))?;
        }

        let local_bindings = match local_head {
            Some(h) => self.get_version_bindings(h).await?,
            None => BTreeMap::new(),
        };
        let target_bindings = self.get_version_bindings(target).await?;
        if let Err(refusal) = self
            .authorize_snapshot_diff(ctx, prefix, &local_bindings, &target_bindings)
            .await
        {
            return refusal.into_answer("merge");
        }
        let warnings = match self
            .transcribe(
                ctx,
                prefix,
                ph,
                local_head,
                &local_bindings,
                &target_bindings,
                target,
            )
            .await?
        {
            Ok(Transcribed::Applied(w)) => w,
            Ok(Transcribed::Stale) => {
                return Ok(merge_status_result(
                    STALE_LOCAL_HEAD_RETRY,
                    None,
                    &[],
                    0,
                    0,
                    &[],
                ))
            }
            Err(refusal) => return refusal.into_answer("merge"),
        };
        Ok(merge_status_result(
            merge_word(status, &open, false),
            Some(target),
            &open,
            target_bindings.len(),
            0,
            &warnings,
        ))
    }

    /// ⛔ **A merge a person asks for, as an operation** (per-file §5):
    /// `merge` with a per-call value, and the `pull` that wraps it. Called
    /// under the prefix lock, with `remote` admitted. Where the caller's value
    /// decides nothing, the answer is the sync merge's ([`Self::perfile_merge`]).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn perfile_asked_merge(
        &self,
        ctx: &HandlerContext,
        prefix: &str,
        ph: &str,
        local_head: Option<Hash>,
        remote: Hash,
        supplied: Option<&Supplied>,
        dry_run: bool,
        call: &PerCallRule,
    ) -> Result<HandlerResult, RevError> {
        let none = Supplied::new();
        let carried = supplied.unwrap_or(&none);
        // §9.2, as the sync merge checks before going in (§10.3).
        let (checked, _) = self.pf_walk(carried, |w| w.check_history(remote)).await?;
        match checked {
            Ok(Some(m)) => return Ok(derived_mismatch_result(&m)?),
            Ok(None) | Err(PfStop::Shallow(_)) => {}
            Err(stop) => return Ok(Self::pf_stop_result("merge", stop)?),
        }
        let (asked, made) = self
            .pf_walk(carried, |w| w.asked_merge(local_head, remote, call))
            .await?;
        let asked = match asked {
            Ok(a) => a,
            Err(stop) => return Ok(Self::pf_stop_result("merge", stop)?),
        };
        let Some(target) = asked.version else {
            return self
                .perfile_merge(ctx, prefix, ph, local_head, remote, supplied, dry_run)
                .await;
        };
        if dry_run {
            let s = merge_word("merged", &asked.open, true);
            return Ok(merge_status_result(s, None, &asked.open, 0, 0, &[]));
        }
        for e in made.into_values() {
            self.content_store
                .put(e)
                .map_err(|e| HandlerError::Internal(e.to_string()))?;
        }
        let local_bindings = match local_head {
            Some(h) => self.get_version_bindings(h).await?,
            None => BTreeMap::new(),
        };
        let target_bindings = self.get_version_bindings(target).await?;
        if let Err(refusal) = self
            .authorize_snapshot_diff(ctx, prefix, &local_bindings, &target_bindings)
            .await
        {
            return refusal.into_answer("merge");
        }
        let warnings = match self
            .transcribe(
                ctx,
                prefix,
                ph,
                local_head,
                &local_bindings,
                &target_bindings,
                target,
            )
            .await?
        {
            Ok(Transcribed::Applied(w)) => w,
            Ok(Transcribed::Stale) => {
                return Ok(merge_status_result(
                    STALE_LOCAL_HEAD_RETRY,
                    None,
                    &[],
                    0,
                    0,
                    &[],
                ))
            }
            Err(refusal) => return refusal.into_answer("merge"),
        };
        Ok(merge_status_result(
            merge_word("merged", &asked.open, false),
            Some(target),
            &asked.open,
            target_bindings.len(),
            0,
            &warnings,
        ))
    }
}
