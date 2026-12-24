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

use super::own::{OwnCandidate, OwnDecision, OwnResolved};
use super::sync::Mismatch;
use super::{derived_entry, PfResult, PfStop, PfWalk};
use crate::admit::Supplied;
use crate::dag::{check_relationship, Relationship, RelationshipAnswer};
use crate::merge::{find_peer_deletion_resolution, peer_merge_entries, MergeStrategy, PerCallRule};
use crate::{
    error_entity_with, incomplete_walk_result, merge_status_result, shallow_history_result,
    MergeAnswer, RevError, RevisionHandler, Transcribed, STALE_LOCAL_HEAD_RETRY,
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

/// Where the remote stands once [`RevisionHandler::placed`] has answered the
/// cases where nothing comes in.
enum Placed {
    Behind,
    Diverged,
}

/// ⛔ **The word a merge answers, from the conflicts it computes and leaves
/// open** (`EXTENSION-REVISION` 3.21 §4.4.4, which per-file §3 step 4 does
/// not replace; DRAFT 9 §16.1): a written merge is `merged`, or
/// `merged_with_conflicts` where one stays open; a dry run is `would_merge` /
/// `would_conflict` by the same test. Every other word passes through. One
/// function for both answers, so the dry run and the write agree. ⛔ `said`
/// is [`PfMerge::said`], never the version's whole `open`: an inherited
/// conflict is not counted (§16.1).
///
/// [`PfMerge::said`]: super::sync::PfMerge::said
fn merge_word(status: &'static str, said: &[String], dry_run: bool) -> &'static str {
    match (status, said.is_empty(), dry_run) {
        ("merged", true, true) => "would_merge",
        ("merged", false, true) => "would_conflict",
        ("merged", false, false) => "merged_with_conflicts",
        (other, _, _) => other,
    }
}

impl RevisionHandler {
    /// ⛔ **Where the remote stands against the local head, before anything is
    /// decided** (`EXTENSION-REVISION` 3.21 §4.4.4, which per-file §3 step 4
    /// does not replace): `already_in_sync` and `already_ahead` are the answer
    /// for the sync merge **and for a merge a person asks for** (§5: *"the sync
    /// merge of §3, followed by the caller's decisions"*, and the sync merge of
    /// a head and its ancestor computes nothing; go G-18a-3). A shallow
    /// placement is `409 shallow_history`. Otherwise what is left to go in.
    async fn placed(
        &self,
        local: Hash,
        remote: Hash,
    ) -> Result<Result<Placed, HandlerResult>, RevError> {
        let rel = match check_relationship(self.content_store.as_ref(), local, remote).await? {
            RelationshipAnswer::Found(rel) => rel,
            RelationshipAnswer::Shallow(v) => return Ok(Err(shallow_history_result(v)?)),
        };
        Ok(match rel {
            Relationship::InSync => {
                Err(merge_status_result("already_in_sync", None, &[], 0, 0, &[]))
            }
            Relationship::Ahead => Err(merge_status_result("already_ahead", None, &[], 0, 0, &[])),
            Relationship::Behind => Ok(Placed::Behind),
            Relationship::Diverged => Ok(Placed::Diverged),
        })
    }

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
    ///
    /// ⛔ **`own_resolution` is false on a merge a person asks for** (4.2 §4.4.4:
    /// *"if asked is not empty: … elif len(N) > 1: own_resolution"*). A call that
    /// carries values and decides nothing answers the sync merge's state, never
    /// this peer's configuration (§5.1, go G-21d-1; row
    /// `rev_pf_asked_merge_never_falls_to_own_resolution`).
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
        own_resolution: bool,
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
        let mut said: Vec<String> = Vec::new();
        let (target, status) = match local_head {
            None => (remote, "fast_forward"),
            Some(local) => {
                let rel = match self.placed(local, remote).await? {
                    Ok(rel) => rel,
                    Err(answer) => return Ok(answer),
                };
                match rel {
                    Placed::Behind => (remote, "fast_forward"),
                    Placed::Diverged => {
                        let (merged, m_made) = self
                            .pf_walk(carried, |w| {
                                let m = w.sync_merge(&[local, remote])?;
                                let own = w.own_candidates(&m)?;
                                Ok((m, own))
                            })
                            .await?;
                        let (merged, candidates) = match merged {
                            Ok(m) => m,
                            Err(stop) => return Ok(Self::pf_stop_result("merge", stop)?),
                        };
                        said = merged.said(&merged.open);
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
                                // §9.3: what this peer's own configuration
                                // resolves is its write, on top, in this
                                // same going-in.
                                let candidates = if own_resolution {
                                    candidates
                                } else {
                                    Vec::new()
                                };
                                match self.own_resolve(ctx, carried, v, candidates, &made).await? {
                                    Ok(None) => (v, "merged"),
                                    Ok(Some((own, own_made))) => {
                                        if Some(own.version) == local_head {
                                            return Ok(merge_status_result(
                                                "already_in_sync",
                                                None,
                                                &[],
                                                0,
                                                0,
                                                &[],
                                            ));
                                        }
                                        made = own_made;
                                        said = merged.said(&own.open);
                                        (own.version, "merged")
                                    }
                                    Err(stop) => return Ok(Self::pf_stop_result("merge", stop)?),
                                }
                            }
                        }
                    }
                }
            }
        };

        if dry_run {
            let s = merge_word(status, &said, true);
            return Ok(merge_status_result(
                s,
                Some(target).filter(|_| s == "fast_forward"),
                &said,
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
            merge_word(status, &said, false),
            Some(target),
            &said,
            target_bindings.len(),
            0,
            &warnings,
        ))
    }

    /// ⛔ **This peer's own resolution** (per-file §9.3, §10.2, §11.5) of the
    /// `candidates` the sync merge left open, on top of `derived`: each read
    /// against this peer's configuration (§5.1 steps 1 and 2 only; the
    /// default is no configuration), a `handler` dispatched under §5.3's
    /// authority with §10.2's request, then minted in a walk that starts from
    /// what the merge computed (`made`). `Ok(None)`: nothing resolved, no
    /// version. A dry run dispatches as 3.21's did, and stores nothing.
    async fn own_resolve(
        &self,
        ctx: &HandlerContext,
        carried: &Supplied,
        derived: Hash,
        candidates: Vec<OwnCandidate>,
        made: &HashMap<Hash, Entity>,
    ) -> Result<PfResult<Option<(OwnResolved, HashMap<Hash, Entity>)>>, RevError> {
        let li = self.location_index.as_ref();
        let store = self.content_store.as_ref();
        let mut decisions = Vec::new();
        for c in candidates {
            // §5.1's *Which configuration*: each per-type entry in content
            // order, then the most specific per-path one, until one decides.
            let entries =
                peer_merge_entries(&c.path, &c.types(), li, store, &self.local_peer_id).await?;
            // §11.5: a delete in the frontier is the peer's own
            // `deletion_resolution`'s, and never a handler's
            // ([`OwnCandidate::handler_request`]).
            let deletion = if c.delete {
                find_peer_deletion_resolution(&c.path, li, store, &self.local_peer_id).await?
            } else {
                None
            };
            if entries.is_empty() && deletion.is_some() {
                decisions.push((
                    c,
                    OwnDecision::Entry {
                        strategy: None,
                        deletion,
                    },
                ));
                continue;
            }
            // ⛔ **The entry that exists first is not the one that decides**
            // (`REV-OWN-RESOLUTION-WHICH-CONFIG`): a built-in is decided in the
            // walk, in this order; a handler that answers none, or is handed
            // nothing, decides nothing; and a handler is dispatched only when
            // the entries before it left the path open. ⛔ **A handler that
            // gives no answer ends the cascade** (§23.7): no later entry is
            // tried, and the path stays open ([`MergeAnswer`]).
            let mut tries: Vec<OwnDecision> = Vec::new();
            for strategy in entries {
                match strategy {
                    MergeStrategy::Handler(h) if deletion.is_none() => {
                        let Some(request) = c.handler_request() else {
                            continue;
                        };
                        if !tries.is_empty()
                            && self.own_settled(carried, derived, made, &c, &tries).await?
                        {
                            break;
                        }
                        match self.dispatch_merge_handler(ctx, &h, &c.path, request).await {
                            MergeAnswer::Resolved(e) => {
                                tries.push(OwnDecision::Resolved(e));
                                break;
                            }
                            MergeAnswer::None => {}
                            MergeAnswer::Unanswered => break,
                        }
                    }
                    strategy => tries.push(OwnDecision::Entry {
                        strategy: Some(strategy),
                        deletion,
                    }),
                }
            }
            decisions.extend(tries.into_iter().map(|d| (c.clone(), d)));
        }
        if decisions.is_empty() {
            return Ok(Ok(None));
        }
        let (own, more) = self
            .pf_walk(carried, |w| {
                w.made.extend(made.iter().map(|(h, e)| (*h, e.clone())));
                w.own_resolution(derived, &decisions)
            })
            .await?;
        Ok(own.map(|o| o.map(|o| (o, more))))
    }

    /// Whether the `tries` at `c`, before a handler of §5.1's order, settle
    /// it: one decides, or the walk stops at one (the walk that mints stops at
    /// the same entry, so a handler after it would be dispatched for nothing).
    async fn own_settled(
        &self,
        carried: &Supplied,
        derived: Hash,
        made: &HashMap<Hash, Entity>,
        c: &OwnCandidate,
        tries: &[OwnDecision],
    ) -> Result<bool, RevError> {
        let list: Vec<_> = tries.iter().map(|d| (c.clone(), d.clone())).collect();
        let (own, _) = self
            .pf_walk(carried, |w| {
                w.made.extend(made.iter().map(|(h, e)| (*h, e.clone())));
                w.own_resolution(derived, &list)
            })
            .await?;
        Ok(match own {
            Ok(Some(o)) => o.decided.contains(&c.path),
            Ok(None) => false,
            Err(_) => true,
        })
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
        // Nothing comes in, nothing is decided (G-18a-3): placed first.
        if let Some(local) = local_head {
            if let Err(answer) = self.placed(local, remote).await? {
                return Ok(answer);
            }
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
                .perfile_merge(
                    ctx, prefix, ph, local_head, remote, supplied, dry_run, false,
                )
                .await;
        };
        let said = asked.merged.said(&asked.open);
        if dry_run {
            let s = merge_word("merged", &said, true);
            return Ok(merge_status_result(s, None, &said, 0, 0, &[]));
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
            merge_word("merged", &said, false),
            Some(target),
            &said,
            target_bindings.len(),
            0,
            &warnings,
        ))
    }
}
