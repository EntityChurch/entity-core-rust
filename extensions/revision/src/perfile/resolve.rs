//! ⛔ **`resolve` under per-file** (DRAFT 9 §4, *"`resolve` does one of these in
//! one act"*; §6.1 retires the peer-local store): the conflict is the record
//! the live tree carries at `{prefix}.conflicts/{path}` (§11.2), and none there
//! is `404 no_conflict`.
//!
//! - **`resolved`** is admitted only where it is bound at `path` or at a kept
//!   copy of the unit and, for a principal, where it may `get` it there (A-67
//!   §1's row, read over the unit). ⛔ **The first half holds for every caller,
//!   the peer's own act included** (DRAFT 10 §18.1, arch A-18i-2): it is what
//!   `resolve` means, a choice among what the unit shows. Only the second half
//!   is core §6.8's readability rule, which the owner is not judged by. An
//!   owner's edit is a `put` to `path`, never a `resolve`. The act binds `path`
//!   to it, or unbinds `path`.
//! - **The record and the unit's kept copies are unbound** in the same act:
//!   §4's accept or take-the-other. A copy is the unit's while it binds the
//!   frontier entity its name was made from; **a copy a person edited is a live
//!   write and stands** (§11.3).
//! - **Nothing is minted.** The next commit records it: the absent record is a
//!   write to `path` (§11.2) and its marker closes the conflict (§13.2). The
//!   record's entity stays in the store, since versions bind it.
//!
//! The reading is py's (SA-PY-187), built at go too; we build it from §4's text
//! and go's description, so it is cohort-consistent, not independent.

use entity_handler::{HandlerContext, HandlerResult, STATUS_NOT_FOUND};
use entity_hash::Hash;

use super::decide::Record;
use super::{keep_both_copy, CONFLICTS_DIR};
use crate::admit::{reader, Reader};
use crate::{
    error_result, resolve_reserved_refusal, resolve_result, working_tree_ctx, RevError,
    RevisionHandler,
};

impl RevisionHandler {
    /// ⛔ **`resolve`'s act under per-file** (module doc).
    pub(crate) async fn perfile_resolve(
        &self,
        ctx: &HandlerContext,
        prefix: &str,
        path: &str,
        resolved: Option<Hash>,
    ) -> Result<HandlerResult, RevError> {
        let tree = self.qualify_tree_prefix(prefix);
        let full_path = format!("{tree}{path}");
        let record_path = format!("{tree}{CONFLICTS_DIR}{path}");
        let record = match self.location_index.lookup(&record_path).await? {
            Some(h) => self
                .content_store
                .load(&h)
                .await?
                .as_ref()
                .and_then(|e| Record::from_entity(e).ok()),
            None => None,
        };
        let Some(record) = record else {
            return Ok(error_result(
                STATUS_NOT_FOUND,
                "no_conflict",
                &format!("no conflict at path '{path}'"),
            ));
        };
        // The order 3.21's `resolve` keeps: the conflict, then the subtree.
        if let Some(refused) = resolve_reserved_refusal(&full_path) {
            return Ok(refused);
        }

        // The unit's kept copies: a frontier entity not shown, still bound at
        // the name made from it.
        let mut copies = Vec::new();
        for e in record.frontier.iter().filter_map(|(_, e)| *e) {
            if Some(e) == record.shown {
                continue;
            }
            let c = format!("{tree}{}", keep_both_copy(path, &e));
            if self.location_index.lookup(&c).await? == Some(e) {
                copies.push(c);
            }
        }

        let writer = || working_tree_ctx(ctx, &self.local_peer_id);
        match resolved {
            Some(h) => {
                let at: Vec<&str> = std::iter::once(full_path.as_str())
                    .chain(copies.iter().map(String::as_str))
                    .collect();
                if !self.admit_resolved_in_unit(ctx, &at, h).await? {
                    return Ok(error_result(
                        STATUS_NOT_FOUND,
                        "resolved_not_found",
                        "the resolved entity is not bound at the path or at a kept copy of it",
                    ));
                }
                if self.location_index.lookup(&full_path).await? != Some(h) {
                    self.bind_as(&full_path, h, writer()).await?;
                }
            }
            None => {
                if self.location_index.lookup(&full_path).await?.is_some() {
                    self.unbind_as(&full_path, writer()).await?;
                }
            }
        }
        for p in copies.iter().chain([&record_path]) {
            self.unbind_as(p, writer()).await?;
        }

        // What is still open, at the paths the principal may read.
        let paths = self.path_reader(ctx, prefix);
        let remaining = self
            .open_conflicts(prefix)
            .await?
            .iter()
            .filter(|p| paths.may_read(p))
            .count();
        resolve_result(path, remaining, resolved)
    }

    /// ⛔ **What `resolved` may name under per-file** (DRAFT 10 §18.1): held,
    /// bound at one of `at` (the path and the unit's kept copies), and for a
    /// principal readable there. **Not [`Self::admit_resolved`]**, 3.21's,
    /// whose owner arm admits anything held: under per-file that let the
    /// owner bind an entity the unit never showed, an edit made through
    /// `resolve` (A-18i-2).
    async fn admit_resolved_in_unit(
        &self,
        ctx: &HandlerContext,
        at: &[&str],
        resolved: Hash,
    ) -> Result<bool, RevError> {
        if resolved.is_zero() || !self.content_store.has(&resolved) {
            return Ok(false);
        }
        let owner = reader(ctx) == Reader::Owner;
        for p in at {
            if self.location_index.lookup(p).await? == Some(resolved)
                && (owner || self.may_get(ctx, p))
            {
                return Ok(true);
            }
        }
        Ok(false)
    }
}
