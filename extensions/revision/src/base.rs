//! ⭐ **The base a merge runs against** (`EXTENSION-REVISION` §3.3 as FOLLOWING Am. 11 §22.4 and
//! Am. 13 §24.3 rule it; Am. 12 §23.2 is withdrawn).
//!
//! *M* of one member is the base. *M* of more is a **virtual base**: the members grouped by root
//! (members sharing one root are one step, §23.5), the groups in root order, folded left — each
//! next group folded into the running base against the base this same rule finds between the
//! members folded so far and the group. ⛔ **An inner merge decides nothing** (§24.3): at each path
//! it binds what the two agree on, else the one that changed against the inner base (a clean
//! take), else the inner base's entity, or nothing. No rule, strategy, field merge, deletion
//! resolution or handler runs in it and no `.keep-both-` path is made, so every peer computes one
//! virtual base from the DAG alone, whoever asks. Its name is `{root, parents: sorted(M)}`,
//! content-addressed, stored by nobody, never a head.

use std::collections::{BTreeMap, HashMap};

use entity_handler::HandlerError;
use entity_hash::Hash;
use entity_store::ContentStore;
use entity_tree::trie;

use crate::dag::{self, build_revision_entry, decode_revision_entry, MergeBase, RevisionEntryData};
use crate::merge::{self, BaseRule};
use crate::{RevError, RevisionHandler};

/// What a merge runs against.
#[derive(Debug, Clone)]
pub(crate) struct ResolvedBase {
    /// The base version, or the virtual base's name `{root, parents: sorted(M)}`. `None`:
    /// independent histories, which merge against the empty trie.
    pub(crate) name: Option<Hash>,
    pub(crate) bindings: BTreeMap<String, Hash>,
}

/// A base, or the version a shallow walk stopped at (`409 shallow_history`).
type Answer = Result<ResolvedBase, Hash>;

#[cfg(not(target_arch = "wasm32"))]
type AnswerFuture<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<Answer, RevError>> + Send + 'a>>;
#[cfg(target_arch = "wasm32")]
type AnswerFuture<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<Answer, RevError>> + 'a>>;

/// Each virtual base by its sorted members: a criss-cross's inner merges meet one *M* again.
type Memo = HashMap<Vec<Hash>, ResolvedBase>;

impl RevisionHandler {
    /// ⭐ **The merge base of `a` and `b` as a merge reads it.** `store` reads every entity the
    /// fold minted (a dry run's [`crate::Unkept`] holds them for the operation) and receives the
    /// virtual base's trie, which a peer MAY store.
    pub(crate) async fn resolve_merge_base(
        &self,
        (a, b): (Hash, Hash),
        store: &dyn ContentStore,
    ) -> Result<Answer, RevError> {
        let answer = dag::merge_base(self.content_store.as_ref(), a, b).await?;
        self.resolve_answer(answer, store, &mut Memo::new()).await
    }

    /// ⛔ **The rule record a merge against `base` reads** (R-4 step 0, §5.1): the record bound at
    /// `base`'s [`merge::MERGE_RULE_PATH`], never either head's. A record bound there whose body is
    /// not held is never skipped — a rule that depended on what a peer happens to hold would split
    /// the merge — and answers `409 shallow_history` naming the base. Independent histories have
    /// none.
    pub(crate) async fn base_rule_of(
        &self,
        base: &ResolvedBase,
        store: &dyn ContentStore,
    ) -> Result<Result<Option<BaseRule>, Hash>, RevError> {
        match (base.name, base.bindings.get(merge::MERGE_RULE_PATH)) {
            (Some(name), Some(at)) if *at != entity_entity::canonical_deletion_marker_hash() => {
                match store.load(at).await? {
                    Some(record) => Ok(Ok(BaseRule::from_entity(&record))),
                    None => Ok(Err(name)),
                }
            }
            _ => Ok(Ok(None)),
        }
    }

    fn resolve_answer<'a>(
        &'a self,
        answer: MergeBase,
        store: &'a dyn ContentStore,
        memo: &'a mut Memo,
    ) -> AnswerFuture<'a> {
        Box::pin(async move {
            match answer {
                MergeBase::Shallow(v) => Ok(Err(v)),
                MergeBase::Unrelated => Ok(Ok(ResolvedBase {
                    name: None,
                    bindings: BTreeMap::new(),
                })),
                MergeBase::Members(m) if m.len() == 1 => Ok(Ok(ResolvedBase {
                    name: Some(m[0]),
                    bindings: self.get_version_bindings(m[0]).await?,
                })),
                MergeBase::Members(m) => self.virtual_base(m, store, memo).await,
            }
        })
    }

    /// The fold (§22.4 with §23.5 and §24.3); `members` is *M*, two or more, sorted.
    async fn virtual_base(
        &self,
        members: Vec<Hash>,
        store: &dyn ContentStore,
        memo: &mut Memo,
    ) -> Result<Answer, RevError> {
        if let Some(base) = memo.get(&members) {
            return Ok(Ok(base.clone()));
        }
        // §23.5: the members sharing a root are one step; the steps in root order.
        let mut groups: Vec<(Hash, Vec<Hash>)> = Vec::new();
        for m in &members {
            let root = self
                .content_store
                .load(m)
                .await?
                .and_then(|e| decode_revision_entry(&e))
                .ok_or_else(|| {
                    HandlerError::Internal(format!("a member of the merge base is not held: {m}"))
                })?
                .root;
            match groups.iter_mut().find(|(r, _)| *r == root) {
                Some((_, group)) => group.push(*m),
                None => groups.push((root, vec![*m])),
            }
        }
        groups.sort_by_key(|(root, _)| root.to_bytes());
        let mut steps = groups.into_iter();
        let Some((first_root, mut folded)) = steps.next() else {
            return Err(HandlerError::Internal("a virtual base of no members".into()).into());
        };
        let mut running = self.bindings_at(first_root).await?;
        for (root, group) in steps {
            let answer = dag::maximal_common(self.content_store.as_ref(), &folded, &group).await?;
            let inner = match self.resolve_answer(answer, store, memo).await? {
                Ok(inner) => inner,
                Err(shallow) => return Ok(Err(shallow)),
            };
            let theirs = self.bindings_at(root).await?;
            running = decide_nothing(&inner.bindings, &running, &theirs);
            folded.extend(group);
        }
        let root = trie::build_trie(store, &running).map_err(HandlerError::Internal)?;
        let mut parents = members.clone();
        trie::sorted_parents(&mut parents);
        let name = build_revision_entry(&RevisionEntryData { root, parents })
            .map_err(HandlerError::Internal)?
            .content_hash;
        let base = ResolvedBase {
            name: Some(name),
            bindings: running,
        };
        memo.insert(members, base.clone());
        Ok(Ok(base))
    }

    /// Every binding of the trie at `root`, whole or refused (K-58).
    async fn bindings_at(&self, root: Hash) -> Result<BTreeMap<String, Hash>, RevError> {
        Ok(
            trie::collect_all_bindings_async(self.content_store.as_ref(), root)
                .await
                .map_err(entity_store::StoreError::from)?,
        )
    }
}

/// ⛔ **One step of the fold: an inner merge that decides nothing** (FOLLOWING Am. 13 §24.3).
/// Per path: the entity `ours` and `theirs` agree on (both absent included); else the one side
/// that differs from `base` (a clean take — the change is in both outer sides' history); else
/// `base`'s entity, or nothing. A deletion marker is an entity here like any other: no deletion
/// resolution runs, so a clean take of a delete is the marker and two-sided change keeps `base`'s.
fn decide_nothing(
    base: &BTreeMap<String, Hash>,
    ours: &BTreeMap<String, Hash>,
    theirs: &BTreeMap<String, Hash>,
) -> BTreeMap<String, Hash> {
    let paths: std::collections::BTreeSet<&String> = base
        .keys()
        .chain(ours.keys())
        .chain(theirs.keys())
        .collect();
    paths
        .into_iter()
        .filter_map(|path| {
            let (b, o, t) = (base.get(path), ours.get(path), theirs.get(path));
            let kept = if o == t {
                o
            } else if o == b {
                t
            } else if t == b {
                o
            } else {
                b
            };
            kept.map(|h| (path.clone(), *h))
        })
        .collect()
}
