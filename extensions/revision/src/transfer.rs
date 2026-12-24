//! ⛔ **The client half of `fetch`: one transfer, shared by client-mode `fetch` and `pull`**
//! (REVISION DRAFT 2 R-1 §1.3, Am. 1 §11.3, Am. 2 §12.2; A-67 §13.1, §14.1, §15.1; KEPT H-12
//! §3f.4, H-14 §3k.1 / §3o.1, H-15 §3k.2).
//!
//! 1. **Every page** of the remote's `fetch` (H-12), each next page asked with `frontier` set to
//!    the parents the received versions name that are neither received nor in this prefix's
//!    history. A page that adds no version while the remote says `has_more` is `502
//!    incomplete_walk`: the remote did not serve what its own history declares.
//! 2. **The trie of every version the pointer will make reachable is admitted** — received in
//!    this operation, or readable here — by `fetch-entities` rounds bounded by progress. A node
//!    held here for someone else is fetched, never skipped (-L Amendment 3 item 2).
//! 3. **Staging.** What the remote sends is resolvable by hash for this operation alone, through
//!    [`Staged`], and NOTHING is stored on receipt (§15.1: an incomplete transfer is a refused
//!    operation and keeps nothing it received). Only the bound set — the version entries the
//!    pointer makes reachable, and every node and leaf of their tries — is persisted, as one step,
//!    after every check has passed and before the pointer (§14.1). The rest is discarded.
//! 4. **The pointer** `system/revision/{H}/remotes/{peer_id}`, the responder's peer id VERBATIM
//!    (Am. 1 §11.3), under the handler grant. It is written only from an answer this peer admitted:
//!    the evidence R-8 asks for that the remote holds the version it names.
//!
//! **Every failure of a remote leg answers which party failed** (H-14), through
//! [`remote_leg_failure`]: no answer is the transport's code as itself; a dial that reached no
//! responder is `503 service_unavailable` (§3o.1); the remote's own error is `502 remote_refused`
//! with `remote_status` and `remote_code`; an answer that is not the declared envelope is `502
//! protocol_error`; a trie the remote does not complete is `502 incomplete_walk`.

use std::collections::{HashMap, HashSet, VecDeque};

use super::*;
use admit::{History, LocallyReadable};

/// What one transfer is asked to do.
pub(crate) struct TransferParams<'a> {
    /// The responder's peer id, already checked canonical: the dial target and the pointer's
    /// segment, verbatim.
    pub remote: &'a str,
    /// This peer's prefix, absolute: whose history and whose pointer.
    pub local_prefix: &'a str,
    /// The remote's prefix, as the remote is asked for it.
    pub remote_prefix: &'a str,
    /// What the caller holds (3.21 §4.4.6): a list, empty for none.
    pub since: Vec<Hash>,
    pub depth: Option<usize>,
    /// The first page's cursor: a client-mode caller's, or the versions a deepening `pull` needs.
    pub frontier: Vec<Hash>,
    /// The version whose history declared `frontier`, when the remote's own history did: a
    /// deepening `pull`'s boundary. A `404 version_not_found` to that page is then the remote not
    /// serving what it declared (KEPT §3p.2). `None`: a client-mode caller's own cursor, whose
    /// `404` is the remote's refusal.
    pub frontier_declared_by: Option<Hash>,
    /// Read every page before using any (H-12, `pull`). Client-mode `fetch` reads one page and
    /// reports `has_more`.
    pub all_pages: bool,
    /// The head the pointer names, when it is already known: a deepening `pull`'s, whose pages
    /// start at its frontier and so never carry a head the remote moved to since. `None`: the
    /// remote's answer.
    pub head: Option<Hash>,
}

/// What a transfer received and admitted.
pub(crate) struct Transfer {
    /// The remote's head; `None` when the remote has nothing at the prefix (a result, not a
    /// failure: §4.4.8 v3.13).
    pub head: Option<Hash>,
    /// Every version received, in the order the remote listed them, pages concatenated.
    pub versions: Vec<Hash>,
    /// The last page's `has_more`, as the remote answered it.
    pub has_more: bool,
    /// What this operation received, by the hash this peer computed (A-67 §1, *supplied*).
    pub received: Supplied,
}

impl Transfer {
    /// The `system/revision/fetch-result` this peer answers client-mode `fetch` with (Am. 1
    /// §11.3: *"as the remote answered and this peer admitted"*): `head`, `versions`, `has_more`.
    /// `versions` is absent when empty (one value, one encoding), and so is `head` when the
    /// remote had none.
    pub(crate) fn fetch_result(&self) -> Result<Entity, HandlerError> {
        fetch_result_entity(self.head, &self.versions, self.has_more)
    }
}

/// `system/revision/fetch-result`'s bytes, written by the responder and by client mode alike.
pub(crate) fn fetch_result_entity(
    head: Option<Hash>,
    versions: &[Hash],
    has_more: bool,
) -> Result<Entity, HandlerError> {
    let mut fields = vec![(entity_ecf::text("has_more"), entity_ecf::bool_val(has_more))];
    if let Some(h) = head {
        fields.push((
            entity_ecf::text("head"),
            entity_ecf::Value::Bytes(h.to_bytes().to_vec()),
        ));
    }
    if !versions.is_empty() {
        fields.push((
            entity_ecf::text("versions"),
            entity_ecf::Value::Array(
                versions
                    .iter()
                    .map(|h| entity_ecf::Value::Bytes(h.to_bytes().to_vec()))
                    .collect(),
            ),
        ));
    }
    fields.sort_by(|(a, _), (b, _)| ecf_key_cmp(a, b));
    Entity::new(
        entity_types::TYPE_REVISION_FETCH_RESULT,
        entity_ecf::to_ecf(&entity_ecf::Value::Map(fields)),
    )
    .map_err(|e| HandlerError::Internal(e.to_string()))
}

/// ⛔ **A store that reads what this operation received before the store, and keeps nothing**
/// (A-67 §14.1's staging row; §15.1). A `put` names the entity and stores nothing; nothing is
/// removed.
pub(crate) struct Staged<'a> {
    pub received: &'a Supplied,
    pub store: &'a dyn ContentStore,
}

impl ContentStore for Staged<'_> {
    fn put(&self, entity: Entity) -> Result<Hash, entity_store::StoreError> {
        Ok(entity.content_hash)
    }
    fn has(&self, hash: &Hash) -> bool {
        self.received.contains_key(hash) || self.store.has(hash)
    }
    fn header(&self, hash: &Hash) -> Option<entity_store::Header> {
        match self.received.get(hash) {
            Some(e) => Some(entity_store::Header::of(e)),
            None => self.store.header(hash),
        }
    }
    fn load<'a>(&'a self, hash: &'a Hash) -> entity_store::LoadFuture<'a> {
        match self.received.get(hash) {
            Some(e) => {
                let e = e.clone();
                Box::pin(async move { Ok(Some(e)) })
            }
            None => self.store.load(hash),
        }
    }
    fn load_now(&self, hash: &Hash) -> Option<entity_store::LoadResult> {
        match self.received.get(hash) {
            Some(e) => Some(Ok(Some(e.clone()))),
            None => self.store.load_now(hash),
        }
    }
    fn load_uncached<'a>(&'a self, hash: &'a Hash) -> entity_store::LoadFuture<'a> {
        match self.received.get(hash) {
            Some(_) => self.load(hash),
            None => self.store.load_uncached(hash),
        }
    }
    fn remove(&self, _hash: &Hash) -> bool {
        false
    }
    fn len(&self) -> usize {
        self.store.len()
    }
}

/// Record an entity the remote sent as RECEIVED, under the hash this peer computed — staged,
/// never stored. `false` when it is malformed (then it supplies nothing) or already received.
fn stage(received: &mut Supplied, ent: Entity) -> bool {
    if ent.validate().is_err() {
        return false;
    }
    received.insert(ent.content_hash, ent).is_none()
}

/// ⛔ **H-14 / §3o.1: the answer a failed remote leg gives, naming which party failed.**
///
/// - `Err` from the dispatch is a dial that established no session: **`503
///   service_unavailable`** (§3o.1, *"core's code at 503, with a message that says which"*).
///   ⚠ A responder's §4.7 refusal of the handshake reaches here as `Err` too, its code flattened
///   into text by the dialer (`remote.rs`, `perform_connect_granting_unbounded` and
///   `adopt_transport_connection`), so it reads as no responder. Backlog, not this module's.
/// - A `503` naming one of the dispatcher's own transport codes — `connection_broken`,
///   `recv_timeout` (§6.12), `no_open_connection` (not attempted) — is that code, **as itself**.
/// - An error answer with no `code` is **`502 protocol_error`** (§6.12, §3o.1).
/// - Any other error answer is the remote's: **`502 remote_refused`**, carrying `remote_status`
///   and `remote_code`, never the remote's message.
///
/// ⚠ A refusal this peer's own dispatcher makes before sending (its outbound gate's `403`, a
/// store refusal) arrives shaped like the remote's and reads as `remote_refused`, where KEPT
/// §3p.2 rules it as itself (`403 capability_denied`). A known limit, rowed as what it is
/// (`core/peer/tests/a_pull_its_own_gate_refuses_is_refused_before_any_dial.rs`): telling the two
/// apart is the dispatcher's (`docs/BACKLOG.md`). go's `remoteLegFailure` has the same limit.
///
/// ⚠ **The CODE is the contract; the messages keep the text a host classified by before H-14**
/// (`revision/fetch on {peer}: status={n} {code}` when the remote answered, `revision/fetch on
/// {peer}: …` without `status=` when nothing did, and neither for a malformed answer), so a host
/// still reading the text files each case where it did until it reads the code (B-519).
pub(crate) fn remote_leg_failure(
    op: &str,
    remote: &str,
    outcome: &Result<HandlerResult, HandlerError>,
) -> Result<HandlerResult, HandlerError> {
    let resp = match outcome {
        Err(e) => {
            return Ok(error_result(
                entity_handler::STATUS_UNAVAILABLE,
                "service_unavailable",
                &format!("revision/{op} on {remote}: no session was established: {e}"),
            ))
        }
        Ok(r) => r,
    };
    let Some(code) = error_code_of(&resp.result) else {
        return Ok(protocol_error(
            op,
            remote,
            &format!("an error answer ({}) with no code", resp.status),
        ));
    };
    if resp.status == entity_handler::STATUS_UNAVAILABLE
        && matches!(
            code.as_str(),
            entity_handler::CODE_CONNECTION_BROKEN
                | entity_handler::CODE_RECV_TIMEOUT
                | entity_handler::CODE_NO_OPEN_CONNECTION
        )
    {
        return Ok(error_result(
            resp.status,
            &code,
            &format!("revision/{op} on {remote}: {code}"),
        ));
    }
    let entity = error_entity_with(
        "remote_refused",
        &format!("revision/{op} on {remote}: status={} {code}", resp.status),
        vec![
            (entity_ecf::text("remote_code"), entity_ecf::text(&code)),
            (
                entity_ecf::text("remote_status"),
                entity_ecf::integer(i64::from(resp.status)),
            ),
        ],
    )?;
    Ok(HandlerResult::error(STATUS_BAD_GATEWAY, entity))
}

/// §6.12's `502 protocol_error`: the remote answered, and not with what the operation declares.
pub(crate) fn protocol_error(op: &str, remote: &str, what: &str) -> HandlerResult {
    error_result(
        STATUS_BAD_GATEWAY,
        "protocol_error",
        &format!("revision/{op}: the answer of {remote} is malformed: {what}"),
    )
}

/// The `code` of a `system/protocol/error`, when it has a non-empty one.
fn error_code_of(error: &Entity) -> Option<String> {
    entity_handler::decode_error_entity(error)
        .and_then(|(code, _)| code)
        .filter(|c| !c.is_empty())
}

/// How many times a transfer re-reads a head whose derived tree the remote no longer serves
/// (per-file §12.4: *"at most three times, then answers as today"*).
pub(crate) const SHALLOW_REREADS: usize = 3;

/// Whether `answer` is [`remote_leg_failure`]'s `remote_refused` carrying the remote's `code`.
#[cfg(feature = "perfile")]
fn remote_code_is(answer: &HandlerResult, code: &str) -> bool {
    let Ok(ciborium::Value::Map(m)) =
        ciborium::from_reader::<ciborium::Value, _>(answer.result.data.as_slice())
    else {
        return false;
    };
    let text = |key: &str| {
        m.iter()
            .find(|(k, _)| k.as_text() == Some(key))
            .and_then(|(_, v)| v.as_text())
    };
    text("code") == Some("remote_refused") && text("remote_code") == Some(code)
}

/// One remote `fetch` page, decoded.
struct Page {
    head: Option<Hash>,
    versions: Vec<Hash>,
    has_more: bool,
    /// The fetch-result the remote answered: what declared `head`, should its entry not arrive.
    declarer: Hash,
}

impl RevisionHandler {
    /// ⛔ **One transfer** (module doc): `Ok(Ok(transfer))` when every version the pointer makes
    /// reachable is admitted, persisted and the pointer written; `Ok(Err(answer))` when a remote
    /// leg failed or the remote did not complete what it declared — nothing persisted, no pointer.
    ///
    /// ⛔ **Per-file §12.4's one retry.** A derived version whose parents lie beyond a shallow
    /// boundary cannot be computed, so its tree is fetched (§10.3), and the remote may have gone
    /// in again since its head was read: `404 snapshot_not_found`. The transfer then re-reads the
    /// head and runs again, **at most [`SHALLOW_REREADS`] times**, and otherwise answers as
    /// before. Only where the remote names the head: a deepen's head is fixed, and a re-read
    /// would name it again. Nothing sets the flag in a build without `perfile`.
    pub(crate) async fn transfer(
        &self,
        ctx: &HandlerContext,
        p: TransferParams<'_>,
    ) -> Result<Result<Transfer, HandlerResult>, RevError> {
        let mut refused = false;
        let mut answer = self.transfer_once(ctx, &p, &mut refused).await?;
        let mut rereads = 0;
        while refused && p.head.is_none() && rereads < SHALLOW_REREADS {
            refused = false;
            rereads += 1;
            answer = self.transfer_once(ctx, &p, &mut refused).await?;
        }
        Ok(answer)
    }

    /// One pass of [`Self::transfer`]. `derived_refused` is set when the answer is the remote
    /// refusing a derived tree this peer had to fetch (§12.4).
    async fn transfer_once(
        &self,
        ctx: &HandlerContext,
        p: &TransferParams<'_>,
        #[cfg_attr(not(feature = "perfile"), allow(unused_variables))] derived_refused: &mut bool,
    ) -> Result<Result<Transfer, HandlerResult>, RevError> {
        let Some(execute_fn) = ctx.execute_fn.clone() else {
            return Ok(Err(error_result(
                STATUS_INTERNAL_ERROR,
                "internal_error",
                "handler context missing execute_fn (required for outbound cross-peer dispatch)",
            )));
        };
        let remote_uri = format!("entity://{}/system/revision", p.remote);
        let ph = prefix_hash(p.local_prefix);
        // The history as it stood before anything was received: what a page need not ask for,
        // and what the admission walk need not admit again.
        let mut history = self.history(p.local_prefix).await?;
        let mut received = Supplied::new();
        let mut versions: Vec<Hash> = Vec::new();

        // 1. The outbound fetch: page one, then every page for `pull` (H-12).
        let first = match self
            .fetch_page(
                &execute_fn,
                &remote_uri,
                p,
                p.frontier.clone(),
                p.frontier_declared_by
                    .zip(p.frontier.iter().min().copied())
                    .map(|(by, want)| (want, by)),
                &mut received,
            )
            .await?
        {
            Ok(page) => page,
            Err(answer) => return Ok(Err(answer)),
        };
        let Some(head) = p.head.or(first.head).filter(|h| !h.is_zero()) else {
            return Ok(Ok(Transfer {
                head: None,
                versions: Vec::new(),
                has_more: false,
                received: Supplied::new(),
            }));
        };
        let declarer = first.declarer;
        let mut has_more = first.has_more;
        let mut listed: HashSet<Hash> = HashSet::new();
        versions.extend(first.versions.into_iter().filter(|v| listed.insert(*v)));
        if p.all_pages {
            while has_more {
                let frontier = self
                    .page_frontier(&versions, &received, &mut history, &p.since)
                    .await?;
                let Some((&want, declared_by)) = frontier.first().map(|f| (&f.0, f.1)) else {
                    // Every parent the received versions name is received or already here.
                    break;
                };
                let asked: Vec<Hash> = frontier.iter().map(|(h, _)| *h).collect();
                let page = match self
                    .fetch_page(
                        &execute_fn,
                        &remote_uri,
                        p,
                        asked,
                        Some((want, declared_by)),
                        &mut received,
                    )
                    .await?
                {
                    Ok(page) => page,
                    Err(answer) => return Ok(Err(answer)),
                };
                let new: Vec<Hash> = page
                    .versions
                    .into_iter()
                    .filter(|v| listed.insert(*v))
                    .collect();
                if new.is_empty() {
                    // `has_more`, and none of the parents its own versions declare.
                    return Ok(Err(incomplete_walk_result(
                        "pull",
                        &trie::IncompleteWalk {
                            missing_hash: want,
                            declared_by,
                        },
                    )?));
                }
                versions.extend(new);
                has_more = page.has_more;
            }
        }

        let staged = Staged {
            received: &received,
            store: self.content_store.as_ref(),
        };
        // The head's entry arrived, or is held: else the result named a version it did not send.
        if staged
            .load(&head)
            .await?
            .and_then(|e| decode_revision_entry(&e))
            .is_none()
        {
            return Ok(Err(incomplete_walk_result(
                "fetch",
                &trie::IncompleteWalk {
                    missing_hash: head,
                    declared_by: declarer,
                },
            )?));
        }

        // 2. ⛔ The trie of every version the pointer makes reachable is admitted.
        let to_admit = self
            .versions_to_admit_staged(&staged, head, &versions, &mut history)
            .await?;
        // ⛔ Per-file §12.4 site 1: a derived version's tree is computed from its
        // parents, never fetched; the writing versions' trees are admitted first.
        #[cfg(feature = "perfile")]
        let (to_admit, derived) = {
            let mut writing = Vec::new();
            let mut derived = Vec::new();
            for (v, root) in to_admit {
                let is_derived = received
                    .get(&v)
                    .and_then(crate::perfile::decode_entry)
                    .is_some_and(|e| e.is_derived());
                if is_derived {
                    derived.push((v, root));
                } else {
                    writing.push((v, root));
                }
            }
            (writing, derived)
        };
        let local = self.locally_readable(ctx, p.local_prefix).await?;
        for (version, root) in &to_admit {
            if let Err(answer) = self
                .admit_trie(
                    &execute_fn,
                    &remote_uri,
                    p,
                    *version,
                    *root,
                    &local,
                    &mut received,
                )
                .await?
            {
                return Ok(Err(answer));
            }
        }

        // ⛔ Per-file §13.1: computed in order, oldest first, in one walk over
        // what was received; a tree computed from admitted parents is admitted
        // (§14.4). One that meets a shallow boundary is fetched (§12.4's one case).
        #[cfg(feature = "perfile")]
        let to_admit = {
            let mut to_admit = to_admit;
            if !derived.is_empty() {
                let ds: Vec<Hash> = derived.iter().map(|(v, _)| *v).collect();
                let (answer, made) = self
                    .pf_walk(&received, |w| {
                        let mut order: Vec<(u64, Hash)> =
                            ds.iter().map(|d| (w.generation(*d), *d)).collect();
                        order.sort();
                        let mut shallow = Vec::new();
                        for (_, d) in order {
                            match w.check_derived(d) {
                                Ok(None) => {}
                                Ok(Some(m)) => return Ok(Err(m)),
                                Err(crate::perfile::PfStop::Shallow(_)) => shallow.push(d),
                                Err(stop) => return Err(stop),
                            }
                        }
                        Ok(Ok(shallow))
                    })
                    .await?;
                let shallow = match answer {
                    Ok(Ok(shallow)) => shallow,
                    Ok(Err(m)) => {
                        return Ok(Err(crate::perfile::derived_mismatch_answer(&m)?));
                    }
                    Err(crate::perfile::PfStop::Incomplete(w)) => {
                        return Ok(Err(incomplete_walk_result("pull", &w)?));
                    }
                    Err(crate::perfile::PfStop::Shallow(v)) => {
                        return Ok(Err(crate::shallow_history_result(v)?));
                    }
                };
                received.extend(made);
                for (version, root) in &derived {
                    if shallow.contains(version) {
                        if let Err(answer) = self
                            .admit_trie(
                                &execute_fn,
                                &remote_uri,
                                p,
                                *version,
                                *root,
                                &local,
                                &mut received,
                            )
                            .await?
                        {
                            *derived_refused = remote_code_is(&answer, "snapshot_not_found");
                            return Ok(Err(answer));
                        }
                    }
                }
                to_admit.extend(derived);
            }
            to_admit
        };

        // 3. The bound set, persisted as one step, before the first binding (§14.1).
        let bound = {
            let staged = Staged {
                received: &received,
                store: self.content_store.as_ref(),
            };
            let roots: Vec<Hash> = to_admit.iter().map(|(_, r)| *r).collect();
            let mut bound: HashSet<Hash> = to_admit.iter().map(|(v, _)| *v).collect();
            bound.extend(trie_closure(&staged, &roots).await?);
            bound
        };
        for h in &bound {
            if let Some(ent) = received.get(h) {
                self.content_store.put(ent.clone())?;
            }
        }

        // 4. The pointer, under the handler grant, from the answer this peer admitted (R-8).
        let pointer = rev_remote_path(&self.local_peer_id, &ph, p.remote);
        self.bind(&pointer, head).await?;

        received.retain(|h, _| bound.contains(h));
        Ok(Ok(Transfer {
            head: Some(head),
            versions,
            has_more,
            received,
        }))
    }

    /// One `fetch` page from the remote, its `included` staged.
    ///
    /// `declared`: `(missing_hash, declared_by)` when the remote's own history declared
    /// `frontier`. ⛔ **Its `404 version_not_found` is then `502 incomplete_walk`, never
    /// `remote_refused`** (KEPT §3p.2, our `R-11a-4`): the remote refused a version the puller
    /// knows only because the remote named it, which is H-14's fourth row, with no remedy.
    async fn fetch_page(
        &self,
        execute_fn: &entity_handler::ExecuteFn,
        remote_uri: &str,
        p: &TransferParams<'_>,
        frontier: Vec<Hash>,
        declared: Option<(Hash, Hash)>,
        received: &mut Supplied,
    ) -> Result<Result<Page, HandlerResult>, RevError> {
        let params = build_fetch_params_entity(p.remote_prefix, &p.since, p.depth, &frontier)?;
        let outcome = execute_fn(
            remote_uri.to_string(),
            "fetch".to_string(),
            params,
            ExecuteOptions::default(),
        )
        .await;
        let resp = match (&outcome, declared) {
            (Ok(r), _) if r.status < 400 => r,
            (Ok(r), Some((missing_hash, declared_by)))
                if r.status == STATUS_NOT_FOUND
                    && error_code_of(&r.result).as_deref() == Some("version_not_found") =>
            {
                return Ok(Err(incomplete_walk_result(
                    "pull",
                    &trie::IncompleteWalk {
                        missing_hash,
                        declared_by,
                    },
                )?));
            }
            _ => return Ok(Err(remote_leg_failure("fetch", p.remote, &outcome)?)),
        };
        if resp.result.entity_type != entity_types::TYPE_ENVELOPE {
            return Ok(Err(protocol_error(
                "fetch",
                p.remote,
                &format!("expected an envelope; got {}", resp.result.entity_type),
            )));
        }
        let (root, included) = match decode_envelope(&resp.result.data) {
            Ok(d) => d,
            Err(e) => return Ok(Err(protocol_error("fetch", p.remote, &e.to_string()))),
        };
        if root.entity_type != entity_types::TYPE_REVISION_FETCH_RESULT {
            return Ok(Err(protocol_error(
                "fetch",
                p.remote,
                &format!(
                    "expected {}; got {}",
                    entity_types::TYPE_REVISION_FETCH_RESULT,
                    root.entity_type
                ),
            )));
        }
        for (_, ent) in included {
            stage(received, ent);
        }
        Ok(Ok(Page {
            head: decode_fetch_result_head(&root.data),
            versions: hash_list_field(&root.data, "versions"),
            has_more: bool_field(&root.data, "has_more"),
            declarer: root.content_hash,
        }))
    }

    /// H-12's next cursor (§3f.4): the parents named by received versions that are neither
    /// received nor in this prefix's history, and not `since`, each with the version that named
    /// it (`declared_by`, should it never arrive). Smallest hash first, so a refusal names one
    /// value.
    async fn page_frontier(
        &self,
        versions: &[Hash],
        received: &Supplied,
        history: &mut History,
        since: &[Hash],
    ) -> Result<Vec<(Hash, Hash)>, RevError> {
        let mut out: HashMap<Hash, Hash> = HashMap::new();
        for v in versions {
            let Some(entry) = received.get(v).and_then(decode_revision_entry) else {
                continue;
            };
            for parent in entry.parents {
                let have = received
                    .get(&parent)
                    .and_then(decode_revision_entry)
                    .is_some();
                if !have && !since.contains(&parent) && !history.contains(&parent).await? {
                    out.entry(parent).or_insert(*v);
                }
            }
        }
        let mut out: Vec<(Hash, Hash)> = out.into_iter().collect();
        out.sort_by(|a, b| a.0.to_bytes().cmp(&b.0.to_bytes()));
        Ok(out)
    }

    /// The `(version, root)` of every version reachable by parent links from `head` and from each
    /// received version, through what is held or staged, and NOT in `history` — what the pointer
    /// makes reachable for the first time (-L Amendment 5 item 1: *"ancestors included"*).
    /// Starting from the received versions too is what admits a deepening page: its versions
    /// are reached from the head only THROUGH the history, which the walk does not enter.
    async fn versions_to_admit_staged(
        &self,
        staged: &Staged<'_>,
        head: Hash,
        received_versions: &[Hash],
        history: &mut History,
    ) -> Result<Vec<(Hash, Hash)>, RevError> {
        let mut out = Vec::new();
        let mut seen: HashSet<Hash> = HashSet::new();
        let mut queue: VecDeque<Hash> = VecDeque::new();
        for v in std::iter::once(&head).chain(received_versions) {
            if seen.insert(*v) {
                queue.push_back(*v);
            }
        }
        while let Some(cur) = queue.pop_front() {
            if history.contains(&cur).await? {
                continue;
            }
            let Some(entry) = staged
                .load(&cur)
                .await?
                .and_then(|e| decode_revision_entry(&e))
            else {
                continue;
            };
            out.push((cur, entry.root));
            for p in entry.parents {
                if seen.insert(p) {
                    queue.push_back(p);
                }
            }
        }
        Ok(out)
    }

    /// `fetch-entities` rounds until the trie at `root` (of `version`) is received or readable
    /// here. Rounds are bounded by progress, not by a count (the `deferred` proposal D-2, D-4).
    #[allow(clippy::too_many_arguments)]
    async fn admit_trie(
        &self,
        execute_fn: &entity_handler::ExecuteFn,
        remote_uri: &str,
        p: &TransferParams<'_>,
        version: Hash,
        root: Hash,
        local: &LocallyReadable,
        received: &mut Supplied,
    ) -> Result<Result<(), HandlerResult>, RevError> {
        loop {
            let missing = {
                let staged = Staged {
                    received: &*received,
                    store: self.content_store.as_ref(),
                };
                let admitted = |h: &Hash| received.contains_key(h) || local.contains(h);
                collect_missing_pull_hashes(&staged, version, root, &admitted).await?
            };
            let Some(&(first_missing, first_declarer)) = missing.first() else {
                return Ok(Ok(()));
            };
            let asked: Vec<Hash> = missing.iter().map(|(h, _)| *h).collect();
            let fe_params = build_fetch_entities_params_entity(p.remote_prefix, root, &asked)?;
            let outcome = execute_fn(
                remote_uri.to_string(),
                "fetch-entities".to_string(),
                fe_params,
                ExecuteOptions::default(),
            )
            .await;
            let resp = match &outcome {
                Ok(r) if r.status < 400 => r,
                _ => {
                    return Ok(Err(remote_leg_failure(
                        "fetch-entities",
                        p.remote,
                        &outcome,
                    )?))
                }
            };
            if resp.result.entity_type != entity_types::TYPE_ENVELOPE {
                return Ok(Err(protocol_error(
                    "fetch-entities",
                    p.remote,
                    &format!("expected an envelope; got {}", resp.result.entity_type),
                )));
            }
            let (fe_root, included) = match decode_envelope(&resp.result.data) {
                Ok(d) => d,
                Err(e) => {
                    return Ok(Err(protocol_error(
                        "fetch-entities",
                        p.remote,
                        &e.to_string(),
                    )))
                }
            };
            let asked: HashSet<Hash> = asked.into_iter().collect();
            let mut got = 0usize;
            for (_, ent) in included {
                let h = ent.content_hash;
                if stage(received, ent) && asked.contains(&h) {
                    got += 1;
                }
            }
            // ⛔ D-5: an entity larger by itself than this connection's frame budget is terminal
            // ON THIS CONNECTION — `502 entity_too_large`, never a code a sweep retries.
            if let Some(h) = hash_list_field(&fe_root.data, "too_large")
                .into_iter()
                .find(|h| asked.contains(h))
            {
                return Ok(Err(error_result(
                    STATUS_BAD_GATEWAY,
                    entity_handler::CODE_ENTITY_TOO_LARGE,
                    &format!(
                        "revision/fetch-entities on {}: {} is too large to fetch over this \
                         connection (larger by itself than its frame budget)",
                        p.remote, h
                    ),
                )));
            }
            if got == 0 {
                // A round that receives nothing it asked for: the remote does not hold, or
                // withholds, what its own version names (H-14's fourth row; §3n.2).
                return Ok(Err(incomplete_walk_result(
                    "fetch-entities",
                    &trie::IncompleteWalk {
                        missing_hash: first_missing,
                        declared_by: first_declarer,
                    },
                )?));
            }
        }
    }
}

/// Every node and leaf hash of the tries at `roots`, through `store`. A node not held ends its
/// branch (the transfer has already admitted every trie it persists).
async fn trie_closure(
    store: &dyn ContentStore,
    roots: &[Hash],
) -> Result<HashSet<Hash>, entity_store::StoreError> {
    let mut out: HashSet<Hash> = HashSet::new();
    let mut stack: Vec<Hash> = roots.to_vec();
    while let Some(h) = stack.pop() {
        if h.is_zero() || !out.insert(h) {
            continue;
        }
        let Some(header) = store.header(&h) else {
            continue;
        };
        if header.entity_type != trie::TYPE_TREE_SNAPSHOT_NODE {
            continue;
        }
        let Some(node) = store
            .load(&h)
            .await?
            .and_then(|e| trie::SnapshotNodeData::from_cbor(&e.data))
        else {
            continue;
        };
        for entry in node.data {
            match entry {
                trie::Entry::Bucket(tuples) => {
                    out.extend(tuples.into_iter().map(|(_, v)| v).filter(|v| !v.is_zero()))
                }
                trie::Entry::Link(child) => stack.push(child),
            }
        }
    }
    Ok(out)
}

/// The `bool` at `key` of a result's CBOR map; `false` when absent or not a bool.
fn bool_field(data: &[u8], key: &str) -> bool {
    ciborium::from_reader::<ciborium::Value, _>(data)
        .ok()
        .and_then(|v| {
            v.as_map()?
                .iter()
                .find(|(k, _)| k.as_text() == Some(key))
                .and_then(|(_, v)| v.as_bool())
        })
        .unwrap_or(false)
}
