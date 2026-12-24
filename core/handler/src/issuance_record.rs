//! ⛔ **A ROOT THIS PEER SIGNED IS HONORED ONLY WHILE ITS ISSUANCE RECORD IS
//! HELD** (-K, post-`0.8.3.33` DRAFT 1, §5.1 / §5.5).
//!
//! > *"Every root whose granter is the local peer, or whose multi-granter
//! > includes the local peer as a signer that signed, and which the peer would
//! > honor if presented to it, is recorded by binding
//! > `system/capability/issued/{hex(h)}` to its content hash `h`. The operation
//! > that signs the root writes the record **before the root leaves the peer**.
//! > If the write fails, the operation fails (`500 storage_error`, `507
//! > storage_full`) and delivers nothing."*
//!
//! Why: a peer that keeps its key and loses its tree re-admitted every bearer
//! root it ever issued, revoked ones included, because root trust consulted
//! nothing stored. The record makes what a marker protects **positive**, so
//! losing state only narrows (P-12).
//!
//! - **By subject, never by list.** Every mint site of a presentable root calls
//!   [`record_issuance_async`]; children (`parent: Some`) are not recorded — their
//!   chain's root is. **A handler grant the peer mints for itself is one**
//!   (DRAFT 2 deleted DRAFT 1's exclusion): NETWORK's self-execute and its
//!   standing continuations present it.
//! - **A record is not authority.** Root trust needs the record AND a verifying
//!   signature and chain (`verify_capability_chain_structure`).
//! - **A record cannot un-revoke.** Markers are untouched by any of this, and
//!   **the record is its own step, after revocation** (DRAFT 3 §3.3, §6.5):
//!   a revoked root answers `capability_revoked`, an expired one
//!   `capability_expired` and an out-of-scope one scope's code, whether or not
//!   its record is held (`entity_protocol::IssuanceStep`). DRAFT 2's pin is
//!   deleted.
//! - ⚠ **Keep record paths out of anything `revoke` or ROLE's unassign cleans
//!   up** (go's R3; DRAFT 2 deleted revoke's optional unbind): a revocation
//!   writes a marker and unbinds nothing. The order keeps the answer
//!   `capability_revoked` even if one does, but a record dropped for one holder
//!   ends every holder of those bytes (§3.2).

use entity_entity::Entity;
use entity_hash::{issuance_record_path, Hash};
use entity_store::{
    CascadeResult, ContentStore, EmitContext, LocationIndex, StoreError, WritePipeline,
};

/// Write `root`'s issuance record: the token held in the content store and
/// `/{local_peer_id}/system/capability/issued/{hex(h)}` bound to it.
///
/// **Call it before the root leaves the peer**, and treat `Err` as the mint
/// failing: deliver nothing, answer `500 storage_error` / `507 storage_full`
/// ([`StoreError::Full`]).
///
/// Through the awaited write (PLAN-2026-11-18-a step 4): the record binds with every Phase-1 consumer awaited, and a binding the
/// pipeline refused is `Err` — no read-back, the refusal is reported.
///
/// ⚠ **A consumer halt is not a failure here**: the record is bound, and a
/// halt never reverses a binding. Only a write that did not land is.
pub async fn record_issuance_async(
    local_peer_id: &str,
    root: &Entity,
    content_store: &dyn ContentStore,
    pipeline: &dyn WritePipeline,
) -> Result<(), StoreError> {
    let hash = content_store.put(root.clone())?;
    if hash != root.content_hash {
        return Err(StoreError::Internal(format!(
            "issuance record: the store filed the root under {hash}, not {}",
            root.content_hash
        )));
    }
    let path = issuance_record_path(local_peer_id, &hash);
    let cascade = pipeline
        .set_async(&path, hash, EmitContext::default())
        .await;
    refused_as_store_error(&cascade, &path)
}

/// Drop `root`'s issuance record — -K §5.1 *"A peer MAY drop a record at any
/// time"*: the root is then refused here, and **that is not revocation**. Only
/// a record bound to `root` itself is removed.
///
/// ⛔ **Never as part of a revocation** (DRAFT 2 deleted revoke's optional
/// unbind): a revocation is a marker and unbinds nothing. (A revoked root
/// whose record is dropped still answers `capability_revoked` — revocation
/// runs before the record step — so this is about what a revoke writes, not
/// its code.) Call it
/// where the authority is no longer installed (a handler closed, a
/// subscription dropped), or for an expired root (§3.2's sweep).
///
/// Through the awaited write. `Err` when the record
/// could not be read or the removal was refused: the caller then knows the
/// record may still be held.
pub async fn drop_issuance_record_async(
    local_peer_id: &str,
    root: &Hash,
    pipeline: &dyn WritePipeline,
) -> Result<(), StoreError> {
    let path = issuance_record_path(local_peer_id, root);
    if pipeline.lookup(&path).await? != Some(*root) {
        return Ok(());
    }
    match pipeline
        .compare_and_remove_async(&path, *root, EmitContext::default())
        .await
    {
        Ok((_, cascade)) => refused_as_store_error(&cascade, &path),
        // Rebound by someone else since the read: not this root's record.
        Err(_) => Ok(()),
    }
}

/// What one [`sweep_expired_issuance_records_async`] did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct IssuanceSweep {
    /// Records dropped: their root is expired past `expires_at + S`.
    pub dropped: usize,
    /// Records kept: a root with no `expires_at`, or not yet expired.
    pub kept: usize,
    /// Records left because the sweep could not establish their root (not
    /// bound to itself, a body that could not be read or decoded, or a drop
    /// that failed). The sweep acts on nothing it could not read.
    pub left: usize,
}

/// ⛔ **-K DRAFT 2 §3.2's sweep**: *"After `expires_at + S` a record decides
/// nothing, and a peer **SHOULD** drop it. A root with no `expires_at` keeps
/// its record for as long as the peer means to honor it."*
///
/// "Expired" is §5.5's predicate ([`entity_capability::capability_validity`]
/// answering `Expired` under `clocks`), never a restatement of it. Each drop
/// is [`drop_issuance_record_async`]'s compare-and-remove, so a record rebound
/// since the listing stays.
///
/// - **A listing that fails drops nothing** (`Err`): the caller tries again.
/// - **A record it cannot establish is left**, never dropped on a guess.
/// - ⚠ **Owes the discard record `R` nothing.** `R` bounds what a peer
///   discarded of its stored NEGATIVES (markers, `once` records), because
///   losing one widens. A record is positive: dropping one only narrows.
pub async fn sweep_expired_issuance_records_async(
    local_peer_id: &str,
    content_store: &dyn ContentStore,
    pipeline: &dyn WritePipeline,
    clocks: &entity_capability::Clocks,
) -> Result<IssuanceSweep, StoreError> {
    let prefix = format!("/{local_peer_id}/{}", entity_hash::ISSUED_PREFIX);
    let mut out = IssuanceSweep::default();
    for entry in entity_store::scan_all(pipeline, &prefix).await? {
        let root = entry.hash;
        if entry.path != issuance_record_path(local_peer_id, &root) {
            out.left += 1;
            continue;
        }
        let token = match content_store.load(&root).await {
            Ok(Some(body)) => entity_capability::CapabilityToken::from_entity(&body).ok(),
            Ok(None) | Err(_) => None,
        };
        let Some(token) = token else {
            out.left += 1;
            continue;
        };
        let expired = entity_capability::capability_validity(
            token.created_at,
            token.not_before,
            token.expires_at,
            clocks,
        ) == entity_capability::Validity::Expired;
        if !expired {
            out.kept += 1;
            continue;
        }
        match drop_issuance_record_async(local_peer_id, &root, pipeline).await {
            Ok(()) => out.dropped += 1,
            Err(e) => {
                tracing::warn!(%root, error = %e, "issuance sweep: the drop failed; left");
                out.left += 1;
            }
        }
    }
    Ok(out)
}

/// ⛔ **Every root this peer issued to `grantee` that a withdrawal must end**
/// (post-0.8.4 -F F3, §6.2 *Withdrawal reaches live connections*): *"an
/// implementation MUST be able to name every unrevoked root whose grantee is a
/// given remote identity and which it holds, the tokens `authenticate` and
/// `renew` delivered and those `request` minted alike."* A mint revokes
/// nothing (F1), so an identity can hold several, and no per-identity slot
/// names them: the records are the index.
///
/// `grantee` is the identity's content hash — a token's `grantee`, compared by
/// hash (§1.5: same identity entity). Revocation is the root's marker.
///
/// ⛔ **The naming reads NO CLOCK** (-F Amendment 3 F10: *"every unrevoked
/// root"*, not *"every unexpired, unrevoked root"*). Expiry is one reading
/// against one clock: a root expired at the naming reads valid again after the
/// clock steps back, and one the naming skipped is then honored after a
/// complete withdrawal. A marker no clock changes, so revocation is the one
/// filter. The function takes no `Clocks` so that no later edit can filter on
/// one without changing its signature. A peer that wants fewer markers drops an
/// expired root's record (§5.1).
///
/// ⛔ **And the records are not the whole index** (-F Amendment 1 §10.2, F3
/// widened): *"…and which it holds, through its issuance record or as a link of
/// a chain a stored entry carrying `minted_under` persisted, whatever the state
/// of that chain's other links"* (Amendment 2 F9). A record MAY be dropped at
/// any time and a stored entry does not read it (§5.1, F6), so a handler grant
/// or policy entry built under a token outlives the token's record. Named from
/// the records alone, a complete withdrawal missed that root and left what was
/// built under it live. [`stored_authority_roots_async`] walks those entries;
/// the root filter below (grantee, unrevoked) is the only verdict either source
/// gets.
///
/// ⛔ **An entry it cannot judge does not stop it: it names every root it can
/// judge AND reports itself incomplete** (-F Amendment 5 F14, replacing F9's
/// fail-closed). A record whose root cannot be judged — its body not stored or
/// not a token, or its marker unreadable — may name this grantee; so may a
/// stored entry that does not decode, whose chain does not resolve, or whose
/// bound entity is not held (F15). Each is listed in
/// [`IssuedRoots::Incomplete`], which cannot be read as complete, and every
/// root that WAS judged is still named: withholding those left them live while
/// the entry was repaired, and one bad entry blocked every withdrawal. A
/// binding under the prefix that is not bound to its own root is no record
/// held (`holds_issuance_record_via`), and is passed over. **`Err` only when a
/// listing could not be read** — then nothing is known about what it held.
pub async fn issued_roots_for_async(
    local_peer_id: &str,
    grantee: &Hash,
    content_store: &dyn ContentStore,
    location_index: &dyn LocationIndex,
) -> Result<IssuedRoots, StoreError> {
    let prefix = format!("/{local_peer_id}/{}", entity_hash::ISSUED_PREFIX);
    let mut candidates = Vec::new();
    for entry in entity_store::scan_all(location_index, &prefix).await? {
        let root = entry.hash;
        if holds_issuance_record_via(local_peer_id, &root, |path| {
            (path == entry.path).then_some(root)
        }) {
            candidates.push(root);
        }
    }
    let (stored, mut unjudged) =
        stored_authority_roots_async(local_peer_id, content_store, location_index).await?;
    candidates.extend(stored);
    let mut seen = std::collections::HashSet::new();
    candidates.retain(|h| seen.insert(*h));

    let mut roots = Vec::new();
    for root in candidates {
        let token = match content_store.load(&root).await {
            Ok(Some(body)) => entity_capability::CapabilityToken::from_entity(&body).ok(),
            Ok(None) | Err(_) => None,
        };
        let Some(token) = token else {
            unjudged.push(root.to_string());
            continue;
        };
        if token.grantee != *grantee {
            continue;
        }
        // No expiry test (F10): see the doc comment.
        match location_index
            .probe(&entity_hash::revocation_marker_path(local_peer_id, &root))
            .await
        {
            Ok(true) => {}
            Ok(false) => roots.push(root),
            Err(_) => unjudged.push(root.to_string()),
        }
    }
    Ok(if unjudged.is_empty() {
        IssuedRoots::Complete(roots)
    } else {
        IssuedRoots::Incomplete { roots, unjudged }
    })
}

/// What F3's naming found (-F Amendment 5 F14): every root it could judge, and
/// whether that is all of them. **An enum so that no caller reads the roots
/// without the variant that says whether the list is whole**: a withdrawal is
/// not complete while an [`Self::Incomplete`] entry is stored.
#[must_use = "a naming that is Incomplete leaves the withdrawal incomplete: revoke every root \
              it names, and report the entries it could not judge"]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IssuedRoots {
    /// Every entry judged: these are all the roots.
    Complete(Vec<Hash>),
    /// Every root the naming could judge, which a withdrawal still ends; and
    /// each entry it could not, named (an issuance record or a stored entry's
    /// path, with why). The withdrawal is not complete until each is repaired
    /// or removed.
    Incomplete {
        roots: Vec<Hash>,
        unjudged: Vec<String>,
    },
}

impl IssuedRoots {
    /// The roots named, complete or not — each one a withdrawal must end.
    pub fn roots(&self) -> &[Hash] {
        match self {
            IssuedRoots::Complete(roots) | IssuedRoots::Incomplete { roots, .. } => roots,
        }
    }

    /// The entries the naming could not judge; empty when complete.
    pub fn unjudged(&self) -> &[String] {
        match self {
            IssuedRoots::Complete(_) => &[],
            IssuedRoots::Incomplete { unjudged, .. } => unjudged,
        }
    }

    pub fn is_complete(&self) -> bool {
        matches!(self, IssuedRoots::Complete(_))
    }

    /// The roots, only when the naming is complete; else `Err(self)`, the
    /// partial naming and what it could not judge.
    pub fn into_complete(self) -> Result<Vec<Hash>, Self> {
        match self {
            IssuedRoots::Complete(roots) => Ok(roots),
            incomplete => Err(incomplete),
        }
    }
}

/// The homes of stored authority under `/{local}/` that are prefixes: handler
/// grants and policy entries (see [`stored_authority_roots_async`]).
const STORED_AUTHORITY_PREFIXES: [&str; 2] =
    ["system/capability/grants/", "system/capability/policy/"];
/// IDENTITY's `peer_config`, one path.
const STORED_PEER_CONFIG_PATH: &str = "system/identity/peer-config";

/// ⛔ **The root of every chain this peer's STORED AUTHORITY rests on** (-F F3
/// widened, Amendment 2 F9), and the entries it could not judge.
///
/// ⛔ **The subject is the authority this peer stores, read at its homes** (-F
/// Amendment 5 F14, which narrows F11's *"any entry … that carries
/// `minted_under`"*): an entry a reader at this peer honours BY its
/// `minted_under`. Here that is three homes, each in this peer's own namespace
/// (§1.4): `register`'s handler grants (`system/capability/grants/`, read at
/// dispatch, §6.8 item 5), `configure`'s policy entries
/// (`system/capability/policy/`, read at a mint) and IDENTITY's `peer_config`
/// (repair set §7.6). An entity anywhere else carrying a field of that name is
/// data: no reader honours it, so the naming neither reads it nor fails on it
/// — F11's whole-namespace walk let anyone with an `app/` write grant block
/// every withdrawal with one undecodable field.
///
/// ⚠ **The stored grants of compute, subscription and continuation (§6.5) are
/// not homes HERE, and that is read, not assumed:** each is a token a caller
/// presented, honoured through root trust at every use
/// (`entity_protocol::stored_authority_verifies` /
/// `stored_capability_verifies`, which discharge the root's issuance record).
/// Its root is therefore named through the records above, and a root whose
/// record is dropped is refused there whatever the naming says. A new reader
/// that honours a stored entry by `minted_under` WITHOUT root trust owes its
/// home to [`STORED_AUTHORITY_PREFIXES`] in the same edit.
///
/// ⛔ **No verdict on the walk.** A link that is revoked, expired or not yet
/// valid is walked through all the same: a refusal is one reading against one
/// clock, and the naming's only filter is the root's own state (F9). The walk
/// is `parent` to `parent` until `parent` is absent, over durable state.
///
/// Unjudged, never skipped: a bound entity not held (F15), an entry of its
/// type that does not decode (a `minted_under` that is not a `system/hash`
/// included, at an entity of ANY type bound at a home — row F-14 (b)), a link
/// that is not stored or not a token, and a cycle. `minted_under: null` is
/// absent (§1.3), not undecodable (F12). A listing that fails is `Err`.
async fn stored_authority_roots_async(
    local_peer_id: &str,
    content_store: &dyn ContentStore,
    location_index: &dyn LocationIndex,
) -> Result<(Vec<Hash>, Vec<String>), StoreError> {
    let mut bound = Vec::new();
    for prefix in STORED_AUTHORITY_PREFIXES {
        let prefix = format!("/{local_peer_id}/{prefix}");
        for entry in entity_store::scan_all(location_index, &prefix).await? {
            bound.push((entry.path, entry.hash));
        }
    }
    let pc_path = format!("/{local_peer_id}/{STORED_PEER_CONFIG_PATH}");
    if let Some(h) = location_index.lookup(&pc_path).await? {
        bound.push((pc_path, h));
    }

    let mut roots = Vec::new();
    let mut unjudged = Vec::new();
    for (path, hash) in bound {
        let entity = match content_store.load(&hash).await {
            Ok(Some(e)) => e,
            Ok(None) | Err(_) => {
                unjudged.push(format!("{path} (bound, its entity not held)"));
                continue;
            }
        };
        let link = match stored_minted_under(&entity) {
            Ok(Some(link)) => link,
            Ok(None) => continue,
            Err(()) => {
                unjudged.push(format!("{path} (entry does not decode)"));
                continue;
            }
        };
        match chain_root_async(&link, content_store).await {
            Some(root) => roots.push(root),
            None => unjudged.push(format!("{path} (chain does not resolve to a root)")),
        }
    }
    Ok((roots, unjudged))
}

/// The `minted_under` a stored entry carries: `Ok(None)` for one that carries
/// none (absent or `null`, §1.3); `Err` for one that carries it and does not
/// decode.
///
/// Asked only of an entity bound at an authority home. A type whose
/// definition declares the field (a token, a policy entry, IDENTITY's
/// `peer_config`) is decoded whatever its bytes, so a body of that type that
/// does not decode is unjudged. Any other entity at a home carries the field
/// when its `data` is a map with a top-level `minted_under` key (the policy
/// reader reads such an entry as dead, F12, and whose root it rests on cannot
/// be read), and one whose `data` is not a map is unjudged (F-14 (d)).
fn stored_minted_under(entity: &Entity) -> Result<Option<Hash>, ()> {
    match entity.entity_type.as_str() {
        entity_types::TYPE_CAP_TOKEN => entity_capability::CapabilityToken::from_entity(entity)
            .map(|t| t.minted_under)
            .map_err(|_| ()),
        entity_types::TYPE_CAP_POLICY_ENTRY | entity_types::TYPE_IDENTITY_PEER_CONFIG => {
            let value: ciborium::Value =
                ciborium::from_reader(entity.data.as_slice()).map_err(|_| ())?;
            let map = value.into_map().map_err(|_| ())?;
            minted_under_field(map)
        }
        // ⛔ **An entity at a home whose `data` is not a map is unjudged,
        // whatever its type** (-F §15.3, row F-14 (d), ruled at the 0.8.4.10
        // fold): *does not decode* is this decoder's verdict, and a
        // withdrawal's completeness does not rest on it being right. This read
        // such an entity as carrying no link when its bytes lacked the key.
        _ => match ciborium::from_reader::<ciborium::Value, _>(entity.data.as_slice()) {
            Ok(ciborium::Value::Map(map)) => minted_under_field(map),
            _ => Err(()),
        },
    }
}

/// A map's top-level `minted_under`: absent or `null` is none (§1.3), a
/// `system/hash` is the link, anything else does not decode.
fn minted_under_field(map: Vec<(ciborium::Value, ciborium::Value)>) -> Result<Option<Hash>, ()> {
    match map
        .into_iter()
        .find(|(k, _)| k.as_text() == Some("minted_under"))
    {
        None => Ok(None),
        Some((_, ciborium::Value::Null)) => Ok(None),
        Some((_, v)) => v
            .as_bytes()
            .and_then(|b| Hash::from_bytes(b).ok())
            .map(Some)
            .ok_or(()),
    }
}

/// The root of the chain through `link`, walked by `parent` over durable
/// state with no verdict on any link; `None` when a link is not stored, not a
/// token, or the walk cycles.
async fn chain_root_async(link: &Hash, content_store: &dyn ContentStore) -> Option<Hash> {
    let mut visited = std::collections::HashSet::new();
    let mut current = *link;
    loop {
        if !visited.insert(current) {
            return None;
        }
        let entity = content_store.load(&current).await.ok()??;
        let token = entity_capability::CapabilityToken::from_entity(&entity).ok()?;
        match token.parent {
            None => return Some(current),
            Some(p) => current = p,
        }
    }
}

/// Does this peer hold its issuance record of `root`? -K §5.5's
/// `holds_issuance_record`: bound, and bound to `root` itself, through a read
/// that waits and fails: `Err` is *could not say*, never *not held*.
pub async fn holds_issuance_record_async(
    local_peer_id: &str,
    root: &Hash,
    location_index: &dyn LocationIndex,
) -> Result<bool, StoreError> {
    let bound = location_index
        .lookup(&issuance_record_path(local_peer_id, root))
        .await?;
    Ok(holds_issuance_record_via(local_peer_id, root, |_| bound))
}

/// -K §5.5's `holds_issuance_record` over a binding read by the caller's own
/// means — `locate` is asked for the record's path — ⭐ **the one statement of
/// the predicate** (bound, and bound to `root` itself), for a synchronous
/// computation that reads bindings through `entity_store::ReadAhead::locate`
/// (the dispatch verify's root trust), and for both forms here.
pub fn holds_issuance_record_via(
    local_peer_id: &str,
    root: &Hash,
    locate: impl FnOnce(&str) -> Option<Hash>,
) -> bool {
    locate(&issuance_record_path(local_peer_id, root)) == Some(*root)
}

/// A pipeline write that did not land, as the store error its caller answers
/// (`500 storage_error` through [`store_refusal`]).
pub fn refused_as_store_error(cascade: &CascadeResult, path: &str) -> Result<(), StoreError> {
    if cascade.binding_committed {
        return Ok(());
    }
    let why = cascade
        .consumers_halted
        .first()
        .or(cascade.consumers_errored.first())
        .map(|h| format!("{} ({})", h.error_message, h.wire_code))
        .unwrap_or_else(|| "refused".to_string());
    Err(StoreError::Internal(format!("{path} did not bind: {why}")))
}

/// ⛔ **A pipeline write that did not land, as a handler's answer** — with the
/// refusal's own pair (`409 cascade_depth_exceeded`, `400 invalid_path`, `500
/// storage_error`), or `None` when the binding committed. For a handler that
/// writes through the awaited pipeline and must not answer success for a
/// write that never happened. A **halt** (committed, chain stopped) is not
/// this: the caller decides whether it answers `207`.
pub fn write_refusal_result(cascade: &CascadeResult, what: &str) -> Option<crate::HandlerResult> {
    if cascade.binding_committed {
        return None;
    }
    let (status, code, why) = match cascade
        .consumers_halted
        .first()
        .or(cascade.consumers_errored.first())
    {
        Some(h) => (h.error_code, h.wire_code.as_str(), h.error_message.as_str()),
        None => (crate::STATUS_INTERNAL_ERROR, "storage_error", "refused"),
    };
    Some(crate::HandlerResult::error(
        status,
        crate::error_entity(code, &format!("{what}: {why}")),
    ))
}

/// Core §3.3: `507` Insufficient storage, default code `storage_full`.
pub const STATUS_INSUFFICIENT_STORAGE: u32 = 507;

/// The `(status, code)` a refused store write answers with (core §3.3): a store
/// that refused to hold more is `507 storage_full`, any other failure `500
/// storage_error`. ⚠ Assert the PAIR: both are "the write did not land".
pub fn store_refusal(e: &StoreError) -> (u32, &'static str) {
    match e {
        StoreError::Full(_) => (STATUS_INSUFFICIENT_STORAGE, "storage_full"),
        StoreError::Internal(_) => (crate::STATUS_INTERNAL_ERROR, "storage_error"),
    }
}

/// [`store_refusal`] as a handler's answer.
pub fn store_refusal_result(e: &StoreError, what: &str) -> crate::HandlerResult {
    let (status, code) = store_refusal(e);
    crate::HandlerResult::error(status, crate::error_entity(code, &format!("{what}: {e}")))
}
