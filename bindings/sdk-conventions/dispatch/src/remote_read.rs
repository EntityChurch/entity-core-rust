//! `remote_read` — the one expression of *"read something out of another peer's
//! tree over whatever connection reaches them"*.
//!
//! ## Why this is a module and not a second copy of four lines
//!
//! It was written once, for file transfer, and lived inside
//! `file_offer` — where every line of it is about a
//! *remote read* and not one is about a *file*. The moment a second consumer
//! appeared (`feed_peer`, reading a followed publisher's
//! feed off their live tree) the choice was to copy it or to move it, and C15's
//! rule says which: **one expression, call sites gated against it.** The
//! precedent is EMBED's payload union, which was implemented once under
//! `content_site::format::AssetPayload` (now `site_format`) with a comment claiming the factoring
//! the code did not have. *A comment claiming a factoring is not the
//! factoring* — so this is the extraction made at the moment a second caller
//! proved the boundary, rather than a standalone rename.
//!
//! **Transport-immaterial by construction.** Every call goes through
//! [`DispatchHandle`], which dispatches over whatever pooled connection reaches
//! the target — a WebRTC data channel exactly as readily as a WebSocket or the
//! in-process memory transport a native gate stands up. There is no branch on
//! transport in this file and there must never be one. It is **arm-agnostic**
//! for the same reason: the handle branches on Direct/Worker once, in one file,
//! and nothing here knows which arm it is on.
//!
//! ## The four outcomes, and why they are four
//!
//! [`read_entity_at`] is the whole read surface, and its result is
//! [`RemoteReadError`] plus `Ok(None)` — **four facts that must not merge**:
//!
//! | | Means | What it licenses you to say |
//! |---|---|---|
//! | `Ok(Some(e))` | 200 | here it is |
//! | `Ok(None)` | 404 | **they do not have this** |
//! | `Err(NotShared)` | 403 | they have it and have not shared it with you |
//! | `Err(Faulted)` | any other status | their peer answered with a fault |
//! | `Err(Unreachable)` | transport, after the establish ladder | we could not reach them |
//! | `Err(NoOpenLink)` | `503 no_open_connection`, through an [open-only](DispatchHandle::open_only) handle | no link was open and none was opened: **nothing was asked** |
//!
//! **Folding 403 into `Ok(None)` is the defect this table exists to refuse**,
//! and it is AP54's wrong sentence with a shorter fuse: a reader told *"this
//! publisher has posted nothing"* about a publisher who has posted plenty and
//! simply has not granted them the prefix will go and look at the publisher,
//! which is the one place the problem is not. The default connection grants
//! (`default_connection_grants`, `core/capability`) cover `system/tree:get` at
//! `system/type/*` and `system/handler/*` **and nothing else**, so a 403 is the
//! *expected* answer for any app-tier path the author has not shared —
//! i.e. this is the common case, not the exotic one.
//!
//! Same reason `Unreachable` and `Faulted` stay apart: *nobody answered* and
//! *somebody answered with a fault* send a person to different places, which is
//! the split `deployment_config::read_document` already carries one tier down.

use entity_capability::ResourceTarget;
use entity_ecf::{to_ecf, Value};
use entity_entity::Entity;
use entity_handler::ExecuteOptions;

use crate::dispatch_handle::DispatchHandle;
use crate::error::DispatchError;

/// How many times a **remote** dispatch is retried while a path is still being
/// established, and how long to wait between tries. See [`remote_execute`].
pub(crate) const ESTABLISH_TRIES: usize = 10;
pub(crate) const ESTABLISH_GAP_MS: u32 = 1_000;

/// Scope one dispatch to a single resource path.
pub fn resource_opts(target: &str) -> ExecuteOptions {
    ExecuteOptions {
        resource: Some(ResourceTarget {
            targets: vec![target.to_string()],
            exclude: vec![],
        }),
        ..Default::default()
    }
}

/// The params entity for an operation that takes none.
pub fn empty_params() -> Entity {
    Entity::new("system/empty", to_ecf(&Value::Null)).expect("system/empty Null is well-formed")
}

/// One remote dispatch, retried while the transport error looks like "there is
/// no path *yet*".
///
/// **This is not defensive padding — it is the caller's half of §7.2.1.** The
/// §6.5 establisher runs exactly ONE negotiation per consultation and never
/// retries it (`caller_owns_retry`, structural in `main_thread_establish.rs`),
/// so a first cross-peer dispatch between two peers that have only ever met by
/// name reliably arrives before any channel exists: the ladder consults, the
/// negotiation loses the race (`no live path … sdp_exchange=INCOMPLETE`), and a
/// one-shot caller reports "no transport profile for peer" — which reads like
/// the peer is unreachable when the truth is "ask again in a second".
///
/// Chat never had to think about this because its 5 Hz delivery poll *is* the
/// retry (the A3 finding: the poll is load-bearing). The transfer verbs were
/// the first genuinely one-shot §10.3 caller here, and they failed on exactly
/// that — measured, in `e2e-webrtc-file`, before this existed. A feed read is
/// the second, and it inherits the fix rather than rediscovering it.
///
/// Bounded on purpose, and bounded *here* rather than by adding app-tier "how
/// many times has §6.5 failed" state: the per-peer consultation backoff lives
/// one layer down in `core/peer` and is keyed correctly; a second counter in
/// the app is how `connection_health` happened. Ten tries at a second apart is
/// well inside the free-consultation window a healthy meet uses.
///
/// A returned `HandlerResult` — **including a 403 or 404 — is an answer** and
/// is never retried; only a transport `Err` is, and never the open-only refusal
/// ([`DispatchError::is_no_open_link`]): it is returned at once.
pub async fn remote_execute(
    dispatch: &DispatchHandle,
    handler_uri: String,
    operation: String,
    params: Entity,
    opts: ExecuteOptions,
) -> Result<entity_handler::HandlerResult, DispatchError> {
    let mut attempt = 0;
    loop {
        if attempt > 0 {
            crate::dispatch_handle::delay_ms(ESTABLISH_GAP_MS).await;
        }
        attempt += 1;
        match dispatch
            .execute(
                handler_uri.clone(),
                operation.clone(),
                params.clone(),
                opts.clone(),
            )
            .await
        {
            Ok(result) => return Ok(result),
            // ⛔ The handle may not open a connection and none was open: asking again asks
            // nobody again, and ten of them would read as *unreachable* (`B-352`).
            Err(e) if e.is_no_open_link() => return Err(e),
            Err(e) => {
                tracing::debug!(
                    "remote-read: {handler_uri} {operation} attempt {attempt} failed: {e}"
                );
                if attempt == ESTABLISH_TRIES {
                    return Err(DispatchError::Unreachable {
                        attempts: ESTABLISH_TRIES,
                        last: Box::new(e),
                    });
                }
            }
        }
    }
}

/// The phrase every [`remote_execute`] give-up carries, for the person reading it. ⛔ **Code tests the
/// variant** ([`DispatchError::Unreachable`], [`RemoteReadError::is_unreachable`]): a caller that goes
/// on asking the same peer after one has paid the ten tries again for each ask (`B-200` 2).
pub const NO_PATH: &str = "no path to the peer was established";

/// Did this remote dispatch give up for want of a path to the peer? **Read off the sentence**, so
/// only for a failure that reaches us as one: `entity-sdk-files`' `folder_sync::Failure::of_reason`,
/// over `revision:pull`'s message, is the last caller, and it waits on the kernel typing that
/// operation's causes (entity-browser-rust `K-87`). Everything else tests a variant.
pub fn is_unreachable(why: &str) -> bool {
    why.contains(NO_PATH)
}

/// The sentence [`RemoteReadError::NoOpenLink`] carries, for the person reading it. ⛔ Code tests the
/// variant ([`RemoteReadError::is_no_open_link`]), never this text (`CR-09g-5`).
const NO_OPEN_LINK: &str = "no connection to the peer was open, and this read opens none";

/// Why a remote read did not return an entity — **never why it returned none.**
///
/// Absence is `Ok(None)` and is an ordinary fact; everything here is a failure
/// to *look*. See the module doc's table for what each licenses you to say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoteReadError {
    /// 403. They hold this path and have not granted it to us.
    NotShared { path: String },
    /// Any other non-2xx. Their peer answered, with a fault.
    Faulted { status: u32, path: String },
    /// The dispatch never landed. After the establish ladder, `detail` is
    /// [`DispatchError::Unreachable`]; a one-shot read's single failure is not
    /// ([`Self::is_unreachable`]).
    Unreachable { detail: DispatchError },
    /// ⭐ **Nothing was asked** (`B-343`): the dispatch went through an
    /// [open-only](DispatchHandle::open_only) handle, no session with `peer` was
    /// open, and the kernel opened none (`503 no_open_connection`, `SDK-OPERATIONS` §12.6).
    /// Never *unreachable*: nobody tried to reach them, and a caller that
    /// reconnected on it would dial on a timer's behalf.
    NoOpenLink { peer: String },
    /// A 2xx whose body could not be read as what was asked for — a listing
    /// that does not decode. ⛔ Never *nothing there*: a caller that read it as
    /// an empty listing would act on an absence nobody established (`D27`).
    Malformed { path: String, detail: String },
}

impl RemoteReadError {
    /// ⭐ **Did the read give up for want of a path to the peer?** The establish
    /// ladder ran out ([`DispatchError::Unreachable`]). A one-shot read that failed
    /// once has not established that, and is not this.
    pub fn is_unreachable(&self) -> bool {
        matches!(self, RemoteReadError::Unreachable { detail } if detail.is_unreachable())
    }

    /// ⭐ **Was the read not made**, because no link was open and the handle opens none?
    pub fn is_no_open_link(&self) -> bool {
        matches!(self, RemoteReadError::NoOpenLink { .. })
    }

    /// The one-word label for this outcome, so a gate can assert the four are
    /// four without asserting on a whole sentence a translator may move.
    pub fn kind(&self) -> &'static str {
        match self {
            RemoteReadError::NotShared { .. } => "not-shared",
            RemoteReadError::Faulted { .. } => "faulted",
            RemoteReadError::Unreachable { .. } => "unreachable",
            RemoteReadError::Malformed { .. } => "malformed",
            RemoteReadError::NoOpenLink { .. } => "no-open-link",
        }
    }
}

impl std::fmt::Display for RemoteReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RemoteReadError::NotShared { path } => write!(
                f,
                "this peer has not shared {path} with you — they are reachable, \
                 so this is a permission they have not granted, not an outage"
            ),
            RemoteReadError::Faulted { status, path } => {
                write!(f, "this peer answered with status {status} for {path}")
            }
            RemoteReadError::Unreachable { detail } => {
                write!(f, "could not reach this peer: {detail}")
            }
            RemoteReadError::Malformed { path, detail } => {
                write!(
                    f,
                    "this peer answered for {path}, and the answer could not be read: {detail}"
                )
            }
            RemoteReadError::NoOpenLink { peer } => write!(f, "{NO_OPEN_LINK} ({peer})"),
        }
    }
}

/// What a status code means for a remote read. **Pure, and separated from the
/// dispatch for exactly the charter's reason:** the only other way to reach this
/// mapping is to stand up two peers and get a real peer to refuse you.
///
/// ⚠ **The original reason — *"under today's posture (`debug_open_grants`) no
/// peer here refuses anything, so every arm but one would be unreachable"* — is
/// RETIRED** (`I-1` on the browser arms, `B-107` on the desktop backend; both
/// now enforce, so a two-peer refusal is reachable). **The separation still
/// stands on the charter's reason alone**, which is the stronger one and was
/// always the first clause: a pure decision is gated by `make test` on both
/// arms, cheaply, and does not need a transport to be exercised.
///
/// It is also the **one** expression of the mapping: [`read_entity_at`] and
/// [`list_keys_at`] had the identical four-arm match, which is the shape where
/// one of them grows a case and the other does not (C15).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadOutcome {
    /// 2xx — the peer served it.
    Served,
    /// 404 — the peer does not have this. An ordinary fact, never an error.
    Absent,
    /// Anything else — a failure to look, with its own word.
    Refused(RemoteReadError),
}

/// [`classify`], knowing one more thing a status alone cannot say: a `503` whose
/// code is `no_open_connection` is the kernel declining to dial for an
/// [open-only](DispatchHandle::open_only) dispatch, so nothing reached `peer`
/// ([`RemoteReadError::NoOpenLink`]). Every other answer is [`classify`]'s.
pub fn outcome(result: &entity_handler::HandlerResult, path: &str, peer: &str) -> ReadOutcome {
    if is_no_open_connection(result) {
        return ReadOutcome::Refused(RemoteReadError::NoOpenLink {
            peer: peer.to_string(),
        });
    }
    classify(result.status, path)
}

/// ⭐ **Is this answer the kernel declining to dial** for an [open-only](DispatchHandle::open_only)
/// dispatch — `503` whose error code is `no_open_connection` (`SDK-OPERATIONS` §12.6)? Then nothing
/// reached the peer. The one test, for [`outcome`] and for every walk that reads a `HandlerResult`
/// itself (`entity-sdk-files`' `HoldError::NoOpenLink`); another `503` is the peer's fault.
pub fn is_no_open_connection(result: &entity_handler::HandlerResult) -> bool {
    result.status == entity_handler::STATUS_UNAVAILABLE
        && entity_handler::decode_error_entity(&result.result)
            .and_then(|(code, _)| code)
            .is_some_and(|code| code == entity_handler::CODE_NO_OPEN_CONNECTION)
}

/// A dispatch that did not land, as a read's failure: the kernel's open-only refusal is
/// [`RemoteReadError::NoOpenLink`] whichever way it arrives, anything else
/// [`RemoteReadError::Unreachable`].
fn not_landed(peer: &str, detail: DispatchError) -> RemoteReadError {
    if detail.is_no_open_link() {
        RemoteReadError::NoOpenLink {
            peer: peer.to_string(),
        }
    } else {
        RemoteReadError::Unreachable { detail }
    }
}

/// The mapping. See [`ReadOutcome`] for why this is not inline.
pub fn classify(status: u32, path: &str) -> ReadOutcome {
    match status {
        200..=299 => ReadOutcome::Served,
        404 => ReadOutcome::Absent,
        403 => ReadOutcome::Refused(RemoteReadError::NotShared {
            path: path.to_string(),
        }),
        status => ReadOutcome::Refused(RemoteReadError::Faulted {
            status,
            path: path.to_string(),
        }),
    }
}

/// Read one entity out of `peer`'s tree at the **fully qualified** `path`.
///
/// This is the live-transport twin of a signed-root `resolve`: same key space,
/// different authority. A published tree is **root-anchored** — the publisher's
/// signature over a trie is what makes a stranger's origin safe to fetch from.
/// A live read is **connection-anchored**: the kernel authenticated this peer id
/// at the handshake (a canonical Ed25519 peer id embeds its own key), so the
/// bytes came from the author by construction and there is no root to check
/// them against, nor any need for one — *asking the author to prove they are
/// themselves is what the handshake already did.*
///
/// **What this does NOT weaken:** anything carrying its own detached signature
/// is still verified independently of the transport. `FEED-R4` attribution runs
/// on entities, so a feed read over a live link is attributed exactly as one
/// over HTTP, by the same code.
pub async fn read_entity_at(
    dispatch: &DispatchHandle,
    peer: &str,
    path: &str,
) -> Result<Option<Entity>, RemoteReadError> {
    let result = remote_execute(
        dispatch,
        format!("entity://{peer}/system/tree"),
        "get".to_string(),
        empty_params(),
        resource_opts(path),
    )
    .await
    .map_err(|detail| not_landed(peer, detail))?;

    match outcome(&result, path, peer) {
        ReadOutcome::Served => Ok(Some(result.result)),
        ReadOutcome::Absent => Ok(None),
        ReadOutcome::Refused(e) => Err(e),
    }
}

/// [`read_entity_at`] with **one** attempt and no establish ladder — for a
/// check whose failure the very next call answers anyway (`folder_sync`'s hold
/// before a pull). The ladder's retries cost seconds per sync with the peer
/// away, measured: a two-peer gate went 1.8 s → 10.8 s through it.
pub async fn read_entity_once(
    dispatch: &DispatchHandle,
    peer: &str,
    path: &str,
) -> Result<Option<Entity>, RemoteReadError> {
    let result = dispatch
        .execute(
            format!("entity://{peer}/system/tree"),
            "get".to_string(),
            empty_params(),
            resource_opts(path),
        )
        .await
        .map_err(|detail| not_landed(peer, detail))?;
    match outcome(&result, path, peer) {
        ReadOutcome::Served => Ok(Some(result.result)),
        ReadOutcome::Absent => Ok(None),
        ReadOutcome::Refused(e) => Err(e),
    }
}

/// The child names of a `system/tree` listing, **strictly**: a listing that
/// does not decode is [`RemoteReadError::Malformed`], never an empty list. The
/// one decode for every listing read here — local or remote, files or feed.
pub fn listing_keys(listing: &Entity, prefix: &str) -> Result<Vec<String>, RemoteReadError> {
    Ok(listing_children(listing, prefix)?
        .into_iter()
        .map(|c| c.name)
        .collect())
}

/// One child of a `system/tree` listing, with the two facts the listing
/// already carries about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListingChild {
    /// The child's own segment, relative to the listed prefix.
    pub name: String,
    /// Something is bound at exactly this path (the listing's `hash`).
    pub bound: bool,
    /// Something is bound under this path.
    pub has_children: bool,
}

/// [`listing_keys`], keeping what the listing says about each child — so a
/// reader can tell a directory from a record **without a round trip per
/// child** (`B-226`). A name listed twice keeps both facts.
pub fn listing_children(
    listing: &Entity,
    prefix: &str,
) -> Result<Vec<ListingChild>, RemoteReadError> {
    let mut out: Vec<ListingChild> = Vec::new();
    for e in entity_sdk::decode_tree_listing(listing).map_err(|e| RemoteReadError::Malformed {
        path: prefix.to_string(),
        detail: e.to_string(),
    })? {
        if e.name.is_empty() {
            continue;
        }
        match out.iter_mut().find(|c| c.name == e.name) {
            Some(c) => {
                c.bound |= e.hash.is_some();
                c.has_children |= e.has_children;
            }
            None => out.push(ListingChild {
                name: e.name,
                bound: e.hash.is_some(),
                has_children: e.has_children,
            }),
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

/// List the immediate child key **names** bound under `prefix` in `peer`'s tree.
///
/// `prefix` must be fully qualified and end in `/` — a trailing slash is what
/// makes `system/tree:get` answer with a `system/tree/listing` rather than with
/// the entity at that exact key.
///
/// **404 is an empty list, not an error.** A prefix with nothing under it and a
/// prefix that exists and is empty are the same fact to every caller here: the
/// peer has bound nothing there. A **403 is still an error**, for the module
/// doc's reason — *they have not shared this* must never arrive as *they have
/// nothing*.
pub async fn list_keys_at(
    dispatch: &DispatchHandle,
    peer: &str,
    prefix: &str,
) -> Result<Vec<String>, RemoteReadError> {
    debug_assert!(
        prefix.ends_with('/'),
        "a listing prefix needs its trailing slash"
    );
    let result = remote_execute(
        dispatch,
        format!("entity://{peer}/system/tree"),
        "get".to_string(),
        empty_params(),
        resource_opts(prefix),
    )
    .await
    .map_err(|detail| not_landed(peer, detail))?;

    match outcome(&result, prefix, peer) {
        ReadOutcome::Served => listing_keys(&result.result, prefix),
        ReadOutcome::Absent => Ok(Vec::new()),
        ReadOutcome::Refused(e) => Err(e),
    }
}

/// [`list_keys_at`], keeping each child's two facts ([`listing_children`]).
pub async fn list_children_at(
    dispatch: &DispatchHandle,
    peer: &str,
    prefix: &str,
) -> Result<Vec<ListingChild>, RemoteReadError> {
    debug_assert!(
        prefix.ends_with('/'),
        "a listing prefix needs its trailing slash"
    );
    let result = remote_execute(
        dispatch,
        format!("entity://{peer}/system/tree"),
        "get".to_string(),
        empty_params(),
        resource_opts(prefix),
    )
    .await
    .map_err(|detail| not_landed(peer, detail))?;
    match outcome(&result, prefix, peer) {
        ReadOutcome::Served => listing_children(&result.result, prefix),
        ReadOutcome::Absent => Ok(Vec::new()),
        ReadOutcome::Refused(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// **Every outcome has its own word, and there are exactly three.**
    ///
    /// The count is asserted so a fourth cannot quietly reuse one of these —
    /// the same shape as `every_hydration_outcome_has_its_own_word`. Absence is
    /// deliberately not in this enum: it is `Ok(None)`, because *"they do not
    /// have it"* is not a failure to look and folding it in here is exactly the
    /// merge the module doc refuses.
    #[test]
    fn every_remote_read_failure_has_its_own_word() {
        let all = [
            RemoteReadError::NotShared {
                path: "/p/app/feed/index".into(),
            },
            RemoteReadError::Faulted {
                status: 502,
                path: "/p/app/feed/index".into(),
            },
            RemoteReadError::Unreachable {
                detail: DispatchError::worker("no route".into()),
            },
            RemoteReadError::Malformed {
                path: "/p/app/feed/".into(),
                detail: "no `entries`".into(),
            },
            RemoteReadError::NoOpenLink { peer: "P".into() },
        ];
        let kinds: std::collections::BTreeSet<_> = all.iter().map(|e| e.kind()).collect();
        assert_eq!(kinds.len(), all.len(), "two outcomes share a word");
        assert_eq!(
            all.len(),
            5,
            "a sixth outcome needs its own word and its own row here"
        );
        // Nothing asked is never an outage, or a caller reconnects on a timer's behalf.
        assert!(all[4].is_no_open_link() && !all[4].is_unreachable());
        // One failed attempt is not an established absence of a path: only the ladder's give-up is.
        assert!(!all[2].is_unreachable() && !all[2].is_no_open_link());
        let gave_up = RemoteReadError::Unreachable {
            detail: DispatchError::Unreachable {
                attempts: ESTABLISH_TRIES,
                last: Box::new(DispatchError::worker("no route".into())),
            },
        };
        assert!(gave_up.is_unreachable() && is_unreachable(&gave_up.to_string()));

        // The sentences differ too, and the one that matters most is that a
        // refusal never reads as an outage.
        let not_shared = all[0].to_string();
        assert!(
            not_shared.contains("not shared"),
            "a 403 must say so: {not_shared}"
        );
        assert!(
            !not_shared.contains("could not reach"),
            "a permission is not an outage: {not_shared}"
        );
    }

    /// **A 403 is a REFUSAL and a 404 is an ABSENCE, and the whole point is that
    /// they do not merge.** Folding the first into the second is the defect this
    /// module exists to refuse: it renders *"they have not shared their feed with
    /// you"* as *"this publisher has posted nothing"*, which sends a reader to
    /// look at the publisher — the one place the problem is not.
    ///
    /// ⚠ **Gated here, as a pure decision, and that is still the right level** —
    /// but the reason recorded here was *"under today's posture no peer refuses
    /// anything (`debug_open_grants`), so a two-peer gate would be a test that
    /// cannot fail"*, and **that is no longer true.** Both arms enforce (`I-1`;
    /// `B-107` for the desktop backend), and the gate it cited has itself been
    /// inverted — `the_live_read_needs_no_grant_today` is now
    /// `feed_peer::live_tests::a_path_nothing_shared_is_refused_not_reported_absent`.
    /// ⇒ a two-peer gate **would** fail today, and a refusal arm over a real
    /// transport is now worth having somewhere; it is not needed *here*, because
    /// what this test covers is the mapping, not the dispatch.
    /// ⛔ A listing that does not decode is `Malformed`, never an empty list —
    /// the shape `backend_auth::parse_listing_keys` has, and these reads used.
    /// Falsify: decode with `parse_listing_keys`; the wrong-type case is `Ok([])`.
    #[test]
    fn a_listing_that_does_not_decode_is_malformed_never_empty() {
        let not_a_listing = Entity::new(
            "app/whatever",
            entity_ecf::to_ecf(&ciborium::Value::Map(vec![])),
        )
        .unwrap();
        assert_eq!(
            listing_keys(&not_a_listing, "/p/x/").unwrap_err().kind(),
            "malformed"
        );
        let no_entries = Entity::new(
            entity_types::TYPE_TREE_LISTING,
            entity_ecf::to_ecf(&ciborium::Value::Map(vec![(
                ciborium::Value::Text("count".into()),
                ciborium::Value::Integer(0.into()),
            )])),
        )
        .unwrap();
        assert_eq!(
            listing_keys(&no_entries, "/p/x/").unwrap_err().kind(),
            "malformed"
        );
        let empty = Entity::new(
            entity_types::TYPE_TREE_LISTING,
            entity_ecf::to_ecf(&ciborium::Value::Map(vec![(
                ciborium::Value::Text("entries".into()),
                ciborium::Value::Map(vec![]),
            )])),
        )
        .unwrap();
        assert_eq!(
            listing_keys(&empty, "/p/x/"),
            Ok(Vec::new()),
            "an empty prefix is still an empty listing"
        );
    }

    #[test]
    fn a_refusal_and_an_absence_are_different_answers() {
        let p = "/PEER/app/feed/index";
        assert_eq!(classify(200, p), ReadOutcome::Served);
        assert_eq!(
            classify(404, p),
            ReadOutcome::Absent,
            "404 is an ordinary absence"
        );
        assert_eq!(
            classify(403, p),
            ReadOutcome::Refused(RemoteReadError::NotShared { path: p.into() }),
            "a 403 must NOT arrive as an absence"
        );
        assert_eq!(
            classify(502, p),
            ReadOutcome::Refused(RemoteReadError::Faulted {
                status: 502,
                path: p.into()
            }),
            "a fault is not a permission and not an absence"
        );
        // A 2xx that is not literally 200 is still served — a reader that
        // matched `200` alone would treat a 204 as a fault.
        assert_eq!(classify(204, p), ReadOutcome::Served);
    }

    /// ⭐ `B-343`: the kernel's refusal for an open-only dispatch is *nothing was asked*, and only
    /// that refusal: another `503` is still their peer's fault. Falsify: `outcome` = `classify`.
    #[test]
    fn a_dispatch_that_may_not_dial_and_found_no_link_asked_nothing() {
        let p = "/PEER/app/feed/index";
        assert_eq!(
            outcome(
                &entity_handler::no_open_connection_result("PEER"),
                p,
                "PEER"
            ),
            ReadOutcome::Refused(RemoteReadError::NoOpenLink {
                peer: "PEER".into()
            }),
        );
        let other_503 = entity_handler::HandlerResult::error(
            entity_handler::STATUS_UNAVAILABLE,
            entity_handler::error_entity("rate_limited", "try later"),
        );
        assert_eq!(
            outcome(&other_503, p, "PEER"),
            ReadOutcome::Refused(RemoteReadError::Faulted {
                status: 503,
                path: p.into()
            })
        );
    }
}
