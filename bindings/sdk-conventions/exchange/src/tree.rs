//! ⭐ **Reading a prefix of some peer's tree — the transport every kept kind shares** (`DESIGN-2026-12-08-j`
//! step 2). [`TreeSource`] is `key → Option<Entity>` (plus a listing and a blob), relative to one peer;
//! [`PeerTreeSource`] reads it over a live connection to that peer. The feed reads its index and entries
//! through it (and `published-host`'s signed origin implements the same trait); a conversation reads a
//! member's messages prefix. Moved here from `feed-host` (`TreeSource`, `PeerTreeSource`) when chat became
//! its second consumer; the history below was written for the feed and is true of every reader.
//!
//! ## The live transport (written as `feed_peer`, 2026-09-11)
//!
//! The same read [`OriginFeedSource`](crate::origin::OriginFeedSource)
//! performs against a published origin, performed instead against the peer
//! whose feed it is, over whatever transport reaches them.
//!
//! ## "It is just the transport" is three-quarters true, and the rest is the point
//!
//! Measured 2026-09-11 **before** this module was written, because the claim is
//! the kind that is cheap to believe and expensive to be wrong about.
//!
//! **1. The key space is identical — and that is not a coincidence, it is what
//! publishing *is*.** [`index_head_path`](crate::records::index_head_path) and
//! [`index_head_key`](crate::records::index_head_key) are one expression
//! (`path = "/{peer}" + "/" + key`), and the same holds for pages, entries and
//! signatures. A publish is a **projection of the tree**
//! (`REFERENCE-PUBLISHING-PIPELINE` §0.1), so the key a signed-root consumer
//! resolves and the path a live reader dispatches at are the same string with a
//! peer segment on the front. Nothing had to be invented for this module to
//! address anything.
//!
//! **2. The reader was already abstracted at the right level.** [`TreeSource`]
//! is `key → Option<Entity>`, async, boxed — so a live source is an `impl`, not
//! a redesign, and [`read_feed`](crate::read::read_feed) with its whole
//! `FEED-R4` attribution walk runs unchanged. It was *nearly* not: the trait
//! shipped **synchronous**, shaped by a test double that always had the answer
//! in hand, and no real source ever does. That was fixed the day before this
//! module needed it — `a_source_that_answers_later_is_still_a_source` is the
//! gate, and this is the implementation that proves it was the right shape.
//!
//! **3. The authority model is genuinely different, and both are sound.** A
//! published tree is **root-anchored**: the publisher's signature over a trie is
//! what makes a stranger's CDN safe to fetch from. A live read is
//! **connection-anchored**: the kernel authenticated this peer id at the
//! handshake, so the bytes came from the author by construction. Neither is
//! weaker; they answer *"why do I believe these are their bytes"* by different
//! routes. **A live source that also tried to root-anchor would be asking the
//! author to prove they are themselves** — and would fail, because a peer's live
//! tree carries no published root and need not. What is *unchanged* is the part
//! that does not depend on either: `FEED-R2`'s per-entry detached signature is
//! verified here exactly as over HTTP, by the same code, so attribution is a
//! property of the entry and not of how it arrived.
//!
//! **4. The real asymmetry is AUTHORIZATION, and it is not transport at all.**
//! An origin publish is public by construction. A live read is, *by the kernel's
//! default*, denied: `default_connection_grants` (`core/capability`) grants
//! `system/tree:get` at `system/type/*` and `system/handler/*` and nothing else,
//! so `/{author}/app/feed/index` comes back **403** until the author grants it.
//!
//! ⭐⭐ **AND THAT IS NOW THE POSTURE THAT ACTUALLY RUNS, ON BOTH ARMS.** What
//! stood here described the opposite and was correct when written: the SDK
//! overrode the kernel default, `PeerManager::with_keypair_and_optional_connector`
//! built every peer with `debug_open_grants: true`, and a probe at three paths —
//! an app-private one, a granted one and `system/peer/keys` — got **no 403 at
//! all**. Two changes retired it, and the sentence is deleted with them rather
//! than left standing (`AP89`):
//!   · **`I-1`** (`entity-core-rust`, their `ROUTING-2026-11-07-b`)
//!     removed `debug_open_grants: true` from all four `PeerManager`
//!     constructors — *"Core §4.4 makes a debug posture the operator's choice,
//!     never an SDK default."* The browser arms enforce.
//!   · **`B-107`** (2026-11-10) inverted the desktop backend's default, which was
//!     the last peer in this product still handing out `handlers:["*"]`.
//!
//! ⇒ **A peer you are connected to can read what you have granted it and
//! nothing else**, and the live feed read needs a grant.
//!
//! ✅ **AND THE PRODUCT NOW AUTHORS ONE — `B-110`, 2026-11-10.** The sentence
//! here used to say *"'share my feed with you' having no product act is now a
//! missing feature"*, and that is the feature: a post applies the disclosure
//! default ([`crate::records::feed_disclosure`]), which publishes `Share::feed` —
//! `Audience::Public`, the operator's ruling that a feed is *designed to be
//! public browsable* while the capability system requires nothing of the sort,
//! so the person decides and the default is one row they can take back. The
//! reconcile
//! (`share::ShareSync`) turns it into the capability entry.
//! [`the_products_own_feed_share_authorizes_a_strangers_live_read`] is the gate
//! with no hand on the wheel; the per-peer [`share_feed_with`] helper stays for
//! the gates that want a *named* reader and no `default` key.
//!
//! **What none of this changed is the reader**, and that is the useful part:
//! `ShareTarget::Prefix(feed_prefix(author))` produces exactly the grant this
//! read needs (`system/tree` + `system/content`, `get` + `list`, scoped to the
//! subtree). **So "publish my feed" and "share my feed with you" really are the
//! same act over two transports**, and both are enforced now.
//!
//! The consequence is one line of code and one sentence of copy: a 403 must
//! never render as *"this publisher has posted nothing"*. See
//! `remote_read` (the app's `adapters::entity::remote_read`)'s table — and it is the **common** case
//! now rather than an unreachable one, which is why the refusal above carries
//! *"they are reachable, so this is a permission they have not granted, not an
//! outage."*
//!
//! ## ⚠ The finding that made this more than a transport swap
//!
//! **The feed index does not exist in the live tree. It is a publish artifact.**
//! Measured, not inferred: `index_head_path` and `index_page_path` — the
//! absolute tree paths — are referenced by **nothing in this crate but their own
//! unit test**. [`feed_ingest`](crate::records::feed_ingest) binds entries at
//! `app/feed/entries/{hex}` and writes no index;
//! [`plan_index`](crate::records::feed_publish::plan_index) builds the head and pages
//! **at publish time** and writes them into the out-dir only.
//!
//! So a live reader that only resolved keys would ask a peer with a perfectly
//! good feed for `app/feed/index`, get a 404, and report *"this author has no
//! feed"*. **The transport was never the missing piece.**
//!
//! This module takes §4.3 rule 6's own way out — *"a reader that cannot fetch
//! \[the index] falls back to **enumerating the prefix** — slower, same
//! answer"* — which is implementable here and was not on the HTTP path as
//! `read_feed` was written. [`entry_prefix`](crate::records::entry_prefix)'s doc
//! says outright that it exists *"so §4.3 rule 6's fallback has something to
//! enumerate"*; this is the first consumer of that sentence.
//!
//! **Two bounds, stated rather than discovered later.** The prefix is **ours,
//! not the convention's** (§2: *"the cross-impl contract is the type tag, not
//! the path"*), so enumeration reads a publisher running this implementation and
//! is not a cross-impl mechanism — `A-38` is the routed question and this does
//! not answer it. And **the authored order is not recoverable from a prefix**:
//! §4.5 makes order authored and the index is what carries it, so the fallback
//! sorts by `feed_tree::sort_key` (native-only), the same
//! `(created_at, content_hash)` total order the author's own publisher uses.
//! That is the best reconstruction available and it is **a reconstruction** —
//! which is why the walk reports which arm it took rather than presenting the
//! two as interchangeable.
//!
//! ## What is NOT here
//!
//! **No durable copy.** Nothing this reader fetches is written down, so D24 does
//! not engage — the same bound [`feed_fetch`](crate::records::feed_fetch) states. When it
//! does, the analysis is not one answer for the whole feed: the head and pages
//! are fixed-key and **mutable**, an entry is keyed by its own content hash and
//! cannot go stale, and a signature is keyed by the *target's* hash and **looks**
//! content-addressed while being mutable.
//!
//! **No pointer bodies over the wire.** A post whose body took EMBED §3's
//! pointer arm (over 16 KiB) names a blob in the author's content store. The
//! bytes are there — `feed_ingest` seeds them through `Peers::seed_content_kept`, and
//! `system/content:get` resolves **by hash, not by namespace** (the namespace is
//! the capability scope; `handle_get` looks the hash up in a flat store) — so the
//! walk is `file_offer::pull_offer` (the app's `domain::files::file_offer::pull_offer`)'s, one
//! consumer over. It is not wired, so a pointer body renders as an entry whose
//! text did not resolve rather than as a failure of the read.

use std::cell::RefCell;
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;

use entity_entity::Entity;
use entity_hash::Hash;

use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_dispatch::remote_read::{list_keys_at, read_entity_at, RemoteReadError};
use entity_sdk_port::port::Renewing;

/// ⭐ **Why a [`TreeSource`] could not look** — a failure, never an absence (`Ok(None)` is that).
///
/// A live peer's read keeps its typed [`RemoteReadError`], so a caller asks the variant
/// ([`Self::is_no_open_link`], [`Self::is_unreachable`]) and never the sentence (`CR-09g-5`). It
/// was a `String`, and the chat and feed legs told *nothing was asked* from *we could not reach
/// them* by matching English. Every other source (an origin over HTTP, a mirror, the held tree)
/// says why in words. [`Display`](std::fmt::Display) is the text a `String` carried before.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceError {
    /// A live peer's read failed: [`PeerTreeSource`]'s outcome, typed.
    Remote(RemoteReadError),
    /// Any other source's failure, in words.
    Other(String),
}

impl SourceError {
    /// Was the read not made, because no link was open and the handle opens none?
    pub fn is_no_open_link(&self) -> bool {
        matches!(self, SourceError::Remote(e) if e.is_no_open_link())
    }

    /// Did the read give up for want of a path to the peer (the establish ladder ran out)?
    pub fn is_unreachable(&self) -> bool {
        matches!(self, SourceError::Remote(e) if e.is_unreachable())
    }
}

impl std::fmt::Display for SourceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SourceError::Remote(e) => e.fmt(f),
            SourceError::Other(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for SourceError {}

impl From<RemoteReadError> for SourceError {
    fn from(e: RemoteReadError) -> Self {
        SourceError::Remote(e)
    }
}

impl From<String> for SourceError {
    fn from(why: String) -> Self {
        SourceError::Other(why)
    }
}

impl From<&str> for SourceError {
    fn from(why: &str) -> Self {
        SourceError::Other(why.to_string())
    }
}

/// For a caller whose own error is still a sentence: the text, and the variant ends there.
impl From<SourceError> for String {
    fn from(e: SourceError) -> String {
        e.to_string()
    }
}

/// Why a pointer body's bytes are not in hand. **Three parties, kept apart for
/// AP40's reason:** what a reader may be told, and who could fix it, differ.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlobMiss {
    /// **Ours.** This source does not resolve blobs at all — the defaulted
    /// [`TreeSource::blob_closure`](entity_sdk_exchange::tree::TreeSource::blob_closure) arm. Nobody
    /// looked, so nothing is known about the origin.
    SourceCannot,
    /// **Theirs.** The origin answered and has no such blob. The publisher
    /// committed to a pointer whose closure they do not serve.
    Absent,
    /// **Neither.** We tried to look and could not — transport, not content.
    Failed(String),
}

impl BlobMiss {
    /// A stable key for a gate, never a sentence.
    pub fn key(&self) -> &'static str {
        match self {
            BlobMiss::SourceCannot => "source-cannot",
            BlobMiss::Absent => "absent",
            BlobMiss::Failed(_) => "failed",
        }
    }
}

/// What a reader needs from a tree.
///
/// **Async, and shaped like [`BinSource`](entity_sdk_published::http::BinSource)
/// on purpose** — see the module doc. A boxed `!Send` future, and an owned key,
/// because the future must not borrow `self`: the production implementation
/// clones what it needs and hands back a `JsFuture`.
pub trait TreeSource {
    /// Resolve a peer-relative key. `Ok(None)` is a **genuine absence**, which
    /// `FEED-R4` and §4.3 rule 6 both treat as an ordinary fact; `Err` is a
    /// failure to look, which is a different report.
    fn get(
        &self,
        relative_key: String,
    ) -> Pin<Box<dyn Future<Output = Result<Option<Entity>, SourceError>>>>;

    /// The immediate child key **names** bound under a peer-relative prefix, for
    /// §4.3 rule 6's fallback — *"a reader that cannot fetch \[the index] falls
    /// back to enumerating the prefix."*
    ///
    /// **`Ok(None)` means this source cannot enumerate at all**, which is a
    /// different fact from `Ok(Some(vec![]))` (*it enumerated, and there is
    /// nothing there*) and from `Err` (*it tried and could not look*). Only the
    /// first says *"the fallback is unavailable, so an absent index is
    /// terminal"*.
    ///
    /// **Defaulted, so no existing source changed.** A live peer overrides it —
    /// `system/tree:get` at a trailing-slashed prefix answers with a listing —
    /// and the published arm keeps today's behaviour byte-identical until
    /// somebody implements it. `SignedSession::enumerate` exists and is bounded,
    /// so the HTTP arm *can* adopt this; it is one method, not a redesign. The
    /// reason it has not is `A-38`: the entry prefix is **ours**, not the
    /// convention's (§2 — *"the cross-impl contract is the type tag, not the
    /// path"*), so enumerating it reads a publisher running this implementation
    /// and is not yet a cross-impl mechanism.
    #[allow(clippy::type_complexity)] // the boxed-future shape of a dyn-compatible async trait method; implementors spell the same type
    fn list(
        &self,
        relative_prefix: String,
    ) -> Pin<Box<dyn Future<Output = Result<Option<Vec<String>>, SourceError>>>> {
        let _ = relative_prefix;
        Box::pin(std::future::ready(Ok(None)))
    }

    /// The `system/content` blob a **pointer body** names, **and every chunk it names**, as this
    /// source holds or served them. The reader reassembles them (one rule, in the reader), and a
    /// host that keeps what it read holds these entities by hash (`B-338`): bytes alone cannot be
    /// held under the author's blob hash.
    ///
    /// **`Ok(None)` means this source cannot resolve blobs at all** — *nobody
    /// looked* — which is a different fact from `Err(BlobMiss::Absent)` (*the
    /// origin looked and has none*) and from `Err(BlobMiss::Failed)` (*we tried
    /// and could not*). The same three-state discipline [`Self::list`] carries
    /// one method up, and for the same reason: a reader that cannot tell our
    /// missing capability from the publisher's broken closure files their defect
    /// under ours, or ours under theirs.
    ///
    /// The error type is [`BlobMiss`] rather than `String` precisely so that
    /// distinction survives the call. A `String` would force the caller to sniff
    /// a message for it.
    ///
    /// **Defaulted, so no existing source changed.** It is not decoration: EMBED
    /// §3 caps an inline payload at 16 KiB, so **every post above that is
    /// required to take the pointer arm**, and until this method existed the
    /// reader drew such a post as its authored fallback — its title — while the
    /// bytes sat published and verified at the origin. See
    /// [`BodyBlob`](crate::body::BodyBlob) for the corpus measurement.
    #[allow(clippy::type_complexity)] // the boxed-future shape of a dyn-compatible async trait method; implementors spell the same type
    ///
    /// `relative_key` is the record that names the blob (a feed entry's key): a live source asks
    /// for the bytes **through that record** (CONTENT §4.1, `B-364`), so the grant on the record's
    /// path is the authority. A source that serves by hash ignores it.
    fn blob_closure(
        &self,
        relative_key: String,
        blob: Hash,
    ) -> Pin<Box<dyn Future<Output = Result<Option<Vec<Entity>>, BlobMiss>>>> {
        let _ = (relative_key, blob);
        Box::pin(std::future::ready(Ok(None)))
    }
}

/// A [`TreeSource`] over a live connection to `author`.
///
/// **Owned, not borrowed**, for [`TreeSource`]'s own reason: a boxed future
/// cannot borrow `self`, so everything the read needs is cloned in. That
/// friction is the trait being honest — it is exactly what a `JsFuture`-backed
/// source must do too.
pub struct PeerTreeSource {
    dispatch: DispatchHandle,
    author: String,
    /// One `connect:renew` to the author, spent on the first `NotShared` —
    /// see [`Self::with_renew`]. Shared by every read this source makes, so a
    /// walk renews at most once however many keys it reads.
    renew: Rc<RefCell<Option<Renewing>>>,
    /// One attempt, no establish ladder: see [`Self::dialing`].
    one_shot: bool,
    /// The author's handler that serves the bytes a record here names: see
    /// [`Self::reading_bytes_through`]. `None`: this source cannot resolve blobs.
    bytes_through: Option<&'static str>,
}

impl PeerTreeSource {
    /// Read `author`'s feed over whatever connection reaches them.
    ///
    /// **No key check, deliberately, and this is the one place this source is
    /// laxer than the origin one — because the transport was stricter first.**
    /// `OriginFeedSource::new` refuses an author whose peer id does not embed
    /// its own key, since without it there is nothing to verify a *stranger's
    /// origin* against. Here the peer id is not a verification key we are about
    /// to use, it is the **dispatch target**: the kernel authenticated it at the
    /// handshake, and an id it could not authenticate has no connection for this
    /// source to read over at all. Refusing here would rule out legitimately
    /// connected peers on an Ed448 or legacy-SHA-256 id for a check the
    /// transport already performed.
    ///
    /// `FEED-R4` attribution is unaffected and still runs: it reports
    /// `Unattributed::KeyNotInPeerId` for exactly those ids — *we could not
    /// check* — which is kept apart from *this is not theirs*.
    pub fn new(dispatch: DispatchHandle, author: impl Into<String>) -> Self {
        Self {
            dispatch,
            author: author.into(),
            renew: Rc::new(RefCell::new(None)),
            one_shot: false,
            bytes_through: None,
        }
    }

    /// ⭐ **No link is open, so this read is a dial: one attempt** (B-324 4f). The dispatch ladder
    /// (`remote_read`'s ten tries a second apart) exists for a peer met by name, whose first dispatch
    /// loses the race to its channel; for a peer with no address it is a ~9 s stall per pass, measured.
    /// One attempt still starts an establish, the walk moves on to the author's other legs, and a later
    /// pass finds the link open. With a link open the first attempt answers and the ladder never runs.
    pub fn dialing(mut self) -> Self {
        self.one_shot = true;
        self
    }

    /// ⭐ **A pointer body's bytes, read through the record that names them** (`B-364`, CONTENT
    /// §4.1): [`TreeSource::blob_closure`] asks the author's handler at `pattern` (`app/feed`) for
    /// the blob and its chunks with the record's own path as the resource, so whoever may read the
    /// record may read its bytes, and no content namespace is asked or granted.
    pub fn reading_bytes_through(mut self, pattern: &'static str) -> Self {
        self.bytes_through = Some(pattern);
        self
    }

    /// The same source, holding one `connect:renew` to spend if the author
    /// refuses a read as `NotShared`.
    ///
    /// ⛔ **Why a feed read renews at all:** the feed's grant is the share
    /// `feed_disclosure::apply_default` publishes on the author's FIRST post,
    /// and the kernel unions a peer's grants at the handshake. Meet first,
    /// post second — the order a person does it in — and the reader holds a
    /// handshake grant that predates the share, so every live read is refused
    /// until the connection is renewed (`B-104`'s road; chat, offers and shared
    /// folders each took it). Found by `make preview SCENARIO=full-flow`'s feed
    /// check, red while every native gate here authored the share before the
    /// dial (B-132).
    ///
    /// **One renew per walk, never a loop:** a refusal after the renew is the
    /// answer, and [`crate::records::feed_fetch`]'s backoff re-walks a failed read, so
    /// an author who shares later is still found at the backoff's rate.
    pub fn with_renew(
        dispatch: DispatchHandle,
        author: impl Into<String>,
        renew: Renewing,
    ) -> Self {
        Self {
            dispatch,
            author: author.into(),
            renew: Rc::new(RefCell::new(Some(renew))),
            one_shot: false,
            bytes_through: None,
        }
    }

    /// `key` → the fully qualified tree path. **The whole translation between
    /// the two transports is this one line**, which is the measurement above
    /// made executable.
    fn path_for(&self, relative_key: &str) -> String {
        format!("/{}/{}", self.author, relative_key)
    }
}

impl TreeSource for PeerTreeSource {
    fn blob_closure(
        &self,
        relative_key: String,
        blob: Hash,
    ) -> Pin<Box<dyn Future<Output = Result<Option<Vec<Entity>>, BlobMiss>>>> {
        let Some(pattern) = self.bytes_through else {
            return Box::pin(std::future::ready(Ok(None)));
        };
        let dispatch = self.dispatch.clone();
        let author = self.author.clone();
        let path = self.path_for(&relative_key);
        Box::pin(async move {
            use entity_sdk_content_handler::client::{closure_through, ClosureMiss};
            match closure_through(&dispatch, &author, pattern, &path, &blob).await {
                Ok(closure) => Ok(Some(closure)),
                // Theirs: they answered, and do not serve it.
                Err(ClosureMiss::NotServed) => Err(BlobMiss::Absent),
                Err(other) => Err(BlobMiss::Failed(other.to_string())),
            }
        })
    }

    fn get(
        &self,
        relative_key: String,
    ) -> Pin<Box<dyn Future<Output = Result<Option<Entity>, SourceError>>>> {
        let dispatch = self.dispatch.clone();
        let author = self.author.clone();
        let path = self.path_for(&relative_key);
        let renew = self.renew.clone();
        let one_shot = self.one_shot;
        Box::pin(async move {
            let first = if one_shot {
                entity_sdk_dispatch::remote_read::read_entity_once(&dispatch, &author, &path).await
            } else {
                read_entity_at(&dispatch, &author, &path).await
            };
            // ⭐ **Kept typed** (`SourceError::Remote`): a caller asks the
            // variant, and a reader who is not granted the prefix still reads
            // *why*, because every `RemoteReadError` has its own sentence.
            match first {
                Err(refused @ RemoteReadError::NotShared { .. }) => {
                    if !spend_renew(&renew, &author).await {
                        return Err(refused.into());
                    }
                    read_entity_at(&dispatch, &author, &path)
                        .await
                        .map_err(SourceError::from)
                }
                other => other.map_err(SourceError::from),
            }
        })
    }

    fn list(
        &self,
        relative_prefix: String,
    ) -> Pin<Box<dyn Future<Output = Result<Option<Vec<String>>, SourceError>>>> {
        let dispatch = self.dispatch.clone();
        let author = self.author.clone();
        let path = self.path_for(&relative_prefix);
        let renew = self.renew.clone();
        Box::pin(async move {
            // `Some(...)`, always — **this source can always enumerate**, and an
            // empty listing means the peer has bound nothing under the prefix.
            // Returning `None` for an empty result would say *"I cannot
            // enumerate"* about a successful enumeration, which is the fallback
            // being switched off by an author who has simply posted nothing.
            let listed = match list_keys_at(&dispatch, &author, &path).await {
                Err(refused @ RemoteReadError::NotShared { .. }) => {
                    if !spend_renew(&renew, &author).await {
                        return Err(refused.into());
                    }
                    list_keys_at(&dispatch, &author, &path).await
                }
                other => other,
            };
            listed.map(Some).map_err(SourceError::from)
        })
    }
}
/// Spend the source's one renew, if it still holds it. `true` = renewed, so
/// the refused read is worth one more try. The borrow ends before the await.
async fn spend_renew(renew: &Rc<RefCell<Option<Renewing>>>, author: &str) -> bool {
    let Some(fut) = renew.borrow_mut().take() else {
        return false;
    };
    match fut.await {
        Ok(_) => true,
        Err(why) => {
            tracing::debug!(author, %why, "feed: renew did not run; keeping the refusal");
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use entity_sdk_dispatch::dispatch_handle::DispatchError;

    /// ⭐ `CR-09g-5`: a source's failure is classified by its variant. A sentence that quotes the
    /// no-open-link text or the ladder's phrase is neither, and the text a `String` carried is kept.
    #[test]
    fn a_source_error_is_classified_by_its_variant_and_reads_as_before() {
        let no_link = RemoteReadError::NoOpenLink { peer: "p".into() };
        let quoting: SourceError = no_link.to_string().into();
        assert!(!quoting.is_no_open_link() && !quoting.is_unreachable());
        let typed: SourceError = no_link.clone().into();
        assert!(typed.is_no_open_link() && !typed.is_unreachable());
        assert_eq!(typed.to_string(), no_link.to_string());
        let gave_up: SourceError = RemoteReadError::Unreachable {
            detail: DispatchError::Unreachable {
                attempts: 10,
                last: Box::new(DispatchError::worker("closed".into())),
            },
        }
        .into();
        assert!(gave_up.is_unreachable() && !gave_up.is_no_open_link());
        let quoting_path: SourceError =
            format!("x: {}", entity_sdk_dispatch::remote_read::NO_PATH).into();
        assert!(!quoting_path.is_unreachable());
        assert_eq!(
            String::from(quoting_path),
            format!("x: {}", entity_sdk_dispatch::remote_read::NO_PATH)
        );
    }
}
