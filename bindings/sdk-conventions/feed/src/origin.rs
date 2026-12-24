//! The published legs: an author's feed, and a gatherer's mirror, read at an HTTP origin through the
//! signed root. Moved from the app's `feed_fetch` (B-324 slice 4c); the byte source is the host's.

use std::cell::RefCell;
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;

use entity_entity::Entity;
use entity_hash::Hash;

use entity_sdk_published::http::{BinSource, PollError};
use entity_sdk_published::signed_fetch::{
    Enumeration, EnumerationBudget, PinnedPublisher, SignedFetchError, SignedSession,
};

use crate::body::BlobMiss;
use entity_sdk_exchange::tree::{SourceError, TreeSource};

// ---------------------------------------------------------------------------
// The real source
// ---------------------------------------------------------------------------

/// A [`TreeSource`] over a **published origin**, through the same signed-root
/// client a content site is read with: the manifest, the root signature, the
/// trie walk and the two-hop pointer/blob fetch.
///
/// Generic over [`BinSource`] rather than hardcoding `FetchBinSource`, for the
/// reason the whole reader was split out in the first place — a type that can
/// only be constructed in a browser is a type no `make test` can evaluate. The
/// browser passes `FetchBinSource`; a gate passes a directory.
///
/// **The `Rc`s are the async trait doing its job.** A boxed future cannot borrow
/// `self`, so everything it needs is cloned in — see [`TreeSource`]'s own note.
pub struct OriginFeedSource<B: BinSource + 'static> {
    session: Rc<SignedSession>,
    bin: Rc<B>,
    /// Held because [`TreeSource::blob_closure`] addresses the content store directly —
    /// `{origin}/content/{aa}/{bb}/{hex}` — rather than through the trie. A blob
    /// is hash-addressed and verified against its own address, so it needs the
    /// origin and nothing else the session knows.
    origin: String,
    /// The last verification refusal ([`Self::refused`]).
    refused: Rc<RefCell<Option<String>>>,
}

impl<B: BinSource + 'static> OriginFeedSource<B> {
    /// Pin the author by **peer id**, which is what makes this verifiable
    /// without asking anybody for a key: a canonical Ed25519 peer id embeds its
    /// own public key, so the origin cannot substitute a tree.
    ///
    /// ## `origin` is a parameter, and the first cut had it hardcoded to `""`
    ///
    /// That is not a detail. An empty origin makes every fetch **relative to the
    /// page**, so a browser following a publisher would have asked its own
    /// deployment for that publisher's tree — right for a peer hosted at the
    /// app's own origin, and silently wrong for every other one, producing a
    /// 404 that reads as *"this publisher has no feed"*.
    ///
    /// The caller supplies it from
    /// `origins::get_origin` (the app's `domain::content_site::origins::get_origin`), which
    /// is the accessor that resolves supersession — **not** a registry read of
    /// its own. AP54 is exactly this: seven surfaces went through the chokepoint
    /// and the one that did not kept serving a retired publisher.
    pub fn new(origin: &str, author: &str, bin: Rc<B>) -> Result<Self, String> {
        // `None` here is the same fact `Unattributed::KeyNotInPeerId` carries
        // one layer up: a peer id that does not embed its own key (Ed448, or the
        // legacy SHA-256 form) cannot pin a publisher, so there is nothing to
        // verify the tree against. Refusing is right — reading an unpinned tree
        // would be trusting the origin, which is the one thing the signed root
        // exists to avoid.
        let pin = PinnedPublisher::from_peer_id(origin, author).ok_or_else(|| {
            format!("{author} does not carry its own key, so its tree cannot be verified")
        })?;
        Ok(Self {
            session: Rc::new(SignedSession::new(pin)),
            bin,
            origin: origin.to_string(),
            refused: Rc::default(),
        })
    }
}

impl<B: BinSource + 'static> OriginFeedSource<B> {
    /// [`Self::new`] for ONE walk (one feed pass): the manifest is read once and the walk stays under
    /// that root ([`SignedSession::for_one_walk`]). ⛔ Not for a source held across reads, which would
    /// never see a republish.
    pub fn for_one_walk(origin: &str, author: &str, bin: Rc<B>) -> Result<Self, String> {
        let pin = PinnedPublisher::from_peer_id(origin, author).ok_or_else(|| {
            format!("{author} does not carry its own key, so its tree cannot be verified")
        })?;
        Ok(Self {
            session: Rc::new(SignedSession::for_one_walk(pin)),
            bin,
            origin: origin.to_string(),
            refused: Rc::default(),
        })
    }

    /// The signed root this source read under, as `(seq, declared prefix)`: the session carries no
    /// floor of its own here, so this is the root it accepted (B-324 4d: the model orders it).
    pub fn accepted_root(&self) -> Option<(u64, String)> {
        self.session.floor().zip(self.session.verified_prefix())
    }

    /// ⭐ **Read the signed root and nothing under it**: `(seq, declared prefix)`, or `None` when it
    /// does not verify or is not there (the walk then says which). Two requests, the manifest and its
    /// signature; the walk that follows reuses both (a one-walk session).
    pub async fn current_root(&self) -> Option<(u64, String)> {
        self.session.declared_prefix(self.bin.as_ref()).await.ok()?;
        self.accepted_root()
    }

    /// ⭐ **The origin answered and what it served did not verify** (`SignedFetchError::Verify`: a root
    /// signed by someone else, a body that does not hash to its address): the last such refusal in this
    /// source, or `None`. The reader gets a `String` error through [`TreeSource::get`] and files any
    /// index failure as *could not look*; the leg asks this to say *answered, and unreadable* instead
    /// (DX §20-2, `B-344`).
    pub fn refused(&self) -> Option<String> {
        self.refused.borrow().clone()
    }

    /// ⭐ **Every key the signed root binds under `prefix`** (peer-relative, as [`TreeSource::get`]
    /// takes them), through the same session, so a walk and the reads after it are under one root.
    /// Bounded: read [`Enumeration::complete`] before showing the keys as all of them. An origin with
    /// no root for this author publishes nothing here, which is an empty, complete answer, as
    /// [`TreeSource::get`] answers `None` for it.
    pub async fn enumerate(
        &self,
        prefix: &str,
        budget: EnumerationBudget,
    ) -> Result<Enumeration, SourceError> {
        match self
            .session
            .enumerate_bounded(self.bin.as_ref(), prefix, budget)
            .await
        {
            Ok(e) => Ok(e),
            Err(SignedFetchError::NoRoot(_)) => Ok(Enumeration {
                keys: Vec::new(),
                complete: true,
                nodes_walked: 0,
            }),
            Err(e) => Err(noting_refusal(&self.refused, e).into()),
        }
    }
}

impl<B: BinSource + 'static> TreeSource for OriginFeedSource<B> {
    fn get(
        &self,
        relative_key: String,
    ) -> Pin<Box<dyn Future<Output = Result<Option<Entity>, SourceError>>>> {
        let session = Rc::clone(&self.session);
        let bin = Rc::clone(&self.bin);
        let refused = Rc::clone(&self.refused);
        Box::pin(async move {
            match session.resolve(bin.as_ref(), &relative_key).await {
                Ok(e) => Ok(Some(e)),
                // **`Absent` is `Ok(None)`, and that is the whole contract.**
                // §4.3 rule 6 makes an entry the index names but does not serve
                // a SHORT view, and `FEED-R4` makes a missing signature an
                // ordinary fact — both of which need *"it is not there"* to be
                // distinguishable from *"we could not look"*. Folding them would
                // turn a withdrawn post into an outage, and an outage into a
                // withdrawn post.
                Err(SignedFetchError::Absent) => Ok(None),
                // The origin carries no signed root for this author: nothing published here, which
                // the reader reports as *no feed* (an answer), never as an outage (B-324 4d).
                Err(SignedFetchError::NoRoot(_)) => Ok(None),
                Err(e) => Err(noting_refusal(&refused, e).into()),
            }
        })
    }

    /// Walk the blob and its chunks over the hash-addressed content route, then
    /// reassemble.
    ///
    /// ## Two functions reused rather than a third walk of the blob wire shape
    ///
    /// [`fetch_blob_closure`] is the same fetch the site's asset path makes, and
    /// [`reassemble_blob`](entity_sdk_files::blob::reassemble_blob)
    /// is the same reassembly — whose own doc already says *"a site asset is not
    /// the only thing that points at a blob"* and anticipates a third caller.
    /// This is it. A second expression of either would be C15's drift, with the
    /// silent half being a reader that reassembles chunks in a subtly different
    /// order from the publisher that wrote them.
    ///
    /// **Nothing here is trusted from the origin.** Each hop is verified against
    /// its own content address by `fetch_content`, so a substituted blob is
    /// rejected the same way a substituted entity is — which is why this can
    /// address the content store directly instead of going through the trie.
    fn blob_closure(
        &self,
        _relative_key: String,
        blob: Hash,
    ) -> Pin<Box<dyn Future<Output = Result<Option<Vec<Entity>>, BlobMiss>>>> {
        let bin = Rc::clone(&self.bin);
        let origin = self.origin.clone();
        Box::pin(async move {
            fetch_closure_over(bin.as_ref(), &origin, blob)
                .await
                .map(Some)
        })
    }
}

/// Fetch a pointer body's blob closure and reassemble it — **the one expression
/// of that walk and of how its failures are attributed.**
///
/// Free-standing rather than inlined into
/// [`OriginFeedSource::blob_closure`](TreeSource::blob_closure) because the gate that measures
/// the attribution runs against a **directory-backed** source, and a classifier
/// written twice is a classifier where the tested copy and the shipped copy can
/// disagree — C15, in the place it is least visible, since both would pass their
/// own tests. Two call sites, one rule.
///
/// ⭐ **`NotFound` is NOT `Ok(None)`, and the asymmetry with
/// [`TreeSource::get`] is deliberate.** An absent *entry* is an ordinary fact
/// that §4.3 rule 6 and `FEED-R4` both build on. A blob the publisher's own
/// signed closure NAMES and the origin will not serve is a **broken publish** —
/// theirs, and `publish --verify` would have caught it. Folding it into *"this
/// source cannot resolve blobs"* would file their defect under our capability,
/// and nobody would go and look at the origin.
pub async fn resolve_blob_over(
    bin: &dyn BinSource,
    origin: &str,
    blob: Hash,
) -> Result<Option<Vec<u8>>, BlobMiss> {
    let entities = fetch_closure_over(bin, origin, blob).await?;
    crate::read::reassemble(blob, &entities).map(Some)
}

/// The fetch half of [`resolve_blob_over`]: the blob and its chunks, each verified against its own
/// address by `fetch_content`, and how a miss is attributed. What
/// [`OriginFeedSource`]'s [`TreeSource::blob_closure`] answers.
pub async fn fetch_closure_over(
    bin: &dyn BinSource,
    origin: &str,
    blob: Hash,
) -> Result<Vec<Entity>, BlobMiss> {
    match entity_sdk_published::http::fetch_blob_closure(bin, origin, &blob).await {
        Ok(e) => Ok(e),
        Err(PollError::NotFound(_)) => Err(BlobMiss::Absent),
        Err(e) => Err(BlobMiss::Failed(format!("{e:?}"))),
    }
}

/// A [`MirrorSource`](crate::mirror::MirrorSource) over a **gatherer's
/// published origin** — and it is deliberately NOT [`OriginFeedSource`] with a
/// wider key, because the two halves of a mirror stand on different evidence.
///
/// ## ⭐ Two legs, and the asymmetry is the trust argument
///
/// | what | under | verified by |
/// |---|---|---|
/// | the §6 mirror **record** | the gatherer | the gatherer's **signed root** — it is their own statement, bound in their own trie |
/// | every **carried entry** | its own author | the **two-hop content address**, plus `read_mirror`'s check against the pin the record names, plus the author's detached signature |
///
/// `RootProjector::record` skips a foreign peer — a root that named another
/// peer's keys would be asserting something it has no standing to assert — so
/// the carried bodies are *by construction* outside every signed root at that
/// origin. A source that tried to resolve them through the gatherer's
/// `SignedSession` would get `Absent` for every single one and report a healthy
/// mirror as empty; a source that resolved the **record** without the session
/// would be taking a stranger's word for what they gathered.
///
/// ⚠ **This is what a `(peer, key)` map in a test could never show.** The
/// gates for §6 used exactly that double, which answers both legs identically
/// and verifies neither — *a test double that supplies the thing you forgot to
/// ask for cannot notice that you forgot*, the same shape as
/// `OriginFeedSource`'s first cut taking an empty origin.
///
/// **Absence is `Ok(None)` on both legs**, for `OriginFeedSource`'s reason:
/// `read_mirror` needs *the gatherer has not gathered this* (`NoMirror`) and
/// *an entry this record names is not served* (a short view, §1.3) to be
/// distinguishable from *we could not look*.
pub struct OriginMirrorSource<B: BinSource + 'static> {
    origin: String,
    gatherer: String,
    session: Rc<SignedSession>,
    bin: Rc<B>,
    /// The last verification refusal on the gatherer's own leg ([`Self::refused`]).
    refused: Rc<RefCell<Option<String>>>,
}

impl<B: BinSource + 'static> OriginMirrorSource<B> {
    /// Pin `gatherer` at `origin`. Same refusal as [`OriginFeedSource::new`] and
    /// for the same reason — a peer id that does not embed its own key cannot
    /// pin anybody, and reading an unpinned tree is trusting the origin.
    pub fn new(origin: &str, gatherer: &str, bin: Rc<B>) -> Result<Self, String> {
        let pin = PinnedPublisher::from_peer_id(origin, gatherer).ok_or_else(|| {
            format!("{gatherer} does not carry its own key, so its tree cannot be verified")
        })?;
        Ok(Self {
            origin: origin.to_string(),
            gatherer: gatherer.to_string(),
            session: Rc::new(SignedSession::new(pin)),
            bin,
            refused: Rc::default(),
        })
    }

    /// As [`OriginFeedSource::refused`], for the gatherer's signed leg.
    pub fn refused(&self) -> Option<String> {
        self.refused.borrow().clone()
    }
}

impl<B: BinSource + 'static> crate::mirror::MirrorSource for OriginMirrorSource<B> {
    fn get(
        &self,
        peer: String,
        relative_key: String,
    ) -> Pin<Box<dyn Future<Output = Result<Option<Entity>, String>>>> {
        let session = Rc::clone(&self.session);
        let bin = Rc::clone(&self.bin);
        let origin = self.origin.clone();
        let is_gatherer = peer == self.gatherer;
        let refused = Rc::clone(&self.refused);
        Box::pin(async move {
            if is_gatherer {
                return match session.resolve(bin.as_ref(), &relative_key).await {
                    Ok(e) => Ok(Some(e)),
                    Err(SignedFetchError::Absent) => Ok(None),
                    Err(e) => Err(noting_refusal(&refused, e)),
                };
            }
            // The carried leg. Hop 1 names the bytes, hop 2 verifies them
            // against that name — which is all the evidence available here and
            // is **not** all the evidence the entry gets: `read_mirror`
            // re-checks the served hash against the pin the record declared
            // (§6.1 rule 2, *omit but never substitute*) and `finish_entry`
            // attributes it from the author's own detached signature.
            // **D24, answered rather than ratcheted past.** `foreign-cache-lint`
            // counts these two because a direct fetcher is how *"only if
            // absent"* gets expressed. It cannot be expressed here: this module
            // holds **nothing durable** (see its own doc — the cache is
            // in-memory and per-surface, which is why D24 does not engage for
            // the feed reader either), so there is no copy whose staleness could
            // be served. `ensure_current` is also the wrong door by construction
            // — it writes into `/{me}/{foreign}/…` in *our* tree, and what is
            // being read here is a stranger's segment at a stranger's origin.
            use entity_sdk_published::http::{fetch_content, fetch_pointer, tree_bin_url};
            let url = tree_bin_url(&origin, &peer, &relative_key);
            let hash = match fetch_pointer(bin.as_ref(), &url).await {
                Ok(h) => h,
                Err(e) if e.is_terminal() => return Ok(None),
                Err(e) => return Err(format!("{e}")),
            };
            match fetch_content(bin.as_ref(), &origin, &hash).await {
                Ok(e) => Ok(Some(e)),
                Err(e) if e.is_terminal() => Ok(None),
                Err(e) => Err(format!("{e}")),
            }
        })
    }
}

/// The reader's `String` for a failed signed read, noting a verification refusal on the way.
fn noting_refusal(refused: &RefCell<Option<String>>, e: SignedFetchError) -> String {
    if let SignedFetchError::Verify(_) = &e {
        *refused.borrow_mut() = Some(e.to_string());
    }
    format!("{e:?}")
}
