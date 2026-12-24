//! ⭐⭐ **Make a feed current, and hold it** — DX §6.0 through the SDK's one entry point
//! (`exchange::ensure_current`), for whichever of the person's peers runs the pass
//! (`DESIGN-2026-12-07-g` §13, B-324 slice 4d).
//!
//! DX §15.1's trace, as built here:
//!
//! | layer | here |
//! |---|---|
//! | SUBJECT | [`subject`]: the author's `app/feed/`, **owned**, one writer |
//! | SOURCE | [`LiveLeg`] (the author's peer) · [`PublishedLeg`] (their origin) · [`MirrorLeg`] (a gatherer); the walker orders them |
//! | WITNESS | the window's entry hashes, digested (**content-derived**, comparable across legs), plus the signed root's `seq` when the published leg read under one (**author-anchored**) — DX §6.3.1a |
//! | HELD | the author's own entries and signatures at their natural path under this peer, and a [`HeldFeed`] record naming them |
//!
//! ⭐ **What each leg's answer may do to the held copy** (§6.3.2): an entry is content-addressed and
//! author-signed, so currency is not owed on it, and an entry from any leg may be ADDED. Only the
//! author's legs may REPLACE the window (drop what the author dropped, take their order). A mirror's
//! answer is therefore applied add-only, which is why [`FeedModel::compare`] may call a mirror
//! *newer* without comparing a gatherer's witness against the author's (§6.3.1a's MUST NOT).
//!
//! ⭐ **A pass writes what it found beside what it holds** ([`LastPass`]), so a surface on another
//! peer reads the outcome from the tree: the page shows what B's pass did (the composition
//! reference's §5.4 shape: the host does the work and writes status back; the window reads it).
//!
//! ⭐ **A body too long to inline (EMBED §3's pointer arm) is held by hash** (`B-338`): the blob
//! and chunks a leg served are kept unbound in the content store before the entry is bound, and
//! [`read_held`] reassembles them from there. Only a leg that serves the closure gives one: the
//! published leg does; the live and mirror legs answer *cannot* today, so their long posts read as
//! `BlobMiss::SourceCannot` here as they do live.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::rc::Rc;

use entity_entity::Entity;
use entity_hash::Hash;
use entity_sdk::exchange::{
    self, Asked, Authority, Cut, DialMode, Endpoint, Held, Intent, LocalBoxFuture, Model,
    NotAttempted, NotServed, Order, Outcome, Reach, Resume, Source, SourceClass, SourceId, Subject,
    Trigger, Unusable, Verified, Witness,
};

use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_port::port::{HostPeer, Renewing};
use entity_sdk_published::floor::{self, TreeIo};
use entity_sdk_published::http::BinSource;

use crate::mirror::{read_mirror, MirrorReadError};
use crate::origin::{OriginFeedSource, OriginMirrorSource};
use crate::read::{finish_entry, read_feed, FeedReadError, ReadEntry, TreeSource};
use crate::records::{entry_key, signature_key, MirrorSubject};
use entity_sdk_exchange::tree::PeerTreeSource;

/// How many entries a pass reads and holds: the newest window (the app's reader showed this many).
pub const WINDOW: usize = 50;

const HELD_TYPE: &str = "app/state/held-feed";

/// The subject a pass makes current: the author's feed, owned by its author.
pub fn subject(author: &str) -> Subject {
    Subject {
        id: format!("/{author}/app/feed/"),
        kind: "feed".to_string(),
        authority: Authority::Owned {
            writer: author.to_string(),
        },
    }
}

/// Where the [`HeldFeed`] record for `author` is kept in `me`'s tree, beside the publisher's floor.
pub fn held_feed_path(me: &str, author: &str) -> String {
    format!("/{me}/system/cache/{author}/feed/held")
}

/// Where a held entry lives: the author's own key, under this peer.
fn held_entry_path(me: &str, author: &str, entry: &Hash) -> String {
    format!("/{me}/{author}/{}", entry_key(entry))
}

fn held_signature_path(me: &str, author: &str, entry: &Hash) -> String {
    format!("/{me}/{author}/{}", signature_key(author, entry))
}

// ---------------------------------------------------------------------------
// The legs
// ---------------------------------------------------------------------------

/// What a leg hands the model: the window it read and, from the published leg, the signed root
/// (`seq`, declared prefix) it read under.
pub struct Raw {
    entries: Vec<ReadEntry>,
    signed: Option<(u64, String)>,
    /// The published leg found the signed root the held window was read under, and walked nothing:
    /// the held witness, which the model orders as the same.
    same: Option<Witness>,
}

/// What one leg said, in the feed's own terms: kept beside the walker's outcome because B-17's two
/// sentences (*publishes no feed* and *has posted nothing*) are both the walker's `Absent`.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum LegFact {
    Entries(usize),
    /// Answered, and enumerated nothing.
    Empty,
    /// Answered that it publishes no feed (or no mirror of this author) here.
    NoFeed(String),
    /// Could not be read.
    Failed(String),
}

fn fact_of<E: std::fmt::Display>(
    read: &Result<Vec<ReadEntry>, E>,
    no_feed: impl Fn(&E) -> bool,
) -> LegFact {
    match read {
        Ok(e) if e.is_empty() => LegFact::Empty,
        Ok(e) => LegFact::Entries(e.len()),
        Err(e) if no_feed(e) => LegFact::NoFeed(e.to_string()),
        Err(e) => LegFact::Failed(e.to_string()),
    }
}

fn answer(
    read: Result<Vec<ReadEntry>, FeedReadError>,
    signed: Option<(u64, String)>,
) -> Asked<Raw> {
    match read {
        // ⭐ B-17 kept: a leg that answered with nothing does not end the walk (*answering is not
        // serving*), and it never removes a held copy. That is `Absent`.
        Ok(entries) if entries.is_empty() => Asked::NotServed(NotServed::Absent),
        Ok(entries) => Asked::Answered {
            raw: Raw {
                entries,
                signed,
                same: None,
            },
            resume: None,
        },
        Err(e) => Asked::NotServed(feed_not_served(e)),
    }
}

/// The reader's failures, in DX §6.2.1's outcomes.
fn feed_not_served(e: FeedReadError) -> NotServed {
    let detail = e.to_string();
    match e {
        FeedReadError::NoFeedPublished { .. } => NotServed::Absent,
        FeedReadError::NoIndex { .. } => NotServed::Unheard,
        // The index named it and the source did not serve it: a withheld commitment (DX §20-1).
        FeedReadError::PageMissing { .. } | FeedReadError::EntryUnreachable { .. } => {
            NotServed::Incomplete(Cut {
                missing: detail,
                declared_by: None,
            })
        }
        FeedReadError::Substituted { .. } | FeedReadError::Malformed { .. } => {
            NotServed::Unreadable(detail)
        }
    }
}

fn mirror_not_served(e: MirrorReadError) -> NotServed {
    let detail = e.to_string();
    match e {
        MirrorReadError::NoMirror { .. } => NotServed::Absent,
        MirrorReadError::Unreachable { .. } => NotServed::Unheard,
        MirrorReadError::Malformed { .. } | MirrorReadError::Substituted { .. } => {
            NotServed::Unreadable(detail)
        }
    }
}

/// The author's own peer. The walker decides the mode from the trigger; ⭐ **under `OpenOnly` every
/// read goes through an [open-only](DispatchHandle::open_only) handle** (DX §19-4, `B-343`), so a link
/// that dropped after `link_open` was read is not re-dialed: the read is `NotAttempted::NoOpenLink`.
pub struct LiveLeg {
    pub dispatch: DispatchHandle,
    pub author: String,
    /// Whether a link to the author is open now (the port's `link_open`, read when the pass starts).
    /// ⚠ A fast path only: under `OpenOnly` the mark is what keeps the pass from dialing.
    pub link_open: bool,
    /// One `connect:renew`, spent on a `NotShared` refusal (`PeerTreeSource::with_renew`).
    pub renew: RefCell<Option<Renewing>>,
    said: RefCell<Option<LegFact>>,
}

impl LiveLeg {
    pub fn new(
        dispatch: DispatchHandle,
        author: impl Into<String>,
        link_open: bool,
        renew: Option<Renewing>,
    ) -> Self {
        Self {
            dispatch,
            author: author.into(),
            link_open,
            renew: RefCell::new(renew),
            said: RefCell::new(None),
        }
    }
}

impl Source<Raw> for LiveLeg {
    fn id(&self) -> SourceId {
        SourceId::live(Endpoint::peer(&self.author))
    }

    fn ask<'a>(
        &'a self,
        _: &'a Subject,
        _: Option<&'a Held>,
        _: Option<&'a Resume>,
        dial: DialMode,
    ) -> LocalBoxFuture<'a, Asked<Raw>> {
        Box::pin(async move {
            if dial == DialMode::OpenOnly && !self.link_open {
                return Asked::NotAttempted(NotAttempted::NoOpenLink);
            }
            let dispatch = if dial == DialMode::OpenOnly {
                self.dispatch.open_only()
            } else {
                self.dispatch.clone()
            };
            let renew = self.renew.borrow_mut().take();
            let src = match renew {
                Some(r) => PeerTreeSource::with_renew(dispatch, self.author.clone(), r),
                None => PeerTreeSource::new(dispatch, self.author.clone()),
            }
            // A long post's body, through the post (`B-364`).
            .reading_bytes_through(entity_sdk_feed_handler::PATTERN);
            // No link open: this read is a dial, and a dial is one attempt (`PeerTreeSource::dialing`).
            let src = if self.link_open { src } else { src.dialing() };
            let read = read_feed(&src, &self.author, WINDOW).await;
            // The link went between the check and the first read: nothing was asked.
            if matches!(&read, Err(FeedReadError::NoIndex { detail }) if detail.is_no_open_link()) {
                return Asked::NotAttempted(NotAttempted::NoOpenLink);
            }
            *self.said.borrow_mut() = Some(fact_of(&read, |e| {
                matches!(e, FeedReadError::NoFeedPublished { .. })
            }));
            answer(read, None)
        })
    }
}

/// The author's published tree at `origin`, read under their signed root **with no floor applied**:
/// the model orders the root's `seq` against this reader's floor (as `foreign_cache`'s `ProfileB`).
pub struct PublishedLeg<B: BinSource + 'static> {
    pub origin: String,
    pub author: String,
    pub bin: Rc<B>,
    /// The signed root the last ask read under, for raising the floor after an accepted pass.
    accepted: RefCell<Option<(u64, String)>>,
    said: RefCell<Option<LegFact>>,
}

impl<B: BinSource + 'static> PublishedLeg<B> {
    pub fn new(origin: impl Into<String>, author: impl Into<String>, bin: Rc<B>) -> Self {
        Self {
            origin: origin.into(),
            author: author.into(),
            bin,
            accepted: RefCell::new(None),
            said: RefCell::new(None),
        }
    }
}

impl<B: BinSource + 'static> Source<Raw> for PublishedLeg<B> {
    fn id(&self) -> SourceId {
        SourceId::published(Endpoint::url(self.origin.clone()))
    }

    fn ask<'a>(
        &'a self,
        _: &'a Subject,
        held: Option<&'a Held>,
        _: Option<&'a Resume>,
        dial: DialMode,
    ) -> LocalBoxFuture<'a, Asked<Raw>> {
        Box::pin(async move {
            // An HTTP fetch cannot see whether a pooled connection exists, so it holds none: under
            // `OpenOnly` it is not made (design `-07-g` §11).
            if dial == DialMode::OpenOnly {
                return Asked::NotAttempted(NotAttempted::NoOpenLink);
            }
            let src = match OriginFeedSource::for_one_walk(
                &self.origin,
                &self.author,
                Rc::clone(&self.bin),
            ) {
                Ok(s) => s,
                Err(why) => {
                    *self.said.borrow_mut() = Some(LegFact::Failed(why.clone()));
                    return Asked::NotServed(NotServed::Faulted(why));
                }
            };
            // ⭐ **A conditional read: the root has not moved, so the window has not** (12-15 (d): a
            // warm pass over 50 unchanged posts made the same 255 requests as a cold one). A held
            // window read from THIS origin under the `seq` it serves now is that window: a signed
            // root names one tree. Two requests instead of the walk.
            if let Some(h) = held.filter(|h| h.from == self.id()) {
                let now = src.current_root().await;
                if now.is_some() && now.as_ref().map(|r| r.0) == split_witness(&h.witness).1 {
                    *self.accepted.borrow_mut() = now.clone();
                    *self.said.borrow_mut() = Some(LegFact::Entries(0));
                    return Asked::Answered {
                        raw: Raw {
                            entries: Vec::new(),
                            signed: now,
                            same: Some(h.witness.clone()),
                        },
                        resume: None,
                    };
                }
            }
            let read = read_feed(&src, &self.author, WINDOW).await;
            *self.said.borrow_mut() = Some(fact_of(&read, |e| {
                matches!(e, FeedReadError::NoFeedPublished { .. })
            }));
            let signed = src.accepted_root();
            *self.accepted.borrow_mut() = signed.clone();
            match src.refused() {
                // The origin answered, and what it served did not verify (DX §20-2): unreadable, never
                // *could not look* (`B-344`).
                Some(why) if read.is_err() => Asked::NotServed(NotServed::Unreadable(why)),
                _ => answer(read, signed),
            }
        })
    }
}

/// A gatherer's republication of the author (`APP-CONVENTION-FEED` §6). Never the author: its
/// answer only adds entries (see the module doc).
pub struct MirrorLeg<B: BinSource + 'static> {
    pub gatherer: String,
    pub origin: String,
    pub author: String,
    pub bin: Rc<B>,
    said: RefCell<Option<LegFact>>,
}

impl<B: BinSource + 'static> MirrorLeg<B> {
    pub fn new(
        gatherer: impl Into<String>,
        origin: impl Into<String>,
        author: impl Into<String>,
        bin: Rc<B>,
    ) -> Self {
        Self {
            gatherer: gatherer.into(),
            origin: origin.into(),
            author: author.into(),
            bin,
            said: RefCell::new(None),
        }
    }
}

impl<B: BinSource + 'static> Source<Raw> for MirrorLeg<B> {
    fn id(&self) -> SourceId {
        SourceId::republisher(Endpoint::url(self.origin.clone()))
    }

    fn ask<'a>(
        &'a self,
        _: &'a Subject,
        _: Option<&'a Held>,
        _: Option<&'a Resume>,
        dial: DialMode,
    ) -> LocalBoxFuture<'a, Asked<Raw>> {
        Box::pin(async move {
            if dial == DialMode::OpenOnly {
                return Asked::NotAttempted(NotAttempted::NoOpenLink);
            }
            let src =
                match OriginMirrorSource::new(&self.origin, &self.gatherer, Rc::clone(&self.bin)) {
                    Ok(s) => s,
                    Err(why) => {
                        *self.said.borrow_mut() = Some(LegFact::Failed(why.clone()));
                        return Asked::NotServed(NotServed::Faulted(why));
                    }
                };
            let read = read_mirror(
                &src,
                &self.gatherer,
                &MirrorSubject::timeline(self.author.clone()),
                WINDOW,
            )
            .await;
            *self.said.borrow_mut() = Some(fact_of(&read, |e| {
                matches!(e, MirrorReadError::NoMirror { .. })
            }));
            match read {
                Ok(entries) if entries.is_empty() => Asked::NotServed(NotServed::Absent),
                Ok(entries) => Asked::Answered {
                    raw: Raw {
                        entries,
                        signed: None,
                        same: None,
                    },
                    resume: None,
                },
                // As the published leg: a gatherer's root that does not verify is unreadable (`B-344`).
                Err(e) => Asked::NotServed(
                    src.refused()
                        .map_or_else(|| mirror_not_served(e), NotServed::Unreadable),
                ),
            }
        })
    }
}

// ---------------------------------------------------------------------------
// The model
// ---------------------------------------------------------------------------

/// The window's witness: its entry hashes in authored order, digested, and the signed `seq`.
fn window_witness(entries: &[ReadEntry], seq: Option<u64>) -> Witness {
    let mut bytes = Vec::with_capacity(entries.len() * 34);
    for e in entries {
        bytes.extend_from_slice(&e.hash.to_bytes());
    }
    let digest = Hash::sha256_over_bytes(&bytes).to_hex();
    Witness(
        match seq {
            Some(seq) => format!("{digest}@{seq}"),
            None => digest,
        }
        .into_bytes(),
    )
}

fn split_witness(w: &Witness) -> (&[u8], Option<u64>) {
    match w.0.iter().rposition(|b| *b == b'@') {
        Some(at) => (
            &w.0[..at],
            std::str::from_utf8(&w.0[at + 1..])
                .ok()
                .and_then(|s| s.parse().ok()),
        ),
        None => (&w.0, None),
    }
}

/// ⭐ **A feed's data model.** The reader already verified every entry (its hash against its key,
/// the author's detached signature, the signed root's proof), so `verify` digests the window.
/// `compare`: a signed root below the reader's floor is **older** (that source is *behind*; the
/// held copy stands); the same window is **the same**; anything else is **newer**, which for a
/// mirror means *apply add-only* (module doc).
pub struct FeedModel {
    pub floor: Option<u64>,
}

impl Model for FeedModel {
    type Raw = Raw;
    type Value = Vec<ReadEntry>;

    fn verify(
        &self,
        _: &Subject,
        _: &SourceId,
        raw: Raw,
    ) -> Result<Verified<Vec<ReadEntry>>, Unusable> {
        if let Some(witness) = raw.same {
            // Ordered as the same by `compare`, so the value is never read.
            return Ok(Verified {
                value: None,
                witness,
            });
        }
        let witness = window_witness(&raw.entries, raw.signed.as_ref().map(|s| s.0));
        Ok(Verified {
            value: Some(raw.entries),
            witness,
        })
    }

    fn compare(&self, _: &Subject, held: Option<&Held>, offered: (&SourceId, &Witness)) -> Order {
        let (digest, seq) = split_witness(offered.1);
        if let (Some(seq), Some(floor)) = (seq, self.floor) {
            if seq < floor {
                return Order::Older;
            }
        }
        match held {
            Some(h) if split_witness(&h.witness).0 == digest => Order::Same,
            _ => Order::Newer,
        }
    }
}

// ---------------------------------------------------------------------------
// What is held
// ---------------------------------------------------------------------------

/// What the last pass came to, in words a surface on any peer can show.
#[derive(Debug, Clone, PartialEq)]
pub enum PassOutcome {
    /// The held copy is the current one.
    Current,
    /// A newer window was obtained and is held.
    Updated,
    /// A leg enumerated, found nothing, and none served (B-17's *no posts*).
    NoPosts,
    /// The author's legs that answered publish no feed here (B-17's weaker claim: not *no posts*).
    NoFeed,
    /// There was no leg to ask: no link, no origin, no gatherer.
    NoRoute,
    /// Nothing usable was heard; the held copy (if any) stands.
    Unavailable,
    /// No leg was asked (a timer pass, which never dials, with no open link).
    NotLooked,
}

impl PassOutcome {
    fn label(&self) -> &'static str {
        match self {
            Self::Current => "current",
            Self::Updated => "updated",
            Self::NoPosts => "no-posts",
            Self::NoFeed => "no-feed",
            Self::NoRoute => "no-route",
            Self::Unavailable => "unavailable",
            Self::NotLooked => "not-looked",
        }
    }
    fn from_label(s: &str) -> Option<Self> {
        Some(match s {
            "current" => Self::Current,
            "updated" => Self::Updated,
            "no-posts" => Self::NoPosts,
            "no-feed" => Self::NoFeed,
            "no-route" => Self::NoRoute,
            "unavailable" => Self::Unavailable,
            "not-looked" => Self::NotLooked,
            _ => return None,
        })
    }
}

/// The last pass, kept beside the copy so another peer's surface can read it.
#[derive(Debug, Clone, PartialEq)]
pub struct LastPass {
    pub at: f64,
    pub outcome: PassOutcome,
    /// The legs' own words for what went wrong or said *no feed*, as `leg: detail`, in order.
    pub attempts: Vec<String>,
}

/// The record naming what is held for one author.
#[derive(Debug, Clone, PartialEq)]
pub struct HeldFeed {
    /// The author-leg answer the window was taken from (a mirror's never replaces it).
    pub witness: Option<Held>,
    /// The held entries, newest first: the author's order, with mirror-only entries ahead of it.
    pub entries: Vec<Hash>,
    /// The endpoint of the last mirror that added entries (the *via* line names its gatherer).
    pub mirror: Option<String>,
    pub last: Option<LastPass>,
}

fn class_label(c: SourceClass) -> &'static str {
    match c {
        SourceClass::Live => "live",
        SourceClass::Published => "published",
        SourceClass::Republisher => "republisher",
    }
}

fn class_from(s: &str) -> Option<SourceClass> {
    Some(match s {
        "live" => SourceClass::Live,
        "published" => SourceClass::Published,
        "republisher" => SourceClass::Republisher,
        _ => return None,
    })
}

impl HeldFeed {
    pub fn to_entity(&self) -> Entity {
        use entity_ecf::{bytes as b, integer, text, Value};
        let mut fields = vec![(
            text("entries"),
            Value::Array(self.entries.iter().map(|h| b(h.to_bytes())).collect()),
        )];
        if let Some(h) = &self.witness {
            fields.push((text("from_class"), text(class_label(h.from.class))));
            fields.push((text("from"), text(h.from.endpoint.as_str())));
            fields.push((text("witness"), b(h.witness.0.clone())));
        }
        if let Some(m) = &self.mirror {
            fields.push((text("mirror"), text(m)));
        }
        if let Some(last) = &self.last {
            fields.push((text("at"), integer(last.at as i64)));
            fields.push((text("outcome"), text(last.outcome.label())));
            fields.push((
                text("attempts"),
                Value::Array(last.attempts.iter().map(String::as_str).map(text).collect()),
            ));
        }
        Entity::new(HELD_TYPE, entity_ecf::to_ecf(&Value::Map(fields)))
            .expect("a held-feed record encodes")
    }

    /// `None` for anything that is not a held-feed record.
    pub fn from_entity(entity: &Entity) -> Option<Self> {
        if entity.entity_type != HELD_TYPE {
            return None;
        }
        let value: ciborium::Value = ciborium::from_reader(entity.data.as_slice()).ok()?;
        let map = value.as_map()?;
        let get = |k: &str| {
            map.iter()
                .find(|(key, _)| key.as_text() == Some(k))
                .map(|(_, v)| v)
        };
        let entries = get("entries")?
            .as_array()?
            .iter()
            .map(|v| v.as_bytes().and_then(|b| Hash::from_bytes(b).ok()))
            .collect::<Option<Vec<_>>>()?;
        let witness = match (
            get("from_class").and_then(|v| v.as_text()),
            get("from").and_then(|v| v.as_text()),
            get("witness").and_then(|v| v.as_bytes()),
        ) {
            (Some(c), Some(from), Some(w)) => {
                let class = class_from(c)?;
                // The stored string is `Endpoint::as_str`: a peer endpoint already carries `peer:`.
                let endpoint = match from.strip_prefix("peer:") {
                    Some(peer) => Endpoint::peer(peer),
                    None => Endpoint::url(from.to_string()),
                };
                Some(Held {
                    from: SourceId::new(class, endpoint),
                    witness: Witness(w.clone()),
                })
            }
            _ => None,
        };
        let last = match (
            get("at").and_then(|v| v.as_integer()),
            get("outcome").and_then(|v| v.as_text()),
        ) {
            (Some(at), Some(outcome)) => Some(LastPass {
                at: i128::from(at) as f64,
                outcome: PassOutcome::from_label(outcome)?,
                attempts: get("attempts")
                    .and_then(|v| v.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_text().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default(),
            }),
            _ => None,
        };
        let mirror = get("mirror").and_then(|v| v.as_text()).map(str::to_string);
        Some(Self {
            witness,
            entries,
            mirror,
            last,
        })
    }
}

// ---------------------------------------------------------------------------
// One pass
// ---------------------------------------------------------------------------

/// The legs one pass may ask, built by the host from the feed's route (`route::plan`).
pub struct Legs<B: BinSource + 'static> {
    pub live: Option<LiveLeg>,
    pub published: Option<PublishedLeg<B>>,
    pub mirrors: Vec<MirrorLeg<B>>,
}

impl<B: BinSource + 'static> Legs<B> {
    /// Each asked leg's fact, in the walker's order (live, published, mirrors).
    fn facts(&self) -> Vec<(&'static str, LegFact)> {
        let mut out = Vec::new();
        if let Some(f) = self.live.as_ref().and_then(|l| l.said.borrow().clone()) {
            out.push(("live", f));
        }
        if let Some(f) = self
            .published
            .as_ref()
            .and_then(|p| p.said.borrow().clone())
        {
            out.push(("published", f));
        }
        for m in &self.mirrors {
            if let Some(f) = m.said.borrow().clone() {
                out.push(("mirror", f));
            }
        }
        out
    }
}

/// ⭐ **B-17, as it was ruled**: no leg served. If none answered, it is a failure. If the only answers
/// were the AUTHOR'S legs saying they publish no feed, it is *no feed* (a gatherer's *I have not
/// gathered them* is not the author's claim, and a leg that enumerated outranks it). Otherwise it is
/// *no posts*.
fn unserved(facts: &[(&'static str, LegFact)]) -> PassOutcome {
    let answered = facts
        .iter()
        .any(|(_, f)| matches!(f, LegFact::Empty | LegFact::NoFeed(_)));
    if !answered {
        return PassOutcome::Unavailable;
    }
    let enumerated = facts
        .iter()
        .any(|(_, f)| matches!(f, LegFact::Empty | LegFact::Entries(_)));
    let author_no_feed = facts
        .iter()
        .any(|(leg, f)| *leg != "mirror" && matches!(f, LegFact::NoFeed(_)));
    if author_no_feed && !enumerated {
        PassOutcome::NoFeed
    } else {
        PassOutcome::NoPosts
    }
}

/// ⭐ **The legs a pass for `author` may ask, built the same on every peer** (B-324 4f): the live leg
/// with whether a link is open and, while one is, a single renew; the author's published origin; and
/// every routed gatherer's mirror. With no byte source only the live leg is built. **What differs by
/// host is only what the host supplies**: how it finds an origin, and which byte source it has.
pub fn legs_over<B: BinSource + 'static>(
    port: &dyn HostPeer,
    author: &str,
    origin: Option<String>,
    gatherers: Vec<crate::route::Gatherer>,
    src: Option<Rc<B>>,
) -> Legs<B> {
    let link_open = port.link_open(author);
    let live = port
        .dispatch()
        .map(|d| LiveLeg::new(d, author, link_open, link_open.then(|| port.renew(author))));
    let (published, mirrors) = match src {
        Some(src) => (
            origin.map(|o| PublishedLeg::new(o, author, Rc::clone(&src))),
            gatherers
                .into_iter()
                .map(|g| MirrorLeg::new(g.peer_id, g.origin, author, Rc::clone(&src)))
                .collect(),
        ),
        None => (None, Vec::new()),
    };
    Legs {
        live,
        published,
        mirrors,
    }
}

/// ⭐ **The legs for `author`, the same on every host** (`DESIGN-2026-12-08-j`): the author's origin
/// and every gatherer through the one lookup, and the host's own byte source. Nothing here is a host's
/// to choose; a host's port answers each question.
pub fn route(port: &dyn HostPeer, author: &str) -> Legs<Rc<dyn BinSource>> {
    let origin = entity_sdk_published::origins::origin_of(port, author);
    legs_over(
        port,
        author,
        origin,
        crate::gatherers::routed(port),
        port.bytes().map(Rc::new),
    )
}

/// What one pass did, for `KeptCurrent`'s status.
#[derive(Debug, Clone, PartialEq)]
pub struct PassReport {
    pub outcome: PassOutcome,
    pub looked: bool,
    pub changed: bool,
    pub work_left: bool,
}

/// ⭐⭐ **Make `author`'s feed current in `dispatch`'s peer, and hold it.** The one road a followed
/// feed (the duty), a refresh (the person) and a feed opened from elsewhere (a need) all take.
pub async fn ensure_feed_current<B: BinSource + 'static>(
    dispatch: &DispatchHandle,
    author: &str,
    legs: Legs<B>,
    intent: &Intent,
    trigger: Trigger,
    reach: &dyn Reach,
    now: f64,
) -> PassReport {
    let me = dispatch.local_peer_id();
    let path = held_feed_path(&me, author);
    let held = match floor_free_load(dispatch, &path).await {
        Some(e) => HeldFeed::from_entity(&e).unwrap_or_else(|| HeldFeed {
            witness: None,
            entries: Vec::new(),
            mirror: None,
            last: None,
        }),
        None => HeldFeed {
            witness: None,
            entries: Vec::new(),
            mirror: None,
            last: None,
        },
    };
    let persisted_floor = floor::load(dispatch, author).await;

    let mut sources: Vec<&dyn Source<Raw>> = Vec::new();
    if let Some(l) = &legs.live {
        sources.push(l);
    }
    if let Some(p) = &legs.published {
        sources.push(p);
    }
    for m in &legs.mirrors {
        sources.push(m);
    }
    let sources_len = sources.len();
    let model = FeedModel {
        floor: persisted_floor.as_ref().map(|f| f.seq),
    };
    let report = exchange::ensure_current(
        &subject(author),
        intent,
        trigger,
        held.witness.as_ref(),
        &sources,
        &Default::default(),
        &model,
        reach,
    )
    .await;

    let facts = legs.facts();
    let attempts: Vec<String> = facts
        .iter()
        .filter_map(|(leg, f)| match f {
            LegFact::Failed(d) | LegFact::NoFeed(d) => Some(format!("{leg}: {d}")),
            LegFact::Empty | LegFact::Entries(_) => None,
        })
        .collect();
    let work_left = report.work_left();
    let looked = report.looked;
    let mut next = held.clone();
    let (outcome, changed) = match report.outcome {
        Outcome::Current(q) => {
            if !q.behind.is_empty() {
                tracing::warn!(%author, behind = ?q.behind, "feed: a source serves an older signed root than this reader accepted — the held copy stands");
            }
            (PassOutcome::Current, false)
        }
        Outcome::Updated {
            value: Some(entries),
            held: offered,
            ..
        } => {
            let changed = hold(dispatch, &me, author, &mut next, entries, offered).await;
            (PassOutcome::Updated, changed)
        }
        // A feed's model never verifies to *not bound*.
        Outcome::Updated { value: None, .. } => (PassOutcome::Unavailable, false),
        Outcome::Unavailable if sources_len == 0 => (PassOutcome::NoRoute, false),
        Outcome::Unavailable if !looked => (PassOutcome::NotLooked, false),
        Outcome::Unavailable => (unserved(&facts), false),
    };
    // The floor rises to a root this pass accepted and did not order older (DX §20-3).
    if let Some(p) = &legs.published {
        let accepted = p.accepted.borrow().clone();
        if let Some((seq, prefix)) = accepted {
            if matches!(outcome, PassOutcome::Current | PassOutcome::Updated)
                && persisted_floor.as_ref().is_none_or(|f| seq >= f.seq)
            {
                floor::raise(dispatch, author, persisted_floor.as_ref(), seq, prefix).await;
            }
        }
    }
    next.last = Some(LastPass {
        at: now,
        outcome: outcome.clone(),
        attempts,
    });
    if let Err(e) = dispatch.put(path.clone(), next.to_entity()).await {
        tracing::warn!(path = %path, error = %e, "feed: the held record was not kept");
    }
    PassReport {
        outcome,
        looked,
        changed,
        work_left,
    }
}

async fn floor_free_load(dispatch: &DispatchHandle, path: &str) -> Option<Entity> {
    TreeIo::load(dispatch, path.to_string())
        .await
        .ok()
        .flatten()
}

/// Apply an `Updated` answer: the author's legs replace the window, a mirror only adds. Writes the
/// author's own entry and signature entities for every entry newly held, and removes what an
/// author-leg replacement dropped. `true` when the held set changed.
async fn hold(
    dispatch: &DispatchHandle,
    me: &str,
    author: &str,
    held: &mut HeldFeed,
    entries: Vec<ReadEntry>,
    offered: Held,
) -> bool {
    let already: BTreeSet<Hash> = held.entries.iter().copied().collect();
    for e in &entries {
        // Every pass, not only a new entry's: an entry held before its body could be (`B-338`)
        // gets it on the next pass that serves it. Before the entry, so a reader of the entry
        // never meets a body that is still on its way.
        hold_body(dispatch, author, e).await;
        if already.contains(&e.hash) {
            continue;
        }
        if let Err(why) = dispatch
            .put(
                held_entry_path(me, author, &e.hash),
                e.obtained.entity.clone(),
            )
            .await
        {
            tracing::warn!(%author, entry = %e.hash.to_hex(), error = %why, "feed: an entry was not held");
            continue;
        }
        if let Some(sig) = &e.obtained.signature {
            if let Err(why) = dispatch
                .put(held_signature_path(me, author, &e.hash), sig.clone())
                .await
            {
                tracing::warn!(%author, entry = %e.hash.to_hex(), error = %why, "feed: a signature was not held");
            }
        }
    }
    let before = held.entries.clone();
    if offered.from.class == SourceClass::Republisher {
        // Add-only: mirror-only entries go ahead of what the author's legs gave us.
        let fresh: Vec<Hash> = entries
            .iter()
            .map(|e| e.hash)
            .filter(|h| !already.contains(h))
            .collect();
        if !fresh.is_empty() {
            held.mirror = Some(offered.from.endpoint.as_str().to_string());
        }
        held.entries = fresh
            .into_iter()
            .chain(held.entries.iter().copied())
            .collect();
    } else {
        let kept: BTreeSet<Hash> = entries.iter().map(|e| e.hash).collect();
        for gone in held.entries.iter().filter(|h| !kept.contains(h)) {
            let _ = dispatch.remove(held_entry_path(me, author, gone)).await;
            let _ = dispatch.remove(held_signature_path(me, author, gone)).await;
        }
        held.entries = entries.iter().map(|e| e.hash).collect();
        held.witness = Some(offered);
    }
    held.entries != before
}

/// Keep a pointer body's closure by hash, unbound (`B-338`; the foreign cache's road for a site
/// asset). What is already held is not written again. A part that cannot be kept costs the body,
/// never the entry: the entry still reads, as its fallback.
async fn hold_body(dispatch: &DispatchHandle, author: &str, e: &ReadEntry) {
    for part in &e.obtained.body {
        if dispatch
            .content_held(&part.content_hash)
            .await
            .unwrap_or(false)
        {
            continue;
        }
        if let Err(why) = dispatch.content_put_kept(part.clone()).await {
            tracing::warn!(%author, entry = %e.hash.to_hex(), part = %part.content_hash.to_hex(), error = %why, "feed: a body was not held");
            return;
        }
    }
}

// ---------------------------------------------------------------------------
// The duty's pass
// ---------------------------------------------------------------------------

/// ⭐ **Reading somebody is not a reason to dial them.** URL legs may always be fetched (a timer pass
/// is still refused by the walker); a peer is never dialed for an undeclared read. A followed author
/// is a declaration, and the walker lets a declared trigger dial without asking this (DX §19-4,
/// FILES A13-1), so the duty reaches the author live and a browse does not.
pub struct NoDialing;

impl Reach for NoDialing {
    fn may_dial(&self, endpoint: &Endpoint, _: &Intent, _: Trigger) -> bool {
        endpoint.as_peer().is_none()
    }
}

/// One kept feed's pass, as the duty runs it ([`crate::kept::FeedKind`], on every host):
/// declared by the follow at `declared_at`, so a declared trigger may dial the author.
pub fn keep_pass<B: BinSource + 'static>(
    dispatch: DispatchHandle,
    author: String,
    declared_at: String,
    legs: Legs<B>,
    trigger: Trigger,
    now: f64,
) -> LocalBoxFuture<'static, entity_sdk_exchange::kept_current::Status> {
    Box::pin(async move {
        let intent = Intent::Declared(declared_at);
        let report =
            ensure_feed_current(&dispatch, &author, legs, &intent, trigger, &NoDialing, now).await;
        status_of(&report, trigger, now)
    })
}

/// A pass in the duty's status vocabulary (`exchange-host`'s `Status`).
pub(crate) fn status_of(
    report: &PassReport,
    trigger: Trigger,
    at: f64,
) -> entity_sdk_exchange::kept_current::Status {
    entity_sdk_exchange::kept_current::Status {
        trigger,
        looked: report.looked,
        changed: report.changed,
        work_left: report.work_left,
        outcome: report.outcome.label().to_string(),
        at,
    }
}

// ---------------------------------------------------------------------------
// Reading what is held
// ---------------------------------------------------------------------------

/// The held copy, read back: what a surface renders.
#[derive(Debug, Clone, PartialEq)]
pub struct HeldView {
    pub entries: Vec<ReadEntry>,
    /// The author leg the window came from; `None` when only a mirror has served (or nothing has).
    pub from: Option<SourceId>,
    /// The endpoint of the last mirror that added entries.
    pub mirror: Option<String>,
    pub last: Option<LastPass>,
    /// A record exists for this author (a pass has run on some peer).
    pub held: bool,
}

/// This peer's held tree for `author`, as a `TreeSource` over the port's synchronous reads.
struct HeldSource<'a> {
    port: &'a dyn HostPeer,
    root: String,
}

impl TreeSource for HeldSource<'_> {
    fn get(
        &self,
        relative_key: String,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                Output = Result<Option<Entity>, entity_sdk_exchange::tree::SourceError>,
            >,
        >,
    > {
        use entity_sdk::body_copy::HeldRead;
        let read = self.port.read(&format!("{}{relative_key}", self.root));
        Box::pin(std::future::ready(match read {
            HeldRead::Ready(e) => Ok(Some(e)),
            HeldRead::NotHeld => Ok(None),
            HeldRead::Loading => Err("not loaded yet".into()),
            HeldRead::Unreadable => Err("unreadable".into()),
        }))
    }

    /// The closure [`hold_body`] kept, read back synchronously (`B-338`). Anything this frame
    /// cannot read whole answers *cannot*: an entry held before its body was, a body still being
    /// read from disk (its landing advances `body_copy`'s generation, and the frame loop draws
    /// again), and the Worker arm, whose content is not readable synchronously.
    fn blob_closure(
        &self,
        _relative_key: String,
        blob: Hash,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Option<Vec<Entity>>, crate::body::BlobMiss>>>,
    > {
        let read = || -> Option<Vec<Entity>> {
            let dispatch = self.port.dispatch()?;
            if !dispatch.answers_content_sync() {
                return None;
            }
            let b = dispatch.content_get(&blob)?;
            let mut closure = vec![b.clone()];
            for h in entity_sdk_files::blob::chunk_hashes_of(&b).ok()? {
                closure.push(dispatch.content_get(&h)?);
            }
            Some(closure)
        };
        Box::pin(std::future::ready(Ok(read())))
    }
}

/// ⭐ **Read the held copy for `author`, synchronously** (a render may call it): the record, then each
/// held entry through the reader's one entry path (`finish_entry`: decode, attribute, body). An entry
/// whose entity is not readable yet is skipped this render; its watch brings the next one.
pub fn read_held(port: &dyn HostPeer, author: &str) -> HeldView {
    use entity_sdk::body_copy::HeldRead;
    let me = port.peer_id();
    let record = match port.read(&held_feed_path(&me, author)) {
        HeldRead::Ready(e) => HeldFeed::from_entity(&e),
        _ => None,
    };
    let Some(record) = record else {
        return HeldView {
            entries: Vec::new(),
            from: None,
            mirror: None,
            last: None,
            held: false,
        };
    };
    let src = HeldSource {
        port,
        root: format!("/{me}/{author}/"),
    };
    let mut entries = Vec::with_capacity(record.entries.len());
    for h in &record.entries {
        let key = entry_key(h);
        let HeldRead::Ready(entity) = port.read(&format!("/{me}/{author}/{key}")) else {
            continue;
        };
        if let Some(Ok(e)) =
            entity_sdk_files::blob::poll_now(finish_entry(&src, author, *h, &key, entity))
        {
            entries.push(e);
        }
    }
    HeldView {
        entries,
        from: record.witness.map(|h| h.from),
        mirror: record.mirror,
        last: record.last,
        held: true,
    }
}

/// ⭐ **Forget what is held for `author`**: the record, every held entry and its signature. The
/// person stopped following them, and a copy kept after that is a copy they said they did not want.
pub async fn forget_held(dispatch: &DispatchHandle, author: &str) {
    let me = dispatch.local_peer_id();
    let path = held_feed_path(&me, author);
    let held = TreeIo::load(dispatch, path.clone())
        .await
        .ok()
        .flatten()
        .and_then(|e| HeldFeed::from_entity(&e));
    for h in held.map(|r| r.entries).unwrap_or_default() {
        let _ = dispatch.remove(held_entry_path(&me, author, &h)).await;
        let _ = dispatch.remove(held_signature_path(&me, author, &h)).await;
    }
    let _ = dispatch.remove(path).await;
}

/// The prefix a surface watches to re-render when a pass on any peer lands: a pass writes its
/// record last, after the entries it names.
pub fn held_watch_prefix(me: &str) -> String {
    format!("/{me}/system/cache/")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn held_from(source: SourceId, witness: &Witness) -> Held {
        Held {
            from: source,
            witness: witness.clone(),
        }
    }

    fn w(digest: &str, seq: Option<u64>) -> Witness {
        Witness(
            match seq {
                Some(s) => format!("{digest}@{s}"),
                None => digest.to_string(),
            }
            .into_bytes(),
        )
    }

    fn published() -> SourceId {
        SourceId::published(Endpoint::url("https://alice.example".to_string()))
    }

    fn live() -> SourceId {
        SourceId::live(Endpoint::peer("alice"))
    }

    fn mirror() -> SourceId {
        SourceId::republisher(Endpoint::url("https://bob.example".to_string()))
    }

    /// ⭐ **The order rules, each one** (DX §6.3.1a, §20-3): below the floor is older whatever the
    /// window; the same window is the same from any leg (content-derived); anything else is newer.
    #[test]
    fn a_window_below_the_floor_is_older_the_same_window_is_the_same_and_anything_else_is_newer() {
        let s = subject("alice");
        let model = FeedModel { floor: Some(5) };
        let held = held_from(published(), &w("aa", Some(5)));

        assert_eq!(
            model.compare(&s, Some(&held), (&published(), &w("bb", Some(4)))),
            Order::Older,
            "a rolled-back root"
        );
        assert_eq!(
            model.compare(&s, Some(&held), (&published(), &w("aa", Some(5)))),
            Order::Same
        );
        assert_eq!(
            model.compare(&s, Some(&held), (&live(), &w("aa", None))),
            Order::Same,
            "the live leg serving the same window is the same: the witness is content-derived"
        );
        assert_eq!(
            model.compare(&s, Some(&held), (&published(), &w("bb", Some(6)))),
            Order::Newer
        );
        assert_eq!(
            model.compare(&s, None, (&published(), &w("bb", Some(6)))),
            Order::Newer,
            "nothing held"
        );
        assert_eq!(
            model.compare(&s, Some(&held), (&mirror(), &w("cc", None))),
            Order::Newer,
            "a mirror is newer, and is applied add-only (module doc)"
        );
        // No floor kept yet: a signed root is never refused for its seq alone.
        assert_eq!(
            FeedModel { floor: None }.compare(&s, Some(&held), (&published(), &w("bb", Some(0)))),
            Order::Newer
        );
    }

    /// ⭐ **A conditional read is the held window, and nothing else** (12-15 (f)): the published leg
    /// that found the held `seq` hands back the held witness, which verifies to no value and orders
    /// as the same, so the walker answers *current* and never applies an empty window.
    #[test]
    fn an_unmoved_root_verifies_to_the_held_witness_and_orders_as_the_same() {
        let s = subject("alice");
        let model = FeedModel { floor: Some(5) };
        let held = held_from(published(), &w("aa", Some(5)));
        let raw = Raw {
            entries: Vec::new(),
            signed: Some((5, "/alice/".into())),
            same: Some(held.witness.clone()),
        };
        let v = model.verify(&s, &published(), raw).expect("verifies");
        assert!(v.value.is_none(), "no window to apply");
        assert_eq!(v.witness, held.witness);
        assert_eq!(
            model.compare(&s, Some(&held), (&published(), &v.witness)),
            Order::Same
        );
    }

    /// ⭐ **B-17, kept**: *no feed published* and *answered with nothing* are `Absent` (the walk goes
    /// on and nothing held is removed); a page the index names and the source withholds is
    /// `Incomplete`; bytes that do not verify are `Unreadable`; no answer is `Unheard`.
    #[test]
    fn each_reader_failure_is_its_own_outcome_and_no_feed_is_an_answer_not_a_failure() {
        assert_eq!(
            feed_not_served(FeedReadError::NoFeedPublished { detail: "x".into() }),
            NotServed::Absent
        );
        assert!(
            matches!(
                answer(Ok(Vec::new()), None),
                Asked::NotServed(NotServed::Absent)
            ),
            "an empty window is not served"
        );
        assert_eq!(
            feed_not_served(FeedReadError::NoIndex { detail: "x".into() }),
            NotServed::Unheard
        );
        assert!(matches!(
            feed_not_served(FeedReadError::PageMissing {
                page: 3,
                detail: "x".into()
            }),
            NotServed::Incomplete(_)
        ));
        let h = Hash::sha256_over_bytes(b"x");
        assert!(matches!(
            feed_not_served(FeedReadError::Substituted {
                named: h,
                served: h
            }),
            NotServed::Unreadable(_)
        ));
        assert_eq!(
            mirror_not_served(MirrorReadError::NoMirror { key: "k".into() }),
            NotServed::Absent
        );
    }

    /// The record round-trips, witness and last pass included, and a record of another type is
    /// refused rather than read as empty.
    #[test]
    fn a_held_feed_record_round_trips_and_a_stranger_record_is_refused() {
        let rec = HeldFeed {
            witness: Some(held_from(published(), &w("aa", Some(3)))),
            entries: vec![Hash::sha256_over_bytes(b"1"), Hash::sha256_over_bytes(b"2")],
            mirror: Some("https://bob.example".into()),
            last: Some(LastPass {
                at: 1234.0,
                outcome: PassOutcome::NoPosts,
                attempts: vec!["published: Absent".into()],
            }),
        };
        assert_eq!(HeldFeed::from_entity(&rec.to_entity()), Some(rec.clone()));
        let live_rec = HeldFeed {
            witness: Some(held_from(live(), &w("bb", None))),
            entries: vec![],
            mirror: None,
            last: None,
        };
        assert_eq!(
            HeldFeed::from_entity(&live_rec.to_entity()),
            Some(live_rec),
            "a live peer endpoint survives"
        );
        let other = Entity::new("app/state/something-else", rec.to_entity().data).unwrap();
        assert_eq!(HeldFeed::from_entity(&other), None);
    }
}

#[cfg(test)]
mod b17_tests {
    //! ⭐ **B-17's judgments, carried from the deleted walker** (`feed_fetch::classify`,
    //! `feed_route::no_feed_only`): each arm named, so flipping one is a red.
    use super::*;

    /// Exactly one reader error is an ANSWER (*publishes no feed*); every other stays a FAULT, so
    /// an outage never reads as *this publisher does not publish a feed*. The detail is the error's own.
    #[test]
    fn exactly_one_read_error_is_an_answer_and_the_detail_survives() {
        let read = |e: FeedReadError| {
            fact_of::<FeedReadError>(&Err(e), |e| {
                matches!(e, FeedReadError::NoFeedPublished { .. })
            })
        };
        assert_eq!(
            read(FeedReadError::NoFeedPublished {
                detail: "because X".into()
            }),
            LegFact::NoFeed(
                FeedReadError::NoFeedPublished {
                    detail: "because X".into()
                }
                .to_string()
            )
        );
        let h = Hash::sha256_over_bytes(b"e");
        for e in [
            FeedReadError::NoIndex {
                detail: "504".into(),
            },
            FeedReadError::PageMissing {
                page: 3,
                detail: "404".into(),
            },
            FeedReadError::EntryUnreachable {
                entry: h,
                detail: "504".into(),
            },
            FeedReadError::Substituted {
                named: h,
                served: Hash::sha256_over_bytes(b"f"),
            },
        ] {
            assert!(
                matches!(read(e.clone()), LegFact::Failed(_)),
                "{e:?} must stay a fault"
            );
        }
        let mirror = |e: MirrorReadError| {
            fact_of::<MirrorReadError>(&Err(e), |e| matches!(e, MirrorReadError::NoMirror { .. }))
        };
        assert!(matches!(
            mirror(MirrorReadError::NoMirror { key: "k".into() }),
            LegFact::NoFeed(_)
        ));
        assert!(matches!(
            mirror(MirrorReadError::Unreachable {
                key: "k".into(),
                detail: "504".into()
            }),
            LegFact::Failed(_)
        ));
    }

    /// The precedence: a leg that ENUMERATED outranks an author leg's *no feed* (the better-founded
    /// answer wins); both author legs saying *no feed* is *no feed*; a gatherer's *I have not gathered
    /// them* is never the author's claim; nothing answered is a failure.
    #[test]
    fn an_enumerated_leg_outranks_no_feed_and_a_gatherer_never_speaks_for_the_author() {
        let nf = || LegFact::NoFeed("no index".into());
        assert_eq!(
            unserved(&[("live", LegFact::Empty), ("published", nf())]),
            PassOutcome::NoPosts
        );
        assert_eq!(
            unserved(&[("live", nf()), ("published", nf())]),
            PassOutcome::NoFeed
        );
        assert_eq!(unserved(&[("published", nf())]), PassOutcome::NoFeed);
        assert_eq!(
            unserved(&[
                ("live", LegFact::Failed("not granted".into())),
                ("published", nf())
            ]),
            PassOutcome::NoFeed,
            "an unreadable leg established nothing: it promotes neither claim"
        );
        assert_eq!(
            unserved(&[("mirror", nf())]),
            PassOutcome::NoPosts,
            "the gatherer's no is not the author's"
        );
        assert_eq!(
            unserved(&[("published", LegFact::Failed("504".into()))]),
            PassOutcome::Unavailable
        );
        assert_eq!(
            unserved(&[
                ("published", LegFact::Failed("504".into())),
                ("mirror", nf())
            ]),
            PassOutcome::NoPosts,
            "a leg that answered makes it an answer"
        );
    }
}
