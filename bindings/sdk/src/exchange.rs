//! **Make this copy current** — the one entry point data exchange requires
//! (`PROPOSAL-KEEPING-A-COPY-CURRENT-…` §6.0, "DX"; amended by §19).
//!
//! [`ensure_current`] walks an ordered set of [`Source`]s for one [`Subject`]
//! and answers exactly one of **current · updated · unavailable**, with every
//! source's attempt under DX §6.2.1's outcomes (nine since §20-1), the sources it did not
//! ask and why, and whether it [`looked`](Report::looked) at all (DX §6.6).
//!
//! ## What the walker knows, and what it never does
//!
//! - ⛔ **It never reads a witness** (DX §19-1). A [`Witness`] is opaque bytes.
//!   Verifying an answer and ordering two of them is the subject kind's
//!   [`Model`]: a feed, a folder, a catalog or a build is a `Model`, never a
//!   change here. The walker maps the model's [`Order`]: *same* → current,
//!   *newer* → updated, *older* → that source is `behind` and **the walk
//!   continues** (§19-1a), *diverged* → the kind's reconciliation where the
//!   subject is `shared`, else `disagreement`.
//! - **Sources fetch; they never verify** (DX §6.3: *live* removes a party, not
//!   a doubt). A source's own failures are [`NotServed`]; a verify failure is
//!   [`Unusable`], and only a model can produce it. Neither can claim
//!   `served`, so no source can be trusted differently from another.
//! - **Holding a copy is never a reason not to ask** (DX §6.0). The held
//!   witness is an input to [`Source::ask`], never a short-circuit.
//! - **The order has one home** (DX §6.0.1): each source's [`SourceClass`]
//!   says which leg it is, and the walker visits live → published →
//!   republisher, stably, whatever order the caller passed. The caller's order
//!   decides only within a class. *A second caller cannot put a mirror before
//!   its author.*
//! - ⭐ **A leg is never a transport** (DX §5.3.1, §6.2, §15.6). Where a source
//!   is asked is its [`Endpoint`], opaque here: a peer reached by dispatch over
//!   whatever link the kernel picks, or a URL fetched with no session at all.
//!   Any leg can sit behind any endpoint, so a subject followed live and one
//!   followed from a static publication are kept current by the same rules.
//! - **Why a pass runs decides whether it may dial** (DX §6.0, §19-4;
//!   `APP-CONVENTION-FILES` A13-1), **on every transport alike.** A
//!   [`Trigger::Timer`] asks every source in [`DialMode::OpenOnly`]; a declared
//!   intent on any other trigger may dial, and the host's own limit is lifted
//!   for it ([`Reach::arm`]); anything else asks the host ([`Reach::may_dial`]).
//!   No endpoint is exempt: *what counts as open* is the transport's to say,
//!   never the walker's.
//!
//! ⭐ **A peer source enforces `OpenOnly` at dispatch, never by a check alone.**
//! Under [`DialMode::OpenOnly`] its dispatches carry the kernel's
//! `ExecuteOptions::open_connection_only` mark (core `-I`, `EXTENSION-NETWORK`
//! §10.4, `K-82`; inherited by every sub-dispatch, never on the wire), and a
//! marked dispatch that finds no session fails `503 no_open_connection`, which
//! the source reports as [`NotAttempted::NoOpenLink`]. A check for an open link
//! before asking is a fast path only: DX §19-4 says a check followed by an
//! ordinary dispatch does not meet the rule, because the link can drop between
//! the two. A URL source has no kernel under it and keeps its own check (see
//! [`DialMode::OpenOnly`]).
//!
//! ## Futures
//!
//! [`Source::ask`] returns a future that is **not `Send`**, on every target:
//! the page's sources run on wasm and a desktop host's on a `LocalSet`. Await
//! [`ensure_current`] where it is called, or spawn it locally.

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;

/// A boxed, non-`Send` future borrowing for `'a` (see the module's *Futures*).
pub type LocalBoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

// ---------------------------------------------------------------------------
// The subject, the reader's intent, and why this pass runs
// ---------------------------------------------------------------------------

/// What is kept current (DX §6.1): named independently of where it is reached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subject {
    /// Does not change when the bytes do, and encodes no one source's address.
    pub id: String,
    /// The dispatch key that selects the [`Model`] (DX §6.1).
    pub kind: String,
    /// Declared, never inferred (DX §6.5).
    pub authority: Authority,
}

/// DX §6.5's three values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Authority {
    /// One writer; two answers are ordered by its succession (§6.2.3).
    Owned { writer: String },
    /// Several writers; a divergence is the kind's reconciliation (§19-1).
    Shared,
    /// Nobody's; two different answers are a disagreement (§6.2.3).
    Ownerless,
}

/// Why the reader wants this subject (DX §6.6). Changes **reach** and nothing
/// else: never a check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Intent {
    /// Browsing: one dial when needed, then nothing.
    None,
    /// A durable declaration with a withdrawal act, named by its record.
    Declared(String),
    /// A present session: derived, never made durable.
    Session(String),
}

impl Intent {
    fn is_declared(&self) -> bool {
        matches!(self, Intent::Declared(_))
    }
}

/// Why this pass runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trigger {
    /// A consumer needs the subject now.
    Need,
    /// The keeping duty started.
    Startup,
    /// What is kept changed (a declaration came or went).
    DeclarationChanged,
    /// A link to a source opened.
    ConnectionEvent,
    /// A person asked (*Refresh*, *Sync now*).
    Person,
    /// The self-spaced re-read. **Never dials** (DX §19-4).
    Timer,
}

// ---------------------------------------------------------------------------
// Sources
// ---------------------------------------------------------------------------

/// Which leg of DX §6.0.1's default profile a source is: **what it can at
/// best be, relative to the subject's writer. Never how it is reached** — that
/// is the [`Endpoint`], and any leg can sit behind any transport.
///
/// **The walker's order is this enum's**, and the reason is the data, not cost
/// and not transport: a publication is a projection of the writer's tree and is
/// never newer than the writer; a republisher holds only what it obtained from
/// one of the two, so it can only ever be short, and a reachable author is
/// never skipped for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SourceClass {
    /// The writer (for a `shared` subject, a writing member) answering from
    /// its present state.
    Live,
    /// The writer's last publication act, at a place the writer names.
    Published,
    /// Another peer serving what it obtained.
    Republisher,
}

impl SourceClass {
    fn label(self) -> &'static str {
        match self {
            SourceClass::Live => "live",
            SourceClass::Published => "published",
            SourceClass::Republisher => "republisher",
        }
    }
}

/// Where a source is asked: **the transport, kept out of everything else**
/// (DX §5.3.1, resolution is the source's; §6.2, never pinned to one scheme).
/// The walker compares and displays it and reads nothing in it; the source and
/// the host's [`Reach`] interpret it.
///
/// Two forms are conventional: [`Endpoint::peer`], reached by core dispatch
/// over whatever link the kernel picks (ws, WebRTC, relay), and
/// [`Endpoint::url`], fetched with no peer session (a static host, a CDN, any
/// other scheme).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Endpoint(String);

impl Endpoint {
    pub fn peer(id: impl AsRef<str>) -> Self {
        Endpoint(format!("peer:{}", id.as_ref()))
    }
    pub fn url(url: impl Into<String>) -> Self {
        Endpoint(url.into())
    }
    /// The peer id, for an endpoint reached by dispatch.
    pub fn as_peer(&self) -> Option<&str> {
        self.0.strip_prefix("peer:")
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// One source of one subject: its leg and its endpoint, two independent
/// answers. Displays as `{leg}:{endpoint}`, e.g. `live:peer:{id}` ·
/// `published:https://…` · `republisher:peer:{id}`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SourceId {
    pub class: SourceClass,
    pub endpoint: Endpoint,
}

impl SourceId {
    pub fn new(class: SourceClass, endpoint: Endpoint) -> Self {
        SourceId { class, endpoint }
    }
    pub fn live(endpoint: Endpoint) -> Self {
        Self::new(SourceClass::Live, endpoint)
    }
    pub fn published(endpoint: Endpoint) -> Self {
        Self::new(SourceClass::Published, endpoint)
    }
    pub fn republisher(endpoint: Endpoint) -> Self {
        Self::new(SourceClass::Republisher, endpoint)
    }
}

impl fmt::Display for SourceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.class.label(), self.endpoint)
    }
}

/// Whether an ask may establish a connection (DX §6.0, §19-4), on whatever
/// transport its endpoint is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialMode {
    /// The ask may establish whatever its transport needs.
    MayDial,
    /// The ask establishes nothing: it goes over a link its transport already
    /// holds, or it is not made and the source answers
    /// [`NotAttempted::NoOpenLink`]. **What counts as held is the
    /// transport's**, and a transport that cannot tell holds nothing: an HTTP
    /// fetch cannot see whether a pooled connection exists, so under `OpenOnly`
    /// a URL source is not asked. A peer source marks its dispatches (see the
    /// module's ⭐ on enforcement at dispatch).
    OpenOnly,
}

/// The source's own cursor, handed back to the **same** source's next ask
/// (DX §6.3.4a). Opaque to the walker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resume(pub Vec<u8>);

/// What a source says when it did not serve. **A source cannot claim served**:
/// only a [`Model`] turns bytes into an answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotServed {
    /// Bytes arrived **complete, as far as the transport can tell**, and do not
    /// decode or do not verify (DX §20-2). The same outcome as the model's
    /// [`Unusable::Unreadable`]: which layer found it is diagnostic detail, and
    /// nothing may branch on it. ⛔ **A body the transport knows is short or
    /// cut off did not arrive**: that is [`Unheard`](Self::Unheard), never this.
    Unreadable(String),
    /// *We do not have this.* Continues the walk; never removes a copy.
    Absent,
    /// *We have it and have not shared it with you.* Terminal for this source.
    Refused,
    /// They answered with a failure.
    Faulted(String),
    /// Nothing came back, or what came back is known to be incomplete (a body
    /// shorter than it declared, a stream cut off before its end; DX §20-2).
    Unheard,
    /// ⭐ **The source served a commitment and does not serve what it names**
    /// (DX §20-1): a signed root whose closure it withholds, a pointer whose
    /// body it does not serve, a holder that said *held* and then did not.
    /// **Terminal at this source** (`EXTENSION-TREE` §3.8 R5: retrying grants a
    /// withholding origin unbounded attempts) and **never ends the walk**: the
    /// next source may hold the whole closure.
    Incomplete(Cut),
}

/// Where a walk was cut (DX §20-1, `EXTENSION-TREE` §3.8 R3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cut {
    /// What the commitment names and the source did not serve: R3's
    /// `missing_hash` (hex) when it is a node; a commitment that names a path
    /// rather than a hash (a signature pointer) says which, here.
    pub missing: String,
    /// R3's `declared_by`: the node that named it. `None` where the fetch
    /// cannot see the parent: a fetcher that is only asked for hashes learns
    /// what is missing, never who declared it.
    pub declared_by: Option<String>,
}

/// Why a source was not asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotAttempted {
    /// [`DialMode::OpenOnly`] and its transport holds no link to the endpoint.
    /// The pass's trigger says why the mode was `OpenOnly` (a timer, or a reach
    /// limit).
    NoOpenLink,
    /// A source earlier in the walk served, so the walk ended before this one.
    WalkEnded,
}

/// One answer from one source.
#[derive(Debug)]
pub enum Asked<R> {
    /// Bytes for the model to verify. `resume` is `Some` when the source's
    /// walk stopped short: the answer is a prefix, and the next ask resumes there.
    Answered { raw: R, resume: Option<Resume> },
    /// It did not serve.
    NotServed(NotServed),
    /// It was not asked (the source decided, e.g. no open link).
    NotAttempted(NotAttempted),
}

/// A place a subject's bytes can be fetched from. **Fetches; never verifies.**
pub trait Source<R> {
    fn id(&self) -> SourceId;
    /// Ask once, honouring `dial` on its own transport. `held` is what the
    /// reader holds (for a conditional read), never a reason not to ask.
    fn ask<'a>(
        &'a self,
        subject: &'a Subject,
        held: Option<&'a Held>,
        resume: Option<&'a Resume>,
        dial: DialMode,
    ) -> LocalBoxFuture<'a, Asked<R>>;
}

// ---------------------------------------------------------------------------
// The data model
// ---------------------------------------------------------------------------

/// Opaque bytes only a [`Model`] reads (DX §6.3.1, §19-1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Witness(pub Vec<u8>);

/// What the reader holds: which source it came from, and that source's witness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    pub from: SourceId,
    pub witness: Witness,
}

/// A verified answer. `value: None` is the subject's **absence, signed by its
/// writer** (DX §19-2): a served answer whose value is nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified<V> {
    pub value: Option<V>,
    pub witness: Witness,
}

/// Why a model could not use bytes a source served. The reader owns two of
/// these (DX §6.2.1a), and they never merge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unusable {
    /// They do not decode, or do not verify: the publisher's encoder.
    Unreadable(String),
    /// Usable, and refused under the reader's named policy (a rollback floor).
    Declined(String),
    /// Authentic, and this reader cannot use or keep them (a cap, a full disk).
    Unsupported(String),
}

/// How an offered answer stands against the held copy (DX §19-1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Order {
    Same,
    Newer,
    Older,
    Diverged,
}

/// One subject kind's data model: verifies, orders, and (for a `shared`
/// subject) reconciles. **Every judgement about the data lives here.**
pub trait Model {
    /// What a source hands over.
    type Raw;
    /// What a verified answer carries.
    type Value;
    /// The same checks whichever source served (DX §6.3).
    fn verify(
        &self,
        subject: &Subject,
        from: &SourceId,
        raw: Self::Raw,
    ) -> Result<Verified<Self::Value>, Unusable>;
    /// Order `offered` against `held`. Both carry their source, because a
    /// source-minted witness is never compared across sources (DX §6.3.1a);
    /// that refusal is the model's to make.
    fn compare(
        &self,
        subject: &Subject,
        held: Option<&Held>,
        offered: (&SourceId, &Witness),
    ) -> Order;
    /// A `shared` subject's declared reconciliation (DX §19-1). `None`: this
    /// kind declares none, and the walk reports a disagreement.
    fn reconcile(
        &self,
        _subject: &Subject,
        _held: Option<&Held>,
        _offered: &Verified<Self::Value>,
    ) -> Option<Verified<Self::Value>> {
        None
    }
}

// ---------------------------------------------------------------------------
// Reach — the host's
// ---------------------------------------------------------------------------

/// The host's reach policy: the page and a desktop peer implement it
/// differently. **Asked about every endpoint alike**; a host whose limit is
/// about one transport (the page's WebRTC window) answers `true` for the rest.
pub trait Reach {
    /// May a pass with this intent and trigger establish a connection to
    /// `endpoint`? **Asked only for an undeclared intent on a non-timer
    /// trigger**: a timer never dials, and a declared trigger always may.
    fn may_dial(&self, endpoint: &Endpoint, intent: &Intent, trigger: Trigger) -> bool;
    /// A declared trigger is about to reach `endpoint`. **A host whose own
    /// limit would refuse that dial lifts it for the pass** (A13-1: no host
    /// limit refuses one).
    fn arm(&self, _endpoint: &Endpoint) {}
}

/// A host with no limit of its own.
pub struct Unlimited;

impl Reach for Unlimited {
    fn may_dial(&self, _endpoint: &Endpoint, _intent: &Intent, _trigger: Trigger) -> bool {
        true
    }
}

// ---------------------------------------------------------------------------
// The report
// ---------------------------------------------------------------------------

/// DX §6.2.1's outcomes: eight, and `incomplete` since §20-1. **No two merge.**
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttemptOutcome {
    /// Here it is. `changed`: it is what the held copy now is.
    Served {
        changed: bool,
    },
    Unreadable(String),
    Absent,
    Refused,
    Faulted(String),
    Unheard,
    Declined(String),
    Unsupported(String),
    /// The source's commitment, not honoured (DX §20-1; [`NotServed::Incomplete`]).
    Incomplete(Cut),
}

impl From<NotServed> for AttemptOutcome {
    fn from(n: NotServed) -> Self {
        match n {
            NotServed::Unreadable(why) => AttemptOutcome::Unreadable(why),
            NotServed::Absent => AttemptOutcome::Absent,
            NotServed::Refused => AttemptOutcome::Refused,
            NotServed::Faulted(why) => AttemptOutcome::Faulted(why),
            NotServed::Unheard => AttemptOutcome::Unheard,
            NotServed::Incomplete(cut) => AttemptOutcome::Incomplete(cut),
        }
    }
}

impl From<Unusable> for AttemptOutcome {
    fn from(u: Unusable) -> Self {
        match u {
            Unusable::Unreadable(why) => AttemptOutcome::Unreadable(why),
            Unusable::Declined(policy) => AttemptOutcome::Declined(policy),
            Unusable::Unsupported(what) => AttemptOutcome::Unsupported(what),
        }
    }
}

impl AttemptOutcome {
    /// Only an answer the source **chose** is terminal for it (DX §6.2.2):
    /// *absent*, *refused*, and *incomplete* (§20-1: it chose the commitment).
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            AttemptOutcome::Absent | AttemptOutcome::Refused | AttemptOutcome::Incomplete(_)
        )
    }
}

/// One source asked, and what it came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attempt {
    pub source: SourceId,
    pub dial: DialMode,
    pub outcome: AttemptOutcome,
    /// Where this source's next ask resumes, if its answer was a prefix.
    pub resume: Option<Resume>,
}

/// Two served answers that disagree (DX §6.2.3): the held copy's source and
/// the one that served.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Disagreement {
    pub held: Option<SourceId>,
    pub offered: SourceId,
}

/// DX §6.0's qualifiers on `current` and `updated`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Qualifiers {
    /// The answer that ended the walk is a prefix; the next pass resumes here
    /// (DX §19-3: never only a flag). A loop that schedules passes **counts a
    /// truncated pass as work left** and never backs off on it.
    pub truncated: Option<Resume>,
    pub disagreement: Option<Disagreement>,
    /// Sources that served an answer older than the held copy (§19-1a).
    pub behind: Vec<SourceId>,
}

/// DX §6.0's result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome<V> {
    /// The held copy is the current one; nothing was transferred.
    Current(Qualifiers),
    /// A newer value was obtained. **`value: None` removes the held copy**:
    /// the writer signed that the subject is not bound (DX §19-2).
    Updated {
        value: Option<V>,
        held: Held,
        qualifiers: Qualifiers,
    },
    /// No source served.
    Unavailable,
}

/// What a pass did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report<V> {
    pub outcome: Outcome<V>,
    /// Every source asked, in the order asked.
    pub attempts: Vec<Attempt>,
    /// Every source not asked, and why.
    pub not_attempted: Vec<(SourceId, NotAttempted)>,
    /// ⭐ DX §6.6: `false` is *could not look* — no source was asked and
    /// answered — which a quiet `current` would otherwise hide.
    pub looked: bool,
}

impl<V> Report<V> {
    /// The pass left work: it was cut short, or the walk is truncated
    /// (DX §6.3.4a, §19-3). A scheduler's back-off reads this, never *did it
    /// transfer anything*.
    pub fn work_left(&self) -> bool {
        match &self.outcome {
            Outcome::Current(q) | Outcome::Updated { qualifiers: q, .. } => q.truncated.is_some(),
            Outcome::Unavailable => false,
        }
    }
}

// ---------------------------------------------------------------------------
// The walker
// ---------------------------------------------------------------------------

/// ⭐⭐ **Make `subject` current** (DX §6.0): ask `sources` in DX §6.0.1's
/// order until one serves an answer `model` verifies and does not order
/// *older*, and say what every source did.
///
/// `resumes` holds each source's cursor from its last truncated answer; hand
/// back what [`Attempt::resume`] says. The caller applies an `Updated`
/// (stores the value, or removes the held copy on `None`) — the walker holds
/// nothing.
#[allow(clippy::too_many_arguments)]
pub async fn ensure_current<M: Model>(
    subject: &Subject,
    intent: &Intent,
    trigger: Trigger,
    held: Option<&Held>,
    sources: &[&dyn Source<M::Raw>],
    resumes: &BTreeMap<SourceId, Resume>,
    model: &M,
    reach: &dyn Reach,
) -> Report<M::Value> {
    let mut order: Vec<&dyn Source<M::Raw>> = sources.to_vec();
    order.sort_by_key(|s| s.id().class); // stable: within a class, the caller's order

    let mut attempts = Vec::new();
    let mut not_attempted = Vec::new();
    let mut behind = Vec::new();
    let mut looked = false;
    let mut ended: Option<Outcome<M::Value>> = None;

    for source in order {
        let id = source.id();
        if ended.is_some() {
            not_attempted.push((id, NotAttempted::WalkEnded));
            continue;
        }
        let dial = dial_mode(&id.endpoint, intent, trigger, reach);
        let asked = source.ask(subject, held, resumes.get(&id), dial).await;
        let (raw, resume) = match asked {
            Asked::NotAttempted(why) => {
                not_attempted.push((id, why));
                continue;
            }
            Asked::NotServed(why) => {
                looked |= !matches!(why, NotServed::Unheard);
                attempts.push(Attempt {
                    source: id,
                    dial,
                    outcome: why.into(),
                    resume: None,
                });
                continue;
            }
            Asked::Answered { raw, resume } => (raw, resume),
        };
        looked = true;
        let verified = match model.verify(subject, &id, raw) {
            Ok(v) => v,
            Err(why) => {
                attempts.push(Attempt {
                    source: id,
                    dial,
                    outcome: why.into(),
                    resume,
                });
                continue;
            }
        };
        let order = model.compare(subject, held, (&id, &verified.witness));
        let truncated = resume.clone();
        let (outcome, changed) = match order {
            Order::Same => (
                Outcome::Current(Qualifiers {
                    truncated,
                    ..Default::default()
                }),
                false,
            ),
            Order::Newer => (updated(&id, verified, truncated), true),
            Order::Older => {
                attempts.push(Attempt {
                    source: id.clone(),
                    dial,
                    outcome: AttemptOutcome::Served { changed: false },
                    resume,
                });
                behind.push(id);
                continue;
            }
            Order::Diverged => {
                let reconciled = match subject.authority {
                    Authority::Shared => model.reconcile(subject, held, &verified),
                    _ => None,
                };
                match reconciled {
                    Some(merged) => (updated(&id, merged, truncated), true),
                    None => {
                        let disagreement = Disagreement {
                            held: held.map(|h| h.from.clone()),
                            offered: id.clone(),
                        };
                        (
                            Outcome::Current(Qualifiers {
                                truncated,
                                disagreement: Some(disagreement),
                                ..Default::default()
                            }),
                            false,
                        )
                    }
                }
            }
        };
        attempts.push(Attempt {
            source: id,
            dial,
            outcome: AttemptOutcome::Served { changed },
            resume,
        });
        ended = Some(outcome);
    }

    let mut outcome = match ended {
        Some(o) => o,
        // Every server was behind: the held copy is at least as new as anything seen.
        None if !behind.is_empty() => Outcome::Current(Qualifiers::default()),
        None => Outcome::Unavailable,
    };
    if let Outcome::Current(q) | Outcome::Updated { qualifiers: q, .. } = &mut outcome {
        q.behind = behind;
    }
    Report {
        outcome,
        attempts,
        not_attempted,
        looked,
    }
}

fn updated<V>(from: &SourceId, v: Verified<V>, truncated: Option<Resume>) -> Outcome<V> {
    Outcome::Updated {
        value: v.value,
        held: Held {
            from: from.clone(),
            witness: v.witness,
        },
        qualifiers: Qualifiers {
            truncated,
            ..Default::default()
        },
    }
}

/// ⭐ **The one place a trigger becomes a dial mode**, for every transport.
fn dial_mode(
    endpoint: &Endpoint,
    intent: &Intent,
    trigger: Trigger,
    reach: &dyn Reach,
) -> DialMode {
    if trigger == Trigger::Timer {
        return DialMode::OpenOnly;
    }
    if intent.is_declared() {
        reach.arm(endpoint);
        return DialMode::MayDial;
    }
    if reach.may_dial(endpoint, intent, trigger) {
        DialMode::MayDial
    } else {
        // Not allowed to dial; still allowed to use a link that is open.
        DialMode::OpenOnly
    }
}
