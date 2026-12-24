//! ⭐⭐ **Keep what a peer declared current — DX §6.6's keep loop** (`entity-browser-rust` `B-323`,
//! lifted into the SDK on the operator's ruling of 2026-12-09: *"more and more of the main functionality
//! accessible to core-rust"*).
//!
//! One duty runs every kept subject through [`crate::exchange::ensure_current`]'s callers at the
//! triggers DX §6.6 names, **whatever window is open**. What it owns, and what it leaves:
//!
//! | | whose |
//! |---|---|
//! | **when** a pass runs (start-up, a changed declaration, a kept peer's link opening, the self-spaced timer) | this duty |
//! | that two passes over one subject never overlap | this duty |
//! | what each subject's last pass came to ([`Status`], with `looked`) | this duty |
//! | **which records declare** a kind, and **how** one subject of it is kept (sources, model, held copy) | **the kind's** [`KeptKind`] |
//! | the clock, the spawner, and the port a kind reads through | the host's |
//!
//! ⭐ **It knows no kind and no application.** DX §6.6: *intent is a durable declaration with a
//! withdrawal act*; each kind says which records already declare it ([`KeptKind::declared`]), read where
//! they are written and withdrawn by the act that removes them. The peers kept in reach are
//! [`reach_set`] of that population, never the open windows (`AP77`).
//!
//! ⭐ **The port is the host's, by family** ([`PortFamily`]): the duty needs only [`KeepHost`] (its peer,
//! a local prefix watch, whether a link is open); a kind gets the host's whole port, borrowed for the
//! call, so a duty held for the life of a peer can be driven through a port built per tick.
//!
//! ⚠ **A timer pass is never a dial** (DX §6.0, §19-4, §20-4): it runs with [`Trigger::Timer`], and the
//! entry point asks every source in `OpenOnly`. A kind kept over HTTP then looks at nothing and says so
//! (`looked: false`): the reader's idle cost is zero.
//!
//! **Self-spacing**: the next timer pass is measured from the END of the last pass, so a long pass never
//! stacks a second one. A pass that changed something or left work tightens the interval; a quiet one
//! backs it off. ⭐ **A partial pass** (a raised subject, a link that opened) **that left work brings the
//! next timer pass to the floor too** (`entity-browser-rust` `B-294` S4): it is often the only pass that
//! learns of the work — a kept conversation's doorbell refused over a link that just opened, before
//! the other member's share exists — and a timer backed off to half an hour would sit on it. Only full
//! passes back the interval off.
//!
//! ⭐ **A connection event** (DX §6.6): when the kernel's liveness record says a link to a kept subject's
//! peer opened, the subjects kept from THAT peer get a pass with [`Trigger::ConnectionEvent`] at the
//! next look, over the link that just opened, instead of waiting for the timer. It leaves the timer's
//! spacing alone; a full pass covers every subject, so it takes any connection event still waiting. The
//! first look only records which links are open: the start-up pass runs anyway. ⭐ **A link is one
//! connection** ([`KeepHost::link_epoch`]): a link that closed and opened again between two looks is a
//! connection event too. A responder writes nothing when a link closes normally, so a kept peer's
//! restart reads `connected` before and after and changed only its epoch (`entity-browser-rust` 12-10 (f)).
//!
//! ⭐ **A raised subject** (DX §6.6's *a consumer's need*; `entity-browser-rust` `B-294`): one subject
//! queued for a pass with a trigger of the raiser's, by a consumer ([`KeptCurrent::raise`]) or by a kind's
//! own doorbell ([`KeptKind::take_raised`], drained at every look). It runs in the next pass the duty
//! starts, which covers only the subjects raised and the peers whose link opened, and leaves the timer's
//! spacing alone; a full pass takes it, with the raised trigger where that reaches further. A raised
//! subject that is no longer kept is dropped. Two triggers for one subject merge to the one that may reach
//! further (`stronger`).
//!
//! ⭐⭐ **At most one pass at a time OVER A SUBJECT, never over the duty** (`SDK-DATA-EXCHANGE` DRAFT 1 §4,
//! SDX-4; `entity-browser-rust` CR-19f-1). A subject is in flight from the pass that starts it until ITS
//! job ends, not the pass's: a trigger for it meanwhile, whatever it is for, is kept and runs once after
//! it. A trigger for any other subject starts now, beside whatever is running, so a kept peer that is away
//! (its pass walks `remote_read`'s ~9 s establish ladder) holds up nobody else's ring (§4's SHOULD).
//! One duty-wide pass at a time, which this was until 12-20, made every doorbell wait ~9 s behind one
//! absent member, where 65 ms without. **The timer's pass alone waits for a running full pass**, whose end
//! sets the timer anyway; full passes that overlap (a declaration changed during start-up) report their end
//! once, when the last ends.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use crate::exchange::{LocalBoxFuture, Trigger};

/// A local prefix watch: dirty when anything under its prefixes changed since the last
/// [`take_dirty`](Self::take_dirty). **Starts dirty**, so the first look is a start-up pass. Dropping
/// it unsubscribes.
pub trait Watch {
    fn take_dirty(&self) -> bool;
}

/// ⭐ **What the duty needs from the peer it runs on**, and nothing more: a kind's pass gets the host's
/// whole port ([`PortFamily::Port`]).
pub trait KeepHost {
    /// The peer whose tree holds the declarations.
    fn peer_id(&self) -> String;
    /// A local watch over `prefixes` of this peer's own tree. Starts dirty.
    fn watch(&self, prefixes: &[String]) -> Box<dyn Watch>;
    /// Whether a link to `remote` is open now: the kernel's liveness record (`system/peer/status`).
    fn link_open(&self, remote: &str) -> bool;
    /// ⭐ **Which connection to `remote` is open now**: a value that changes at every handshake (the
    /// liveness record's `connected_at`), `None` when no link is open. The duty compares it across looks,
    /// so a link that closed and opened again between two of them is a connection event. By default a
    /// host knows only open or not, and such a reopening is not seen.
    fn link_epoch(&self, remote: &str) -> Option<u64> {
        self.link_open(remote).then_some(0)
    }
}

/// ⭐ **The host's port, by the lifetime of one borrow.** A host names its port type once
/// (`type Port<'p> = dyn MyPort + 'p`), so the duty is held for the life of a peer while every call
/// borrows a port built for it.
pub trait PortFamily {
    type Port<'p>: KeepHost + ?Sized;
}

/// The prefix the kernel writes `me`'s liveness records under: a watch on it is how a connection event
/// reaches a duty.
pub fn liveness_prefix(me: &str) -> String {
    format!("/{me}/{}/", entity_peer::peer_status::TYPE_PEER_STATUS)
}

/// Where the subscription engine binds every subscription on `me`'s tree (`EXTENSION-SUBSCRIPTION`,
/// `/{me}/system/subscription/{id}`). Watched, never read: a new one is when another peer started
/// following something of ours.
pub fn subscribers_prefix(me: &str) -> String {
    format!("/{me}/system/subscription/")
}

/// One thing this peer keeps current: which kind, the kind's own id for it, and the peer it is kept
/// from. `id` is the kind's to spell and to read back (a feed's is the author; a folder's
/// `{folder}/{member}`); nothing else parses it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeptSubject {
    pub kind: &'static str,
    pub id: String,
    /// The peer whose tree holds what we keep.
    pub peer: String,
}

impl KeptSubject {
    pub fn new(kind: &'static str, id: impl Into<String>, peer: impl Into<String>) -> Self {
        KeptSubject {
            kind,
            id: id.into(),
            peer: peer.into(),
        }
    }
}

/// A kept subject and the declaration that keeps it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Kept {
    pub subject: KeptSubject,
    /// The record that declared it, in this peer's tree: what withdrawing removes.
    pub declared_at: String,
}

impl Kept {
    /// The peer this subject is kept from: whose tree holds what we keep.
    pub fn peer(&self) -> &str {
        &self.subject.peer
    }
}

/// The peers `kept` names: the population a reach policy keeps dialable (design §6), and nothing else.
pub fn reach_set(kept: &[Kept]) -> BTreeSet<String> {
    kept.iter().map(|k| k.peer().to_string()).collect()
}

/// A watch over every declaration prefix: dirty when what is kept may have changed. **Starts dirty**
/// ([`Watch`]'s contract), so the first look is a start-up pass.
pub struct Declarations {
    watch: Box<dyn Watch>,
}

impl Declarations {
    /// Over `prefixes`: every prefix the kinds read their declarations from.
    pub fn new<H: KeepHost + ?Sized>(port: &H, prefixes: &[String]) -> Self {
        Declarations {
            watch: port.watch(prefixes),
        }
    }

    /// Whether a declaration changed since the last call.
    pub fn take_changed(&self) -> bool {
        self.watch.take_dirty()
    }
}

/// The tightest timer interval: after a pass that changed something or left work.
const MIN_INTERVAL_MS: f64 = 30_000.0;
/// The interval a first timer pass waits after start-up.
const START_INTERVAL_MS: f64 = 120_000.0;
/// The loosest: a reader whose kept set has been quiet for a while.
const MAX_INTERVAL_MS: f64 = 30.0 * 60_000.0;
/// ⭐ **How many kept subjects one pass works on at once** (`entity-browser-rust` B-324 4f). Per pass: passes
/// over other subjects may run beside it, each holding subjects no other pass holds, so what is fetched at
/// once is bounded by the kept set as well. The subjects are independent,
/// and run one after another a pass waited on every unreachable author in turn: a followed peer with
/// no known address costs the dispatch ladder's ~9 s (`remote_read`'s establish retries, which exist
/// for a peer met by name), so fifty follows made a start-up pass take minutes before the reachable
/// ones were current. Bounded, so fifty follows do not open fifty fetches at once.
const PARALLEL: usize = 4;

/// What one kept subject's last pass came to (design §5.4).
#[derive(Debug, Clone, PartialEq)]
pub struct Status {
    /// Why that pass ran.
    pub trigger: Trigger,
    /// ⛔ DX §6.6: `false` is *could not look*, which is never *current*.
    pub looked: bool,
    /// The held copy changed.
    pub changed: bool,
    /// The pass left work (a truncated walk, DX §19-3): the next is not backed off.
    pub work_left: bool,
    /// What happened, in the words the host's ledger uses: whose fact it is.
    pub outcome: String,
    /// When the pass started (the host's clock).
    pub at: f64,
}

/// ⭐⭐ **One kind of kept subject: which records declare it, and how one subject is kept.**
/// Implemented once, in the kind's own package, over the host's port family; every host runs the same impl.
/// This is where a kind is distinct (its declarations, its layout, its `Model`, how it is held); when
/// a pass runs, whether it may dial and how the walk is ordered are shared and are not a kind's.
pub trait KeptKind<F: PortFamily> {
    /// The kind's name: the `kind` of every [`KeptSubject`] it declares.
    fn kind(&self) -> &'static str;
    /// Every prefix [`declared`](Self::declared) reads under `me`, for the duty's one watch
    /// (`Trigger::DeclarationChanged`).
    fn declaration_prefixes(&self, me: &str) -> Vec<String>;
    /// ⭐ The subjects of this kind the port's own tree declares (the population, `AP77`). A row under
    /// a prefix that is not a declaration is skipped and does not hide the others.
    fn declared<'p>(&self, port: &'p F::Port<'p>) -> Vec<Kept>;
    /// One pass for `kept`, capturing what it needs now: the future borrows nothing. `None` when this
    /// kind is kept by a duty of its own (folders: `KeptSync`) or has no pass yet; the subject is still
    /// in the kept set, so it is still in reach.
    fn pass<'p>(
        &self,
        port: &'p F::Port<'p>,
        kept: &Kept,
        trigger: Trigger,
        now: f64,
    ) -> Option<LocalBoxFuture<'static, Status>>;
    /// ⭐ **The subjects this kind's own doorbell raised since the last call**, each with the trigger
    /// its pass runs with ([`KeptCurrent::raise`]'s, from inside the kind: the duty holds the kind,
    /// so a ring cannot call back into it). The duty drains it at every look and queues what it gets.
    /// Empty by default: a kind with no doorbell is kept by the duty's own triggers alone.
    fn take_raised(&self) -> Vec<(KeptSubject, Trigger)> {
        Vec::new()
    }
}

/// ⭐ **Which trigger a subject's pass runs with when two asked for it**: the one that may reach
/// further. A person's act first, then a consumer's need, then the duty's own (a changed declaration,
/// start-up, a link that opened), and the timer last, because it is the one that never dials (DX §19-4):
/// a need raised behind a timer pass must not run as one. Exhaustive, so a new trigger is placed here
/// on purpose.
fn stronger(a: Trigger, b: Trigger) -> Trigger {
    fn rank(t: Trigger) -> u8 {
        match t {
            Trigger::Person => 5,
            Trigger::Need => 4,
            Trigger::DeclarationChanged => 3,
            Trigger::Startup => 2,
            Trigger::ConnectionEvent => 1,
            Trigger::Timer => 0,
        }
    }
    if rank(b) > rank(a) {
        b
    } else {
        a
    }
}

/// ⭐ **The kept set**, sorted: every kind's declarations in `port`'s own tree.
pub fn kept_set<'p, F: PortFamily>(
    port: &'p F::Port<'p>,
    kinds: &[Rc<dyn KeptKind<F>>],
) -> Vec<Kept> {
    let mut out: Vec<Kept> = kinds.iter().flat_map(|k| k.declared(port)).collect();
    out.sort();
    out.dedup();
    out
}

/// Every prefix `kinds` read their declarations from under `me`, sorted and deduplicated.
pub fn declaration_prefixes<F: PortFamily>(kinds: &[Rc<dyn KeptKind<F>>], me: &str) -> Vec<String> {
    let mut out: Vec<String> = kinds
        .iter()
        .flat_map(|k| k.declaration_prefixes(me))
        .collect();
    out.sort();
    out.dedup();
    out
}

/// ⭐⭐ **The duty.** Hold one per peer; call [`Self::plan`] from the host's clock.
pub struct KeptCurrent<F: PortFamily> {
    kinds: Vec<Rc<dyn KeptKind<F>>>,
    declarations: Declarations,
    /// A pass that may dial is due, and why: `Startup` until the first one, then
    /// `DeclarationChanged`. `None`: the next pass is the timer's.
    due: Option<Trigger>,
    /// When the timer's next pass is due; `None` until a pass has ended.
    next_timer_at: Option<f64>,
    interval_ms: f64,
    /// ⭐ **The subjects a pass is working on now** (SDX-4): each leaves when its own job ends. A trigger
    /// for one of them waits in `raised`; any other subject's starts at once.
    in_flight: Rc<RefCell<BTreeSet<KeptSubject>>>,
    /// Full passes running now. The timer's pass waits until there are none.
    full_running: Rc<Cell<usize>>,
    /// Whether a full pass running since `full_running` was last zero changed something or left work.
    full_busy: Rc<Cell<bool>>,
    /// Set when the last running full pass ends; the next [`Self::plan`] reads it with its clock.
    ended: Rc<Cell<Option<bool>>>,
    /// Set by a partial pass that left work or changed something; the next [`Self::plan`] brings the
    /// timer to the floor.
    partial_busy: Rc<Cell<bool>>,
    status: Rc<RefCell<BTreeMap<KeptSubject, Status>>>,
    /// A watch on this peer's liveness records: dirty when a link may have opened or closed.
    links: Box<dyn Watch>,
    /// ⭐ A watch on who subscribes to this peer's tree (`B-152`, a duty's since `B-358`): a kept peer
    /// that subscribes to us (its doorbell on our folder, or on our side of a conversation) has just
    /// taken what we hold, and its link is open. Each kept peer whose link is open gets a pass over that
    /// link, as for a connection event: the subscription names no peer we could read cheaply, and a
    /// pass over an open link that finds nothing new is one round trip. Without it, a joiner's first edit
    /// waited on our timer (measured in two browsers, 24.7 s), and so did a conversation the other
    /// member opened after us (the timer's floor, 30 s).
    subscribers: Box<dyn Watch>,
    /// The kept peers whose link was open at the last look, each with its connection's epoch; `None`
    /// before the first, which only records.
    open: Option<BTreeMap<String, u64>>,
    /// Kept peers whose link opened since the last pass that covered them.
    opened: BTreeSet<String>,
    /// Subjects raised since the last pass that covered them, each with its (merged) trigger.
    raised: BTreeMap<KeptSubject, Trigger>,
}

impl<F: PortFamily> KeptCurrent<F> {
    /// The duty over `kinds` on `port`'s peer, watching every prefix their declarations are read from.
    /// The watch starts dirty, so the first look is the start-up pass.
    pub fn new<'p>(port: &'p F::Port<'p>, kinds: Vec<Rc<dyn KeptKind<F>>>) -> Self {
        let declarations = Declarations::new(port, &declaration_prefixes(&kinds, &port.peer_id()));
        KeptCurrent {
            kinds,
            declarations,
            due: Some(Trigger::Startup),
            next_timer_at: None,
            interval_ms: START_INTERVAL_MS,
            in_flight: Rc::default(),
            full_running: Rc::new(Cell::new(0)),
            full_busy: Rc::new(Cell::new(false)),
            ended: Rc::new(Cell::new(None)),
            partial_busy: Rc::new(Cell::new(false)),
            status: Rc::default(),
            links: port.watch(&[liveness_prefix(&port.peer_id())]),
            subscribers: port.watch(&[subscribers_prefix(&port.peer_id())]),
            open: None,
            opened: BTreeSet::new(),
            raised: BTreeMap::new(),
        }
    }

    /// ⭐ **Queue one subject for a pass with `trigger`** (DX §6.6's *a consumer's need*): a consumer
    /// that needs it now ([`Trigger::Need`], [`Trigger::Person`]) asks here instead of running a pass
    /// beside the duty. It runs in the next pass [`Self::plan`] starts, after its own job if a pass is
    /// running over it (SDX-4), and beside any pass over other subjects; raised again before then, it still
    /// runs once, with the stronger of the two triggers (`stronger`).
    pub fn raise(&mut self, subject: KeptSubject, trigger: Trigger) {
        self.raised
            .entry(subject)
            .and_modify(|t| *t = stronger(*t, trigger))
            .or_insert(trigger);
    }

    /// ⭐ **What is due at `now`**, as one future that borrows nothing, or `None`.
    /// The kept set is read only when a pass is due, so a host can tick this every
    /// frame. The caller spawns the future; a native test awaits it.
    pub fn plan<'p>(
        &mut self,
        port: &'p F::Port<'p>,
        now: f64,
    ) -> Option<LocalBoxFuture<'static, ()>> {
        if self.partial_busy.take() {
            self.interval_ms = MIN_INTERVAL_MS;
            let floor = now + MIN_INTERVAL_MS;
            self.next_timer_at = Some(self.next_timer_at.map_or(floor, |at| at.min(floor)));
        }
        if let Some(busy) = self.ended.take() {
            self.interval_ms = if busy {
                MIN_INTERVAL_MS
            } else {
                (self.interval_ms * 2.0).min(MAX_INTERVAL_MS)
            };
            self.next_timer_at = Some(now + self.interval_ms);
        }
        let declared = self.declarations.take_changed();
        if declared {
            // The first look keeps `Startup`.
            self.due.get_or_insert(Trigger::DeclarationChanged);
        }
        if self.links.take_dirty() || (declared && self.open.is_some()) {
            // A newly declared peer whose link is already open is recorded, not raised: the
            // declaration's own pass reaches it.
            self.look_at_links(port, !declared);
        }
        if self.subscribers.take_dirty() && self.open.is_some() {
            // The first look records links and passes everything; after it, a new subscriber is a
            // pass over every kept peer whose link is open, as a connection event.
            let open: Vec<String> = reach_set(&kept_set::<F>(port, &self.kinds))
                .into_iter()
                .filter(|p| port.link_open(p))
                .collect();
            if !open.is_empty() {
                tracing::debug!(
                    peers = open.len(),
                    "kept-current: a peer subscribed to ours; a pass over the open links"
                );
            }
            self.opened.extend(open);
        }
        // Every kind's doorbell, at every look: what rang during a pass waits in `raised` for the next.
        let rung: Vec<(KeptSubject, Trigger)> =
            self.kinds.iter().flat_map(|k| k.take_raised()).collect();
        for (subject, trigger) in rung {
            self.raise(subject, trigger);
        }
        // `Some`: a full pass, with its trigger. `None`: a pass over only what was raised and the
        // peers whose link opened. ⭐ What is in flight blocks only itself (SDX-4): a raise for a subject
        // in flight is no reason to start a pass, and the timer's waits for a running full pass.
        let startable = {
            let in_flight = self.in_flight.borrow();
            !self.opened.is_empty() || self.raised.keys().any(|s| !in_flight.contains(s))
        };
        let full = match self.due.take() {
            Some(t) => Some(t),
            None if self.full_running.get() == 0
                && self.next_timer_at.is_some_and(|at| now >= at) =>
            {
                self.next_timer_at = None;
                Some(Trigger::Timer)
            }
            None if startable => None,
            None => return None,
        };
        // A full pass covers every subject, so it takes any connection event and raised subject still
        // waiting; a raised one keeps its own trigger if that reaches further.
        let opened = std::mem::take(&mut self.opened);
        let raised = std::mem::take(&mut self.raised);
        let kept = kept_set::<F>(port, &self.kinds);
        // A subject no longer kept has no status: what is shown is what is kept.
        self.status
            .borrow_mut()
            .retain(|s, _| kept.iter().any(|k| &k.subject == s));
        // A raised subject no longer kept is dropped here: only the kept set is walked.
        let mut jobs: Vec<(KeptSubject, LocalBoxFuture<'static, Status>)> = Vec::new();
        // ⭐ SDX-4: a subject in flight keeps this trigger and runs after its own job.
        let mut waits: Vec<(KeptSubject, Trigger)> = Vec::new();
        for k in &kept {
            let rung = raised.get(&k.subject).copied();
            let trigger = match full {
                Some(t) => rung.map_or(t, |r| stronger(t, r)),
                None => {
                    let link = opened
                        .contains(k.peer())
                        .then_some(Trigger::ConnectionEvent);
                    match (rung, link) {
                        (Some(r), Some(l)) => stronger(r, l),
                        (r, l) => match r.or(l) {
                            Some(t) => t,
                            None => continue,
                        },
                    }
                }
            };
            if self.in_flight.borrow().contains(&k.subject) {
                waits.push((k.subject.clone(), trigger));
                continue;
            }
            let Some(kind) = self.kinds.iter().find(|kind| kind.kind() == k.subject.kind) else {
                continue;
            };
            if let Some(f) = kind.pass(port, k, trigger, now) {
                jobs.push((k.subject.clone(), f));
            }
        }
        for (subject, trigger) in waits {
            self.raise(subject, trigger);
        }
        if full.is_none() && jobs.is_empty() {
            return None;
        }
        tracing::debug!(
            trigger = ?full,
            raised = raised.len(),
            kept = kept.len(),
            passes = jobs.len(),
            waiting = self.raised.len(),
            "kept-current: a pass"
        );
        self.in_flight
            .borrow_mut()
            .extend(jobs.iter().map(|(subject, _)| subject.clone()));
        if full.is_some() {
            self.full_running.set(self.full_running.get() + 1);
        }
        let (in_flight, full_running, full_busy, ended, partial_busy, status) = (
            self.in_flight.clone(),
            self.full_running.clone(),
            self.full_busy.clone(),
            self.ended.clone(),
            self.partial_busy.clone(),
            self.status.clone(),
        );
        Some(Box::pin(async move {
            use futures_util::stream::{self, StreamExt};
            let busy = Rc::new(Cell::new(false));
            // Each subject's status lands as it finishes, so a surface sees a fast one at once, and the
            // subject is free for its next trigger then, not when the pass's slowest job ends.
            stream::iter(
                jobs.into_iter()
                    .map(|(subject, job)| async move { (subject, job.await) }),
            )
            .buffer_unordered(PARALLEL)
            .for_each(|(subject, s)| {
                busy.set(busy.get() || s.changed || s.work_left);
                in_flight.borrow_mut().remove(&subject);
                status.borrow_mut().insert(subject, s);
                std::future::ready(())
            })
            .await;
            // A pass over raised subjects and opened links covers some subjects only: it never backs the
            // timer off, but work it found brings the next timer pass to the floor. Full passes that ran
            // together report once, when the last ends.
            if full.is_some() {
                full_busy.set(full_busy.get() || busy.get());
                full_running.set(full_running.get() - 1);
                if full_running.get() == 0 {
                    ended.set(Some(full_busy.take()));
                }
            } else if busy.get() {
                partial_busy.set(true);
            }
        }))
    }

    /// ⭐ **A connection event** (DX §6.6): a kept peer whose link is open now on a connection that was
    /// not open at the last look (none was, or another one: [`KeepHost::link_epoch`]) is queued for a
    /// [`Trigger::ConnectionEvent`] pass, when `raise`. The first look only records.
    fn look_at_links<'p>(&mut self, port: &'p F::Port<'p>, raise: bool) {
        let open: BTreeMap<String, u64> = reach_set(&kept_set::<F>(port, &self.kinds))
            .into_iter()
            .filter_map(|p| port.link_epoch(&p).map(|epoch| (p, epoch)))
            .collect();
        if let (true, Some(before)) = (raise, &self.open) {
            for (peer, epoch) in &open {
                match before.get(peer) {
                    Some(was) if was == epoch => {}
                    Some(_) => {
                        tracing::info!(%peer, "kept-current: a kept peer's link opened again on a new connection; a pass over it");
                        self.opened.insert(peer.clone());
                    }
                    None => {
                        tracing::info!(%peer, "kept-current: a kept peer's link opened; a pass over it");
                        self.opened.insert(peer.clone());
                    }
                }
            }
        }
        self.open = Some(open);
    }

    /// The kinds this duty keeps, in the order the host gave them.
    pub fn kinds(&self) -> Vec<&'static str> {
        self.kinds.iter().map(|k| k.kind()).collect()
    }

    /// The kept set now, over `port`.
    pub fn kept<'p>(&self, port: &'p F::Port<'p>) -> Vec<Kept> {
        kept_set::<F>(port, &self.kinds)
    }

    /// Every kept subject's last pass, for a surface (design §5.4).
    pub fn status(&self) -> BTreeMap<KeptSubject, Status> {
        self.status.borrow().clone()
    }

    /// When the timer's next pass is due, if a pass has ended.
    pub fn next_timer_at(&self) -> Option<f64> {
        self.next_timer_at
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every watch the duty holds, by its prefixes: the test dirties the one it means.
    type Watches = Rc<RefCell<Vec<(Vec<String>, Rc<Cell<bool>>)>>>;

    struct FlagWatch(Rc<Cell<bool>>);

    impl Watch for FlagWatch {
        fn take_dirty(&self) -> bool {
            self.0.replace(false)
        }
    }

    /// A port with nothing in its tree but the links the test opens.
    struct FakePort {
        watches: Watches,
        open: RefCell<BTreeSet<String>>,
        /// Each open link's connection; 0 until it [`reconnects`](Self::reconnects).
        epochs: RefCell<BTreeMap<String, u64>>,
    }

    impl FakePort {
        fn new() -> Self {
            FakePort {
                watches: Rc::default(),
                open: RefCell::default(),
                epochs: RefCell::default(),
            }
        }
        /// The kernel's liveness record for `peer` says `connected`, and the record's watch rings.
        fn link_opens(&self, peer: &str) {
            self.open.borrow_mut().insert(peer.to_string());
            self.ring(&liveness_prefix("ME"));
        }
        /// `peer`'s link closed and opened again between two looks: still `connected`, a new connection.
        fn reconnects(&self, peer: &str) {
            *self
                .epochs
                .borrow_mut()
                .entry(peer.to_string())
                .or_default() += 1;
            self.ring(&liveness_prefix("ME"));
        }
        fn ring(&self, prefix: &str) {
            for (prefixes, dirty) in self.watches.borrow().iter() {
                if prefixes.iter().any(|p| p == prefix) {
                    dirty.set(true);
                }
            }
        }
    }

    impl KeepHost for FakePort {
        fn peer_id(&self) -> String {
            "ME".into()
        }
        fn watch(&self, prefixes: &[String]) -> Box<dyn Watch> {
            let dirty = Rc::new(Cell::new(true));
            self.watches
                .borrow_mut()
                .push((prefixes.to_vec(), dirty.clone()));
            Box::new(FlagWatch(dirty))
        }
        fn link_open(&self, remote: &str) -> bool {
            self.open.borrow().contains(remote)
        }
        fn link_epoch(&self, remote: &str) -> Option<u64> {
            self.link_open(remote)
                .then(|| self.epochs.borrow().get(remote).copied().unwrap_or(0))
        }
    }

    struct Fake;
    impl PortFamily for Fake {
        type Port<'p> = FakePort;
    }

    /// One subject kept from each of `peers`; every pass it runs is logged as `(peer, trigger)`. What a
    /// test pushes on `bell` is what the kind's doorbell raised.
    struct LoggingKind {
        peers: RefCell<Vec<&'static str>>,
        log: Rc<RefCell<Vec<(String, Trigger)>>>,
        bell: RefCell<Vec<(KeptSubject, Trigger)>>,
        /// What every pass says it left.
        work_left: Cell<bool>,
        /// Peers that are away: a pass planned over one does not end until [`Self::comes_back`] (its
        /// establish ladder, `remote_read`'s ~9 s, with no clock).
        away: RefCell<BTreeSet<&'static str>>,
        back: Rc<Cell<bool>>,
        /// The wakers of the passes waiting for [`Self::comes_back`]: a job in `buffer_unordered` is
        /// polled again only when woken.
        waiting: Rc<RefCell<Vec<std::task::Waker>>>,
    }

    impl LoggingKind {
        fn new(peers: Vec<&'static str>, log: Rc<RefCell<Vec<(String, Trigger)>>>) -> Self {
            LoggingKind {
                peers: RefCell::new(peers),
                log,
                bell: RefCell::default(),
                work_left: Cell::new(false),
                away: RefCell::default(),
                back: Rc::new(Cell::new(false)),
                waiting: Rc::default(),
            }
        }
        /// Every pass already planned over a peer that is away ends, and new ones end at once.
        fn comes_back(&self) {
            self.away.borrow_mut().clear();
            self.back.set(true);
            for waker in self.waiting.borrow_mut().drain(..) {
                waker.wake();
            }
        }
    }

    impl KeptKind<Fake> for LoggingKind {
        fn kind(&self) -> &'static str {
            "test"
        }
        fn declaration_prefixes(&self, me: &str) -> Vec<String> {
            vec![format!("/{me}/test-keeps/")]
        }
        fn declared(&self, _: &FakePort) -> Vec<Kept> {
            self.peers
                .borrow()
                .iter()
                .map(|p| Kept {
                    subject: KeptSubject::new("test", *p, *p),
                    declared_at: format!("/ME/test-keeps/{p}"),
                })
                .collect()
        }
        fn pass(
            &self,
            _: &FakePort,
            kept: &Kept,
            trigger: Trigger,
            now: f64,
        ) -> Option<LocalBoxFuture<'static, Status>> {
            self.log
                .borrow_mut()
                .push((kept.peer().to_string(), trigger));
            let away = self
                .away
                .borrow()
                .contains(kept.peer())
                .then(|| (self.back.clone(), self.waiting.clone()));
            let work_left = self.work_left.get();
            Some(Box::pin(async move {
                if let Some((back, waiting)) = away {
                    std::future::poll_fn(|cx| {
                        if back.get() {
                            std::task::Poll::Ready(())
                        } else {
                            waiting.borrow_mut().push(cx.waker().clone());
                            std::task::Poll::Pending
                        }
                    })
                    .await;
                }
                Status {
                    trigger,
                    looked: true,
                    changed: false,
                    work_left,
                    outcome: "current".into(),
                    at: now,
                }
            }))
        }
        fn take_raised(&self) -> Vec<(KeptSubject, Trigger)> {
            std::mem::take(&mut *self.bell.borrow_mut())
        }
    }

    /// ⭐⭐ **`B-342` (1): a kept peer's link opening runs a pass over that peer's subjects, with
    /// `Trigger::ConnectionEvent`, and leaves the timer alone** (DX §6.6). A link open at start-up is only
    /// recorded (the start-up pass reaches it); a link that opens later is one pass over its own
    /// subjects, not the other peer's; the timer is where it was; a second ring with nothing new opened
    /// runs nothing. Falsifier: `look_at_links` not queuing the peer (the timer, minutes away, is then
    /// the next pass). B's end-to-end form: `entity-browser-rust` `backend/tests/b_keeps_a_conversation.rs`.
    #[tokio::test]
    async fn a_kept_peers_link_opening_runs_a_pass_over_it_and_leaves_the_timer() {
        let port = FakePort::new();
        port.open.borrow_mut().insert("ALREADY".into());
        let log = Rc::new(RefCell::new(Vec::new()));
        let kind = LoggingKind::new(vec!["ALREADY", "LATER", "NEVER"], log.clone());
        let mut duty = KeptCurrent::<Fake>::new(&port, vec![Rc::new(kind)]);

        duty.plan(&port, 0.0)
            .expect("the start-up pass is due")
            .await;
        assert!(
            log.borrow().iter().all(|(_, t)| *t == Trigger::Startup),
            "{:?}",
            log.borrow()
        );
        assert_eq!(log.borrow().len(), 3);
        assert!(
            duty.plan(&port, 1.0).is_none(),
            "a link open at start-up is recorded, not raised"
        );
        let timer = duty
            .next_timer_at()
            .expect("the timer is set when the start-up pass ends");

        log.borrow_mut().clear();
        port.link_opens("LATER");
        duty.plan(&port, 2.0)
            .expect("a kept peer's link opened")
            .await;
        assert_eq!(
            *log.borrow(),
            vec![("LATER".to_string(), Trigger::ConnectionEvent)],
            "one pass, over that peer only"
        );
        assert_eq!(
            duty.status()[&KeptSubject::new("test", "LATER", "LATER")].trigger,
            Trigger::ConnectionEvent
        );
        assert_eq!(
            duty.status()[&KeptSubject::new("test", "NEVER", "NEVER")].trigger,
            Trigger::Startup
        );
        assert!(duty.plan(&port, 3.0).is_none(), "nothing else is due");
        assert_eq!(
            duty.next_timer_at(),
            Some(timer),
            "a connection event's pass leaves the timer where it was"
        );

        port.ring(&liveness_prefix("ME"));
        assert!(
            duty.plan(&port, 4.0).is_none(),
            "a liveness change that opens no kept link runs nothing"
        );
    }

    /// ⭐ **A kept peer's link that closed and opened again between two looks is a connection event**
    /// (`entity-browser-rust` 12-10 (f)): the liveness record says `connected` at both looks, on a new
    /// connection, as a responder's does when the dialer restarts (it writes nothing at a normal close).
    /// One pass over that peer, with `ConnectionEvent`; the other kept peer is untouched. Falsifier:
    /// `look_at_links` comparing open SETS (red: nothing due, the timer minutes away).
    #[tokio::test]
    async fn a_kept_peers_link_reopened_between_two_looks_is_a_connection_event() {
        let port = FakePort::new();
        port.open.borrow_mut().insert("A".into());
        port.open.borrow_mut().insert("B".into());
        let (mut duty, _, log) = started(&port, vec!["A", "B"]).await;

        port.reconnects("A");
        duty.plan(&port, 1.0)
            .expect("A's new connection is a connection event")
            .await;
        assert_eq!(
            *log.borrow(),
            vec![("A".to_string(), Trigger::ConnectionEvent)],
            "one pass, over the peer that reconnected"
        );
        port.ring(&liveness_prefix("ME"));
        assert!(
            duty.plan(&port, 2.0).is_none(),
            "the same connection at the next look is no event"
        );
    }

    /// ⭐ **`B-358`: a peer subscribing to ours is a pass over every kept peer whose link is open**, as a
    /// connection event (`B-152`'s trigger, `KeptSync`'s until it retired): a joiner's doorbell on our
    /// folder is the first sign it holds the folder, and its first edit must not wait on our timer. A
    /// kept peer with no open link is not reached, and the timer is left alone. Falsifier: drop the
    /// `subscribers` block in `plan` (red: nothing due).
    #[tokio::test]
    async fn a_peer_subscribing_to_ours_is_a_pass_over_the_open_kept_links() {
        let port = FakePort::new();
        port.open.borrow_mut().insert("OPEN".into());
        let (mut duty, _, log) = started(&port, vec!["OPEN", "CLOSED"]).await;
        let timer = duty.next_timer_at();

        port.ring(&subscribers_prefix("ME"));
        duty.plan(&port, 1.0)
            .expect("a peer subscribed to ours")
            .await;
        assert_eq!(
            *log.borrow(),
            vec![("OPEN".to_string(), Trigger::ConnectionEvent)],
            "one pass, over the open link only"
        );
        assert_eq!(duty.next_timer_at(), timer, "the timer is where it was");
        assert!(duty.plan(&port, 2.0).is_none(), "nothing else is due");
    }

    /// ⭐ **`B-294` S4: a partial pass that left work brings the next timer pass to the floor**, and one
    /// that left none leaves the timer where it was. A kept conversation's doorbell refused over a link
    /// that just opened is learned of by a connection event's pass, and nothing else would look again
    /// before a backed-off timer. Falsifier: `partial_busy` never set (the timer stays far out).
    #[tokio::test]
    async fn a_partial_pass_that_left_work_brings_the_timer_to_its_floor() {
        let port = FakePort::new();
        let (mut duty, kind, _log) = started(&port, vec!["A"]).await;
        let far = duty.next_timer_at().expect("armed after start-up");
        assert!(
            far > 0.5 + MIN_INTERVAL_MS,
            "fixture: a quiet start-up backs the timer off"
        );

        duty.raise(subject("A"), Trigger::Need);
        duty.plan(&port, 1.0).expect("the raised pass").await;
        assert!(duty.plan(&port, 1.5).is_none(), "nothing else is due");
        assert_eq!(
            duty.next_timer_at(),
            Some(far),
            "a quiet partial pass leaves the timer"
        );

        kind.work_left.set(true);
        duty.raise(subject("A"), Trigger::Need);
        duty.plan(&port, 2.0).expect("the raised pass").await;
        assert!(duty.plan(&port, 2.5).is_none(), "nothing else is due yet");
        assert_eq!(
            duty.next_timer_at(),
            Some(2.5 + MIN_INTERVAL_MS),
            "a partial pass that left work brings the timer to its floor"
        );
    }

    fn subject(peer: &str) -> KeptSubject {
        KeptSubject::new("test", peer, peer)
    }

    /// The duty over one [`LoggingKind`] kept from `peers`, its start-up pass run, the timer set and the
    /// log cleared.
    async fn started(
        port: &FakePort,
        peers: Vec<&'static str>,
    ) -> (
        KeptCurrent<Fake>,
        Rc<LoggingKind>,
        Rc<RefCell<Vec<(String, Trigger)>>>,
    ) {
        let log = Rc::new(RefCell::new(Vec::new()));
        let kind = Rc::new(LoggingKind::new(peers, log.clone()));
        let mut duty = KeptCurrent::<Fake>::new(port, vec![kind.clone() as Rc<dyn KeptKind<Fake>>]);
        duty.plan(port, 0.0)
            .expect("the start-up pass is due")
            .await;
        assert!(
            duty.plan(port, 0.5).is_none(),
            "nothing is due; this look sets the timer"
        );
        log.borrow_mut().clear();
        (duty, kind, log)
    }

    /// ⭐ **`B-294` S1 (a): a raised subject gets a pass over only it, with the trigger it was raised
    /// with**, and nothing else is due after it. Falsifier: `plan` not reading `raised` (the raise waits
    /// for the timer, minutes away).
    #[tokio::test]
    async fn a_raised_subject_gets_a_pass_over_only_it_with_its_trigger() {
        let port = FakePort::new();
        let (mut duty, _kind, log) = started(&port, vec!["A", "B"]).await;

        duty.raise(subject("B"), Trigger::Need);
        duty.plan(&port, 1.0)
            .expect("a raised subject is a pass")
            .await;
        assert_eq!(
            *log.borrow(),
            vec![("B".to_string(), Trigger::Need)],
            "one pass, over the raised subject only"
        );
        assert_eq!(duty.status()[&subject("B")].trigger, Trigger::Need);
        assert_eq!(duty.status()[&subject("A")].trigger, Trigger::Startup);
        assert!(duty.plan(&port, 2.0).is_none(), "nothing else is due");
    }

    /// ⭐⭐ **`B-294` S1 (b), the design's G4: a subject raised while a pass runs over IT waits for it,
    /// and runs once** (SDX-4: at most one pass over a subject at a time), with the stronger of what it
    /// was raised for. Falsifier: a raise that bypasses `in_flight` (`plan` starts a pass over B beside
    /// B's running one).
    #[tokio::test]
    async fn a_raise_during_a_running_pass_runs_after_it_once() {
        let port = FakePort::new();
        let log = Rc::new(RefCell::new(Vec::new()));
        let kind = LoggingKind::new(vec!["A", "B"], log.clone());
        let mut duty = KeptCurrent::<Fake>::new(&port, vec![Rc::new(kind)]);
        let first = duty.plan(&port, 0.0).expect("the start-up pass is due");
        log.borrow_mut().clear();

        duty.raise(subject("B"), Trigger::Person);
        duty.raise(subject("B"), Trigger::Need);
        assert!(
            duty.plan(&port, 1.0).is_none(),
            "never a pass over B beside B's own running one"
        );
        assert!(log.borrow().is_empty(), "{:?}", log.borrow());

        first.await;
        duty.plan(&port, 2.0)
            .expect("the raised subject runs after the pass")
            .await;
        assert_eq!(
            *log.borrow(),
            vec![("B".to_string(), Trigger::Person)],
            "once, with the trigger that may reach further"
        );
        assert!(duty.plan(&port, 3.0).is_none(), "raised twice, run once");
    }

    /// ⭐ **`B-294` S1 (c): what a kind's doorbell raised is drained at the next look and run.**
    /// Falsifier: `plan` not calling `take_raised` (the ring is never heard).
    #[tokio::test]
    async fn a_kinds_doorbell_is_drained_and_run() {
        let port = FakePort::new();
        let (mut duty, kind, log) = started(&port, vec!["A", "B"]).await;

        kind.bell.borrow_mut().push((subject("A"), Trigger::Need));
        duty.plan(&port, 1.0).expect("the ring is a pass").await;
        assert_eq!(*log.borrow(), vec![("A".to_string(), Trigger::Need)]);
        assert!(kind.bell.borrow().is_empty(), "drained");
        assert!(duty.plan(&port, 2.0).is_none(), "one ring, one pass");
    }

    /// **`B-294` S1 (d): a raised subject that is no longer kept is dropped**, not held for when it is
    /// kept again. Falsifier: running every raised subject, kept or not.
    #[tokio::test]
    async fn a_raised_subject_no_longer_kept_is_dropped() {
        let port = FakePort::new();
        let (mut duty, kind, log) = started(&port, vec!["A", "B"]).await;

        kind.peers.borrow_mut().retain(|p| *p != "B");
        duty.raise(subject("B"), Trigger::Need);
        if let Some(pass) = duty.plan(&port, 1.0) {
            pass.await;
        }
        assert!(log.borrow().is_empty(), "{:?}", log.borrow());
        assert!(!duty.status().contains_key(&subject("B")));

        kind.peers.borrow_mut().push("B");
        assert!(
            duty.plan(&port, 2.0).is_none(),
            "dropped, not held until it is kept again"
        );
    }

    /// ⭐ **`B-294` S1 (e): a raised pass leaves the timer where it was**, and the timer's pass is
    /// still the next full one. Falsifier: a raised pass reporting its end as a full pass's.
    #[tokio::test]
    async fn a_raised_pass_leaves_the_timer_alone() {
        let port = FakePort::new();
        let (mut duty, _kind, log) = started(&port, vec!["A", "B"]).await;
        let timer = duty.next_timer_at().expect("set by the start-up pass");

        duty.raise(subject("A"), Trigger::Person);
        duty.plan(&port, 1.0).expect("a raised pass").await;
        assert!(duty.plan(&port, 2.0).is_none());
        assert_eq!(
            duty.next_timer_at(),
            Some(timer),
            "a raised pass leaves the timer where it was"
        );
        log.borrow_mut().clear();
        duty.plan(&port, timer).expect("the timer's pass").await;
        assert_eq!(log.borrow().len(), 2, "the timer's pass is a full one");
    }

    /// ⭐ **`B-294` S1: a full pass takes a raised subject, with the raised trigger when it reaches
    /// further** — a need waiting when the timer comes due is not run as a timer pass, which never
    /// dials. Falsifier: a full pass running every subject with its own trigger.
    #[tokio::test]
    async fn a_full_pass_takes_a_raised_subject_with_its_own_trigger() {
        let port = FakePort::new();
        let (mut duty, _kind, log) = started(&port, vec!["A", "B"]).await;
        let timer = duty.next_timer_at().expect("set by the start-up pass");

        duty.raise(subject("B"), Trigger::Need);
        duty.plan(&port, timer).expect("the timer's pass").await;
        let mut ran = log.borrow().clone();
        ran.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(
            ran,
            vec![
                ("A".to_string(), Trigger::Timer),
                ("B".to_string(), Trigger::Need)
            ]
        );
        assert!(
            duty.plan(&port, timer + 1.0).is_none(),
            "the full pass took it"
        );
    }

    /// What a [`LoggingKind`] ran: `(peer, trigger)`, in order.
    type Log = Rc<RefCell<Vec<(String, Trigger)>>>;

    /// Poll `pass` once with no waker: whether it ended. What is ready in it runs.
    fn poll_once(pass: &mut LocalBoxFuture<'static, ()>) -> bool {
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        pass.as_mut().poll(&mut cx).is_ready()
    }

    /// The duty over one [`LoggingKind`] kept from `peers`, `away` among them, its start-up pass planned
    /// and polled once: every other peer's job has ended and `away`'s is walking its ladder. The log is
    /// cleared.
    fn stuck_at_startup(
        port: &FakePort,
        peers: Vec<&'static str>,
        away: &'static str,
    ) -> (
        KeptCurrent<Fake>,
        Rc<LoggingKind>,
        Log,
        LocalBoxFuture<'static, ()>,
    ) {
        let log = Rc::new(RefCell::new(Vec::new()));
        let kind = Rc::new(LoggingKind::new(peers.clone(), log.clone()));
        kind.away.borrow_mut().insert(away);
        let mut duty = KeptCurrent::<Fake>::new(port, vec![kind.clone() as Rc<dyn KeptKind<Fake>>]);
        let mut stuck = duty.plan(port, 0.0).expect("the start-up pass is due");
        assert!(
            !poll_once(&mut stuck),
            "fixture: {away}'s pass is walking its ladder"
        );
        assert_eq!(
            duty.status().len(),
            peers.len() - 1,
            "fixture: every other start-up job ended"
        );
        log.borrow_mut().clear();
        (duty, kind, log, stuck)
    }

    /// ⭐⭐ **CR-19f-1 (`entity-browser-rust` `-19-f`): a ring for one subject runs beside a pass that is
    /// stuck on another**, and a ring for the stuck one still waits for it (SDX-4's MUST and its SHOULD,
    /// *one unreachable writer must not hold up the rest*). The start-up pass is walking AWAY's ladder;
    /// B's doorbell rings: B's pass starts now and ends, with AWAY's still running. AWAY raised meanwhile
    /// is no pass; when AWAY's job ends it runs once, with what it was raised for. Falsifier: one duty-wide
    /// `running` (red: B's ring is `None` until AWAY's ladder ends, the 9 s browser-rust measured).
    #[tokio::test]
    async fn a_ring_for_one_subject_runs_beside_a_pass_stuck_on_another() {
        let port = FakePort::new();
        let (mut duty, kind, log, stuck) = stuck_at_startup(&port, vec!["AWAY", "B"], "AWAY");

        kind.bell.borrow_mut().push((subject("B"), Trigger::Need));
        duty.plan(&port, 1.0)
            .expect("B's ring starts beside AWAY's pass")
            .await;
        assert_eq!(*log.borrow(), vec![("B".to_string(), Trigger::Need)]);
        assert_eq!(duty.status()[&subject("B")].trigger, Trigger::Need);
        assert!(
            !duty.status().contains_key(&subject("AWAY")),
            "AWAY's pass is still running"
        );

        duty.raise(subject("AWAY"), Trigger::Person);
        assert!(
            duty.plan(&port, 2.0).is_none(),
            "never a pass over AWAY beside AWAY's own"
        );
        kind.comes_back();
        stuck.await;
        log.borrow_mut().clear();
        duty.plan(&port, 3.0)
            .expect("AWAY's trigger was kept")
            .await;
        assert_eq!(*log.borrow(), vec![("AWAY".to_string(), Trigger::Person)]);
        assert!(duty.plan(&port, 4.0).is_none(), "raised once, run once");
    }

    /// ⭐ **CR-19f-1, the link road: a kept peer's link opening is a pass over it beside a pass stuck on
    /// another peer.** Falsifier: as above (red: `None` while AWAY's ladder runs).
    #[tokio::test]
    async fn a_link_opening_runs_beside_a_pass_stuck_on_another() {
        let port = FakePort::new();
        let (mut duty, _kind, log, _stuck) = stuck_at_startup(&port, vec!["AWAY", "B"], "AWAY");

        port.link_opens("B");
        duty.plan(&port, 1.0).expect("B's link opened").await;
        assert_eq!(
            *log.borrow(),
            vec![("B".to_string(), Trigger::ConnectionEvent)]
        );
    }

    /// ⭐ **CR-19f-1, the declaration road, and what full passes that overlap do to the timer.** A
    /// conversation joined while the start-up pass is stuck on AWAY gets its first pass now; AWAY, in
    /// flight, keeps the new pass's trigger and runs after its own job. The two full passes report their
    /// end once, when the LAST ends: the timer is unset until AWAY's ends. Falsifiers: a duty-wide
    /// `running` (red: no pass for C); `ended` set by each full pass (red: the timer armed while AWAY's
    /// start-up pass still runs).
    #[tokio::test]
    async fn a_declaration_changed_runs_beside_a_pass_stuck_on_another_and_the_last_end_sets_the_timer(
    ) {
        let port = FakePort::new();
        let (mut duty, kind, log, stuck) = stuck_at_startup(&port, vec!["AWAY", "B"], "AWAY");

        kind.peers.borrow_mut().push("C");
        port.ring("/ME/test-keeps/");
        duty.plan(&port, 1.0).expect("a declaration changed").await;
        let mut ran = log.borrow().clone();
        ran.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(
            ran,
            vec![
                ("B".to_string(), Trigger::DeclarationChanged),
                ("C".to_string(), Trigger::DeclarationChanged)
            ],
            "every subject not in flight"
        );
        assert!(duty.plan(&port, 2.0).is_none(), "AWAY is still in flight");
        assert_eq!(
            duty.next_timer_at(),
            None,
            "a full pass is still running: the end is reported once, by the last"
        );

        kind.comes_back();
        stuck.await;
        log.borrow_mut().clear();
        duty.plan(&port, 3.0).expect("AWAY's kept trigger").await;
        assert_eq!(
            *log.borrow(),
            vec![("AWAY".to_string(), Trigger::DeclarationChanged)]
        );
        assert!(
            duty.next_timer_at().is_some(),
            "the last full pass ended: the timer is armed"
        );
    }

    /// ⭐ **The timer's pass waits for a running full pass** (its end re-arms the timer anyway), as it
    /// did when one pass ran at a time: a timer coming due while a pass is stuck on AWAY starts nothing,
    /// and the stuck pass's end moves it. Falsifier: drop `full_running == 0` from the timer's arm (red:
    /// a timer pass over B beside the stuck one).
    #[tokio::test]
    async fn the_timers_pass_waits_for_a_running_full_pass() {
        let port = FakePort::new();
        let (mut duty, kind, log) = started(&port, vec!["AWAY", "B"]).await;
        let timer = duty.next_timer_at().expect("set by the start-up pass");

        kind.away.borrow_mut().insert("AWAY");
        port.ring("/ME/test-keeps/");
        let mut stuck = duty.plan(&port, 1.0).expect("a declaration changed");
        assert!(
            !poll_once(&mut stuck),
            "fixture: AWAY's pass is walking its ladder"
        );
        log.borrow_mut().clear();

        assert!(
            duty.plan(&port, timer).is_none(),
            "the timer's pass waits for the running full pass"
        );
        assert!(log.borrow().is_empty(), "{:?}", log.borrow());
        kind.comes_back();
        stuck.await;
        assert!(duty.plan(&port, timer + 1.0).is_none());
        assert!(
            duty.next_timer_at().is_some_and(|at| at > timer + 1.0),
            "the full pass's end set the timer from now"
        );
    }
}
