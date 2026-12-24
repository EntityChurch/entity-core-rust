//! ⭐ **A kind's doorbell** (`entity-browser-rust` `B-294`, `DESIGN-2026-12-10-e` §3.1; one for every kind
//! since `B-358`): one remote subscription per kept subject on what changes at its peer when there is
//! something to fetch, whose ring asks the duty for a pass over that one subject
//! ([`KeptKind::take_raised`]). **A ring writes nothing**: every change still arrives by the kind's pass,
//! so every change passes the kind's verify (D21). The kind names what is watched (a conversation: the
//! member's messages; a folder: the member's revision head); everything below is the same for both.
//!
//! **No lifecycle of its own.** A bell is asked inside the kind's pass, when the peer's link is open, and
//! is never a dial (`open_only`, DX §19-4): a connection event's pass is exactly the moment. Where it is:
//!
//! - **One bell belongs to one connection.** The epoch is the liveness record's `connected_at`
//!   (`system/peer/status`, kept across a `suspect` recovery, stamped anew at each handshake): a pass that
//!   finds the link on another epoch asks again, so a reconnect a full pass absorbed (its trigger is not
//!   `ConnectionEvent`) still renews the bell. The other side's reload is a reconnect.
//! - **A pass that found changes the bell did not announce** says the bell is lost on their side or on
//!   the road (the folder doorbell's rule, `B-152`): it is dropped, and the subject is raised so the next
//!   look asks again rather than the next timer pass.
//! - **Refused or unanswered**: asked again at the next pass over an open link, said once at info. ⭐
//!   **And that pass is never more than the timer's floor away**: a pass whose bell was refused says
//!   it left work (`Status::work_left`), which holds the duty's timer at its tightest spacing (30 s)
//!   instead of backing off to half an hour. A conversation the other member opens AFTER us is the
//!   case: our bell is refused until their share exists, and nothing else tells us it does (the 5 Hz
//!   poll this replaces renewed every 2 s for exactly that, `B-132`). A refusal a renew cures is
//!   sooner: the renew re-handshakes, and a new connection is a connection event.
//! - **This arm has no remote subscribe**: never asked again.
//! - **A subject no longer kept loses its bell** ([`Doorbells::keep_only`]), and the handle's `Drop`
//!   unsubscribes.
//!
//! [`KeptKind::take_raised`]: crate::kept_current::KeptKind::take_raised

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;
use std::sync::{Arc, Mutex};

use entity_sdk::exchange::Trigger;
use entity_sdk_port::port::{connected_at, Held, HostPeer, Subscribing};

use crate::declarations::KeptSubject;
use crate::kept_current::Status;

/// A subscribe that has not answered in this long is given up (and asked again at the next pass over an
/// open link), so it can never hold a pass back for longer.
const ASK_GIVE_UP_MS: u32 = 10_000;

enum Bell {
    /// A subscribe is in flight, asked over the connection of this epoch.
    Asking { epoch: Option<u64> },
    /// Held, over the connection of this epoch. Dropping the handle unsubscribes.
    Ringing { epoch: Option<u64>, _handle: Held },
    /// Refused, unanswered, or lost: asked again at the next pass over an open link.
    Deaf,
    /// This arm has no remote subscribe.
    Unavailable,
}

/// What the ring callback writes, from any thread (natively it runs on the kernel's).
#[derive(Default)]
struct Rings {
    /// Every ring each subject has had.
    count: BTreeMap<KeptSubject, u64>,
    /// [`count`](Self::count) as the last pass over each subject found it: a ring after that is one this
    /// subject's next pass answers.
    served: BTreeMap<KeptSubject, u64>,
    /// Rung (or raised by the kind) since the last [`Doorbells::take_raised`].
    unread: BTreeSet<KeptSubject>,
}

/// One kind's bells. Cheap to clone: a pass's future holds one.
#[derive(Clone)]
pub struct Doorbells {
    bells: Rc<RefCell<BTreeMap<KeptSubject, Bell>>>,
    rings: Arc<Mutex<Rings>>,
    /// Subjects whose doorbell trouble has been said once at info; after that it is debug.
    said: Rc<RefCell<BTreeSet<KeptSubject>>>,
    /// `false`: never asked (a gate's control arm, [`Doorbells::off`]).
    on: bool,
}

impl Default for Doorbells {
    fn default() -> Self {
        Doorbells {
            bells: Rc::default(),
            rings: Arc::default(),
            said: Rc::default(),
            on: true,
        }
    }
}

/// What a pass needs from its bell: the subscribe it asks first, if any, and what to compare after.
pub struct BellPass {
    bells: Doorbells,
    subject: KeptSubject,
    ask: Option<Subscribing>,
    /// The bell was held when the pass was built (and not asked by it), and nothing it rang for is
    /// unanswered: so whatever this pass finds, the bell should have announced.
    unannounced: bool,
    /// The subject's ring count when the pass was built.
    rings_at_start: u64,
    /// This pass asked its bell, and it was refused or unanswered.
    refused: bool,
}

impl Doorbells {
    /// Bells that are never asked: the duty's own triggers alone (what a gate's control arm runs).
    pub fn off() -> Self {
        Doorbells {
            on: false,
            ..Self::default()
        }
    }

    fn rings(&self) -> std::sync::MutexGuard<'_, Rings> {
        self.rings.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The subjects rung since the last call, each for a [`Trigger::Need`] pass.
    pub fn take_raised(&self) -> Vec<(KeptSubject, Trigger)> {
        std::mem::take(&mut self.rings().unread)
            .into_iter()
            .map(|s| (s, Trigger::Need))
            .collect()
    }

    /// Drop every bell whose subject is not in `kept`: what is kept is what rings.
    pub fn keep_only(&self, kept: &BTreeSet<&KeptSubject>) {
        self.bells.borrow_mut().retain(|subject, bell| {
            let still = kept.contains(subject);
            if !still && matches!(bell, Bell::Ringing { .. }) {
                tracing::info!(kind = subject.kind, id = %subject.id, "doorbell: no longer kept; unsubscribed");
            }
            still
        });
        let mut rings = self.rings();
        rings.count.retain(|s, _| kept.contains(s));
        rings.served.retain(|s, _| kept.contains(s));
    }

    /// ⭐ **The bell's part of one pass over `subject`**, decided now (the port is borrowed only here): a
    /// subscribe on `pattern` at `subject.peer` to ask first when that peer's link is open and the bell is
    /// not held over that connection. Asked before the pass reads, so a change written after the read
    /// rings.
    pub fn for_pass(
        &self,
        port: &dyn HostPeer,
        subject: &KeptSubject,
        pattern: String,
    ) -> BellPass {
        let peer = subject.peer.as_str();
        let mut bells = self.bells.borrow_mut();
        let state = bells.get(subject);
        let open = self.on && port.link_open(peer);
        let epoch = if open { connected_at(port, peer) } else { None };
        let wanted = open
            && match state {
                None | Some(Bell::Deaf) => true,
                Some(Bell::Ringing { epoch: held, .. }) => *held != epoch,
                Some(Bell::Asking { .. }) | Some(Bell::Unavailable) => false,
            };
        let held = !wanted && matches!(state, Some(Bell::Ringing { .. }));
        let (rings_at_start, quiet) = {
            let mut r = self.rings();
            let count = r.count.get(subject).copied().unwrap_or(0);
            let served = r.served.insert(subject.clone(), count).unwrap_or(0);
            // No ring since the last pass over it: this pass is not one the bell asked for.
            (count, count == served)
        };
        let mut ask = None;
        if wanted {
            let rings = self.rings.clone();
            let rung = subject.clone();
            let ring = move |_path: Option<String>| {
                let mut r = rings.lock().unwrap_or_else(|e| e.into_inner());
                *r.count.entry(rung.clone()).or_default() += 1;
                r.unread.insert(rung.clone());
            };
            // ⛔ A doorbell never dials (DX §19-4, `B-343`): open-only, and asked only over an open link.
            match port.subscribe_remote(peer, pattern, Box::new(ring), true) {
                Some(subscribing) => {
                    // A bell held over an older connection is dropped here: its handle unsubscribes.
                    bells.insert(subject.clone(), Bell::Asking { epoch });
                    ask = Some(subscribing);
                }
                None => {
                    bells.insert(subject.clone(), Bell::Unavailable);
                    if self.said.borrow_mut().insert(subject.clone()) {
                        tracing::info!(kind = subject.kind, id = %subject.id, "doorbell: this arm has no remote subscribe; kept by the duty's own passes");
                    }
                }
            }
        }
        BellPass {
            bells: self.clone(),
            subject: subject.clone(),
            ask,
            unannounced: held && quiet,
            rings_at_start,
            refused: false,
        }
    }

    /// A subscribe answered. It lands only if the bell is still the one asked for: a subject no longer
    /// kept while it was in flight drops the handle here.
    fn answered(&self, subject: &KeptSubject, result: Option<Result<Held, String>>) {
        let mut bells = self.bells.borrow_mut();
        let Some(bell) = bells.get_mut(subject) else {
            return;
        };
        let Bell::Asking { epoch } = *bell else {
            return;
        };
        match result {
            Some(Ok(handle)) => {
                tracing::info!(kind = subject.kind, id = %subject.id, "doorbell: ringing on the peer's changes");
                self.said.borrow_mut().remove(subject);
                *bell = Bell::Ringing {
                    epoch,
                    _handle: handle,
                };
            }
            failed => {
                let why = match failed {
                    Some(Err(e)) => e,
                    _ => format!("no answer in {ASK_GIVE_UP_MS} ms"),
                };
                if self.said.borrow_mut().insert(subject.clone()) {
                    tracing::info!(kind = subject.kind, id = %subject.id, %why, "doorbell: not subscribed; kept by the duty's own passes until it is");
                } else {
                    tracing::debug!(kind = subject.kind, id = %subject.id, %why, "doorbell: still not subscribed");
                }
                *bell = Bell::Deaf;
            }
        }
    }

    /// How many bells are held now.
    pub fn ringing(&self) -> usize {
        self.bells
            .borrow()
            .values()
            .filter(|b| matches!(b, Bell::Ringing { .. }))
            .count()
    }
}

impl BellPass {
    /// Ask the subscribe, if this pass asks one: before the pass reads.
    pub async fn ask(&mut self) {
        if let Some(ask) = self.ask.take() {
            let result = entity_sdk_dispatch::dispatch_handle::within(ASK_GIVE_UP_MS, ask).await;
            self.refused = !matches!(result, Some(Ok(_)));
            self.bells.answered(&self.subject, result);
        }
    }

    /// What the pass says about its bell, and what the bell says about the pass. A refused bell is work
    /// left (the timer stays at its floor, and asks it again). A bell held through the pass that did not
    /// announce changes the pass found is lost: dropped, the subject raised, and the next look asks again.
    pub fn after(self, status: &mut Status) {
        if self.refused {
            status.work_left = true;
            return;
        }
        if !self.unannounced || !status.changed {
            return;
        }
        // A ring during the pass: what it found may be what rang.
        let rung = self
            .bells
            .rings()
            .count
            .get(&self.subject)
            .copied()
            .unwrap_or(0);
        if rung != self.rings_at_start {
            return;
        }
        let mut bells = self.bells.bells.borrow_mut();
        if matches!(bells.get(&self.subject), Some(Bell::Ringing { .. })) {
            tracing::info!(kind = self.subject.kind, id = %self.subject.id, "doorbell: a pass found changes the doorbell did not announce; asking again");
            bells.insert(self.subject.clone(), Bell::Deaf);
            drop(bells);
            self.bells.rings().unread.insert(self.subject);
        }
    }
}
