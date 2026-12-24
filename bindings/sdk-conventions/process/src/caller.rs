//! ⭐ **The caller's half that is behaviour, not wire**: following a process's output and sequencing
//! its input, as two state machines a host drives — a browser pane and a command line the same way.
//! No I/O and no clock here; the host sends what [`InputQueue::next_send`] hands it and reads what
//! [`OutputFollower::event`] asks it to.
//!
//! - **[`InputQueue`]** — §5.3 / 15.4: each caller numbers its own `input` from 0, and the bridge
//!   holds one ahead of the next expected `seq` and applies a repeat once. So requests need not wait
//!   for each other: up to `max_in_flight` go at once, and a request whose answer never came is sent
//!   again under the **same** `seq`, which types once. A caller that gave up on what it sent no longer
//!   knows its count, and recovers it as 15.4 says: a `seq` 0 with nothing in it, whose answer names
//!   the next.
//! - **[`ReadPacing`]** — when to read without a ring: after typing, while output flows, until the
//!   doorbell proves it is delivering. A silent doorbell then costs a read, not seconds.
//! - **[`OutputFollower`]** — §5.2 and the append log's rule 9: a page that arrives inside its
//!   notification (`include_payload`) is taken as it is; anything else — a bare ring, a gap, the head
//!   moving past what is held — is a read. **Pages are written once** (append log rule 2), so a page
//!   at or below what is held is the same bytes again and is dropped: a page that arrives while a
//!   read is under way is never shown twice.

use std::collections::VecDeque;

use entity_entity::Entity;

use crate::records::{self, InputAnswer};

/// ⭐ **Typed bytes on their way to a process**, numbered in the caller's own sequence.
#[derive(Debug)]
pub struct InputQueue {
    pending: Vec<u8>,
    next_seq: u64,
    /// Sent and not yet answered, oldest first: kept so a lost answer can be sent again as it was.
    in_flight: VecDeque<(u64, Vec<u8>)>,
    max_in_flight: usize,
    chunk: usize,
    ended: Option<String>,
    /// The count is lost ([`abandon`](InputQueue::abandon)): the next request is the 15.4 no-op.
    lost: bool,
}

impl InputQueue {
    /// `max_in_flight` requests at once (at least 1), each carrying at most `chunk` bytes.
    pub fn new(max_in_flight: usize, chunk: usize) -> Self {
        Self {
            pending: Vec::new(),
            next_seq: 0,
            in_flight: VecDeque::new(),
            max_in_flight: max_in_flight.max(1),
            chunk: chunk.max(1),
            ended: None,
            lost: false,
        }
    }

    /// Continue a sequence this caller began earlier (a pane reattaching): `next_seq` as a sequenced
    /// no-op's answer gave it (15.4).
    pub fn resume_at(&mut self, next_seq: u64) {
        self.next_seq = self.next_seq.max(next_seq);
    }

    /// Queue `bytes` behind everything typed before them. Nothing is queued once the process ended.
    pub fn push(&mut self, bytes: &[u8]) {
        if self.ended.is_none() {
            self.pending.extend_from_slice(bytes);
        }
    }

    /// The next request that may go now, `(seq, bytes)`; call until `None`. Bytes typed while
    /// requests are in flight go together in the next one, up to `chunk`. **Empty bytes are the
    /// sequenced no-op** (15.4): send it with neither `bytes` nor `close`.
    pub fn next_send(&mut self) -> Option<(u64, Vec<u8>)> {
        if self.ended.is_some()
            || self.pending.is_empty()
            || self.in_flight.len() >= self.max_in_flight
        {
            return None;
        }
        if self.lost {
            // One no-op at a time; what was typed waits for its answer.
            if !self.in_flight.is_empty() {
                return None;
            }
            self.in_flight.push_back((0, Vec::new()));
            return Some((0, Vec::new()));
        }
        let n = self.pending.len().min(self.chunk);
        let bytes: Vec<u8> = self.pending.drain(..n).collect();
        let seq = self.next_seq;
        self.next_seq += 1;
        self.in_flight.push_back((seq, bytes.clone()));
        Some((seq, bytes))
    }

    /// The answer to `seq` arrived. An ended process's answer (`accepted: false`, 15.4) ends the
    /// queue: what is pending is dropped, and [`ended`](Self::ended) says the state.
    pub fn answered(&mut self, seq: u64, answer: &InputAnswer) {
        self.in_flight.retain(|(s, _)| *s != seq);
        if self.lost && seq == 0 {
            self.lost = false;
            self.next_seq = answer.next_seq;
        }
        if !answer.accepted {
            self.pending.clear();
            self.in_flight.clear();
            self.ended = Some(answer.state.clone().unwrap_or_default());
        }
    }

    /// The request `seq` got no answer (the transport failed): the same request to send again. A
    /// resend under its own `seq` is applied at most once, whether or not the first one arrived.
    pub fn resend(&self, seq: u64) -> Option<(u64, Vec<u8>)> {
        self.in_flight.iter().find(|(s, _)| *s == seq).cloned()
    }

    /// Give up on everything sent and pending (the host could not deliver it). Whether any of it
    /// arrived is unknown, so the count is too: what is typed next waits behind the 15.4 no-op.
    pub fn abandon(&mut self) {
        self.pending.clear();
        self.in_flight.clear();
        self.lost = true;
    }

    /// The process's state when an answer said it had ended.
    pub fn ended(&self) -> Option<&str> {
        self.ended.as_deref()
    }

    pub fn in_flight(&self) -> usize {
        self.in_flight.len()
    }

    pub fn is_idle(&self) -> bool {
        self.pending.is_empty() && self.in_flight.is_empty()
    }
}

/// What the host does with a notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Follow {
    /// Output, in order: show it.
    Bytes(Vec<u8>),
    /// Read the log from [`OutputFollower::next_page`] (the head, then each page after it).
    Read,
    /// The log ended and everything retained has been taken.
    Ended,
    /// Nothing new.
    Nothing,
}

/// ⭐ **Where a caller is in a process's output log** at `log`
/// (`/{host}/host/process-output/{prefix}{id}/output`, Am. 8 19.1).
#[derive(Debug, Clone)]
pub struct OutputFollower {
    log: String,
    holding: Option<u64>,
    ended: bool,
}

impl OutputFollower {
    pub fn new(log: impl Into<String>) -> Self {
        Self {
            log: log.into(),
            holding: None,
            ended: false,
        }
    }

    pub fn log(&self) -> &str {
        &self.log
    }

    /// The last page taken.
    pub fn holding(&self) -> Option<u64> {
        self.holding
    }

    /// The first page not yet taken.
    pub fn next_page(&self) -> u64 {
        self.holding.map_or(0, |h| h + 1)
    }

    pub fn is_ended(&self) -> bool {
        self.ended
    }

    /// A notification at `path`, carrying `entity` when the subscription bundled it. A subscription
    /// on the record (`{record}/*`) or on the log (`{log}/*`) is followed the same way; a path that is
    /// neither the head nor a page is nothing.
    pub fn event(&mut self, path: Option<&str>, entity: Option<&Entity>) -> Follow {
        if self.ended {
            return Follow::Nothing;
        }
        let Some(path) = path else {
            return Follow::Read; // the path withheld: the event is the news
        };
        if path == self.log {
            return match entity.and_then(|e| {
                entity_sdk_append_log::HeadView::decode(e, records::TYPE_OUTPUT_HEAD).ok()
            }) {
                None => Follow::Read,
                Some(head)
                    if head.oldest <= head.current
                        && self.holding.is_none_or(|h| h < head.current) =>
                {
                    Follow::Read
                }
                Some(head) if head.ended => {
                    self.ended = true;
                    Follow::Ended
                }
                Some(_) => Follow::Nothing,
            };
        }
        let Some(n) = path
            .strip_prefix(self.log.as_str())
            .and_then(|rest| rest.strip_prefix('/'))
            .and_then(|n| n.parse::<u64>().ok())
        else {
            return Follow::Nothing;
        };
        if self.holding.is_some_and(|h| n <= h) {
            return Follow::Nothing; // already taken: written once, so the same bytes
        }
        if n != self.next_page() {
            return Follow::Read; // a gap: the pages between are fetched by number (rule 3)
        }
        let Some(page) = entity else {
            return Follow::Read;
        };
        match records::decode_output_page(page) {
            Ok((_, items)) => {
                self.holding = Some(n);
                Follow::Bytes(items.into_iter().flat_map(|(_, b)| b).collect())
            }
            Err(_) => Follow::Read,
        }
    }

    /// Pages a read returned, `(number, bytes)` ascending: the bytes of those not yet taken, in
    /// order. A read starts at the head's `oldest` when that is past [`next_page`](Self::next_page),
    /// and the pages between were dropped; the host says so.
    pub fn take_pages(&mut self, pages: impl IntoIterator<Item = (u64, Vec<u8>)>) -> Vec<u8> {
        let mut out = Vec::new();
        for (n, bytes) in pages {
            if self.holding.is_some_and(|h| n <= h) {
                continue;
            }
            self.holding = Some(n);
            out.extend(bytes);
        }
        out
    }

    /// A read found the head ended and took every page it holds.
    pub fn read_ended(&mut self) {
        self.ended = true;
    }
}

/// The waits, in milliseconds, between the reads [`ReadPacing`] asks for: the first is after an
/// `input` is answered, when the echo is due (the bridge closes a terminal's page within its cut,
/// tens of milliseconds); each later one is longer, and a read that took output starts over.
pub const PACED_READS_MS: [u32; 6] = [15, 30, 60, 120, 250, 500];

/// What a host does when a [`ReadPacing`] wait elapses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tick {
    /// Read the log now, then wait `then` ms and tick again; `None`: this read is the last.
    Read { then: Option<u32> },
    /// Read nothing: the doorbell is carrying the output, or nothing is due.
    Stop,
}

/// ⭐ **When to read a process's output without being told to**: after typing, and while a read
/// keeps finding output. The doorbell (a subscription on the record, §5.2) is the fast road, and
/// when it rings this stands down; when it is silent — a subscription that answered and delivers
/// nothing, a route back to the caller that is gone — what a person typed still shows within one
/// read of the echo, never at a slow safety read seconds later. Measured 2026-12-14 on a desktop
/// whose route back to the page had gone stale: every keystroke's echo waited for the 2 s read.
///
/// No clock and no I/O: the host arms one timer at a time, for the wait this hands it, and calls
/// [`tick`](Self::tick) when it elapses.
#[derive(Debug, Clone, Default)]
pub struct ReadPacing {
    /// Where in [`PACED_READS_MS`] the next wait is; `None` when no timer is armed.
    step: Option<usize>,
    /// The doorbell brought something since the pacing started.
    heard: bool,
    /// A read took output since the last tick.
    took: bool,
}

impl ReadPacing {
    pub fn new() -> Self {
        Self::default()
    }

    /// An `input` was answered: the echo is due. `Some(ms)`: arm a timer for `ms`, then
    /// [`tick`](Self::tick); `None`: one is armed already, and the pacing starts over from it.
    pub fn typed(&mut self) -> Option<u32> {
        self.heard = false;
        self.start()
    }

    /// A read took output the doorbell had not brought: more may follow. Arms as
    /// [`typed`](Self::typed) does when no timer is armed; when one is, the next wait is the
    /// shortest again.
    pub fn took(&mut self) -> Option<u32> {
        if self.step.is_some() {
            self.took = true;
            return None;
        }
        self.start()
    }

    /// The doorbell brought something: it is delivering, and the paced reads stop at the next tick.
    pub fn heard(&mut self) {
        self.heard = true;
    }

    /// Whether a timer is armed.
    pub fn is_armed(&self) -> bool {
        self.step.is_some()
    }

    /// The armed wait elapsed.
    pub fn tick(&mut self) -> Tick {
        let Some(step) = self.step else {
            return Tick::Stop;
        };
        if self.heard {
            self.step = None;
            return Tick::Stop;
        }
        let next = if std::mem::take(&mut self.took) {
            0
        } else {
            step + 1
        };
        if next >= PACED_READS_MS.len() {
            self.step = None;
            return Tick::Read { then: None };
        }
        self.step = Some(next);
        Tick::Read {
            then: Some(PACED_READS_MS[next]),
        }
    }

    fn start(&mut self) -> Option<u32> {
        self.took = false;
        let armed = self.step.is_some();
        self.step = Some(0);
        (!armed).then_some(PACED_READS_MS[0])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(accepted: bool, next_seq: u64, state: Option<&str>) -> InputAnswer {
        InputAnswer {
            accepted,
            next_seq,
            state: state.map(str::to_string),
        }
    }

    #[test]
    fn input_goes_without_waiting_up_to_the_window_and_each_seq_once() {
        let mut q = InputQueue::new(2, 4);
        q.push(b"a");
        assert_eq!(q.next_send(), Some((0, b"a".to_vec())));
        q.push(b"b");
        assert_eq!(
            q.next_send(),
            Some((1, b"b".to_vec())),
            "the second goes before the first is answered"
        );
        q.push(b"cdefgh");
        assert_eq!(q.next_send(), None, "the window is full");
        q.answered(0, &answer(true, 1, None));
        assert_eq!(
            q.next_send(),
            Some((2, b"cdef".to_vec())),
            "what waited goes together, up to the chunk"
        );
        assert_eq!(q.next_send(), None);
        assert_eq!(
            q.resend(1),
            Some((1, b"b".to_vec())),
            "a lost answer is sent again under its own seq"
        );
        q.answered(1, &answer(true, 2, None));
        q.answered(2, &answer(true, 3, None));
        assert_eq!(q.next_send(), Some((3, b"gh".to_vec())));
        assert_eq!(q.resend(1), None);
    }

    #[test]
    fn an_ended_answer_ends_the_queue() {
        let mut q = InputQueue::new(4, 16);
        q.push(b"x");
        let (s, _) = q.next_send().unwrap();
        q.push(b"y");
        q.answered(s, &answer(false, 1, Some("exited")));
        assert_eq!(q.ended(), Some("exited"));
        q.push(b"z");
        assert_eq!(q.next_send(), None);
        assert!(q.is_idle());
    }

    #[test]
    fn a_caller_that_gave_up_asks_for_its_count_before_typing_again() {
        let mut q = InputQueue::new(4, 16);
        q.push(b"ab");
        q.next_send().unwrap();
        q.push(b"c");
        q.next_send().unwrap();
        q.abandon(); // seq 0 and 1: arrived or not, nobody knows
        q.push(b"d");
        assert_eq!(q.next_send(), Some((0, Vec::new())), "the no-op first");
        assert_eq!(q.next_send(), None, "what was typed waits for its answer");
        q.answered(0, &answer(true, 1, None)); // the peer applied seq 0 only
        assert_eq!(
            q.next_send(),
            Some((1, b"d".to_vec())),
            "typing goes on from the count the peer named"
        );
    }

    #[test]
    fn a_reattached_caller_continues_its_sequence() {
        let mut q = InputQueue::new(1, 16);
        q.resume_at(7);
        q.push(b"x");
        assert_eq!(q.next_send(), Some((7, b"x".to_vec())));
    }

    const LOG: &str = "/b/host/process-output/p1/output";

    /// Page `n` as the bridge writes it: the append log's own page, holding one terminal item.
    fn page(n: u64, bytes: &[u8]) -> Entity {
        let p = entity_sdk_append_log::Page {
            page: n,
            items: vec![records::output_item(records::CHANNEL_TERMINAL, bytes)],
            written_at: 0,
        };
        Entity::new(records::TYPE_OUTPUT_PAGE, entity_ecf::to_ecf(&p.to_value())).unwrap()
    }

    /// The head after the writer closed pages `0..=current`, ended or not: the writer's own head.
    fn head(current: u64, ended: bool) -> Entity {
        let cut = entity_sdk_append_log::Cut {
            max_bytes: 1024,
            max_ms: 10,
        };
        let mut log = entity_sdk_append_log::Log::new(cut, None);
        let mut t = 0;
        for _ in 0..=current {
            log.push(records::output_item(records::CHANNEL_TERMINAL, b"."), t)
                .unwrap()
                .unwrap();
            t += 10;
            log.due(t).expect("the cut closes the page");
        }
        if ended {
            log.end(ciborium::Value::Null, t).unwrap();
        }
        Entity::new(records::TYPE_OUTPUT_HEAD, entity_ecf::to_ecf(&log.head(t))).unwrap()
    }

    #[test]
    fn a_page_inside_its_notification_is_shown_without_a_read() {
        let mut f = OutputFollower::new(LOG);
        assert_eq!(f.take_pages([(0, b"$ ".to_vec())]), b"$ ");
        let p1 = page(1, b"x");
        assert_eq!(
            f.event(Some(&format!("{LOG}/1")), Some(&p1)),
            Follow::Bytes(b"x".to_vec())
        );
        assert_eq!(
            f.event(Some(LOG), Some(&head(1, false))),
            Follow::Nothing,
            "the head that follows names what is held"
        );
    }

    #[test]
    fn a_page_is_shown_once_whichever_road_brought_it() {
        let mut f = OutputFollower::new(LOG);
        f.take_pages([(0, b"a".to_vec())]);
        let p1 = page(1, b"b");
        assert_eq!(
            f.event(Some(&format!("{LOG}/1")), Some(&p1)),
            Follow::Bytes(b"b".to_vec())
        );
        // a read that was already under way returns page 1 too
        assert_eq!(f.take_pages([(1, b"b".to_vec()), (2, b"c".to_vec())]), b"c");
        assert_eq!(
            f.event(Some(&format!("{LOG}/2")), Some(&page(2, b"c"))),
            Follow::Nothing
        );
    }

    #[test]
    fn a_gap_a_bare_ring_or_a_withheld_path_is_a_read() {
        let mut f = OutputFollower::new(LOG);
        f.take_pages([(0, b"a".to_vec())]);
        assert_eq!(
            f.event(Some(&format!("{LOG}/3")), Some(&page(3, b"d"))),
            Follow::Read,
            "pages 1 and 2 are missing"
        );
        assert_eq!(
            f.event(Some(&format!("{LOG}/1")), None),
            Follow::Read,
            "no payload"
        );
        assert_eq!(f.event(None, None), Follow::Read);
        assert_eq!(
            f.event(Some(LOG), Some(&head(2, false))),
            Follow::Read,
            "the head is past what is held"
        );
        assert_eq!(
            f.event(Some("/b/host/process/p1"), None),
            Follow::Nothing,
            "not the log"
        );
    }

    #[test]
    fn the_end_is_said_once_everything_is_held() {
        let mut f = OutputFollower::new(LOG);
        f.take_pages([(0, b"a".to_vec())]);
        assert_eq!(
            f.event(Some(LOG), Some(&head(1, true))),
            Follow::Read,
            "page 1 is not held yet"
        );
        f.take_pages([(1, b"b".to_vec())]);
        assert_eq!(f.event(Some(LOG), Some(&head(1, true))), Follow::Ended);
        assert!(f.is_ended());
        assert_eq!(
            f.event(Some(&format!("{LOG}/2")), Some(&page(2, b"c"))),
            Follow::Nothing
        );
    }
    #[test]
    fn typing_paces_reads_until_the_doorbell_rings() {
        let mut p = ReadPacing::new();
        assert_eq!(p.tick(), Tick::Stop, "nothing typed, nothing due");
        assert_eq!(p.typed(), Some(PACED_READS_MS[0]), "the echo is due: arm");
        assert_eq!(p.typed(), None, "armed already: one timer");
        assert_eq!(
            p.tick(),
            Tick::Read {
                then: Some(PACED_READS_MS[1])
            }
        );
        p.heard();
        assert_eq!(p.tick(), Tick::Stop, "the doorbell carries it from here");
        assert!(!p.is_armed());
    }

    #[test]
    fn a_silent_doorbell_is_read_through_and_the_pacing_ends() {
        let mut p = ReadPacing::new();
        p.typed();
        let mut reads = 0;
        loop {
            match p.tick() {
                Tick::Read { then } => {
                    reads += 1;
                    if then.is_none() {
                        break;
                    }
                }
                Tick::Stop => panic!("nothing heard: every step reads"),
            }
        }
        assert_eq!(
            reads,
            PACED_READS_MS.len(),
            "one read per wait, then it rests"
        );
        assert!(!p.is_armed());
        assert_eq!(p.tick(), Tick::Stop);
    }

    #[test]
    fn output_that_keeps_coming_keeps_the_reads_fast() {
        let mut p = ReadPacing::new();
        p.typed();
        p.tick();
        p.tick();
        assert_eq!(p.took(), None, "armed: no second timer");
        assert_eq!(
            p.tick(),
            Tick::Read {
                then: Some(PACED_READS_MS[0])
            },
            "a read took output: the shortest wait again"
        );
        let mut idle = ReadPacing::new();
        assert_eq!(
            idle.took(),
            Some(PACED_READS_MS[0]),
            "output a slow read found, with nothing armed, arms"
        );
    }
}
