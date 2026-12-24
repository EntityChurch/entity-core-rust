//! **The append log** (`PROPOSAL-AN-APPEND-LOG-IS-THE-FEED-INDEX-WRITTEN-ONCE-WITH-A-CUT-AND-AN-END`
//! DRAFT 1, `SYSTEM-DATA-EXCHANGE` §2.6 at the fold): FEED's index with one writer, pages written once
//! and numbered densely from 0, a cut that bounds how long an item is held, a retain bound, and an end.
//!
//! ⛔ **One writer for every instance in this tree** — `host/process`'s output and `host/workload`'s live
//! log. The nine rules (§3.1) are kept here and nowhere else; an instance chooses its prefix, its type
//! tags, its item, its cut and its retain, and drives [`Log`] with its own clock.
//!
//! [`Log`] is pure (no I/O, no timer): it says which page to bind, which pages fell below `oldest`, and
//! what the head says. [`bind`] writes one [`Flush`] through the peer's store in the rules' order —
//! the page, then the head naming it, then the pages dropped below the new `oldest`.
//!
//! **A log has a head from the moment it opens** (Am. 1 rule 10): [`Log::open`] is the first thing an
//! instance binds, `current: 0, oldest: 1`. The held range `oldest..=current` is then empty, so a reader
//! handed the path finds a head, fetches nothing, and never reads a missing page 0 as lost. Binding page
//! 0 sets `oldest` to 0; a log that ends with no page ends with the same two values.

use std::collections::VecDeque;

use ciborium::Value;
use entity_entity::Entity;
use entity_sdk::PeerContext;

/// The cut (rule 4): a page closes when its items reach `max_bytes`, or `max_ms` after its first item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cut {
    pub max_bytes: u64,
    pub max_ms: u64,
}

/// What the writer does at the retain bound (rule 8), declared so a reader knows whether it can miss
/// anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Overflow {
    /// Raise `oldest`: scrollback is bounded and nothing stalls.
    DropOldest,
    /// Stop taking items until the instance releases pages ([`Log::release_through`]).
    Pause,
}

impl Overflow {
    pub fn as_str(self) -> &'static str {
        match self {
            Overflow::DropOldest => "drop-oldest",
            Overflow::Pause => "pause",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Retain {
    pub max_bytes: u64,
    pub overflow: Overflow,
}

/// The instance's type tags for its head and its pages (§2: *"the type tags are the instance's"*).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tags {
    pub head: String,
    pub page: String,
}

/// One page, closed: bind it at `{prefix}/{page}`, once (rule 2).
#[derive(Debug, Clone, PartialEq)]
pub struct Page {
    pub page: u64,
    pub items: Vec<Value>,
    pub written_at: u64,
}

impl Page {
    pub fn to_value(&self) -> Value {
        map(vec![
            ("items", Value::Array(self.items.clone())),
            ("page", Value::from(self.page)),
            ("written_at", Value::from(self.written_at)),
        ])
    }
}

/// What one step of the writer binds: a closed page, if any, then the head, then the pages that fell
/// below `oldest` are unbound.
#[derive(Debug, Clone, PartialEq)]
pub struct Flush {
    pub page: Option<Page>,
    pub head: Value,
    pub dropped: Vec<u64>,
}

/// An item refused under [`Overflow::Pause`] at the bound, handed back: the instance stops producing
/// (a process's pipe is no longer read) until it releases pages.
#[derive(Debug, Clone, PartialEq)]
pub struct Paused(pub Value);

/// A write after the end (rule 6: *"nothing is written under the prefix afterwards"*).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ended;

/// The writer's state for one log. Pure: every call is handed `now_ms`, and nothing here binds.
#[derive(Debug)]
pub struct Log {
    cut: Cut,
    retain: Option<Retain>,
    /// The number the page being filled will take (rule 3: dense from 0).
    next: u64,
    oldest: u64,
    filling: Vec<Value>,
    filling_bytes: u64,
    first_at: Option<u64>,
    /// `(page, bytes)` for every page bound at or above `oldest`, lowest first.
    held: VecDeque<(u64, u64)>,
    held_bytes: u64,
    end: Option<Value>,
}

impl Log {
    pub fn new(cut: Cut, retain: Option<Retain>) -> Self {
        Log {
            cut,
            retain,
            next: 0,
            oldest: 0,
            filling: Vec::new(),
            filling_bytes: 0,
            first_at: None,
            held: VecDeque::new(),
            held_bytes: 0,
            end: None,
        }
    }

    pub fn cut(&self) -> Cut {
        self.cut
    }

    pub fn is_ended(&self) -> bool {
        self.end.is_some()
    }

    /// Whether any page has been bound.
    pub fn has_page(&self) -> bool {
        self.next > 0
    }

    /// Open the log (Am. 1 rule 10): the head, bound before anything else and before the instance
    /// hands a reader the path — `current: 0, oldest: 1`, `open`, its cut and retain.
    pub fn open(&self, now_ms: u64) -> Flush {
        Flush {
            page: None,
            head: self.head(now_ms),
            dropped: Vec::new(),
        }
    }

    /// Append `item`. Returns the pages the push closed, each with the head that follows it: a page
    /// that the item would take over `cut.max_bytes` closes first, and a page the item fills closes
    /// after it (an item larger than the bound is a page of its own).
    pub fn push(&mut self, item: Value, now_ms: u64) -> Result<Result<Vec<Flush>, Paused>, Ended> {
        if self.end.is_some() {
            return Err(Ended);
        }
        let size = encoded_len(&item);
        if let Some(Retain {
            max_bytes,
            overflow: Overflow::Pause,
        }) = self.retain
        {
            // At the bound nothing more is taken; an empty log always takes its first item, so one
            // item larger than the bound cannot stall a writer that holds nothing.
            let holding = self.held_bytes + self.filling_bytes;
            if holding > 0 && holding + size > max_bytes {
                return Ok(Err(Paused(item)));
            }
        }
        let mut out = Vec::new();
        if !self.filling.is_empty() && self.filling_bytes + size > self.cut.max_bytes {
            out.push(self.close(now_ms));
        }
        if self.filling.is_empty() {
            self.first_at = Some(now_ms);
        }
        self.filling.push(item);
        self.filling_bytes += size;
        if self.filling_bytes >= self.cut.max_bytes {
            out.push(self.close(now_ms));
        }
        Ok(Ok(out))
    }

    /// When the page being filled must close (rule 4: no item held longer than `cut.max_ms`).
    pub fn deadline(&self) -> Option<u64> {
        self.first_at.map(|t| t.saturating_add(self.cut.max_ms))
    }

    /// Close the page being filled if its deadline has passed. An interval with nothing written
    /// produces no page.
    pub fn due(&mut self, now_ms: u64) -> Option<Flush> {
        match self.deadline() {
            Some(d) if now_ms >= d => Some(self.close(now_ms)),
            _ => None,
        }
    }

    /// ⭐ **Close the page being filled now, before its deadline** (Am. 2 §10.1: rule 4's limits are upper
    /// bounds, and a writer MAY close a page sooner — when its source has gone quiet). `None` when
    /// nothing is being filled.
    pub fn close_now(&mut self, now_ms: u64) -> Option<Flush> {
        (!self.filling.is_empty()).then(|| self.close(now_ms))
    }

    /// End the log (rule 6): the page being filled is closed, then one head write says `ended`, names
    /// the last page, and carries the instance's `end` record. Nothing is taken afterwards.
    pub fn end(&mut self, end: Value, now_ms: u64) -> Result<Vec<Flush>, Ended> {
        if self.end.is_some() {
            return Err(Ended);
        }
        let mut out = Vec::new();
        if !self.filling.is_empty() {
            out.push(self.close(now_ms));
        }
        self.end = Some(end);
        out.push(Flush {
            page: None,
            head: self.head(now_ms),
            dropped: Vec::new(),
        });
        Ok(out)
    }

    /// Release held pages through `page` under [`Overflow::Pause`]: `oldest` is raised past it, so the
    /// writer may take items again (rule 8: *"until a reader or the instance releases it"*).
    pub fn release_through(&mut self, page: u64, now_ms: u64) -> Option<Flush> {
        let mut dropped = Vec::new();
        while let Some(&(n, bytes)) = self.held.front() {
            if n > page {
                break;
            }
            self.held.pop_front();
            self.held_bytes -= bytes;
            dropped.push(n);
        }
        let last = *dropped.last()?;
        self.oldest = last + 1;
        Some(Flush {
            page: None,
            head: self.head(now_ms),
            dropped,
        })
    }

    /// The head as of now (§2). Before the first page, `current: 0, oldest: 1` (rule 10).
    pub fn head(&self, now_ms: u64) -> Value {
        let (current, oldest) = if self.next == 0 {
            (0, 1)
        } else {
            (self.next - 1, self.oldest)
        };
        let mut m = vec![
            ("current", Value::from(current)),
            (
                "cut",
                map(vec![
                    ("max_bytes", Value::from(self.cut.max_bytes)),
                    ("max_ms", Value::from(self.cut.max_ms)),
                ]),
            ),
            (
                "state",
                Value::Text(if self.end.is_some() { "ended" } else { "open" }.into()),
            ),
            ("updated_at", Value::from(now_ms)),
        ];
        if oldest != 0 {
            m.push(("oldest", Value::from(oldest)));
        }
        if let Some(r) = self.retain {
            m.push((
                "retain",
                map(vec![
                    ("max_bytes", Value::from(r.max_bytes)),
                    ("overflow", Value::Text(r.overflow.as_str().into())),
                ]),
            ));
        }
        if let Some(e) = &self.end {
            m.push(("end", e.clone()));
        }
        map(m)
    }

    fn close(&mut self, now_ms: u64) -> Flush {
        let page = Page {
            page: self.next,
            items: std::mem::take(&mut self.filling),
            written_at: now_ms,
        };
        self.held.push_back((self.next, self.filling_bytes));
        self.held_bytes += self.filling_bytes;
        self.filling_bytes = 0;
        self.first_at = None;
        self.next += 1;
        let mut dropped = Vec::new();
        if let Some(Retain {
            max_bytes,
            overflow: Overflow::DropOldest,
        }) = self.retain
        {
            // Never the page just closed: a watcher is notified of it as it is bound.
            while self.held_bytes > max_bytes && self.held.len() > 1 {
                let (n, bytes) = self.held.pop_front().expect("more than one held");
                self.held_bytes -= bytes;
                dropped.push(n);
            }
            if let Some(&last) = dropped.last() {
                self.oldest = last + 1;
            }
        }
        Flush {
            page: Some(page),
            head: self.head(now_ms),
            dropped,
        }
    }
}

/// Bind one [`Flush`] under `prefix` (an absolute tree path, no trailing `/`), in the rules' order:
/// the page (written once, rule 2), then the head naming it, then each page that fell below `oldest`
/// is unbound — after the head has raised `oldest` past it, so no reader is sent to a removed page.
pub async fn bind(
    peer: &PeerContext,
    prefix: &str,
    tags: &Tags,
    flush: &Flush,
) -> Result<(), String> {
    if let Some(page) = &flush.page {
        bind_page(peer, prefix, tags, page)
            .await
            .map_err(|e| e.to_string())?;
    }
    bind_head(peer, prefix, tags, flush)
        .await
        .map_err(|e| e.to_string())
}

/// Why [`bind_page`] or [`bind_head`] bound nothing, or stopped part way.
#[derive(Debug, thiserror::Error)]
pub enum BindError {
    /// An entity could not be made of its value (`what`: the page, the head).
    #[error("append log {what}: {message}")]
    Encode { what: String, message: String },
    /// The store refused a write or an unbind.
    #[error("append log {what}: {source}")]
    Store {
        what: String,
        #[source]
        source: entity_sdk::SdkError,
    },
}

/// [`bind`]'s first step alone: the page, written once (rule 2). For an instance that binds something
/// of its own between a page and the head that may raise `oldest` past what it names (process Am. 11
/// 22.4 ①: a terminal's screen); [`bind_head`] is the rest.
pub async fn bind_page(
    peer: &PeerContext,
    prefix: &str,
    tags: &Tags,
    page: &Page,
) -> Result<(), BindError> {
    let what = || format!("page {}", page.page);
    let e = entity_of(&tags.page, &page.to_value()).map_err(|message| BindError::Encode {
        what: what(),
        message,
    })?;
    peer.store()
        .put_async(&format!("{prefix}/{}", page.page), e)
        .await
        .map(|_| ())
        .map_err(|source| BindError::Store {
            what: what(),
            source,
        })
}

/// [`bind`] after its page: the head, then each page that fell below `oldest` is unbound.
pub async fn bind_head(
    peer: &PeerContext,
    prefix: &str,
    tags: &Tags,
    flush: &Flush,
) -> Result<(), BindError> {
    let head = entity_of(&tags.head, &flush.head).map_err(|message| BindError::Encode {
        what: "head".into(),
        message,
    })?;
    peer.store()
        .put_async(prefix, head)
        .await
        .map_err(|source| BindError::Store {
            what: "head".into(),
            source,
        })?;
    for n in &flush.dropped {
        peer.store()
            .remove_async(&format!("{prefix}/{n}"))
            .await
            .map_err(|source| BindError::Store {
                what: format!("page {n} (dropped)"),
                source,
            })?;
    }
    Ok(())
}

// ── the reader (rule 9) ──────────────────────────────────────────────────────────────────────────

/// What a reader takes from a head: authoritative for `state`, `oldest`, `cut` and `end` (rule 9).
#[derive(Debug, Clone, PartialEq)]
pub struct HeadView {
    pub current: u64,
    pub oldest: u64,
    pub ended: bool,
    pub end: Option<Value>,
}

impl HeadView {
    pub fn decode(head: &Entity, tag: &str) -> Result<Self, String> {
        if head.entity_type != tag {
            return Err(format!("expected a {tag}, found a {}", head.entity_type));
        }
        let v: Value = ciborium::from_reader(head.data.as_slice()).map_err(|e| e.to_string())?;
        let Value::Map(m) = v else {
            return Err(format!("{tag}: data is not a map"));
        };
        let field = |k: &str| {
            m.iter()
                .find(|(key, _)| key.as_text() == Some(k))
                .map(|(_, v)| v)
        };
        let uint = |k: &str| -> Result<Option<u64>, String> {
            match field(k) {
                None => Ok(None),
                Some(Value::Integer(i)) => u64::try_from(i128::from(*i))
                    .map(Some)
                    .map_err(|_| format!("`{k}` is not an unsigned integer")),
                Some(_) => Err(format!("`{k}` is not an unsigned integer")),
            }
        };
        let current = uint("current")?.ok_or("`current` is required")?;
        // Rule 7: only the head's own `state` says ended — never silence, never a missing field.
        let ended = match field("state") {
            Some(Value::Text(s)) if s == "ended" => true,
            Some(Value::Text(s)) if s == "open" => false,
            _ => return Err("`state` is neither `open` nor `ended`".into()),
        };
        Ok(HeadView {
            current,
            oldest: uint("oldest")?.unwrap_or(0),
            ended,
            end: field("end").cloned(),
        })
    }

    /// Every page the head says is held, `oldest..=current` (empty when `oldest > current`).
    pub fn held(&self) -> std::ops::RangeInclusive<u64> {
        self.oldest..=self.current
    }
}

/// The pages a reader holding through `holding` (none yet: `None`) fetches by key on a notification
/// of page `k` (rule 9; rule 3's density is what makes the gap knowable).
pub fn missing(holding: Option<u64>, k: u64) -> std::ops::Range<u64> {
    let from = holding.map_or(0, |j| j + 1);
    from..k.max(from)
}

// ── helpers ──────────────────────────────────────────────────────────────────────────────────────

fn map(entries: Vec<(&str, Value)>) -> Value {
    Value::Map(
        entries
            .into_iter()
            .map(|(k, v)| (Value::Text(k.to_string()), v))
            .collect(),
    )
}

fn entity_of(tag: &str, value: &Value) -> Result<Entity, String> {
    Entity::new(tag, entity_ecf::to_ecf(value)).map_err(|e| format!("{tag}: {e}"))
}

fn encoded_len(v: &Value) -> u64 {
    entity_ecf::to_ecf(v).len() as u64
}
