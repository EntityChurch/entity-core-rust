//! **The record, where it lives, and how a second raise of the same thing merges into it** — pure data, no I/O.
//! The chat producer's *what is new* ([`new_since`]) and the history's bound ([`over_cap`]) are here too, so B and
//! the page decide them the same way.
//!
//! ⚠ Every text a record carries was written for the person in their language when it was raised; a locale change
//! does not re-word an old one. That is how a message history behaves, and it keeps a record self-describing when it
//! is read by a front end that never saw it raised.

use std::collections::BTreeSet;

use entity_entity::Entity;
use entity_sdk_convention::app_paths::CONVENTION_NS;

/// The record's type tag, minted under the convention's namespace (a wire fact: another front end reads it).
pub const NOTICE_TYPE: &str = "app/entity-browser/notice";
/// A producer's mark — what it has already accounted for (§6b item 5).
pub const NOTICE_MARK_TYPE: &str = "app/entity-browser/notice-mark";
/// The person's delivery choice for one kind (§6 item 5) — one text, a [`Delivery::key`].
pub const NOTICE_DELIVERY_TYPE: &str = "app/entity-browser/notice-delivery";

/// The kind a chat message to this person is raised under (§6a's first row).
pub const KIND_CHAT: &str = "chat";
/// A peer this person's peers were not connected to is now connected (§6a's connections row).
pub const KIND_PEER_CONNECTED: &str = "peer-connected";
/// A connected peer dropped — the verbose one a person opts into.
pub const KIND_PEER_DISCONNECTED: &str = "peer-disconnected";
/// Another peer shared a folder with this person (§6a's share row) — an invitation: it needs the person.
pub const KIND_SHARED_WITH_ME: &str = "shared-with-me";

/// ⭐ **Every kind this package knows, and how it reaches the person until they choose** (§6 item 5) — one table, so
/// the page, B and a CLI raising the same kind agree on its default. **The bell counts only what needs the person**
/// (a message to them); what is only news is listed; what is verbose is off until asked for.
pub const KINDS: &[(&str, Delivery)] = &[
    (KIND_CHAT, Delivery::Count),
    (KIND_PEER_CONNECTED, Delivery::ListOnly),
    (KIND_PEER_DISCONNECTED, Delivery::Off),
    (KIND_SHARED_WITH_ME, Delivery::Count),
];

/// A kind's default delivery: its row in [`KINDS`], or *count* for a kind this build does not know (a producer that
/// minted one and did not add it here is heard, not silenced).
pub fn default_delivery(kind: &str) -> Delivery {
    KINDS
        .iter()
        .find(|(k, _)| *k == kind)
        .map_or(Delivery::Count, |(_, d)| *d)
}

/// How many records the history keeps. Past it the oldest go, dismissed ones first (D9: a log with no bound
/// is a leak with a delay).
pub const HISTORY_CAP: usize = 200;
/// The longest sentence a record keeps — a preview, never the thing itself (the window shows the thing, §6 item 6).
pub const BODY_CHARS: usize = 160;

/// ⭐ **How one kind of notification reaches the person** (toolset model §6 item 5: *the person owns each kind's
/// delivery*). Chosen per kind, kept in the tree at [`delivery_path`], and applied inside [`crate::ops::raise`] — so
/// every producer on every host (the page, B, a CLI) honours it without a line of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Delivery {
    /// Listed, and new until seen: the bell marks it.
    #[default]
    Count,
    /// Listed already seen: in the drop-down and the history, never on the bell.
    ListOnly,
    /// Not raised at all. A record already there stays until it is deleted.
    Off,
}

impl Delivery {
    pub const ALL: [Delivery; 3] = [Delivery::Count, Delivery::ListOnly, Delivery::Off];

    /// The stored form.
    pub fn key(self) -> &'static str {
        match self {
            Delivery::Count => "count",   // i18n-ignore — stored key
            Delivery::ListOnly => "list", // i18n-ignore — stored key
            Delivery::Off => "off",       // i18n-ignore — stored key
        }
    }

    /// `None` for a key this build does not know, so the caller falls back to the kind's default rather than to
    /// a guess.
    pub fn from_key(s: &str) -> Option<Delivery> {
        Delivery::ALL.into_iter().find(|d| d.key() == s)
    }
}

/// Where opening a notice goes (§6 item 6). Small on purpose: each new place is a variant and a handler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Opens {
    /// Nowhere: the record is the whole of it.
    Nothing,
    /// A window, by its type name (`WindowType::name`).
    Window(String),
    /// Chat, bound to the conversation with this peer.
    Chat { peer: String },
    /// A window, by its type name, **aimed at an address** — `at` is an entity reference's string form
    /// (`APP-CONVENTION-REFERENCE` §3.1), which the front end routes into that window. One variant for every
    /// producer whose place has an address (a folder shared with me, later a site or an app), so a new place is a
    /// handler in the front end, not a variant here.
    WindowAt { window: String, at: String },
}

impl Opens {
    fn encode(&self) -> String {
        match self {
            Opens::Nothing => String::new(),
            Opens::Window(name) => format!("window:{name}"), // i18n-ignore — wire form
            Opens::Chat { peer } => format!("chat:{peer}"),  // i18n-ignore — wire form
            // The window's type name never holds `|`; the address may hold `:` and is last.
            Opens::WindowAt { window, at } => format!("window-at:{window}|{at}"), // i18n-ignore — wire form
        }
    }

    fn decode(s: &str) -> Opens {
        match s.split_once(':') {
            Some(("window", name)) if !name.is_empty() => Opens::Window(name.to_string()),
            Some(("chat", peer)) if !peer.is_empty() => Opens::Chat {
                peer: peer.to_string(),
            },
            Some(("window-at", rest)) => match rest.split_once('|') {
                Some((window, at)) if !window.is_empty() && !at.is_empty() => Opens::WindowAt {
                    window: window.to_string(),
                    at: at.to_string(),
                },
                _ => Opens::Nothing,
            },
            _ => Opens::Nothing,
        }
    }
}

/// What a producer says when it raises (§6b item 4: *one function*).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Raise {
    pub kind: String,
    pub key: String,
    pub title: String,
    pub body: String,
    pub opens: Opens,
    /// How many arrivals this raise stands for (a pass that found three new messages raises once, with 3).
    pub count: u64,
    /// Raised while its place is on screen: already *seen* (§6b item 4).
    pub seen: bool,
}

impl Raise {
    /// ⭐ **This raise, as the person's choice for its kind delivers it**: `None` when the kind is off; already seen
    /// when it is listed only.
    pub fn delivered(mut self, delivery: Delivery) -> Option<Raise> {
        match delivery {
            Delivery::Off => None,
            Delivery::ListOnly => {
                self.seen = true;
                Some(self)
            }
            Delivery::Count => Some(self),
        }
    }
}

/// One notification, as kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoticeRecord {
    pub kind: String,
    pub key: String,
    pub title: String,
    pub body: String,
    pub opens: Opens,
    /// When it was last raised, ms since the epoch.
    pub at_ms: u64,
    /// Arrivals since it was last dismissed.
    pub count: u64,
    /// The drop-down was opened since it was last raised (or its place was on screen).
    pub seen: bool,
    /// Acknowledged: kept in the history, out of the drop-down.
    pub dismissed: bool,
}

/// A key or kind is one path segment: non-empty, no `/`, no whitespace.
pub fn segment_ok(s: &str) -> bool {
    !s.is_empty() && !s.contains('/') && !s.chars().any(char::is_whitespace)
}

/// `/{system}/app/entity-browser/notices/` — every record and every mark is under it.
pub fn notices_prefix(system: &str) -> String {
    format!("/{system}/app/{CONVENTION_NS}/notices/")
}

/// `…/notices/{kind}/` — one kind's records.
pub fn kind_prefix(system: &str, kind: &str) -> String {
    format!("{}{kind}/", notices_prefix(system))
}

/// `…/notices/{kind}/{key}` — one record. `None` for a kind or key that is not one segment.
pub fn record_path(system: &str, kind: &str, key: &str) -> Option<String> {
    (segment_ok(kind) && segment_ok(key) && !RESERVED.contains(&kind))
        .then(|| format!("{}{key}", kind_prefix(system, kind)))
}

/// The marks' own folder under the notices prefix; never a kind.
const MARKS: &str = "marks";
/// The person's delivery choices' own folder; never a kind.
const DELIVERY: &str = "delivery";
/// Segments under the notices prefix that are folders of this package's, never a kind.
const RESERVED: [&str; 2] = [MARKS, DELIVERY];

/// `…/notices/delivery/` — every delivery choice; what a face showing them subscribes.
pub fn delivery_prefix(system: &str) -> String {
    format!("{}{DELIVERY}/", notices_prefix(system))
}

/// `…/notices/delivery/{kind}` — the person's choice for one kind. `None` for a kind that is not one segment.
pub fn delivery_path(system: &str, kind: &str) -> Option<String> {
    (segment_ok(kind) && !RESERVED.contains(&kind))
        .then(|| format!("{}{kind}", delivery_prefix(system)))
}

pub fn delivery_to_entity(d: Delivery) -> Entity {
    let data = entity_ecf::to_ecf(&entity_ecf::text(d.key()));
    Entity::new(NOTICE_DELIVERY_TYPE, data).expect("a delivery choice is well-formed")
}

/// `None` for another type, or a choice this build does not know.
pub fn delivery_from_entity(e: &Entity) -> Option<Delivery> {
    if e.entity_type != NOTICE_DELIVERY_TYPE {
        return None;
    }
    let value: ciborium::Value = ciborium::from_reader(e.data.as_slice()).ok()?;
    Delivery::from_key(value.as_text()?)
}

/// `…/notices/marks/{kind}/{key}` — what the producer of `kind` has accounted for about `key`.
pub fn mark_path(system: &str, kind: &str, key: &str) -> Option<String> {
    (segment_ok(kind) && segment_ok(key))
        .then(|| format!("{}{MARKS}/{kind}/{key}", notices_prefix(system)))
}

/// Is `path` (under [`notices_prefix`]) a record rather than a mark?
pub fn is_record_path(system: &str, path: &str) -> bool {
    path.strip_prefix(&notices_prefix(system))
        .and_then(|rest| rest.split_once('/'))
        .is_some_and(|(kind, key)| !RESERVED.contains(&kind) && segment_ok(kind) && segment_ok(key))
}

/// Clip a sentence to [`BODY_CHARS`], on a character boundary, with an ellipsis when cut. One line: newlines go.
pub fn clip(body: &str) -> String {
    let one_line: String = body.split_whitespace().collect::<Vec<_>>().join(" ");
    if one_line.chars().count() <= BODY_CHARS {
        return one_line;
    }
    let mut out: String = one_line.chars().take(BODY_CHARS - 1).collect();
    out.push('…');
    out
}

impl NoticeRecord {
    /// ⭐ **Raise over what is there** (§6b item 4). Nothing there: a new record. Something there: the same record,
    /// raised again — the latest words, the count up (from zero if it had been dismissed), *new* unless the raise
    /// says it was seen.
    pub fn raised(prev: Option<&NoticeRecord>, r: &Raise, now_ms: u64) -> NoticeRecord {
        let carried = prev.filter(|p| !p.dismissed).map_or(0, |p| p.count);
        NoticeRecord {
            kind: r.kind.clone(),
            key: r.key.clone(),
            title: r.title.clone(),
            body: clip(&r.body),
            opens: r.opens.clone(),
            at_ms: now_ms,
            count: carried.saturating_add(r.count.max(1)),
            seen: r.seen,
            dismissed: false,
        }
    }

    /// Is this one the bell would mark? Not seen and not dismissed.
    pub fn is_new(&self) -> bool {
        !self.seen && !self.dismissed
    }

    pub fn to_entity(&self) -> Entity {
        let data = entity_ecf::to_ecf(&entity_ecf::cbor_map! {
            "kind" => entity_ecf::text(&self.kind),
            "key" => entity_ecf::text(&self.key),
            "title" => entity_ecf::text(&self.title),
            "body" => entity_ecf::text(&self.body),
            "opens" => entity_ecf::text(self.opens.encode()),
            "at_ms" => entity_ecf::uinteger(self.at_ms),
            "count" => entity_ecf::uinteger(self.count),
            "seen" => entity_ecf::bool_val(self.seen),
            "dismissed" => entity_ecf::bool_val(self.dismissed)
        });
        Entity::new(NOTICE_TYPE, data).expect("a notice record is well-formed")
    }

    /// `None` for another type or a record missing its address; any other missing field takes its default, so a
    /// record a newer build wrote with a field this one lacks still reads.
    pub fn from_entity(e: &Entity) -> Option<NoticeRecord> {
        if e.entity_type != NOTICE_TYPE {
            return None;
        }
        let value: ciborium::Value = ciborium::from_reader(e.data.as_slice()).ok()?;
        let mut r = NoticeRecord {
            kind: String::new(),
            key: String::new(),
            title: String::new(),
            body: String::new(),
            opens: Opens::Nothing,
            at_ms: 0,
            count: 1,
            seen: false,
            dismissed: false,
        };
        for (k, v) in value.as_map()? {
            let uint = || {
                v.as_integer()
                    .and_then(|i| u64::try_from(i128::from(i)).ok())
            };
            match k.as_text() {
                Some("kind") => r.kind = v.as_text()?.to_string(),
                Some("key") => r.key = v.as_text()?.to_string(),
                Some("title") => r.title = v.as_text().unwrap_or_default().to_string(),
                Some("body") => r.body = v.as_text().unwrap_or_default().to_string(),
                Some("opens") => r.opens = Opens::decode(v.as_text().unwrap_or_default()),
                Some("at_ms") => r.at_ms = uint().unwrap_or(0),
                Some("count") => r.count = uint().unwrap_or(1),
                Some("seen") => r.seen = v.as_bool().unwrap_or(false),
                Some("dismissed") => r.dismissed = v.as_bool().unwrap_or(false),
                _ => {}
            }
        }
        (segment_ok(&r.kind) && segment_ok(&r.key)).then_some(r)
    }
}

/// Newest first; a tie by address, so two renders of the same records agree.
pub fn newest_first(records: &mut [NoticeRecord]) {
    records.sort_by(|a, b| {
        b.at_ms
            .cmp(&a.at_ms)
            .then_with(|| (&a.kind, &a.key).cmp(&(&b.kind, &b.key)))
    });
}

/// The records past [`HISTORY_CAP`] to delete: the oldest dismissed ones first, then the oldest.
pub fn over_cap(records: &[NoticeRecord]) -> Vec<(String, String)> {
    let excess = records.len().saturating_sub(HISTORY_CAP);
    if excess == 0 {
        return Vec::new();
    }
    let mut order: Vec<&NoticeRecord> = records.iter().collect();
    // Dismissed before kept, then oldest first.
    order.sort_by(|a, b| b.dismissed.cmp(&a.dismissed).then(a.at_ms.cmp(&b.at_ms)));
    order
        .into_iter()
        .take(excess)
        .map(|r| (r.kind.clone(), r.key.clone()))
        .collect()
}

/// A producer's mark: the keys it has accounted for.
pub fn mark_to_entity(keys: &BTreeSet<String>) -> Entity {
    let data = entity_ecf::to_ecf(&entity_ecf::array(
        keys.iter().map(entity_ecf::text).collect(),
    ));
    Entity::new(NOTICE_MARK_TYPE, data).expect("a notice mark is well-formed")
}

/// `None` for another type or bytes that are not a list of texts.
pub fn mark_from_entity(e: &Entity) -> Option<BTreeSet<String>> {
    if e.entity_type != NOTICE_MARK_TYPE {
        return None;
    }
    let value: ciborium::Value = ciborium::from_reader(e.data.as_slice()).ok()?;
    value
        .as_array()?
        .iter()
        .map(|v| v.as_text().map(str::to_string))
        .collect()
}

/// ⭐ **What is new since the mark** (§6b item 5). No mark yet is the first look, and the first look is quiet: it
/// answers nothing new (history never notifies — §6 item 2), and the caller writes the mark.
pub fn new_since(mark: Option<&BTreeSet<String>>, now: &BTreeSet<String>) -> Vec<String> {
    match mark {
        None => Vec::new(),
        Some(mark) => now.difference(mark).cloned().collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raise(key: &str, body: &str) -> Raise {
        Raise {
            kind: KIND_CHAT.into(),
            key: key.into(),
            title: "Message from Ana".into(),
            body: body.into(),
            opens: Opens::Chat {
                peer: "PEER_B".into(),
            },
            count: 1,
            seen: false,
        }
    }

    #[test]
    fn a_record_round_trips_and_a_foreign_type_is_not_one() {
        let r = NoticeRecord::raised(None, &raise("conv1", "hello"), 42);
        let back = NoticeRecord::from_entity(&r.to_entity()).expect("reads back");
        assert_eq!(back, r);
        let other = Entity::new("app/state/setting", r.to_entity().data.clone()).unwrap();
        assert!(NoticeRecord::from_entity(&other).is_none());
        for opens in [
            Opens::Nothing,
            Opens::Window("Chat".into()),
            Opens::Chat { peer: "P".into() },
            Opens::WindowAt {
                window: "Files".into(),
                at: "entity://P/files/0123abcd".into(),
            },
        ] {
            assert_eq!(Opens::decode(&opens.encode()), opens);
        }
        // An aim with half of itself missing opens nothing, never a guess.
        assert_eq!(Opens::decode("window-at:Files|"), Opens::Nothing);
        assert_eq!(Opens::decode("window-at:entity://P/x"), Opens::Nothing);
    }

    #[test]
    fn the_same_thing_raised_again_is_one_record_counted_and_new_again() {
        let first = NoticeRecord::raised(None, &raise("conv1", "one"), 10);
        let mut seen = first.clone();
        seen.seen = true;
        let second = NoticeRecord::raised(Some(&seen), &raise("conv1", "two"), 20);
        assert_eq!(
            (
                second.count,
                second.body.as_str(),
                second.at_ms,
                second.seen
            ),
            (2, "two", 20, false)
        );
        // Dismissed, then raised: back in the drop-down, counted from zero.
        let mut gone = second.clone();
        gone.dismissed = true;
        let third = NoticeRecord::raised(Some(&gone), &raise("conv1", "three"), 30);
        assert_eq!(
            (third.count, third.dismissed, third.is_new()),
            (1, false, true)
        );
        // A raise while its place is on screen is already seen.
        let mut on_screen = raise("conv1", "four");
        on_screen.seen = true;
        assert!(!NoticeRecord::raised(Some(&third), &on_screen, 40).is_new());
    }

    #[test]
    fn paths_are_one_segment_each_and_marks_are_never_records() {
        assert_eq!(
            record_path("S", "chat", "c1").as_deref(),
            Some("/S/app/entity-browser/notices/chat/c1")
        );
        assert!(record_path("S", "chat", "a/b").is_none());
        assert!(
            record_path("S", "marks", "x").is_none(),
            "marks is not a kind"
        );
        assert!(record_path("S", "chat", "").is_none());
        let mark = mark_path("S", "chat", "c1").unwrap();
        assert!(!is_record_path("S", &mark));
        assert!(is_record_path(
            "S",
            &record_path("S", "chat", "c1").unwrap()
        ));
    }

    #[test]
    fn delivery_is_applied_to_the_raise_and_kept_at_its_own_address() {
        let r = raise("conv1", "hi");
        assert_eq!(r.clone().delivered(Delivery::Count), Some(r.clone()));
        assert!(
            r.clone().delivered(Delivery::ListOnly).unwrap().seen,
            "listed only is raised already seen"
        );
        assert!(r.delivered(Delivery::Off).is_none());
        for d in Delivery::ALL {
            assert_eq!(delivery_from_entity(&delivery_to_entity(d)), Some(d));
        }
        assert_eq!(
            Delivery::from_key("louder"),
            None,
            "an unknown choice is no choice: the kind's default applies"
        );
        let at = delivery_path("S", "chat").unwrap();
        assert_eq!(at, "/S/app/entity-browser/notices/delivery/chat");
        assert!(
            !is_record_path("S", &at),
            "a delivery choice is never a record"
        );
        assert!(
            record_path("S", "delivery", "x").is_none(),
            "delivery is not a kind"
        );
        assert_eq!(default_delivery(KIND_CHAT), Delivery::Count);
        assert_eq!(default_delivery(KIND_PEER_DISCONNECTED), Delivery::Off);
        assert_eq!(
            default_delivery("new-kind"),
            Delivery::Count,
            "an unknown kind is heard"
        );
        for (kind, _) in KINDS {
            assert!(record_path("S", kind, "k").is_some(), "{kind} is a kind");
        }
    }

    #[test]
    fn a_body_is_one_clipped_line() {
        assert_eq!(clip("a\nb   c"), "a b c");
        let long = "x".repeat(BODY_CHARS + 10);
        let c = clip(&long);
        assert_eq!(c.chars().count(), BODY_CHARS);
        assert!(c.ends_with('…'));
    }

    #[test]
    fn the_first_look_is_quiet_and_after_it_only_the_new_keys() {
        let now: BTreeSet<String> = ["a", "b"].into_iter().map(String::from).collect();
        assert!(new_since(None, &now).is_empty(), "history never notifies");
        let mark: BTreeSet<String> = ["a"].into_iter().map(String::from).collect();
        assert_eq!(new_since(Some(&mark), &now), vec!["b".to_string()]);
        let back = mark_from_entity(&mark_to_entity(&now)).unwrap();
        assert_eq!(back, now);
    }

    #[test]
    fn the_history_drops_dismissed_then_oldest_past_its_cap() {
        let mut records: Vec<NoticeRecord> = (0..HISTORY_CAP as u64 + 2)
            .map(|i| NoticeRecord::raised(None, &raise(&format!("k{i}"), "x"), 1000 + i))
            .collect();
        records[50].dismissed = true;
        let gone = over_cap(&records);
        assert_eq!(
            gone,
            vec![
                ("chat".to_string(), "k50".to_string()),
                ("chat".to_string(), "k0".to_string())
            ]
        );
        newest_first(&mut records);
        assert_eq!(records[0].key, format!("k{}", HISTORY_CAP + 1));
    }
}
