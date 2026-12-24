//! The append log's rules (DRAFT 1 §3.1) and its checks `LOG-1`…`LOG-6` (§7), on the pure writer and
//! through a real peer's store. Every row asserts values — page numbers, items, head fields — never
//! only `Ok`.

use ciborium::Value;
use entity_sdk::PeerContextBuilder;
use entity_sdk_append_log::{
    bind, missing, Cut, Ended, Flush, HeadView, Log, Overflow, Paused, Retain, Tags,
};

fn item(n: u8, len: usize) -> Value {
    Value::Bytes(vec![n; len])
}

/// The bytes ECF spends on `item(_, len)`: a bstr of `len` with its header.
fn size(len: usize) -> u64 {
    entity_ecf::to_ecf(&item(0, len)).len() as u64
}

fn taken(r: Result<Result<Vec<Flush>, Paused>, Ended>) -> Vec<Flush> {
    r.expect("not ended").expect("not paused")
}

fn pages(flushes: &[Flush]) -> Vec<u64> {
    flushes
        .iter()
        .filter_map(|f| f.page.as_ref().map(|p| p.page))
        .collect()
}

fn head_field(head: &Value, key: &str) -> Option<Value> {
    match head {
        Value::Map(m) => m
            .iter()
            .find(|(k, _)| k.as_text() == Some(key))
            .map(|(_, v)| v.clone()),
        _ => None,
    }
}

fn uint(v: Option<Value>) -> Option<u64> {
    match v {
        Some(Value::Integer(i)) => u64::try_from(i128::from(i)).ok(),
        _ => None,
    }
}

/// Rule 3 / `LOG-2`: pages are numbered 0, 1, 2 … with no gap, each closed at the byte cut, and an item
/// that would take a page over the bound starts the next one.
#[test]
fn pages_are_dense_from_zero_and_close_at_the_byte_cut() {
    let cut = Cut {
        max_bytes: 3 * size(10),
        max_ms: 1_000,
    };
    let mut log = Log::new(cut, None);
    let mut closed = Vec::new();
    for n in 0..7u8 {
        closed.extend(taken(log.push(item(n, 10), 100)));
    }
    assert_eq!(pages(&closed), vec![0, 1], "two full pages of three items");
    let p0 = closed[0].page.as_ref().unwrap();
    assert_eq!(p0.items, vec![item(0, 10), item(1, 10), item(2, 10)]);
    assert_eq!(uint(head_field(&closed[1].head, "current")), Some(1));

    // A larger item does not fit beside the one waiting: that page closes first, alone.
    let flushes = taken(log.push(item(9, 40), 100));
    assert_eq!(pages(&flushes), vec![2, 3]);
    assert_eq!(flushes[0].page.as_ref().unwrap().items, vec![item(6, 10)]);
    assert_eq!(flushes[1].page.as_ref().unwrap().items, vec![item(9, 40)]);
}

/// Rule 4 / `LOG-3`: no item is held longer than `cut.max_ms`; an interval with nothing written
/// produces no page.
#[test]
fn no_item_is_held_past_the_time_cut_and_silence_makes_no_page() {
    let mut log = Log::new(
        Cut {
            max_bytes: 1 << 20,
            max_ms: 40,
        },
        None,
    );
    assert_eq!(log.deadline(), None, "nothing written, nothing due");
    assert!(log.due(1_000).is_none());
    assert!(taken(log.push(item(1, 4), 1_000)).is_empty());
    assert!(taken(log.push(item(2, 4), 1_030)).is_empty());
    assert_eq!(log.deadline(), Some(1_040), "measured from the FIRST item");
    assert!(log.due(1_039).is_none());
    let f = log.due(1_040).expect("due at the deadline");
    let page = f.page.unwrap();
    assert_eq!((page.page, page.items.len()), (0, 2));
    assert_eq!(log.deadline(), None);
    assert!(log.due(5_000).is_none(), "an empty interval binds nothing");
}

/// Am. 2 §10.1: rule 4's limits are upper bounds, and a writer may close a page sooner (its source went
/// quiet). `close_now` closes what is being filled, numbered as any page, and nothing when nothing is.
#[test]
fn a_page_may_close_before_its_deadline_and_silence_still_makes_no_page() {
    let mut log = Log::new(
        Cut {
            max_bytes: 1 << 20,
            max_ms: 40,
        },
        None,
    );
    assert!(
        log.close_now(1_000).is_none(),
        "nothing being filled, no page"
    );
    assert!(taken(log.push(item(1, 4), 1_000)).is_empty());
    let f = log
        .close_now(1_002)
        .expect("closed at once, 38 ms before its deadline");
    let page = f.page.unwrap();
    assert_eq!((page.page, page.items.len()), (0, 1));
    assert_eq!(uint(head_field(&f.head, "current")), Some(0));
    assert_eq!(
        log.deadline(),
        None,
        "the next page's clock starts at its first item"
    );
    assert!(log.close_now(1_003).is_none());
    assert!(taken(log.push(item(2, 4), 1_010)).is_empty());
    assert_eq!(log.deadline(), Some(1_050));
    assert_eq!(
        log.close_now(1_011).unwrap().page.unwrap().page,
        1,
        "dense: the next number"
    );
}

/// Rule 6 / `LOG-4`: the end closes the page being filled, then one head write says `ended`, names the
/// last page and carries the end record; nothing is taken afterwards.
#[test]
fn the_end_binds_the_last_page_then_one_ended_head_and_nothing_after() {
    let mut log = Log::new(
        Cut {
            max_bytes: 1 << 20,
            max_ms: 1_000,
        },
        None,
    );
    taken(log.push(item(1, 4), 10));
    let end = Value::Text("exited 3".into());
    let flushes = log.end(end.clone(), 20).unwrap();
    assert_eq!(pages(&flushes), vec![0]);
    let last = flushes.last().unwrap();
    assert!(last.page.is_none(), "the end is one head write");
    assert_eq!(
        head_field(&last.head, "state"),
        Some(Value::Text("ended".into()))
    );
    assert_eq!(uint(head_field(&last.head, "current")), Some(0));
    assert_eq!(head_field(&last.head, "end"), Some(end.clone()));
    assert_eq!(log.push(item(2, 4), 30), Err(Ended));
    assert_eq!(log.end(end, 30), Err(Ended));
}

/// Rule 10 (Am. 1): a log has a head from the moment it opens, `current: 0, oldest: 1`, `open`; binding
/// page 0 sets `oldest` to 0, which the head writes by leaving it out.
#[test]
fn a_log_has_a_head_from_the_moment_it_opens() {
    let mut log = Log::new(
        Cut {
            max_bytes: 4,
            max_ms: 10,
        },
        None,
    );
    let opened = log.open(1);
    assert!(opened.page.is_none() && opened.dropped.is_empty());
    assert_eq!(uint(head_field(&opened.head, "current")), Some(0));
    assert_eq!(uint(head_field(&opened.head, "oldest")), Some(1));
    assert_eq!(
        head_field(&opened.head, "state"),
        Some(Value::Text("open".into()))
    );
    let flushes = taken(log.push(item(0, 4), 2));
    assert_eq!(flushes.len(), 1, "a full page closes");
    assert_eq!(uint(head_field(&flushes[0].head, "current")), Some(0));
    assert_eq!(head_field(&flushes[0].head, "oldest"), None, "oldest 0");
}

/// An empty log that ends (rule 10): `current: 0, oldest: 1` — the held range is empty, so a reader is
/// never sent to a page 0 that was never written.
#[test]
fn an_empty_log_that_ends_holds_no_page() {
    let mut log = Log::new(
        Cut {
            max_bytes: 64,
            max_ms: 10,
        },
        None,
    );
    assert!(!log.has_page());
    let flushes = log.end(Value::Null, 5).unwrap();
    assert_eq!(flushes.len(), 1);
    assert_eq!(uint(head_field(&flushes[0].head, "current")), Some(0));
    assert_eq!(uint(head_field(&flushes[0].head, "oldest")), Some(1));
}

/// Rule 8 / `LOG-5` under `drop-oldest`: at the bound `oldest` is raised; nothing at or above it is
/// removed and nothing is renumbered; the page just written is never the one dropped.
#[test]
fn drop_oldest_raises_oldest_and_renumbers_nothing() {
    let page = size(10);
    let mut log = Log::new(
        Cut {
            max_bytes: page,
            max_ms: 1_000,
        },
        Some(Retain {
            max_bytes: 2 * page,
            overflow: Overflow::DropOldest,
        }),
    );
    let mut all = Vec::new();
    for n in 0..5u8 {
        all.extend(taken(log.push(item(n, 10), 1)));
    }
    assert_eq!(pages(&all), vec![0, 1, 2, 3, 4], "numbering is untouched");
    let dropped: Vec<u64> = all.iter().flat_map(|f| f.dropped.clone()).collect();
    assert_eq!(dropped, vec![0, 1, 2], "only the low end, in order");
    let head = &all.last().unwrap().head;
    assert_eq!(uint(head_field(head, "oldest")), Some(3));
    assert_eq!(uint(head_field(head, "current")), Some(4));
    assert_eq!(
        head_field(head, "retain").and_then(|r| head_field(&r, "overflow")),
        Some(Value::Text("drop-oldest".into()))
    );
}

/// Rule 8 under `pause`: at the bound the item is handed back and nothing is lost; a release raises
/// `oldest` and the writer takes items again.
#[test]
fn pause_hands_the_item_back_at_the_bound_until_released() {
    let page = size(10);
    let mut log = Log::new(
        Cut {
            max_bytes: page,
            max_ms: 1_000,
        },
        Some(Retain {
            max_bytes: 2 * page,
            overflow: Overflow::Pause,
        }),
    );
    taken(log.push(item(0, 10), 1));
    taken(log.push(item(1, 10), 1));
    let refused = log.push(item(2, 10), 1).unwrap();
    assert_eq!(
        refused,
        Err(Paused(item(2, 10))),
        "the item comes back whole"
    );

    let f = log.release_through(0, 2).expect("page 0 released");
    assert_eq!(f.dropped, vec![0]);
    assert_eq!(uint(head_field(&f.head, "oldest")), Some(1));
    let flushes = taken(log.push(item(2, 10), 3));
    assert_eq!(pages(&flushes), vec![2], "taken again, numbered next");
}

/// Rule 9 / `LOG-2` and `LOG-6` at the reader: a gap is fetched by key, and an open, silent log is
/// never reported ended.
#[test]
fn a_reader_recovers_a_gap_by_key_and_never_reads_silence_as_an_end() {
    assert_eq!(missing(Some(5), 7), 6..7);
    assert_eq!(missing(None, 2), 0..2);
    assert_eq!(missing(Some(7), 7), 8..8, "nothing missing");
}

/// The binder through a real peer (`LOG-1`, `LOG-4`, `LOG-5`): pages at `{prefix}/{n}`, the head at the
/// prefix, a dropped page unbound only after the head raised `oldest`; the head reads back ended.
#[tokio::test]
async fn bound_through_a_peer_the_head_and_pages_read_back() {
    let peer = PeerContextBuilder::new()
        .generate_keypair()
        .build()
        .expect("peer");
    let prefix = format!("/{}/host/process-output/p1/output", peer.peer_id());
    let tags = Tags {
        head: "host/process/output-head".into(),
        page: "host/process/output-page".into(),
    };
    let page = size(10);
    let mut log = Log::new(
        Cut {
            max_bytes: page,
            max_ms: 1_000,
        },
        Some(Retain {
            max_bytes: 2 * page,
            overflow: Overflow::DropOldest,
        }),
    );
    let mut written = Vec::new();
    for n in 0..3u8 {
        for f in taken(log.push(item(n, 10), 1)) {
            bind(&peer, &prefix, &tags, &f).await.unwrap();
            written.push(f);
        }
    }
    let page1 = peer.store().get(&format!("{prefix}/1")).expect("page 1");
    let bound_before = page1.content_hash;
    for f in log.end(Value::Text("done".into()), 9).unwrap() {
        bind(&peer, &prefix, &tags, &f).await.unwrap();
    }
    assert!(
        peer.store().get(&format!("{prefix}/0")).is_none(),
        "page 0 fell below oldest and was unbound"
    );
    assert_eq!(
        peer.store()
            .get(&format!("{prefix}/1"))
            .unwrap()
            .content_hash,
        bound_before,
        "LOG-1: a page, once bound, is never rebound"
    );
    let head = HeadView::decode(&peer.store().get(&prefix).unwrap(), &tags.head).unwrap();
    assert_eq!(
        (head.current, head.oldest, head.ended),
        (2, 1, true),
        "the head names the last page, the low end, and the end"
    );
    assert_eq!(head.end, Some(Value::Text("done".into())));
    assert_eq!(head.held(), 1..=2);
}
