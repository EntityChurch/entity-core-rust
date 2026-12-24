//! ⭐⭐ **The entry point's rules, each pinned** (DX §6.0, §6.2, §19;
//! `entity-browser-rust` `B-321`, design `DESIGN-2026-12-07-g` §7 step 1).
//!
//! Fake sources and a fake model, so every rule is the walker's alone: the
//! model's verdicts come from a table keyed on the SOURCE, never from witness
//! bytes, which is what lets [`the_walker_never_reads_a_witness`] mean something.
//!
//! Not here, and why: *a timer pass cannot dial when the link drops mid-pass*.
//! That is the kernel's (`open_connection_only`, core `-I`, `EXTENSION-NETWORK`
//! §10.4, `K-82`); the walker hands every timer ask `DialMode::OpenOnly` and that
//! is all it can do ([`a_timer_never_dials`]). The gate belongs with the first
//! real source, at the kernel mode.

use std::cell::RefCell;
use std::collections::BTreeMap;

use entity_sdk::exchange::*;

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

/// A source that answers one scripted reply and records how it was asked.
struct Fake {
    id: SourceId,
    reply: RefCell<Option<Asked<Vec<u8>>>>,
    asked: RefCell<Vec<(DialMode, Option<Resume>)>>,
}

impl Fake {
    fn new(id: SourceId, reply: Asked<Vec<u8>>) -> Self {
        Fake {
            id,
            reply: RefCell::new(Some(reply)),
            asked: RefCell::new(Vec::new()),
        }
    }
    fn dials(&self) -> Vec<DialMode> {
        self.asked.borrow().iter().map(|(d, _)| *d).collect()
    }
}

impl Source<Vec<u8>> for Fake {
    fn id(&self) -> SourceId {
        self.id.clone()
    }
    fn ask<'a>(
        &'a self,
        _s: &'a Subject,
        _h: Option<&'a Held>,
        resume: Option<&'a Resume>,
        dial: DialMode,
    ) -> LocalBoxFuture<'a, Asked<Vec<u8>>> {
        self.asked.borrow_mut().push((dial, resume.cloned()));
        let reply = self.reply.borrow_mut().take().expect("asked twice");
        Box::pin(async move { reply })
    }
}

/// A fixture's short name for an endpoint: the peer id, or the URL.
fn key(e: &Endpoint) -> String {
    e.as_peer().unwrap_or(e.as_str()).to_string()
}

fn served(value: &[u8]) -> Asked<Vec<u8>> {
    Asked::Answered {
        raw: value.to_vec(),
        resume: None,
    }
}

/// The raw bytes are the value; an empty body is the writer's signed absence.
/// Verdicts come from `orders` and `unusable`, both by [`key`].
/// The witness is whatever `witness_of` mints, never consulted.
struct Table {
    orders: BTreeMap<String, Order>,
    unusable: BTreeMap<String, Unusable>,
    witness_of: fn(&[u8]) -> Vec<u8>,
    compared: RefCell<Vec<(Option<SourceId>, SourceId)>>,
    reconciles: bool,
}

impl Table {
    fn new(orders: &[(&str, Order)]) -> Self {
        Table {
            orders: orders.iter().map(|(k, o)| (k.to_string(), *o)).collect(),
            unusable: BTreeMap::new(),
            witness_of: |b| b.to_vec(),
            compared: RefCell::new(Vec::new()),
            reconciles: false,
        }
    }
}

impl Model for Table {
    type Raw = Vec<u8>;
    type Value = Vec<u8>;
    fn verify(
        &self,
        _s: &Subject,
        from: &SourceId,
        raw: Vec<u8>,
    ) -> Result<Verified<Vec<u8>>, Unusable> {
        if let Some(u) = self.unusable.get(&key(&from.endpoint)) {
            return Err(u.clone());
        }
        let witness = Witness((self.witness_of)(&raw));
        Ok(Verified {
            value: (!raw.is_empty()).then_some(raw),
            witness,
        })
    }
    fn compare(&self, _s: &Subject, held: Option<&Held>, offered: (&SourceId, &Witness)) -> Order {
        self.compared
            .borrow_mut()
            .push((held.map(|h| h.from.clone()), offered.0.clone()));
        self.orders[&key(&offered.0.endpoint)]
    }
    fn reconcile(
        &self,
        _s: &Subject,
        _h: Option<&Held>,
        offered: &Verified<Vec<u8>>,
    ) -> Option<Verified<Vec<u8>>> {
        self.reconciles.then(|| Verified {
            value: offered.value.clone().map(|mut v| {
                v.extend_from_slice(b"+merged");
                v
            }),
            witness: offered.witness.clone(),
        })
    }
}

/// A reach that records every question and answers `allow`.
#[derive(Default)]
struct Recorder {
    allow: bool,
    asked: RefCell<Vec<String>>,
    armed: RefCell<Vec<String>>,
}

impl Reach for Recorder {
    fn may_dial(&self, endpoint: &Endpoint, _i: &Intent, _t: Trigger) -> bool {
        self.asked.borrow_mut().push(key(endpoint));
        self.allow
    }
    fn arm(&self, endpoint: &Endpoint) {
        self.armed.borrow_mut().push(key(endpoint));
    }
}

fn owned() -> Subject {
    Subject {
        id: "feed:alice".into(),
        kind: "feed".into(),
        authority: Authority::Owned {
            writer: "alice".into(),
        },
    }
}

fn held_from(src: SourceId) -> Held {
    Held {
        from: src,
        witness: Witness(b"old".to_vec()),
    }
}

fn declared() -> Intent {
    Intent::Declared("/me/app/follows/alice".into())
}

async fn walk(
    subject: &Subject,
    intent: &Intent,
    trigger: Trigger,
    held: Option<&Held>,
    sources: &[&Fake],
    model: &Table,
    reach: &dyn Reach,
) -> Report<Vec<u8>> {
    let dyns: Vec<&dyn Source<Vec<u8>>> =
        sources.iter().map(|s| *s as &dyn Source<Vec<u8>>).collect();
    ensure_current(
        subject,
        intent,
        trigger,
        held,
        &dyns,
        &BTreeMap::new(),
        model,
        reach,
    )
    .await
}

fn outcomes(r: &Report<Vec<u8>>) -> Vec<(String, AttemptOutcome)> {
    r.attempts
        .iter()
        .map(|a| (a.source.to_string(), a.outcome.clone()))
        .collect()
}

// ---------------------------------------------------------------------------
// DX §6.2.1 — nine outcomes (§20-1 added `incomplete`), never merged
// ---------------------------------------------------------------------------

#[tokio::test]
async fn the_nine_outcomes_never_merge() {
    let r = |k: &str| SourceId::republisher(Endpoint::peer(k));
    let sources = [
        Fake::new(
            r("a"),
            Asked::NotServed(NotServed::Unreadable("cut".into())),
        ),
        Fake::new(r("b"), Asked::NotServed(NotServed::Absent)),
        Fake::new(r("c"), Asked::NotServed(NotServed::Refused)),
        Fake::new(r("d"), Asked::NotServed(NotServed::Faulted("500".into()))),
        Fake::new(r("e"), Asked::NotServed(NotServed::Unheard)),
        Fake::new(
            r("i"),
            Asked::NotServed(NotServed::Incomplete(Cut {
                missing: "00ab".into(),
                declared_by: None,
            })),
        ),
        Fake::new(r("f"), served(b"x")),
        Fake::new(r("g"), served(b"x")),
        Fake::new(r("h"), served(b"v2")),
    ];
    let mut model = Table::new(&[
        ("f", Order::Newer),
        ("g", Order::Newer),
        ("h", Order::Newer),
    ]);
    model
        .unusable
        .insert("f".into(), Unusable::Declined("rollback floor".into()));
    model
        .unusable
        .insert("g".into(), Unusable::Unsupported("payload arm".into()));
    let refs: Vec<&Fake> = sources.iter().collect();
    let report = walk(
        &owned(),
        &declared(),
        Trigger::Need,
        None,
        &refs,
        &model,
        &Unlimited,
    )
    .await;
    let got: Vec<AttemptOutcome> = report.attempts.iter().map(|a| a.outcome.clone()).collect();
    assert_eq!(got.len(), 9);
    for (i, a) in got.iter().enumerate() {
        for b in &got[i + 1..] {
            assert_ne!(
                std::mem::discriminant(a),
                std::mem::discriminant(b),
                "two outcomes merged: {a:?} and {b:?}"
            );
        }
    }
    // Only an answer the source chose is terminal (DX §6.2.2).
    let terminal: Vec<bool> = got.iter().map(AttemptOutcome::is_terminal).collect();
    assert_eq!(
        terminal,
        vec![false, true, true, false, false, true, false, false, false]
    );
    assert!(matches!(report.outcome, Outcome::Updated { .. }));
}

/// ⭐ DX §20-1: **a withheld closure is terminal at its source and never ends
/// the walk.** The root's publisher withholds a node; a republisher holding the
/// whole closure is still asked, and serves. Falsifiers: `incomplete` dropped
/// from [`AttemptOutcome::is_terminal`] (the first assertion), or a walk that
/// stops at it (the outcome and the second attempt).
#[tokio::test]
async fn an_incomplete_source_is_terminal_and_the_walk_continues() {
    let cut = Cut {
        missing: "00cd".into(),
        declared_by: Some("00ef".into()),
    };
    let publisher = Fake::new(
        SourceId::published(Endpoint::url("https://origin.example")),
        Asked::NotServed(NotServed::Incomplete(cut.clone())),
    );
    let mirror = Fake::new(SourceId::republisher(Endpoint::peer("m")), served(b"v2"));
    let model = Table::new(&[("m", Order::Newer)]);
    let report = walk(
        &owned(),
        &declared(),
        Trigger::Need,
        None,
        &[&publisher, &mirror],
        &model,
        &Unlimited,
    )
    .await;
    assert_eq!(report.attempts[0].outcome, AttemptOutcome::Incomplete(cut));
    assert!(report.attempts[0].outcome.is_terminal());
    assert_eq!(
        report.attempts[1].outcome,
        AttemptOutcome::Served { changed: true }
    );
    assert!(matches!(
        report.outcome,
        Outcome::Updated { value: Some(ref v), .. } if v == b"v2"
    ));
}

// ---------------------------------------------------------------------------
// DX §6.2.3, §19-1a, §19-2 — what ends the walk, and what removes a copy
// ---------------------------------------------------------------------------

#[tokio::test]
async fn an_empty_answer_does_not_end_the_walk() {
    let live = Fake::new(
        SourceId::live(Endpoint::peer("alice")),
        Asked::NotServed(NotServed::Absent),
    );
    let published = Fake::new(
        SourceId::published(Endpoint::url("https://alice.example")),
        served(b"v2"),
    );
    let model = Table::new(&[("https://alice.example", Order::Newer)]);
    let held = held_from(SourceId::live(Endpoint::peer("alice")));
    let report = walk(
        &owned(),
        &declared(),
        Trigger::Need,
        Some(&held),
        &[&live, &published],
        &model,
        &Unlimited,
    )
    .await;
    assert_eq!(
        outcomes(&report),
        vec![
            ("live:peer:alice".into(), AttemptOutcome::Absent),
            (
                "published:https://alice.example".into(),
                AttemptOutcome::Served { changed: true }
            )
        ]
    );
    let Outcome::Updated { value, held, .. } = report.outcome else {
        panic!("not updated: {:?}", report.outcome)
    };
    assert_eq!(value.as_deref(), Some(&b"v2"[..]));
    assert_eq!(
        held.from,
        SourceId::published(Endpoint::url("https://alice.example"))
    );
}

#[tokio::test]
async fn absent_everywhere_never_removes_a_held_copy() {
    let live = Fake::new(
        SourceId::live(Endpoint::peer("alice")),
        Asked::NotServed(NotServed::Absent),
    );
    let published = Fake::new(
        SourceId::published(Endpoint::url("https://alice.example")),
        Asked::NotServed(NotServed::Absent),
    );
    let held = held_from(SourceId::live(Endpoint::peer("alice")));
    let report = walk(
        &owned(),
        &declared(),
        Trigger::Need,
        Some(&held),
        &[&live, &published],
        &Table::new(&[]),
        &Unlimited,
    )
    .await;
    assert_eq!(
        report.outcome,
        Outcome::Unavailable,
        "an absent answer is one source holding nothing, never a removal"
    );
    assert!(report.looked, "both answered: the walk looked");
}

#[tokio::test]
async fn a_signed_absence_ordered_newer_removes_the_copy() {
    let live = Fake::new(SourceId::live(Endpoint::peer("alice")), served(b""));
    let held = held_from(SourceId::published(Endpoint::url("https://alice.example")));
    let report = walk(
        &owned(),
        &declared(),
        Trigger::Need,
        Some(&held),
        &[&live],
        &Table::new(&[("alice", Order::Newer)]),
        &Unlimited,
    )
    .await;
    let Outcome::Updated { value, .. } = &report.outcome else {
        panic!("not updated: {:?}", report.outcome)
    };
    assert_eq!(
        *value, None,
        "a writer-signed absence ordered newer is served with value nothing (DX §19-2)"
    );
    assert_eq!(
        outcomes(&report),
        vec![(
            "live:peer:alice".into(),
            AttemptOutcome::Served { changed: true }
        )]
    );
}

#[tokio::test]
async fn a_signed_absence_ordered_older_does_not_remove_and_the_walk_continues() {
    let published = Fake::new(
        SourceId::published(Endpoint::url("https://alice.example")),
        served(b""),
    );
    let mirror = Fake::new(SourceId::republisher(Endpoint::peer("bob")), served(b"v3"));
    let held = held_from(SourceId::live(Endpoint::peer("alice")));
    let model = Table::new(&[
        ("https://alice.example", Order::Older),
        ("bob", Order::Same),
    ]);
    let report = walk(
        &owned(),
        &declared(),
        Trigger::Need,
        Some(&held),
        &[&published, &mirror],
        &model,
        &Unlimited,
    )
    .await;
    let Outcome::Current(q) = &report.outcome else {
        panic!("not current: {:?}", report.outcome)
    };
    assert_eq!(
        q.behind,
        vec![SourceId::published(Endpoint::url("https://alice.example"))],
        "an older answer is a source behind (DX §19-1a)"
    );
    assert!(
        mirror.dials().len() == 1,
        "a stale publication must not hide the republisher behind it"
    );
}

#[tokio::test]
async fn an_older_answer_continues_to_a_newer_republisher() {
    let published = Fake::new(
        SourceId::published(Endpoint::url("https://alice.example")),
        served(b"v1"),
    );
    let mirror = Fake::new(SourceId::republisher(Endpoint::peer("bob")), served(b"v3"));
    let held = held_from(SourceId::live(Endpoint::peer("alice")));
    let model = Table::new(&[
        ("https://alice.example", Order::Older),
        ("bob", Order::Newer),
    ]);
    let report = walk(
        &owned(),
        &declared(),
        Trigger::Need,
        Some(&held),
        &[&published, &mirror],
        &model,
        &Unlimited,
    )
    .await;
    let Outcome::Updated {
        value, qualifiers, ..
    } = report.outcome
    else {
        panic!("not updated")
    };
    assert_eq!(value.as_deref(), Some(&b"v3"[..]));
    assert_eq!(
        qualifiers.behind,
        vec![SourceId::published(Endpoint::url("https://alice.example"))]
    );
}

#[tokio::test]
async fn every_server_behind_is_current_with_them_named() {
    let published = Fake::new(
        SourceId::published(Endpoint::url("https://alice.example")),
        served(b"v1"),
    );
    let held = held_from(SourceId::live(Endpoint::peer("alice")));
    let report = walk(
        &owned(),
        &declared(),
        Trigger::Need,
        Some(&held),
        &[&published],
        &Table::new(&[("https://alice.example", Order::Older)]),
        &Unlimited,
    )
    .await;
    let Outcome::Current(q) = report.outcome else {
        panic!("not current")
    };
    assert_eq!(
        q.behind,
        vec![SourceId::published(Endpoint::url("https://alice.example"))]
    );
}

#[tokio::test]
async fn serving_ends_the_walk_and_says_who_was_not_asked() {
    let live = Fake::new(SourceId::live(Endpoint::peer("alice")), served(b"v1"));
    let published = Fake::new(
        SourceId::published(Endpoint::url("https://alice.example")),
        served(b"v9"),
    );
    let held = held_from(SourceId::live(Endpoint::peer("alice")));
    let report = walk(
        &owned(),
        &declared(),
        Trigger::Need,
        Some(&held),
        &[&live, &published],
        &Table::new(&[("alice", Order::Same)]),
        &Unlimited,
    )
    .await;
    assert!(matches!(report.outcome, Outcome::Current(_)));
    assert!(
        published.dials().is_empty(),
        "the walk went past a source that served and verified"
    );
    assert_eq!(
        report.not_attempted,
        vec![(
            SourceId::published(Endpoint::url("https://alice.example")),
            NotAttempted::WalkEnded
        )]
    );
}

#[tokio::test]
async fn a_verify_failure_continues_and_is_the_models_outcome() {
    let live = Fake::new(SourceId::live(Endpoint::peer("alice")), served(b"forged"));
    let published = Fake::new(
        SourceId::published(Endpoint::url("https://alice.example")),
        served(b"v2"),
    );
    let mut model = Table::new(&[("https://alice.example", Order::Newer)]);
    model
        .unusable
        .insert("alice".into(), Unusable::Unreadable("signature".into()));
    let report = walk(
        &owned(),
        &declared(),
        Trigger::Need,
        None,
        &[&live, &published],
        &model,
        &Unlimited,
    )
    .await;
    assert_eq!(
        report.attempts[0].outcome,
        AttemptOutcome::Unreadable("signature".into()),
        "live removes a party, not a doubt"
    );
    assert!(matches!(report.outcome, Outcome::Updated { .. }));
}

// ---------------------------------------------------------------------------
// DX §19-1 — the walker never reads a witness; the model sees both sources
// ---------------------------------------------------------------------------

#[tokio::test]
async fn the_walker_never_reads_a_witness() {
    async fn run_with(witness_of: fn(&[u8]) -> Vec<u8>) -> Report<Vec<u8>> {
        let live = Fake::new(
            SourceId::live(Endpoint::peer("alice")),
            Asked::NotServed(NotServed::Unheard),
        );
        let published = Fake::new(
            SourceId::published(Endpoint::url("https://alice.example")),
            served(b"v1"),
        );
        let mirror = Fake::new(SourceId::republisher(Endpoint::peer("bob")), served(b"v2"));
        let mut model = Table::new(&[
            ("https://alice.example", Order::Older),
            ("bob", Order::Newer),
        ]);
        model.witness_of = witness_of;
        let held = held_from(SourceId::live(Endpoint::peer("alice")));
        walk(
            &owned(),
            &declared(),
            Trigger::Need,
            Some(&held),
            &[&live, &published, &mirror],
            &model,
            &Unlimited,
        )
        .await
    }
    let plain = run_with(|b| b.to_vec()).await;
    let noise = run_with(|b| {
        // Bytes no walker could order: a different length and value per call.
        let n = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .subsec_nanos();
        let mut v = n.to_le_bytes().to_vec();
        v.extend(b.iter().rev().map(|x| x ^ 0x5a));
        v
    })
    .await;
    let strip = |r: &Report<Vec<u8>>| match &r.outcome {
        Outcome::Updated {
            value,
            held,
            qualifiers,
        } => (value.clone(), held.from.clone(), qualifiers.clone()),
        other => panic!("not updated: {other:?}"),
    };
    assert_eq!(strip(&plain), strip(&noise));
    assert_eq!(plain.attempts, noise.attempts);
    assert_eq!(plain.not_attempted, noise.not_attempted);
    let witness = |r: &Report<Vec<u8>>| match &r.outcome {
        Outcome::Updated { held, .. } => held.witness.0.clone(),
        _ => unreachable!(),
    };
    assert_eq!(witness(&plain), b"v2".to_vec());
    assert_ne!(
        witness(&noise),
        b"v2".to_vec(),
        "the fixture did not change the witness, so the comparison above proves nothing"
    );
}

#[tokio::test]
async fn the_model_is_handed_both_sources_so_a_source_minted_witness_is_never_compared_blind() {
    let published = Fake::new(
        SourceId::published(Endpoint::url("https://alice.example")),
        served(b"v1"),
    );
    let held = held_from(SourceId::republisher(Endpoint::peer("bob")));
    let model = Table::new(&[("https://alice.example", Order::Same)]);
    let _ = walk(
        &owned(),
        &declared(),
        Trigger::Need,
        Some(&held),
        &[&published],
        &model,
        &Unlimited,
    )
    .await;
    assert_eq!(
        model.compared.borrow().clone(),
        vec![(Some(SourceId::republisher(Endpoint::peer("bob"))), SourceId::published(Endpoint::url("https://alice.example")))],
        "DX §6.3.1a: whether two witnesses are comparable depends on both sources, and only the model may decide"
    );
}

#[tokio::test]
async fn diverged_is_a_disagreement_unless_the_kind_reconciles_a_shared_subject() {
    let held = held_from(SourceId::live(Endpoint::peer("alice")));
    let model = Table::new(&[("bob", Order::Diverged)]);
    let mirror = Fake::new(
        SourceId::republisher(Endpoint::peer("bob")),
        served(b"other"),
    );
    let report = walk(
        &owned(),
        &declared(),
        Trigger::Need,
        Some(&held),
        &[&mirror],
        &model,
        &Unlimited,
    )
    .await;
    let Outcome::Current(q) = report.outcome else {
        panic!("an owned divergence is not an update")
    };
    assert_eq!(
        q.disagreement,
        Some(Disagreement {
            held: Some(SourceId::live(Endpoint::peer("alice"))),
            offered: SourceId::republisher(Endpoint::peer("bob"))
        })
    );

    let mut model = Table::new(&[("bob", Order::Diverged)]);
    model.reconciles = true;
    let shared = Subject {
        authority: Authority::Shared,
        ..owned()
    };
    let mirror = Fake::new(
        SourceId::republisher(Endpoint::peer("bob")),
        served(b"other"),
    );
    let report = walk(
        &shared,
        &declared(),
        Trigger::Need,
        Some(&held),
        &[&mirror],
        &model,
        &Unlimited,
    )
    .await;
    let Outcome::Updated { value, .. } = report.outcome else {
        panic!("a shared divergence the kind reconciles is an update")
    };
    assert_eq!(value.as_deref(), Some(&b"other+merged"[..]));
}

// ---------------------------------------------------------------------------
// DX §6.0.1 — the order has one home
// ---------------------------------------------------------------------------

#[tokio::test]
async fn the_order_is_the_walkers_whatever_the_caller_passed() {
    let mirror = Fake::new(
        SourceId::republisher(Endpoint::peer("bob")),
        Asked::NotServed(NotServed::Unheard),
    );
    let published = Fake::new(
        SourceId::published(Endpoint::url("https://alice.example")),
        Asked::NotServed(NotServed::Unheard),
    );
    let live = Fake::new(
        SourceId::live(Endpoint::peer("alice")),
        Asked::NotServed(NotServed::Unheard),
    );
    let mirror2 = Fake::new(
        SourceId::republisher(Endpoint::peer("carol")),
        Asked::NotServed(NotServed::Unheard),
    );
    let report = walk(
        &owned(),
        &declared(),
        Trigger::Need,
        None,
        &[&mirror, &published, &mirror2, &live],
        &Table::new(&[]),
        &Unlimited,
    )
    .await;
    let order: Vec<String> = report
        .attempts
        .iter()
        .map(|a| a.source.to_string())
        .collect();
    assert_eq!(
        order,
        vec![
            "live:peer:alice",
            "published:https://alice.example",
            "republisher:peer:bob",
            "republisher:peer:carol"
        ]
    );
}

// ---------------------------------------------------------------------------
// DX §6.0, §19-4, FILES A13-1 — why a pass runs decides whether it dials
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_timer_never_dials() {
    // On every transport: a peer reached by dispatch, and a URL fetched with
    // no session. Neither is exempt, declared or not.
    let live = Fake::new(
        SourceId::live(Endpoint::peer("alice")),
        Asked::NotAttempted(NotAttempted::NoOpenLink),
    );
    let published = Fake::new(
        SourceId::published(Endpoint::url("https://alice.example")),
        Asked::NotAttempted(NotAttempted::NoOpenLink),
    );
    let reach = Recorder {
        allow: true,
        ..Default::default()
    };
    let held = held_from(SourceId::published(Endpoint::url("https://alice.example")));
    let report = walk(
        &owned(),
        &declared(),
        Trigger::Timer,
        Some(&held),
        &[&live, &published],
        &Table::new(&[]),
        &reach,
    )
    .await;
    assert_eq!(
        live.dials(),
        vec![DialMode::OpenOnly],
        "a timer ask to a peer is open-only"
    );
    assert_eq!(
        published.dials(),
        vec![DialMode::OpenOnly],
        "a timer ask to a URL is open-only too: no transport is exempt"
    );
    assert!(
        reach.asked.borrow().is_empty() && reach.armed.borrow().is_empty(),
        "a timer pass asks the host nothing and arms nothing"
    );
    assert!(matches!(report.outcome, Outcome::Unavailable));
    assert!(
        !report.looked,
        "a pass that could not look must not read as current"
    );
}

#[tokio::test]
async fn a_leg_is_never_a_transport() {
    // Every leg behind the endpoint it is NOT conventionally given: the writer
    // live at a hosted URL, its publication fetched by dispatch, a republisher
    // that is a static host. The order is still the legs', and an undeclared
    // pass asks the host about every endpoint, URL or peer.
    let republisher = Fake::new(
        SourceId::republisher(Endpoint::url("https://mirror.example/alice")),
        Asked::NotServed(NotServed::Unheard),
    );
    let published = Fake::new(
        SourceId::published(Endpoint::peer("alice")),
        Asked::NotServed(NotServed::Unheard),
    );
    let live = Fake::new(
        SourceId::live(Endpoint::url("https://alice.example/live")),
        Asked::NotServed(NotServed::Unheard),
    );
    let reach = Recorder {
        allow: false,
        ..Default::default()
    };
    let report = walk(
        &owned(),
        &Intent::None,
        Trigger::Need,
        None,
        &[&republisher, &published, &live],
        &Table::new(&[]),
        &reach,
    )
    .await;
    let order: Vec<String> = report
        .attempts
        .iter()
        .map(|a| a.source.to_string())
        .collect();
    assert_eq!(
        order,
        vec![
            "live:https://alice.example/live",
            "published:peer:alice",
            "republisher:https://mirror.example/alice"
        ]
    );
    assert_eq!(
        reach.asked.borrow().clone(),
        vec![
            "https://alice.example/live".to_string(),
            "alice".to_string(),
            "https://mirror.example/alice".to_string()
        ],
        "the host is asked about every endpoint alike"
    );
    for s in [&live, &published, &republisher] {
        assert_eq!(
            s.dials(),
            vec![DialMode::OpenOnly],
            "{}: the host's refusal binds every transport",
            s.id
        );
    }
}

#[tokio::test]
async fn a_declared_trigger_dials_and_no_host_limit_refuses_it() {
    for trigger in [
        Trigger::Startup,
        Trigger::DeclarationChanged,
        Trigger::ConnectionEvent,
        Trigger::Person,
        Trigger::Need,
    ] {
        let live = Fake::new(SourceId::live(Endpoint::peer("alice")), served(b"v1"));
        let reach = Recorder {
            allow: false,
            ..Default::default()
        };
        let _ = walk(
            &owned(),
            &declared(),
            trigger,
            None,
            &[&live],
            &Table::new(&[("alice", Order::Newer)]),
            &reach,
        )
        .await;
        assert_eq!(live.dials(), vec![DialMode::MayDial], "{trigger:?}");
        assert_eq!(
            reach.armed.borrow().clone(),
            vec!["alice".to_string()],
            "{trigger:?}: the host's limit was not lifted"
        );
        assert!(
            reach.asked.borrow().is_empty(),
            "{trigger:?}: a declared dial is not the host's to refuse (A13-1)"
        );
    }
}

#[tokio::test]
async fn an_undeclared_pass_asks_the_host_and_a_refusal_still_uses_an_open_link() {
    for (allow, want) in [(true, DialMode::MayDial), (false, DialMode::OpenOnly)] {
        let live = Fake::new(SourceId::live(Endpoint::peer("alice")), served(b"v1"));
        let reach = Recorder {
            allow,
            ..Default::default()
        };
        let _ = walk(
            &owned(),
            &Intent::None,
            Trigger::Need,
            None,
            &[&live],
            &Table::new(&[("alice", Order::Newer)]),
            &reach,
        )
        .await;
        assert_eq!(live.dials(), vec![want]);
        assert_eq!(reach.asked.borrow().clone(), vec!["alice".to_string()]);
        assert!(reach.armed.borrow().is_empty());
    }
}

// ---------------------------------------------------------------------------
// DX §6.6 — looked; §6.3.4a, §19-3 — a truncated pass resumes and is work left
// ---------------------------------------------------------------------------

#[tokio::test]
async fn could_not_look_is_not_current() {
    let live = Fake::new(
        SourceId::live(Endpoint::peer("alice")),
        Asked::NotAttempted(NotAttempted::NoOpenLink),
    );
    let mirror = Fake::new(
        SourceId::republisher(Endpoint::peer("bob")),
        Asked::NotServed(NotServed::Unheard),
    );
    let held = held_from(SourceId::live(Endpoint::peer("alice")));
    let report = walk(
        &owned(),
        &declared(),
        Trigger::Timer,
        Some(&held),
        &[&live, &mirror],
        &Table::new(&[]),
        &Unlimited,
    )
    .await;
    assert_eq!(report.outcome, Outcome::Unavailable);
    assert!(
        !report.looked,
        "nobody was asked and answered: the pass could not look"
    );

    let live = Fake::new(
        SourceId::live(Endpoint::peer("alice")),
        Asked::NotServed(NotServed::Faulted("503".into())),
    );
    let report = walk(
        &owned(),
        &declared(),
        Trigger::Need,
        Some(&held),
        &[&live],
        &Table::new(&[]),
        &Unlimited,
    )
    .await;
    assert!(
        report.looked,
        "a source that answered with a failure was looked at"
    );
}

#[tokio::test]
async fn a_truncated_answer_says_where_it_resumes_and_is_work_left() {
    let cursor = Resume(b"after:files/0999".to_vec());
    let live = Fake::new(
        SourceId::live(Endpoint::peer("alice")),
        Asked::Answered {
            raw: b"v2-prefix".to_vec(),
            resume: Some(cursor.clone()),
        },
    );
    let held = held_from(SourceId::live(Endpoint::peer("alice")));
    let report = walk(
        &owned(),
        &declared(),
        Trigger::Need,
        Some(&held),
        &[&live],
        &Table::new(&[("alice", Order::Newer)]),
        &Unlimited,
    )
    .await;
    let Outcome::Updated { qualifiers, .. } = &report.outcome else {
        panic!("not updated")
    };
    assert_eq!(
        qualifiers.truncated,
        Some(cursor.clone()),
        "a truncation carries its resumption point (DX §19-3)"
    );
    assert_eq!(report.attempts[0].resume, Some(cursor.clone()));
    assert!(
        report.work_left(),
        "a truncated pass is never backed off (DX §6.3.4a)"
    );

    // And the next pass hands it back to the same source.
    let live = Fake::new(SourceId::live(Endpoint::peer("alice")), served(b"v2"));
    let resumes = BTreeMap::from([(SourceId::live(Endpoint::peer("alice")), cursor.clone())]);
    let dyns: Vec<&dyn Source<Vec<u8>>> = vec![&live];
    let report = ensure_current(
        &owned(),
        &declared(),
        Trigger::Need,
        Some(&held),
        &dyns,
        &resumes,
        &Table::new(&[("alice", Order::Newer)]),
        &Unlimited,
    )
    .await;
    assert_eq!(live.asked.borrow()[0].1, Some(cursor));
    assert!(!report.work_left());
}
