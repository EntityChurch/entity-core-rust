//! ⭐ **The later edit keeps the file's name** (FILES A-D6-5 `[MUST]`, FILES
//! Amendment 17; kept-version §3r.1; FOLLOWING Am. 5; arch `-11-q` `BR-11q-1`,
//! entity-browser-rust `B-365`).
//!
//! Since FILES Amendment 14 a file's time is in its declaration beside the
//! entry, so `keep_both_order: "modified_at"` read off the entry was a no-op
//! (measured 12-11 (d): on = off in 8 / 8 real merges). The folder's rule record
//! now carries the order **and where to read it** (`.folder/declared/`), and no
//! host passes either per call.
//!
//! Real merges, two peers over in-memory transports: both edit `notes.txt`, F's
//! pull keeps both, and the edit with the later `modified_at` keeps
//! `notes.txt`. Every byte variant runs with the times both ways round, so for
//! one of the two the hash order alone puts the other edit at the name.
//! **Falsify:** drop the two fields from `MergeRule::to_record` (red: in each
//! variant one assignment keeps the earlier edit at the name).
//!
//! And a folder made before Amendment 17 carries the rule record without the
//! order: `ensure_rule_record` rewrites its own shape, and nothing else.
//! **Falsify:** return early on any bound record (red: the old record stays).

use std::sync::Arc;

use entity_peer::transport::{Connector, MemoryConnector, MemoryListener, MemoryTransportRegistry};
use entity_peer::PeerConfig;
use entity_sdk::{PeerContext, PeerContextBuilder};
use entity_sdk_convention::app_paths::{self, CONVENTION_NS};
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_files::folder_sync::{self, Hold, SyncReport};
use entity_sdk_files::share::{self, AudienceMember, Share};
use entity_sdk_files::{members, person_files};

const NAME: &str = "notes.txt";

fn peer(seed: u8, dials: &Arc<MemoryTransportRegistry>) -> Arc<PeerContext> {
    let ctx = Arc::new(
        PeerContextBuilder::new()
            .keypair(entity_crypto::Keypair::from_seed([seed; 32]))
            .config(PeerConfig {
                debug_open_grants: false,
                ..PeerConfig::default()
            })
            .connector(Arc::new(MemoryConnector::new(dials.clone())) as Arc<dyn Connector>)
            .build()
            .expect("the peer builds"),
    );
    ctx.start_engines();
    ctx
}

fn listen(
    ctx: &Arc<PeerContext>,
    on: &Arc<MemoryTransportRegistry>,
) -> tokio::task::JoinHandle<()> {
    let listener = MemoryListener::bind(ctx.peer_id().to_string(), on.clone()).expect("bind");
    let serving = ctx.serve(listener);
    tokio::spawn(async move {
        let _ = serving.await;
    })
}

/// H: a folder holding `notes.txt`, its bytes served, shared with `with`, on
/// the folder's default rule (`keep-both`). The handler stays registered while
/// its registration is held.
async fn holder(
    h: &Arc<PeerContext>,
    with: &str,
) -> (String, entity_sdk::register_handler::RegisteredHandler) {
    let pid = h.peer_id().to_string();
    let files = entity_sdk_files_handler::install_on(h, &pid)
        .await
        .expect("app/files registers");
    let d = DispatchHandle::Direct(h.clone());
    let made = person_files::create_folder(&d, "Notes")
        .await
        .expect("a folder");
    person_files::place_bytes(&d, &made.id, NAME, b"from H", None, None, None)
        .await
        .expect("placed");
    let now = share::now_epoch_ms();
    let s = Share::folder(
        &pid,
        &made.id,
        "Notes",
        vec![AudienceMember::direct(with, now)],
        now,
    )
    .with_versions(true);
    d.put(
        app_paths::share_path(CONVENTION_NS, &pid, &s.id()),
        share::share_entity(&s).expect("encodes"),
    )
    .await
    .expect("the share is written");
    for _ in 0..4 {
        let _ = share::reconcile::reconcile_pass(&d, &pid).await;
    }
    (made.id, files)
}

/// F keeps H's folder, H's address recorded so F's pull can dial it.
async fn keep(f: &Arc<PeerContext>, h_pid: &str, folder: &str) {
    let d = DispatchHandle::Direct(f.clone());
    let hex = entity_crypto::PeerId::from(h_pid)
        .identity_hex_local()
        .expect("an identity-form id");
    let path = format!("/{}/system/peer/transport/{hex}/primary", f.peer_id());
    let profile = entity_peer::transport_profile::TcpProfileData::for_local_listener_no_clock(
        h_pid,
        format!("memory://{h_pid}"),
    );
    d.put(path, profile.to_entity())
        .await
        .expect("H's address is recorded at F");
    members::add_member(&d, folder, h_pid, "Notes")
        .await
        .expect("F keeps the folder");
}

async fn sync(fd: &DispatchHandle, folder: &str, h_pid: &str) -> SyncReport {
    let renew = fd.renew(h_pid.to_string());
    folder_sync::sync_member(
        fd,
        folder,
        h_pid,
        async move { renew.await.map_err(|e| e.to_string()) },
        Hold::Respect,
    )
    .await
}

async fn edit(d: &DispatchHandle, folder: &str, bytes: &[u8], at: u64) -> entity_hash::Hash {
    let bound = person_files::read_own_folder(d, folder)
        .await
        .expect("listed")
        .files
        .into_iter()
        .find(|f| f.rel == NAME)
        .map(|f| f.record);
    person_files::place_bytes(d, folder, NAME, bytes, None, Some(at), bound.as_ref())
        .await
        .expect("edited")
        .content
}

/// One real merge: H and F each edit `notes.txt` (H at `h_at`, F at `f_at`),
/// F pulls. Answers what is at the name and what is in the copy.
async fn merge_once(
    seed: u8,
    h_bytes: &[u8],
    f_bytes: &[u8],
    h_at: u64,
    f_at: u64,
) -> (
    entity_hash::Hash,
    entity_hash::Hash,
    entity_hash::Hash,
    entity_hash::Hash,
) {
    let to_h = MemoryTransportRegistry::new();
    let to_f = MemoryTransportRegistry::new();
    let h = peer(seed, &to_f);
    let f = peer(seed + 1, &to_h);
    let (h_pid, f_pid) = (h.peer_id().to_string(), f.peer_id().to_string());
    let _h_listens = listen(&h, &to_h);
    let (folder, _files) = holder(&h, &f_pid).await;
    keep(&f, &h_pid, &folder).await;
    let (hd, fd) = (
        DispatchHandle::Direct(h.clone()),
        DispatchHandle::Direct(f.clone()),
    );
    let joined = sync(&fd, &folder, &h_pid).await;
    assert!(joined.kept(), "F's first run: {joined:?}");

    let h_edit = edit(&hd, &folder, h_bytes, h_at).await;
    let f_edit = edit(&fd, &folder, f_bytes, f_at).await;
    let both = sync(&fd, &folder, &h_pid).await;
    // FILES A20-1: keep-both leaves the conflict open, the copy beside the name.
    assert!(
        both.current() && both.conflicts == [NAME],
        "keep-both did not leave notes.txt open, or did not merge: {both:?}"
    );
    let listed = person_files::read_own_folder(&fd, &folder)
        .await
        .expect("listed")
        .files;
    let at = |want: &dyn Fn(&str) -> bool| {
        listed
            .iter()
            .find(|f| want(&f.rel))
            .map(|f| f.record.content)
            .unwrap_or_else(|| {
                panic!(
                    "F does not hold notes.txt and its copy: {:?}",
                    listed.iter().map(|f| &f.rel).collect::<Vec<_>>()
                )
            })
    };
    let named = at(&|rel| rel == NAME);
    let copy = at(&|rel| person_files::keep_both_original(rel).as_deref() == Some(NAME));
    (named, copy, h_edit, f_edit)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_later_edit_keeps_the_name_whichever_way_the_hash_order_falls() {
    const EARLY: u64 = 1_765_400_000_000;
    const LATE: u64 = EARLY + 60_000;
    let mut by_hash_alone = std::collections::BTreeSet::new();
    for variant in 0u8..4 {
        let h_bytes = format!("H's edit, variant {variant}");
        let f_bytes = format!("F's edit, variant {variant}");
        for (arm, (h_at, f_at)) in [(EARLY, LATE), (LATE, EARLY)].into_iter().enumerate() {
            let seed = 20 + variant * 4 + arm as u8 * 2;
            let (named, copy, h_edit, f_edit) =
                merge_once(seed, h_bytes.as_bytes(), f_bytes.as_bytes(), h_at, f_at).await;
            let (later, earlier, who) = if h_at > f_at {
                (h_edit, f_edit, "H")
            } else {
                (f_edit, h_edit, "F")
            };
            assert_eq!(
                (named, copy),
                (later, earlier),
                "variant {variant}: {who}'s edit is the later one and does not keep {NAME}"
            );
            // What the hash order alone would have put at the name.
            by_hash_alone.insert(h_edit.min(f_edit) == later);
        }
    }
    assert_eq!(
        by_hash_alone.len(),
        2,
        "fixture: every arm agreed with the hash order, so none tested the order"
    );
}

/// The record as a folder made before FILES Amendment 17 holds it, spelled the
/// way that writer spelled it (not through `MergeRule`).
fn old_record(strategy: &str) -> entity_entity::Entity {
    use entity_ecf::{text, Value};
    let entry = |pattern: &str, strategy: &str, deletion: Option<&str>| {
        let mut m = vec![
            (text("pattern"), text(pattern)),
            (text("strategy"), text(strategy)),
        ];
        if let Some(d) = deletion {
            m.push((text("deletion_resolution"), text(d)));
        }
        Value::Map(m)
    };
    let value = Value::Map(vec![
        (
            text("rules"),
            Value::Array(vec![
                entry(".folder", "keep-both", None),
                entry(".merge-rule", "keep-both", None),
                entry("*", strategy, Some("preserve-on-conflict")),
            ]),
        ),
        (
            text("keep_both_fields"),
            Value::Array(vec![text("content")]),
        ),
    ]);
    entity_entity::Entity::new("system/revision/merge-rule", entity_ecf::to_ecf(&value)).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_folder_made_before_amendment_17_is_given_the_order_and_nothing_else_is_rewritten() {
    let dials = MemoryTransportRegistry::new();
    let p = peer(90, &dials);
    let pid = p.peer_id().to_string();
    let d = DispatchHandle::Direct(p.clone());
    let made = person_files::create_folder(&d, "Old")
        .await
        .expect("a folder");
    let at = person_files::merge_rule_path(&pid, &made.id);
    let bound = || async {
        person_files::read_own_entity(&d, &at)
            .await
            .ok()
            .flatten()
            .map(|e| e.content_hash)
    };

    assert_eq!(
        bound().await,
        Some(
            person_files::MergeRule::keep_both()
                .to_record()
                .unwrap()
                .content_hash
        ),
        "a new folder's first version does not carry A17-1's record"
    );
    assert!(
        !person_files::ensure_rule_record(&d, &made.id)
            .await
            .unwrap(),
        "an ordered record is rewritten"
    );

    for (strategy, rule) in [
        ("keep-both", person_files::MergeRule::keep_both()),
        ("three-way", person_files::MergeRule::choose()),
    ] {
        d.put(at.clone(), old_record(strategy))
            .await
            .expect("the old record");
        assert!(
            person_files::ensure_rule_record(&d, &made.id)
                .await
                .unwrap(),
            "{strategy}: not rewritten"
        );
        assert_eq!(
            bound().await,
            Some(rule.to_record().unwrap().content_hash),
            "{strategy}: the old record was not given the order, or lost its rule"
        );
    }

    // A record this convention did not write (here: every field kept twice) stays.
    let mut theirs = old_record("keep-both");
    theirs = entity_entity::Entity::new(&theirs.entity_type, {
        let mut v: entity_ecf::Value = ciborium::from_reader(theirs.data.as_slice()).unwrap();
        if let entity_ecf::Value::Map(m) = &mut v {
            m.retain(|(k, _)| k.as_text() != Some("keep_both_fields"));
        }
        entity_ecf::to_ecf(&v)
    })
    .unwrap();
    d.put(at.clone(), theirs.clone())
        .await
        .expect("a hand-written record");
    assert!(
        !person_files::ensure_rule_record(&d, &made.id)
            .await
            .unwrap(),
        "a record not of our shape was rewritten"
    );
    assert_eq!(bound().await, Some(theirs.content_hash));
}
