//! ⭐ **One person settles a conflict both members hold, and the other member
//! carries it** (entity-browser-rust `B-370`; core-rust `-11-j` `CR-11j-1`;
//! kept-version §3f.1, §3f.2, §3g.3).
//!
//! Two members of one folder on *Let me choose*, each pulling the other. Both
//! edit `notes.txt` and both pull at once, as two browsers' doorbells do, so
//! **both** merge the pair and both record the conflict. B's person keeps its own.
//! When B's version rebinds `notes.txt`, A's fast-forward settles A's record
//! (§3f.2, the kernel's). When it keeps the side the merge already bound, no
//! version says so (§3f.1), and only B's share, which now says *settled*, does:
//! [`folder_sync`] carries the choice. Before this, A's record stayed, A's share
//! said *unsettled* for good, and B held every pull from A.
//!
//! Every variant runs until both arms have happened (the arm is two hashes'
//! order). **Falsify:** drop `carry_their_settlement`'s call (red: in the arm
//! that keeps the bound side, A still holds its conflict).
//!
//! And the converse: a member that took our conflicted merge **without
//! choosing** says nothing about our conflict, so ours stays. **Falsify:** run
//! without §3f.2's first sentence (core-rust `ff-records-own-conflict`): the
//! follower records nothing, its share says *settled*, and our conflict is
//! resolved with nobody having chosen (red).

use std::sync::Arc;

use entity_peer::transport::{Connector, MemoryConnector, MemoryListener, MemoryTransportRegistry};
use entity_peer::PeerConfig;
use entity_sdk::{PeerContext, PeerContextBuilder};
use entity_sdk_convention::app_paths::{self, CONVENTION_NS};
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_files::folder_sync::{self, Conflict, Hold, Side, SyncReport};
use entity_sdk_files::members;
use entity_sdk_files::person_files::{self, PullOutcome};
use entity_sdk_files::share::{self, AudienceMember, Share};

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

/// `at` records `other`'s address and keeps the folder with it.
async fn keep(at: &Arc<PeerContext>, other: &str, folder: &str) {
    let d = DispatchHandle::Direct(at.clone());
    let hex = entity_crypto::PeerId::from(other)
        .identity_hex_local()
        .expect("an identity-form id");
    let path = format!("/{}/system/peer/transport/{hex}/primary", at.peer_id());
    let profile = entity_peer::transport_profile::TcpProfileData::for_local_listener_no_clock(
        other,
        format!("memory://{other}"),
    );
    d.put(path, profile.to_entity())
        .await
        .expect("the address is recorded");
    members::add_member(&d, folder, other, "Notes")
        .await
        .expect("the folder is kept");
}

async fn sync(d: &DispatchHandle, folder: &str, remote: &str, hold: Hold) -> SyncReport {
    let renew = d.renew(remote.to_string());
    folder_sync::sync_member(
        d,
        folder,
        remote,
        async move { renew.await.map_err(|e| e.to_string()) },
        hold,
    )
    .await
}

async fn edit(d: &DispatchHandle, folder: &str, bytes: &[u8]) -> entity_hash::Hash {
    let bound = person_files::read_own_folder(d, folder)
        .await
        .expect("listed")
        .files
        .into_iter()
        .find(|f| f.rel == NAME)
        .map(|f| f.record);
    person_files::place_bytes(d, folder, NAME, bytes, None, None, bound.as_ref())
        .await
        .expect("edited")
        .content
}

async fn open_conflicts(d: &DispatchHandle, folder: &str) -> Vec<Conflict> {
    let me = d.local_peer_id();
    let prefix = folder_sync::conflicts_prefix(&me, folder);
    let mut out = Vec::new();
    for key in person_files::list_keys(d, None, &prefix)
        .await
        .expect("the conflicts list")
        .into_iter()
        .filter(|k| !k.is_empty() && !folder_sync::is_record(k))
    {
        let entity = person_files::read_own_entity(d, &format!("{prefix}{key}"))
            .await
            .expect("read")
            .expect("the conflict");
        let record = entity_sdk::RevisionConflict::decode(&entity).expect("a conflict");
        let sides = record.caller_sides("deterministic");
        out.push(Conflict {
            path: key,
            ours: sides.mine,
            theirs: sides.theirs,
            prefix: person_files::folder_prefix(&me, folder),
            ours_version: record.version_local,
            theirs_version: record.version_remote,
        });
    }
    out
}

async fn says_unsettled(d: &DispatchHandle, folder: &str) -> bool {
    let me = d.local_peer_id();
    let path = app_paths::share_path(CONVENTION_NS, &me, &Share::folder_share_id(&me, folder));
    let entity = person_files::read_own_entity(d, &path)
        .await
        .expect("read")
        .expect("this member's share of the folder");
    share::decode_share(&entity, &me)
        .expect("a share")
        .unsettled
}

async fn bound(d: &DispatchHandle, folder: &str) -> Option<entity_hash::Hash> {
    person_files::read_own_entity(
        d,
        &person_files::file_path(&d.local_peer_id(), folder, NAME),
    )
    .await
    .expect("read")
    .map(|e| e.content_hash)
}

/// Two members, A and B, of one *Let me choose* folder holding `notes.txt`,
/// each keeping it with the other, in step.
struct Two {
    a: DispatchHandle,
    b: DispatchHandle,
    pa: String,
    pb: String,
    folder: String,
    _held: (
        entity_sdk::register_handler::RegisteredHandler,
        entity_sdk::register_handler::RegisteredHandler,
        tokio::task::JoinHandle<()>,
        tokio::task::JoinHandle<()>,
    ),
}

async fn two(seed: u8) -> Two {
    let reg = MemoryTransportRegistry::new();
    let (a, b) = (peer(seed, &reg), peer(seed + 1, &reg));
    let (pa, pb) = (a.peer_id().to_string(), b.peer_id().to_string());
    let held = (
        entity_sdk_files_handler::install_on(&a, &pa)
            .await
            .expect("A serves app/files"),
        entity_sdk_files_handler::install_on(&b, &pb)
            .await
            .expect("B serves app/files"),
        listen(&a, &reg),
        listen(&b, &reg),
    );
    let (ad, bd) = (
        DispatchHandle::Direct(a.clone()),
        DispatchHandle::Direct(b.clone()),
    );
    let made = person_files::create_folder(&ad, "Notes")
        .await
        .expect("a folder");
    ad.put(
        person_files::merge_rule_path(&pa, &made.id),
        person_files::MergeRule::choose()
            .to_record()
            .expect("the rule"),
    )
    .await
    .expect("Let me choose");
    person_files::place_bytes(&ad, &made.id, NAME, b"from A", None, None, None)
        .await
        .expect("placed");
    let now = share::now_epoch_ms();
    let s = Share::folder(
        &pa,
        &made.id,
        "Notes",
        vec![AudienceMember::direct(&pb, now)],
        now,
    )
    .with_versions(true);
    ad.put(
        app_paths::share_path(CONVENTION_NS, &pa, &s.id()),
        share::share_entity(&s).expect("encodes"),
    )
    .await
    .expect("A shares the folder");
    keep(&b, &pa, &made.id).await;
    keep(&a, &pb, &made.id).await;
    for _ in 0..4 {
        let _ = share::reconcile::reconcile_pass(&ad, &pa).await;
        let _ = share::reconcile::reconcile_pass(&bd, &pb).await;
    }
    let joined = sync(&bd, &made.id, &pa, Hold::Respect).await;
    assert!(joined.kept(), "B's first run: {joined:?}");
    let back = sync(&ad, &made.id, &pb, Hold::Respect).await;
    assert!(back.current(), "A's first run from B: {back:?}");
    Two {
        a: ad,
        b: bd,
        pa,
        pb,
        folder: made.id,
        _held: held,
    }
}

/// Which arm one run took: did B's settlement rebind `notes.txt`?
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Arm {
    Rebinds,
    KeepsTheBoundSide,
}

/// `B-370`, once: both edit, both pull at once, B keeps its own, A pulls B.
async fn race_once(seed: u8, variant: u8) -> Arm {
    let t = two(seed).await;
    let (ad, bd, folder) = (&t.a, &t.b, t.folder.as_str());
    edit(
        ad,
        folder,
        format!("A's edit, variant {variant}").as_bytes(),
    )
    .await;
    edit(
        bd,
        folder,
        format!("B's edit, variant {variant}").as_bytes(),
    )
    .await;

    // The two doorbells: each pull reads the other's share before either
    // writes *unsettled*, and the other's head before either merges.
    let (at_a, at_b) = tokio::join!(
        sync(ad, folder, &t.pb, Hold::Respect),
        sync(bd, folder, &t.pa, Hold::Respect)
    );
    assert!(
        at_a.conflicts == [NAME] && at_b.conflicts == [NAME],
        "fixture: the two pulls did not overlap, so this is not B-370's shape: A<-B {:?} | B<-A {:?}",
        at_a.pull,
        at_b.pull
    );
    assert!(says_unsettled(ad, folder).await && says_unsettled(bd, folder).await);
    let merged_binds = bound(bd, folder).await;
    assert_eq!(
        bound(ad, folder).await,
        merged_binds,
        "the two merges bound different sides"
    );

    let on_b = open_conflicts(bd, folder).await;
    assert_eq!(on_b.len(), 1, "{on_b:?}");
    // *Keep mine*, not the browsers' *keep both*: both bind B's side at the
    // name, and keeping both must also fetch A's side, which A stopped serving
    // the moment its own merge displaced it (`A-23b-1`; timing, not this row).
    folder_sync::resolve(
        bd,
        folder,
        std::slice::from_ref(&t.pa),
        &on_b[0],
        Side::Ours,
        "conflict copy",
    )
    .await
    .expect("B keeps its own");
    assert!(
        !says_unsettled(bd, folder).await,
        "B settled and still says unsettled"
    );
    let arm = if bound(bd, folder).await == merged_binds {
        Arm::KeepsTheBoundSide
    } else {
        Arm::Rebinds
    };

    let a_from_b = sync(ad, folder, &t.pb, Hold::Respect).await;
    assert!(a_from_b.kept(), "{arm:?}: A's pull from B: {a_from_b:?}");
    assert_eq!(
        open_conflicts(ad, folder).await,
        Vec::new(),
        "{arm:?}: B settled, and A still holds the conflict"
    );
    assert!(
        !says_unsettled(ad, folder).await,
        "{arm:?}: A's share still says unsettled"
    );
    let b_from_a = sync(bd, folder, &t.pa, Hold::Respect).await;
    assert!(
        b_from_a.current() && !matches!(b_from_a.pull, PullOutcome::Held(_)),
        "{arm:?}: B still holds its pulls from A: {b_from_a:?}"
    );
    let names = |d: &DispatchHandle| {
        let d = d.clone();
        let folder = folder.to_string();
        async move {
            let mut n: Vec<String> = person_files::read_own_folder(&d, &folder)
                .await
                .expect("listed")
                .files
                .into_iter()
                .map(|f| f.rel)
                .collect();
            n.sort();
            n
        }
    };
    assert_eq!(
        names(ad).await,
        names(bd).await,
        "{arm:?}: the two copies differ"
    );
    assert_eq!(bound(ad, folder).await, bound(bd, folder).await, "{arm:?}");
    arm
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_settlement_on_one_member_settles_the_conflict_both_recorded() {
    let mut arms = std::collections::BTreeSet::new();
    for variant in 0u8..6 {
        arms.insert(race_once(40 + variant * 2, variant).await);
        if arms.len() == 2 && variant >= 3 {
            break;
        }
    }
    assert_eq!(
        arms.len(),
        2,
        "fixture: every run took one arm ({arms:?}), so one of the two was not tested"
    );
}

/// The converse: B merges and conflicts; A takes B's head anyway (the person's
/// escape) and chooses nothing; B pulls A. A's share must not read as a choice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_member_that_followed_our_merge_without_choosing_settles_nothing() {
    let t = two(70).await;
    let (ad, bd, folder) = (&t.a, &t.b, t.folder.as_str());
    edit(ad, folder, b"A's edit").await;
    edit(bd, folder, b"B's edit").await;
    let at_b = sync(bd, folder, &t.pa, Hold::Respect).await;
    assert_eq!(at_b.conflicts, [NAME], "{:?}", at_b.pull);
    let taken = sync(ad, folder, &t.pb, Hold::TakeAnyway).await;
    assert!(
        matches!(&taken.pull, PullOutcome::Merged { status, .. } if status == "fast_forward"),
        "A did not follow B's merge: {:?}",
        taken.pull
    );
    let _ = sync(bd, folder, &t.pa, Hold::Respect).await;
    assert_eq!(
        open_conflicts(bd, folder).await.len(),
        1,
        "B's conflict was settled, and nobody chose"
    );
    assert!(says_unsettled(bd, folder).await);
}
