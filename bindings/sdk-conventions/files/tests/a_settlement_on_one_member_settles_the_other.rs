//! ⭐ **One person settles a conflict both members hold, and the other member
//! has it settled by the version** (entity-browser-rust `B-370`;
//! `EXTENSION-REVISION` 4.0 §2.2; FILES A20-2).
//!
//! Two members of one folder on *Let me choose*, each pulling the other. Both
//! edit `notes.txt` and both pull at once, as two browsers' doorbells do, so
//! **both** merge the pair and both hold its record. B's person picks. Under 3.21
//! a pick that kept the side already bound was a version that said nothing, and
//! this crate carried the choice off B's share. Under 4.0 every pick is a write
//! to the path (§2.2: *accept what is shown* removes the record), so A's pull
//! of B's version closes A's conflict and nothing is carried.
//!
//! Both arms run: B keeps what the folder shows, and B takes the other edit,
//! which under *Let me choose* the folder shows nowhere, so it is bound at the
//! path ([`folder_sync::resolve`]). **Falsify:** resolve *keep theirs* through
//! `system/revision:resolve` only (red: `404 resolved_not_found`).
//!
//! And the converse: a member that took our conflicted merge **without
//! choosing** holds the same record, so ours stays open, and no share settles
//! anything.

mod common;

use common::{bound, edit, open_conflicts, says_unsettled, sync, two, NAME};
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_files::folder_sync::{self, Hold, Side};
use entity_sdk_files::person_files::{self, PullOutcome};

/// Which arm one run took: did B's settlement rebind `notes.txt`?
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Arm {
    Rebinds,
    KeepsTheBoundSide,
}

/// `B-370`, once: both edit, both pull at once, B picks `side`, A pulls B.
async fn race_once(seed: u8, variant: u8, side: Side) -> Arm {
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
    folder_sync::resolve(
        bd,
        folder,
        std::slice::from_ref(&t.pa),
        &on_b[0],
        side,
        "conflict copy",
    )
    .await
    .unwrap_or_else(|e| panic!("B's {side:?}: {e}"));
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
    for variant in 0u8..4 {
        let side = if variant % 2 == 0 {
            Side::Ours
        } else {
            Side::Theirs
        };
        arms.insert(race_once(40 + variant * 2, variant, side).await);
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

/// ⛔ **A share is not a settlement** (`B-371`'s leg, 12-12). Both merge the pair into one
/// head; B's share is put to *nothing open, no settlement named*. A must keep its conflict:
/// nobody chose, and since 4.0 only a version settles one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_share_that_has_not_marked_yet_settles_nothing() {
    use entity_sdk_convention::app_paths::{self, CONVENTION_NS};
    use entity_sdk_files::share::{self, Share};
    let t = two(80).await;
    let (ad, bd, folder) = (&t.a, &t.b, t.folder.as_str());
    edit(ad, folder, b"A's edit").await;
    edit(bd, folder, b"B's edit").await;
    let (at_a, at_b) = tokio::join!(
        sync(ad, folder, &t.pb, Hold::Respect),
        sync(bd, folder, &t.pa, Hold::Respect)
    );
    assert!(
        at_a.conflicts == [NAME] && at_b.conflicts == [NAME],
        "fixture: the two pulls did not overlap: A<-B {:?} | B<-A {:?}",
        at_a.pull,
        at_b.pull
    );
    // B's flag, as A could read it in the window: down, and no settlement named.
    let path = app_paths::share_path(CONVENTION_NS, &t.pb, &Share::folder_share_id(&t.pb, folder));
    let mine = share::decode_share(
        &person_files::read_own_entity(bd, &path)
            .await
            .unwrap()
            .unwrap(),
        &t.pb,
    )
    .unwrap();
    bd.put(
        path,
        share::share_entity(&mine.with_unsettled(false).with_settled_at(None)).unwrap(),
    )
    .await
    .unwrap();

    let again = sync(ad, folder, &t.pb, Hold::Respect).await;
    assert!(
        matches!(&again.pull, PullOutcome::NothingToBringOver { status } if status == "already_in_sync")
            || matches!(&again.pull, PullOutcome::Merged { status, .. } if status == "fast_forward"),
        "fixture: A is not at B's head, so the carry is not reached: {:?}",
        again.pull
    );
    assert_eq!(
        open_conflicts(ad, folder).await.len(),
        1,
        "A carried a settlement nobody made"
    );
}
