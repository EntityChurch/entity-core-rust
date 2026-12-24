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

/// ⛔ **A share that has not marked yet is not a settlement** (`B-371`'s leg, 12-12). Both
/// merge the pair into one head; B's flag is not up yet when A reads it (here B's share is put
/// back to exactly that state: nothing open, no settlement named). A must keep its conflict:
/// nobody chose. **Falsify:** accept a share with no `settled_at` in `carry_their_settlement`
/// (red: A's conflict is resolved with nobody having chosen).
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
