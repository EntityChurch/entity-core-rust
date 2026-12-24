//! ⭐ **`FILES-CONFLICT-ON-EVERY-DEVICE-1`** (FILES A20-2; `EXTENSION-REVISION` 4.0 §2.2).
//!
//! One file edited on two devices while out of touch, then each pulls the other and a third
//! pulls either: all three show the same kept copy, and deleting it on any one closes the
//! conflict on all three after their next pull.
//!
//! Three members over in-memory transports, on the folder's default rule (`keep-both`). Every
//! sync is [`Hold::Respect`], the browsers' default: since 4.0 no sync holds its pull for an
//! open conflict, because a conflict is a record in the version and a hold would keep the
//! second and third device from ever showing it. **Falsify:** hold a pull while the remote's
//! share says *unsettled*, as 3.21's `B-136` §3 did (red: B's pull from A is held).

mod common;

use common::{keep, listen, peer, NAME};
use entity_peer::transport::MemoryTransportRegistry;
use entity_sdk_convention::app_paths::{self, CONVENTION_NS};
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_files::folder_sync::{self, Hold, SyncReport};
use entity_sdk_files::person_files;
use entity_sdk_files::share::{self, AudienceMember, Share};

async fn sync(d: &DispatchHandle, folder: &str, remote: &str) -> SyncReport {
    common::sync(d, folder, remote, Hold::Respect).await
}

async fn names(d: &DispatchHandle, folder: &str) -> Vec<String> {
    let mut n: Vec<String> = person_files::read_own_folder(d, folder)
        .await
        .expect("listed")
        .files
        .into_iter()
        .map(|f| f.rel)
        .collect();
    n.sort();
    n
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_conflict_shows_on_every_device_and_one_deletion_closes_it_everywhere() {
    let reg = MemoryTransportRegistry::new();
    let (a, b, c) = (peer(150, &reg), peer(151, &reg), peer(152, &reg));
    let (pa, pb, pc) = (
        a.peer_id().to_string(),
        b.peer_id().to_string(),
        c.peer_id().to_string(),
    );
    let _held = (
        entity_sdk_files_handler::install_on(&a, &pa)
            .await
            .expect("A serves app/files"),
        entity_sdk_files_handler::install_on(&b, &pb)
            .await
            .expect("B serves app/files"),
        entity_sdk_files_handler::install_on(&c, &pc)
            .await
            .expect("C serves app/files"),
        listen(&a, &reg),
        listen(&b, &reg),
        listen(&c, &reg),
    );
    let (ad, bd, cd) = (
        DispatchHandle::Direct(a.clone()),
        DispatchHandle::Direct(b.clone()),
        DispatchHandle::Direct(c.clone()),
    );
    // A's folder on its default rule, shared with B and C.
    let folder = person_files::create_folder(&ad, "Notes")
        .await
        .expect("a folder")
        .id;
    person_files::place_bytes(&ad, &folder, NAME, b"from A", None, None, None)
        .await
        .expect("placed");
    let now = share::now_epoch_ms();
    let s = Share::folder(
        &pa,
        &folder,
        "Notes",
        vec![
            AudienceMember::direct(&pb, now),
            AudienceMember::direct(&pc, now),
        ],
        now,
    )
    .with_versions(true);
    ad.put(
        app_paths::share_path(CONVENTION_NS, &pa, &s.id()),
        share::share_entity(&s).expect("encodes"),
    )
    .await
    .expect("A shares the folder");
    keep(&b, &pa, &folder).await;
    keep(&c, &pa, &folder).await;
    keep(&a, &pb, &folder).await;
    for _ in 0..4 {
        let _ = share::reconcile::reconcile_pass(&ad, &pa).await;
        let _ = share::reconcile::reconcile_pass(&bd, &pb).await;
        let _ = share::reconcile::reconcile_pass(&cd, &pc).await;
    }
    assert!(sync(&bd, &folder, &pa).await.kept(), "B's first run");
    assert!(
        sync(&ad, &folder, &pb).await.current(),
        "A's first run from B"
    );
    assert!(sync(&cd, &folder, &pa).await.kept(), "C's first run");

    // ── A and B each edit notes.txt while out of touch; each pulls the other.
    let at = |d: &DispatchHandle| {
        let (d, folder) = (d.clone(), folder.clone());
        async move {
            person_files::read_own_folder(&d, &folder)
                .await
                .expect("listed")
                .files
                .into_iter()
                .find(|f| f.rel == NAME)
                .map(|f| f.record)
        }
    };
    let bound_a = at(&ad).await;
    person_files::place_bytes(
        &ad,
        &folder,
        NAME,
        b"A's edit",
        None,
        None,
        bound_a.as_ref(),
    )
    .await
    .expect("A edits");
    let bound_b = at(&bd).await;
    person_files::place_bytes(
        &bd,
        &folder,
        NAME,
        b"B's edit",
        None,
        None,
        bound_b.as_ref(),
    )
    .await
    .expect("B edits");
    let a_from_b = sync(&ad, &folder, &pb).await;
    assert_eq!(a_from_b.conflicts, [NAME], "A's pull of B: {a_from_b:?}");
    let b_from_a = sync(&bd, &folder, &pa).await;
    assert!(
        b_from_a.current(),
        "B's pull of A, whose conflict is open, did not land: {b_from_a:?}"
    );
    // ── C, the third, pulls either.
    let c_from_a = sync(&cd, &folder, &pa).await;
    assert!(c_from_a.current(), "C's pull of A: {c_from_a:?}");

    let shown = names(&ad, &folder).await;
    assert_eq!(
        shown.len(),
        2,
        "A shows notes.txt and one kept copy: {shown:?}"
    );
    let copy = shown
        .iter()
        .find(|n| person_files::keep_both_original(n).as_deref() == Some(NAME))
        .unwrap_or_else(|| panic!("no kept copy of notes.txt: {shown:?}"))
        .clone();
    for (who, d) in [("A", &ad), ("B", &bd), ("C", &cd)] {
        assert_eq!(
            names(d, &folder).await,
            shown,
            "{who} shows other files than A"
        );
        let open = folder_sync::open_conflicts(d, &folder).await;
        assert_eq!(
            open.iter().map(|c| c.path.as_str()).collect::<Vec<_>>(),
            [NAME],
            "{who} does not show the conflict"
        );
    }

    // ── C deletes the kept copy; A pulls C, B pulls A. Closed on all three.
    keep(&a, &pc, &folder).await;
    for _ in 0..4 {
        let _ = share::reconcile::reconcile_pass(&ad, &pa).await;
        let _ = share::reconcile::reconcile_pass(&cd, &pc).await;
    }
    folder_sync::keep_one_copy(&cd, &folder, NAME, &copy, false)
        .await
        .expect("C keeps notes.txt");
    assert!(sync(&ad, &folder, &pc).await.current(), "A's pull of C");
    assert!(sync(&bd, &folder, &pa).await.current(), "B's pull of A");
    for (who, d) in [("A", &ad), ("B", &bd), ("C", &cd)] {
        assert_eq!(
            names(d, &folder).await,
            [NAME],
            "{who} still shows the kept copy"
        );
        assert_eq!(
            folder_sync::open_conflicts(d, &folder).await,
            Vec::new(),
            "{who} still shows the conflict"
        );
    }
}
