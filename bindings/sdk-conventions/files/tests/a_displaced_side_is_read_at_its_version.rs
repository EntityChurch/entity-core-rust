//! ⭐ **A side a merge displaced is read through the folder, at the version that
//! named it** (entity-browser-rust `B-371`; `APP-CONVENTION-FILES` Amendment 18).
//!
//! Three rows, A18-6's:
//! - `FILES-DISPLACED-READ` — two members merge one pair of heads at once and
//!   both bind the same side. The member whose side holds the path compares and
//!   keeps both, reading the other side's bytes by `get-version-request` at the
//!   member that wrote them. **Falsify:** pass no version to the fallback in
//!   `folder_sync::hold_from_unmarked` (red: *does not hold this file's contents*).
//! - `FILES-VERSION-NEEDS-THE-VERSIONS-GRANT` — a share without the versions
//!   grant: `403` at dispatch, while `get-request` on the same path is served.
//!   With it, served. **Falsify:** grant `version_grant` in every share (red).
//! - `FILES-VERSION-BARE-HASH` ⛔ — a record in a past version naming bytes that
//!   were never delivered into its folder is not served, while the same bytes are
//!   served through the folder they were delivered into. **Falsify:** skip
//!   `serve_delivered` in `serve_version` (red).

mod common;

use std::time::Duration;

use common::{bound, edit, members, open_conflicts, sync, two, NAME};
use entity_handler::HandlerResult;
use entity_hash::Hash;
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_dispatch::remote_read::{remote_execute, resource_opts};
use entity_sdk_files::folder_sync::{self, Hold, Side};
use entity_sdk_files::person_files;
use entity_sdk_files_handler as files_handler;

/// The blob the record bound at `notes.txt` names.
async fn bound_blob(d: &DispatchHandle, folder: &str) -> Hash {
    person_files::read_own_folder(d, folder)
        .await
        .expect("listed")
        .files
        .into_iter()
        .find(|f| f.rel == NAME)
        .expect("notes.txt is bound")
        .record
        .content
}

/// The folder's head version on `d`.
async fn head(d: &DispatchHandle, folder: &str) -> Option<Hash> {
    let me = d.local_peer_id();
    person_files::read_own_entity(
        d,
        &person_files::revision_head_path(&me, &person_files::folder_prefix(&me, folder)),
    )
    .await
    .expect("read")
    .map(|e| e.content_hash)
}

/// The head once it is not `from`: the engine records a version after the
/// write lands.
async fn next_head(d: &DispatchHandle, folder: &str, from: Option<Hash>) -> Hash {
    for _ in 0..200 {
        if let Some(h) = head(d, folder).await.filter(|h| Some(*h) != from) {
            return h;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("fixture: the folder recorded no new version");
}

fn served(result: &HandlerResult, blob: &Hash) -> bool {
    result.status == 200 && result.included.contains_key(blob)
}

/// `FILES-DISPLACED-READ` — `B-371`'s two-browser race, natively.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_member_whose_side_holds_the_path_compares_and_keeps_both() {
    let t = two(110).await;
    let (ad, bd, folder) = (&t.a, &t.b, t.folder.as_str());
    let a_blob = edit(ad, folder, b"A's edit").await;
    let b_blob = edit(bd, folder, b"B's edit").await;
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
    assert_eq!(
        bound(ad, folder).await,
        bound(bd, folder).await,
        "fixture: the two merges bound different sides, so neither side is displaced at both"
    );

    // W's side holds the path at both members; L's is displaced at both.
    let held = bound_blob(ad, folder).await;
    let (w, pl, l_blob, l_text) = if held == a_blob {
        (ad, &t.pb, b_blob, "B's edit")
    } else {
        assert_eq!(held, b_blob, "fixture: the path binds neither edit");
        (bd, &t.pa, a_blob, "A's edit")
    };
    let wid = w.local_peer_id();
    let me = wid.as_str();
    // ⛔ The browsers' order: `hold_their_sides` lost the race, so W holds
    // nothing of L's side. Forgetting the delivery makes W ask L, every time.
    let forget = || async {
        w.remove(person_files::delivered_path(me, folder, &l_blob))
            .await
            .expect("the delivery record is removed");
    };
    forget().await;

    let conflict = open_conflicts(w, folder).await.remove(0);
    let compared = folder_sync::compare(w, std::slice::from_ref(pl), &conflict)
        .await
        .expect("W compares: L's side is read at its version");
    assert_eq!(
        compared.theirs.and_then(|v| v.text).as_deref(),
        Some(l_text),
        "the other side read as something else"
    );

    forget().await;
    let copy = folder_sync::resolve(
        w,
        folder,
        std::slice::from_ref(pl),
        &conflict,
        Side::Both,
        "conflict copy",
    )
    .await
    .expect("W keeps both")
    .expect("keeping both wrote a copy");
    let kept = person_files::read_own_folder(w, folder)
        .await
        .expect("listed")
        .files
        .into_iter()
        .find(|f| f.rel == copy)
        .expect("the copy is in the folder");
    assert_eq!(kept.record.content, l_blob);
    assert_eq!(
        person_files::read_bytes(w, folder, &kept.record)
            .await
            .expect("the copy opens"),
        l_text.as_bytes()
    );
}

/// What B gets asking A's `notes.txt` at A's head, by each road.
async fn ask_both_roads(versions: bool, seed: u8) -> (HandlerResult, HandlerResult, Hash) {
    let t = members(seed, versions).await;
    let (ad, bd, folder) = (&t.a, &t.b, t.folder.as_str());
    let version = head(ad, folder).await.expect("A's folder has a version");
    let blob = bound_blob(ad, folder).await;
    let path = person_files::file_path(&t.pa, folder, NAME);
    // A read that dials, as a join's first read does; then the session's grant.
    entity_sdk_dispatch::remote_read::read_entity_once(
        bd,
        &t.pa,
        &person_files::folder_record_path(&t.pa, folder),
    )
    .await
    .expect("B reaches A");
    bd.renew(t.pa.clone()).await.expect("B's session with A");
    let ask = |op: &str, params| {
        remote_execute(
            bd,
            files_handler::handler_uri(&t.pa),
            op.to_string(),
            params,
            resource_opts(&path),
        )
    };
    let now = ask(
        files_handler::GET_REQUEST,
        files_handler::get_request_params(&blob, &[blob]).unwrap(),
    )
    .await
    .expect("asked");
    let then = ask(
        files_handler::GET_VERSION_REQUEST,
        files_handler::get_version_request_params(&version, &blob, &[blob]).unwrap(),
    )
    .await
    .expect("asked");
    (now, then, blob)
}

/// `FILES-VERSION-NEEDS-THE-VERSIONS-GRANT` (A18-2).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_version_road_is_the_versions_grants_and_no_one_elses() {
    let (now, then, blob) = ask_both_roads(false, 120).await;
    assert!(
        served(&now, &blob),
        "fixture: get-request was not served: {}",
        now.status
    );
    assert_eq!(
        then.status, 403,
        "a share without the versions grant reached a version's bytes"
    );

    let (now, then, blob) = ask_both_roads(true, 122).await;
    assert!(served(&now, &blob), "{}", now.status);
    assert!(
        served(&then, &blob),
        "the versions grant did not reach the version road: {}",
        then.status
    );
}

/// `FILES-VERSION-BARE-HASH` ⛔ (A18-3), on one host.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_past_record_naming_bytes_never_delivered_into_its_folder_is_not_served() {
    let reg = entity_peer::transport::MemoryTransportRegistry::new();
    let a = common::peer(130, &reg);
    let pa = a.peer_id().to_string();
    let _handler = files_handler::install_on(&a, &pa)
        .await
        .expect("A serves app/files");
    let d = DispatchHandle::Direct(a.clone());

    // F1 holds `x`, delivered there. F2 holds `y`, delivered there.
    let f1 = person_files::create_folder(&d, "One").await.expect("F1").id;
    let f2 = person_files::create_folder(&d, "Two").await.expect("F2").id;
    let x = person_files::place_bytes(&d, &f1, "x", b"in one", None, None, None)
        .await
        .expect("x")
        .content;
    let v1 = next_head(&d, &f1, None).await;
    let f2_first = head(&d, &f2).await;
    let y = person_files::place_bytes(&d, &f2, "y", b"in two", None, None, None)
        .await
        .expect("y")
        .content;
    let f2_y = next_head(&d, &f2, f2_first).await;

    // A record in F2 naming F1's blob, bound by a raw write: never delivered.
    let bare = files_handler::BundleEntry::File {
        content: x,
        executable: false,
    }
    .to_entity()
    .unwrap();
    d.put(person_files::file_path(&pa, &f2, "z"), bare)
        .await
        .expect("bound");
    let v2 = next_head(&d, &f2, Some(f2_y)).await;
    // ...then unbound, so `v2` is a past version.
    d.remove(person_files::file_path(&pa, &f2, "z"))
        .await
        .expect("unbound");
    next_head(&d, &f2, Some(v2)).await;

    let ask = |folder: &str, rel: &str, version: Hash, blob: Hash| {
        d.execute(
            files_handler::PATTERN.to_string(),
            files_handler::GET_VERSION_REQUEST.to_string(),
            files_handler::get_version_request_params(&version, &blob, &[blob]).unwrap(),
            resource_opts(&person_files::file_path(&pa, folder, rel)),
        )
    };

    let r = ask(&f2, "z", v2, x).await.expect("asked");
    assert!(
        r.status == 200 && !r.included.contains_key(&x),
        "F2 served bytes never delivered into it, through a past record: {}",
        r.status
    );
    // The same bytes, through the folder they were delivered into.
    assert!(served(&ask(&f1, "x", v1, x).await.expect("asked"), &x));
    // A delivered record in the same past version is served: the road works.
    assert!(served(&ask(&f2, "y", v2, y).await.expect("asked"), &y));
    // A version of another folder's history is not this folder's.
    let r = ask(&f2, "y", v1, y).await.expect("asked");
    assert!(r.status == 200 && !r.included.contains_key(&y));
    // No version at all is `400`.
    let no_version = entity_sdk_content_handler::request_params(
        files_handler::GET_VERSION_REQUEST_TYPE,
        None,
        &y,
        &[y],
    )
    .unwrap();
    let r = d
        .execute(
            files_handler::PATTERN.to_string(),
            files_handler::GET_VERSION_REQUEST.to_string(),
            no_version,
            resource_opts(&person_files::file_path(&pa, &f2, "y")),
        )
        .await
        .expect("asked");
    assert_eq!(r.status, 400);
}
