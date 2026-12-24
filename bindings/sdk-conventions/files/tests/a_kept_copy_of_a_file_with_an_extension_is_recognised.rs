//! ⭐ **A `keep-both` copy the engine made is recognised by the folder's own
//! readers** (KEPT §3d.3, H-8 item 4; core-rust `-11-c` `CR-11c-2`).
//!
//! The engine names the copy (`entity_revision::merge::keep_both_name`) and this
//! crate recognises it (`person_files::keep_both_original`, read by
//! `keep_both_pairs`, `settle_keep_both`, `keep_one_copy`, `compare_copies`). The
//! two are in different lanes, and with only hand-written names in this tree a
//! change of the name left every row green while a kept `notes.txt` stopped
//! being a copy. So this row takes the name from a real merge: two peers over
//! in-memory transports, both edit `notes.txt`, and the follower's pull keeps
//! both. Falsify: return `keep_both_original` to the pre-item-4 form (red: the
//! copy is not found).
//!
//! Since `EXTENSION-REVISION` 4.0 the merge leaves the conflict open, and the
//! person closes it by deleting the copy (FILES A20-1): the row deletes it and
//! reads the folder's records. **Falsify:** drop `keep_one_copy`'s commit (red:
//! the live tree still holds the record).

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

async fn edit(d: &DispatchHandle, folder: &str, bytes: &[u8]) {
    let bound = person_files::read_own_folder(d, folder)
        .await
        .expect("listed")
        .files
        .into_iter()
        .find(|f| f.rel == NAME)
        .map(|f| f.record);
    person_files::place_bytes(d, folder, NAME, bytes, None, None, bound.as_ref())
        .await
        .expect("edited");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_kept_copy_of_notes_txt_made_by_a_real_merge_is_recognised() {
    let to_h = MemoryTransportRegistry::new();
    let to_f = MemoryTransportRegistry::new();
    let h = peer(97, &to_f);
    let f = peer(98, &to_h);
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

    // ── Both edit notes.txt while apart; F's pull keeps both.
    edit(&hd, &folder, b"H's edit").await;
    edit(&fd, &folder, b"F's edit").await;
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
    let names: Vec<&str> = listed.iter().map(|f| f.rel.as_str()).collect();
    let copy = names
        .iter()
        .find(|n| **n != NAME)
        .unwrap_or_else(|| panic!("F does not hold two files: {names:?}"));
    assert!(
        copy.starts_with("notes.keep-both-") && copy.ends_with(".txt"),
        "the engine's copy is not {{stem}}.keep-both-{{hex8}}{{ext}}: {names:?}"
    );
    assert_eq!(
        person_files::keep_both_original(copy).as_deref(),
        Some(NAME),
        "the engine's own copy is not recognised: {names:?}"
    );
    assert_eq!(
        folder_sync::keep_both_pairs(&listed),
        vec![(NAME.to_string(), copy.to_string())],
        "the person is not asked to look at the pair"
    );

    // ── FILES A20-1: the person closes it by deleting one of the two.
    assert_eq!(folder_sync::open_conflicts(&fd, &folder).await.len(), 1);
    folder_sync::keep_one_copy(&fd, &folder, NAME, copy, false)
        .await
        .expect("F keeps notes.txt");
    assert_eq!(
        folder_sync::open_conflicts(&fd, &folder).await,
        Vec::new(),
        "deleting the kept copy did not close the conflict"
    );
}
