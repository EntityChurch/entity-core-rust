//! Two members of one *Let me choose* folder, each keeping it with the other
//! over an in-memory transport: the harness `B-370`'s and `B-371`'s rows share.
#![allow(dead_code, unused_imports)]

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

pub const NAME: &str = "notes.txt";

pub fn peer(seed: u8, dials: &Arc<MemoryTransportRegistry>) -> Arc<PeerContext> {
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

pub fn listen(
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
pub async fn keep(at: &Arc<PeerContext>, other: &str, folder: &str) {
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

pub async fn sync(d: &DispatchHandle, folder: &str, remote: &str, hold: Hold) -> SyncReport {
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

pub async fn edit(d: &DispatchHandle, folder: &str, bytes: &[u8]) -> entity_hash::Hash {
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

pub async fn open_conflicts(d: &DispatchHandle, folder: &str) -> Vec<Conflict> {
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

pub async fn says_unsettled(d: &DispatchHandle, folder: &str) -> bool {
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

pub async fn bound(d: &DispatchHandle, folder: &str) -> Option<entity_hash::Hash> {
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
pub struct Two {
    pub a: DispatchHandle,
    pub b: DispatchHandle,
    pub pa: String,
    pub pb: String,
    pub folder: String,
    pub _held: (
        entity_sdk::register_handler::RegisteredHandler,
        entity_sdk::register_handler::RegisteredHandler,
        tokio::task::JoinHandle<()>,
        tokio::task::JoinHandle<()>,
    ),
}

pub async fn two(seed: u8) -> Two {
    let t = members(seed, true).await;
    let joined = sync(&t.b, &t.folder, &t.pa, Hold::Respect).await;
    assert!(joined.kept(), "B's first run: {joined:?}");
    let back = sync(&t.a, &t.folder, &t.pb, Hold::Respect).await;
    assert!(back.current(), "A's first run from B: {back:?}");
    t
}

/// [`two`] before either has pulled: A's folder, shared with B **with the
/// versions grant or without it**, each holding the other's address.
pub async fn members(seed: u8, versions: bool) -> Two {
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
    .with_versions(versions);
    ad.put(
        app_paths::share_path(CONVENTION_NS, &pa, &s.id()),
        share::share_entity(&s).expect("encodes"),
    )
    .await
    .expect("A shares the folder");
    keep(&b, &pa, &made.id).await;
    // A keeping the folder with B makes B a member of A's share WITH versions
    // (`members::add_member`), so a share without them skips it: B dials A.
    if versions {
        keep(&a, &pb, &made.id).await;
    }
    for _ in 0..4 {
        let _ = share::reconcile::reconcile_pass(&ad, &pa).await;
        let _ = share::reconcile::reconcile_pass(&bd, &pb).await;
    }
    Two {
        a: ad,
        b: bd,
        pa,
        pb,
        folder: made.id,
        _held: held,
    }
}
