//! ⭐⭐ **A repository kept from its publisher, as theirs** (keeping §8.5's `repository` kind; browser-rust
//! `B-408`): a keeper declares the keep through `app/keep`, one pass holds the publisher's record, head,
//! commit and every body of the head version at the publisher's address, and the copy reads back with
//! no link — the same version, by hash, attributed to the publisher.

use std::path::Path;
use std::sync::Arc;

use entity_local_files::BundleEntry;
use entity_peer::transport::{Connector, MemoryConnector, MemoryListener, MemoryTransportRegistry};
use entity_peer::PeerConfig;
use entity_sdk::exchange::Trigger;
use entity_sdk::{PeerContext, PeerContextBuilder};
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_exchange::kept_current::KeptKind;
use entity_sdk_port::port::DirectPeer;
use entity_sdk_repos::dir::create_from_dir;
use entity_sdk_repos::kept::{held, keep_current, Leg, RepositoryKind, KIND};
use entity_sdk_repos::records::*;
use entity_sdk_repos::{bundle, read, serve};

fn keypair(seed: u8) -> entity_crypto::Keypair {
    entity_crypto::Keypair::from_seed([seed; 32])
}

fn pid(seed: u8) -> String {
    entity_crypto::IdentityKeypair::Ed25519(keypair(seed))
        .peer_id()
        .to_string()
}

fn peer(
    seed: u8,
    dials: &Arc<MemoryTransportRegistry>,
    policy: Vec<(String, Vec<entity_capability::GrantEntry>)>,
) -> Arc<PeerContext> {
    let ctx = Arc::new(
        PeerContextBuilder::new()
            .keypair(keypair(seed))
            .config(PeerConfig {
                debug_open_grants: false,
                ..PeerConfig::default()
            })
            .connector(Arc::new(MemoryConnector::new(dials.clone())) as Arc<dyn Connector>)
            .with_seed_policy(policy)
            .build()
            .expect("the peer builds"),
    );
    ctx.start_engines();
    ctx
}

fn demo() -> Repo {
    Repo {
        id: RepoId::new("demo").unwrap(),
        name: "Demo".into(),
        description: Some("kept".into()),
        prefix: "src/demo/".into(),
        default_branch: BranchName::parse("main").unwrap(),
        readme: Some("README.md".into()),
        license: None,
        upstream: None,
    }
}

fn scratch(name: &str) -> std::path::PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("repos-kept-{name}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// ⭐⭐ Keep, pass, read back. Then the publisher commits again, and the next pass takes the new head.
///
/// Falsify: `hold` not binding the head ⇒ `held` reads no head, RED; the version's blobs not kept ⇒
/// the file's bytes are not held here, RED; `unchanged` answering `Some` on a moved head ⇒ the
/// second pass keeps the old version, RED.
#[tokio::test(flavor = "multi_thread")]
async fn a_kept_repository_is_the_publishers_held_here_and_follows_their_head() {
    let (to_author, to_keeper) = (
        MemoryTransportRegistry::new(),
        MemoryTransportRegistry::new(),
    );
    let (author_seed, keeper_seed) = (0x81, 0x82);
    let author_pid = pid(author_seed);
    let author = peer(
        author_seed,
        &to_keeper,
        vec![(pid(keeper_seed), serve::read_grants(&author_pid, &demo()))],
    );
    let _served = serve::install_on(&author, &author_pid)
        .await
        .expect("app/repos");
    let listener = MemoryListener::bind(author_pid.clone(), to_author.clone()).unwrap();
    let serving = author.serve(listener);
    tokio::spawn(async move {
        let _ = serving.await;
    });

    let src = scratch("follow");
    std::fs::write(src.join("README.md"), b"# demo\n").unwrap();
    std::fs::create_dir_all(src.join(".entity")).unwrap();
    std::fs::write(
        src.join(".entity/build.toml"),
        b"# the build travels with the version\n",
    )
    .unwrap();
    let big: Vec<u8> = (0..1_200_000u32)
        .map(|i| (i.wrapping_mul(2654435761) >> 13) as u8)
        .collect();
    std::fs::write(src.join("big.bin"), &big).unwrap();
    let first = create_from_dir(&author, &demo(), &src, Some("first"), 1)
        .await
        .expect("created")
        .committed
        .version;

    let keeper = peer(keeper_seed, &to_author, vec![]);
    let keeper_pid = keeper.peer_id().to_string();
    let _keep = entity_sdk_keep::install_on(&keeper, vec![entity_sdk_repos::kept::rule()], None)
        .await
        .expect("app/keep");
    keeper
        .connect_to(&format!("memory://{author_pid}"))
        .await
        .expect("reaches the author");
    let d = DispatchHandle::Direct(keeper.clone());

    // The declaration, through `app/keep`; the kind reads it as its population.
    // Nothing of theirs is held yet, so the pass finds `{H}` in their catalog.
    let h = entity_sdk_repos::kept::subject_of(&author_pid, &demo());
    entity_sdk_keep::keep(&d, &keeper_pid, KIND, &h, &author_pid, Some("a test"))
        .await
        .expect("kept");
    let port = DirectPeer::new(keeper.clone());
    let declared = RepositoryKind.declared(&port);
    assert_eq!(declared.len(), 1);
    assert_eq!(
        (
            declared[0].subject.id.as_str(),
            declared[0].subject.peer.as_str()
        ),
        (h.as_str(), author_pid.as_str())
    );

    // One pass, through the kind, as the duty runs it.
    let status = RepositoryKind
        .pass(&port, &declared[0], Trigger::Startup, 0.0)
        .expect("a pass")
        .await;
    assert!(status.looked && status.changed, "{status:?}");

    // Read back with no link: the publisher's record and head, and the version's files and bytes.
    keeper.disconnect(&author_pid);
    let here = held(&d, &author_pid);
    let repo = read::repo(&here, &demo().id)
        .await
        .unwrap()
        .expect("the record is held");
    assert_eq!(repo, demo(), "the publisher's record, as theirs");
    assert_eq!(
        read::head(&here, &author_pid, &repo).await.unwrap(),
        Some(first),
        "their head, by hash"
    );
    let files = bundle::version_files(&d, &first)
        .await
        .expect("the version is held here");
    assert!(
        files.entries.contains_key(".entity/build.toml"),
        "the build file came with it"
    );
    let Some(BundleEntry::File { content, .. }) = files.entries.get("big.bin") else {
        panic!("big.bin is a file")
    };
    assert!(
        d.content_held(content).await.unwrap(),
        "the blob is held here"
    );
    let log = read::log(&here, &author_pid, &repo.id, None).await.unwrap();
    let _ = log; // the log is the publisher's index; a pass keeps the head's commit, not the log
    let commit_at = format!("/{author_pid}/{}", commit_key(&first));
    assert!(
        keeper.store().get(&commit_at).is_some(),
        "the head's commit record is held"
    );

    // A second pass with nothing new changes nothing.
    keeper
        .connect_to(&format!("memory://{author_pid}"))
        .await
        .unwrap();
    let again = keep_current(&d, &author_pid, &demo().id, Leg::Live { open_only: false })
        .await
        .unwrap();
    assert!(!again.changed);

    // The publisher commits again; the next pass takes the new head.
    std::fs::write(src.join("README.md"), b"# demo, twice\n").unwrap();
    let second = entity_sdk_repos::dir::commit_dir(&author, &demo().id, &src, Some("second"), 2)
        .await
        .expect("committed")
        .committed
        .version;
    assert_ne!(second, first);
    let moved = keep_current(&d, &author_pid, &demo().id, Leg::Live { open_only: false })
        .await
        .unwrap();
    assert!(moved.changed);
    assert_eq!(
        read::head(&here, &author_pid, &repo).await.unwrap(),
        Some(second)
    );
}

/// A repository the publisher does not have is refused, and nothing is bound.
#[tokio::test(flavor = "multi_thread")]
async fn a_repository_the_publisher_does_not_have_is_refused() {
    let (to_author, to_keeper) = (
        MemoryTransportRegistry::new(),
        MemoryTransportRegistry::new(),
    );
    let author_pid = pid(0x83);
    let author = peer(
        0x83,
        &to_keeper,
        vec![(pid(0x84), serve::read_grants(&author_pid, &demo()))],
    );
    let _served = serve::install_on(&author, &author_pid).await.unwrap();
    let listener = MemoryListener::bind(author_pid.clone(), to_author.clone()).unwrap();
    let serving = author.serve(listener);
    tokio::spawn(async move {
        let _ = serving.await;
    });
    let keeper = peer(0x84, &to_author, vec![]);
    keeper
        .connect_to(&format!("memory://{author_pid}"))
        .await
        .unwrap();
    let d = DispatchHandle::Direct(keeper.clone());
    let r = keep_current(&d, &author_pid, &demo().id, Leg::Live { open_only: false }).await;
    assert!(r.is_err(), "{r:?}");
    assert!(keeper
        .store()
        .get(&format!("/{author_pid}/{}", repo_key(&demo().id)))
        .is_none());
}

fn grant(handler: &str, ops: &[&str], resources: Vec<String>) -> entity_capability::GrantEntry {
    entity_capability::GrantEntry {
        readable: true,
        handlers: entity_capability::PathScope::new(vec![handler.into()]),
        resources: entity_capability::PathScope::new(resources),
        operations: entity_capability::IdScope::new(ops.iter().map(|s| s.to_string()).collect()),
        peers: None,
        constraints: None,
        allowances: None,
    }
}

/// ⭐⭐ `KEEP-ONE-8` (keep §9.2): a caller whose capability admits `keep` but not `put` over the
/// publisher's paths on the keeper is refused `403 capability_denied`, and nothing is written. One that
/// holds both keeps.
///
/// Falsify: [`entity_sdk_repos::kept::rule`]'s needs empty (this branch's first reading, AR-18c-6) ⇒
/// the first caller keeps, RED.
#[tokio::test(flavor = "multi_thread")]
async fn keep_one_8_a_keep_needs_put_where_the_pass_binds() {
    let (to_keeper, back) = (
        MemoryTransportRegistry::new(),
        MemoryTransportRegistry::new(),
    );
    let (keeper_seed, short_seed, full_seed) = (0x85, 0x86, 0x87);
    let kp = pid(keeper_seed);
    let may_keep = grant(
        "app/keep",
        &["keep", "drop"],
        vec![format!("/{kp}/keeps/*")],
    );
    let may_bind = grant(
        "system/tree",
        &["put"],
        vec![
            "/*/app/repos/*".into(),
            "/*/system/revision/*".into(),
            "/*/system/signature/*".into(),
        ],
    );
    let keeper = peer(
        keeper_seed,
        &back,
        vec![
            (pid(short_seed), vec![may_keep.clone()]),
            (pid(full_seed), vec![may_keep, may_bind]),
        ],
    );
    let _keep = entity_sdk_keep::install_on(&keeper, vec![entity_sdk_repos::kept::rule()], None)
        .await
        .expect("app/keep");
    let listener = MemoryListener::bind(kp.clone(), to_keeper.clone()).unwrap();
    let serving = keeper.serve(listener);
    tokio::spawn(async move {
        let _ = serving.await;
    });
    let caller = |seed: u8| {
        let (to_keeper, kp) = (to_keeper.clone(), kp.clone());
        async move {
            let p = peer(seed, &to_keeper, vec![]);
            p.connect_to(&format!("memory://{kp}")).await.unwrap();
            DispatchHandle::Direct(p)
        }
    };
    let publisher = pid(0x88);
    let h = entity_sdk_repos::kept::subject_of(&publisher, &demo());
    let at = entity_sdk_repos::kept::declaration_path(&kp, &publisher, &demo());

    match entity_sdk_repos::kept::ask_to_keep(
        &caller(short_seed).await,
        &kp,
        &publisher,
        &demo(),
        None,
    )
    .await
    {
        Err(entity_sdk_dispatch::op_error::OpError::Answered {
            status: 403, code, ..
        }) => assert_eq!(code.as_deref(), Some("capability_denied")),
        other => panic!("expected 403 capability_denied, got {other:?}"),
    }
    assert!(keeper.store().get(&at).is_none(), "nothing written");

    entity_sdk_repos::kept::ask_to_keep(&caller(full_seed).await, &kp, &publisher, &demo(), None)
        .await
        .expect("kept");
    let port = DirectPeer::new(keeper.clone());
    let declared = RepositoryKind.declared(&port);
    assert_eq!(declared.len(), 1);
    assert_eq!(declared[0].subject.id.as_str(), h);
}

/// ⭐ §9.1, `KEEP-ONE-9`'s one-host half: two publishers' repositories with one `repo_id`, kept on one
/// keeper, are two declarations at two paths, and each pass binds only its own publisher's records.
///
/// Falsify: the subject the `repo_id` (§8.5's first row) ⇒ one path for both, RED.
#[tokio::test(flavor = "multi_thread")]
async fn two_publishers_one_repo_id_are_two_keeps() {
    let keeper_seed = 0x89;
    let (to_keeper, to_pubs) = (
        MemoryTransportRegistry::new(),
        MemoryTransportRegistry::new(),
    );
    let _ = to_keeper;
    let mut publishers = Vec::new();
    for (seed, text) in [(0x8a, b"# one\n".as_slice()), (0x8b, b"# two\n".as_slice())] {
        let p = peer(
            seed,
            &MemoryTransportRegistry::new(),
            vec![(pid(keeper_seed), serve::read_grants(&pid(seed), &demo()))],
        );
        let served = serve::install_on(&p, &pid(seed)).await.unwrap();
        let listener = MemoryListener::bind(pid(seed), to_pubs.clone()).unwrap();
        let serving = p.serve(listener);
        tokio::spawn(async move {
            let _ = serving.await;
        });
        let src = scratch(&format!("two-{seed}"));
        std::fs::write(src.join("README.md"), text).unwrap();
        let v = create_from_dir(&p, &demo(), &src, Some("first"), 1)
            .await
            .expect("created")
            .committed
            .version;
        publishers.push((p, served, pid(seed), v));
    }
    let keeper = peer(keeper_seed, &to_pubs, vec![]);
    let kp = keeper.peer_id().to_string();
    let _keep = entity_sdk_keep::install_on(&keeper, vec![entity_sdk_repos::kept::rule()], None)
        .await
        .unwrap();
    let d = DispatchHandle::Direct(keeper.clone());
    for (_, _, p, _) in &publishers {
        keeper.connect_to(&format!("memory://{p}")).await.unwrap();
        entity_sdk_repos::kept::ask_to_keep(&d, &kp, p, &demo(), None)
            .await
            .expect("kept");
    }
    let port = DirectPeer::new(keeper.clone());
    let declared = RepositoryKind.declared(&port);
    let mut paths: Vec<&str> = declared.iter().map(|k| k.declared_at.as_str()).collect();
    paths.sort();
    paths.dedup();
    assert_eq!(paths.len(), 2, "two declarations at two paths");
    for kept in &declared {
        let status = RepositoryKind
            .pass(&port, kept, Trigger::Startup, 0.0)
            .expect("a pass")
            .await;
        assert!(status.looked && status.changed, "{status:?}");
    }
    for (_, _, p, v) in &publishers {
        let here = held(&d, p);
        let repo = read::repo(&here, &demo().id).await.unwrap().expect("held");
        assert_eq!(
            read::head(&here, p, &repo).await.unwrap(),
            Some(*v),
            "{p}'s own head"
        );
    }
}
