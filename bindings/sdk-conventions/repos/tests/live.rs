//! **Reading a repository on another peer, live** (`APP-CONVENTION-REPOS` §3.2, §4.1; CONTENT §4.1):
//! the catalog, the log, the head, a version's files and a file's bytes, from the author over the link,
//! under exactly the grants [`serve::read_grants`] names — as a feed or a shared folder is read.

use std::path::Path;
use std::sync::Arc;

use entity_peer::transport::{Connector, MemoryConnector, MemoryListener, MemoryTransportRegistry};
use entity_peer::PeerConfig;
use entity_sdk::{PeerContext, PeerContextBuilder};
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_repos::dir::create_from_dir;
use entity_sdk_repos::records::*;
use entity_sdk_repos::{live, read, serve};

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

fn listen(ctx: &Arc<PeerContext>, on: &Arc<MemoryTransportRegistry>) {
    let listener = MemoryListener::bind(ctx.peer_id().to_string(), on.clone()).expect("bind");
    let serving = ctx.serve(listener);
    tokio::spawn(async move {
        let _ = serving.await;
    });
}

fn demo() -> Repo {
    Repo {
        id: RepoId::new("demo").unwrap(),
        name: "Demo".into(),
        description: Some("a live read".into()),
        prefix: "src/demo/".into(),
        default_branch: BranchName::parse("main").unwrap(),
        readme: Some("README.md".into()),
        license: None,
        upstream: None,
    }
}

fn scratch(name: &str) -> std::path::PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("repos-live-{name}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// ⭐ A reader granted the repository reads it live: the catalog lists it, the log names its author,
/// the head is the committed version, the version's files carry the author's bundle name, and a
/// file's bytes arrive through the file — 1.2 MiB, so more than one chunk.
#[tokio::test(flavor = "multi_thread")]
async fn a_granted_reader_reads_a_repository_live_from_its_author() {
    let (to_author, to_reader) = (
        MemoryTransportRegistry::new(),
        MemoryTransportRegistry::new(),
    );
    let (author_seed, reader_seed) = (0x71, 0x72);
    let author_pid = pid(author_seed);
    let author = peer(
        author_seed,
        &to_reader,
        vec![(pid(reader_seed), serve::read_grants(&author_pid, &demo()))],
    );
    let _served = serve::install_on(&author, &author_pid)
        .await
        .expect("app/repos registers");
    listen(&author, &to_author);
    let reader = peer(reader_seed, &to_author, vec![]);

    let src = scratch("granted");
    std::fs::write(src.join("README.md"), b"# demo\n").unwrap();
    std::fs::create_dir_all(src.join("src")).unwrap();
    let big: Vec<u8> = (0..1_200_000u32)
        .map(|i| (i.wrapping_mul(2654435761) >> 13) as u8)
        .collect();
    std::fs::write(src.join("src/big.bin"), &big).unwrap();
    let made = create_from_dir(&author, &demo(), &src, Some("first"), 1)
        .await
        .expect("created");

    let d = DispatchHandle::Direct(reader.clone());
    reader
        .connect_to(&format!("memory://{author_pid}"))
        .await
        .expect("the reader reaches the author");
    let records = live::source(&d, &author_pid);

    let (_, rows) = read::catalog(&records).await.unwrap().expect("a catalog");
    assert!(matches!(rows.as_slice(), [CatalogRow::Entry(e)] if e.id == demo().id));
    let repo = read::repo(&records, &demo().id)
        .await
        .unwrap()
        .expect("the record");
    assert_eq!(repo, demo());
    let head = read::head(&records, &author_pid, &repo).await.unwrap();
    assert_eq!(
        head,
        Some(made.committed.version),
        "the head is the author's ref"
    );
    let log = read::log(&records, &author_pid, &repo.id, None)
        .await
        .unwrap()
        .expect("a log");
    assert!(
        log.entries[0]
            .commit
            .as_ref()
            .is_some_and(|c| c.may_name_the_author()),
        "the commit is attributed over the link: {:?}",
        log.entries
    );

    let files = live::fetch_version(&d, &author_pid, &repo, &made.committed.version)
        .await
        .expect("the version arrives");
    assert_eq!(
        files.bundle, made.bundle,
        "§7: the same bundle name at the reader"
    );
    assert_eq!(
        files.entries.keys().map(String::as_str).collect::<Vec<_>>(),
        ["README.md", "src/big.bin"]
    );
    let entity_local_files::BundleEntry::File { content, .. } = files.entries["src/big.bin"] else {
        panic!("a file");
    };
    let bytes = live::file_bytes(&d, &author_pid, &repo, "src/big.bin", None, &content)
        .await
        .expect("the bytes arrive through the file");
    assert_eq!(bytes, big);
}

/// A reader the author never granted is refused, and the refusal says so: it never reads as *this
/// peer has no repositories*.
#[tokio::test(flavor = "multi_thread")]
async fn a_reader_not_granted_is_refused_never_told_there_is_nothing() {
    let (to_author, to_reader) = (
        MemoryTransportRegistry::new(),
        MemoryTransportRegistry::new(),
    );
    let author_pid = pid(0x73);
    let author = peer(0x73, &to_reader, vec![]);
    listen(&author, &to_author);
    let src = scratch("refused");
    std::fs::write(src.join("a.txt"), b"a").unwrap();
    create_from_dir(&author, &demo(), &src, None, 1)
        .await
        .unwrap();

    let stranger = peer(0x74, &to_author, vec![]);
    stranger
        .connect_to(&format!("memory://{author_pid}"))
        .await
        .unwrap();
    let d = DispatchHandle::Direct(stranger.clone());
    let read = read::catalog(&live::source(&d, &author_pid)).await;
    assert!(read.is_err(), "refused, not empty: {read:?}");
}
