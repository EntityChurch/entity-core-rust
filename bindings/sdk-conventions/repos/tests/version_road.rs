//! **A repository's bytes at any version, and only bytes the host admitted** (`APP-CONVENTION-REPOS`
//! Amendment 9, 13f.1 and 13f.2): `app/repos` `get-version-request` serves the record at a path in a
//! past version (C29), and neither road serves a blob a bound record names unless the host admitted
//! it for that repository (C30).

use std::path::Path;
use std::sync::Arc;

use entity_hash::Hash;
use entity_local_files::BundleEntry;
use entity_peer::transport::{Connector, MemoryConnector, MemoryListener, MemoryTransportRegistry};
use entity_peer::PeerConfig;
use entity_sdk::{PeerContext, PeerContextBuilder};
use entity_sdk_content_handler::client::{closure_through_at, ClosureMiss};
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_repos::dir::{commit_dir, create_from_dir};
use entity_sdk_repos::records::*;
use entity_sdk_repos::{create, live, serve};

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

fn repo(id: &str) -> Repo {
    Repo {
        id: RepoId::new(id).unwrap(),
        name: id.into(),
        description: None,
        prefix: format!("src/{id}/"),
        default_branch: BranchName::parse("main").unwrap(),
        readme: None,
        license: None,
        upstream: None,
    }
}

fn scratch(name: &str) -> std::path::PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("repos-version-{name}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn blob_of(e: &BundleEntry) -> Hash {
    let BundleEntry::File { content, .. } = e else {
        panic!("a file");
    };
    *content
}

/// An author serving `app/repos`, and a reader holding [`serve::read_grants`] on each of `repos`.
async fn author_and_reader(
    seeds: (u8, u8),
    repos: &[Repo],
) -> (Arc<PeerContext>, String, DispatchHandle, serve_handle::Held) {
    let (to_author, to_reader) = (
        MemoryTransportRegistry::new(),
        MemoryTransportRegistry::new(),
    );
    let author_pid = pid(seeds.0);
    let grants = repos
        .iter()
        .flat_map(|r| serve::read_grants(&author_pid, r))
        .collect();
    let author = peer(seeds.0, &to_reader, vec![(pid(seeds.1), grants)]);
    let held = serve::install_on(&author, &author_pid)
        .await
        .expect("app/repos registers");
    listen(&author, &to_author);
    let reader = peer(seeds.1, &to_author, vec![]);
    reader
        .connect_to(&format!("memory://{author_pid}"))
        .await
        .expect("the reader reaches the author");
    (
        author,
        author_pid,
        DispatchHandle::Direct(reader),
        serve_handle::Held(held),
    )
}

mod serve_handle {
    /// Holds the handler for the test's length.
    pub struct Held(#[allow(dead_code)] pub entity_sdk::register_handler::RegisteredHandler);
}

/// ⭐ **C29**: `f` changes between v1 and v2. At v1, `get-version-request` serves v1's bytes; the head
/// road naming v1's blob answers it as not held; a version that is not this repository's answers
/// every hash as not held, never a refusal.
#[tokio::test(flavor = "multi_thread")]
async fn c29_a_past_version_is_read_at_that_version_and_never_through_the_head() {
    let demo = repo("demo");
    let (author, author_pid, d, _held) =
        author_and_reader((0x81, 0x82), std::slice::from_ref(&demo)).await;

    let src = scratch("c29");
    std::fs::write(src.join("f.txt"), b"one\n").unwrap();
    let v1 = create_from_dir(&author, &demo, &src, Some("one"), 1)
        .await
        .unwrap();
    std::fs::write(src.join("f.txt"), b"two\n").unwrap();
    let v2 = commit_dir(&author, &demo.id, &src, Some("two"), 2)
        .await
        .unwrap();
    let (v1, v2) = (v1.committed.version, v2.committed.version);
    let old = blob_of(
        &live::fetch_version(&d, &author_pid, &demo, &v1)
            .await
            .unwrap()
            .entries["f.txt"],
    );
    let new = blob_of(
        &live::fetch_version(&d, &author_pid, &demo, &v2)
            .await
            .unwrap()
            .entries["f.txt"],
    );
    assert_ne!(old, new);

    let path = format!("/{author_pid}/src/demo/f.txt");
    let at = |v: Option<Hash>, blob: Hash| {
        let (d, a, p) = (d.clone(), author_pid.clone(), path.clone());
        async move { closure_through_at(&d, &a, serve::PATTERN, &p, v.as_ref(), &blob).await }
    };

    let served = at(Some(v1), old).await.expect("v1's bytes at v1");
    assert_eq!(served[0].content_hash, old);
    assert_eq!(
        at(None, old).await.unwrap_err(),
        ClosureMiss::NotServed,
        "the head road serves what the head binds, never v1's blob"
    );
    assert_eq!(
        at(Some(v1), new).await.unwrap_err(),
        ClosureMiss::NotServed,
        "v1's record does not name v2's blob"
    );
    assert_eq!(
        at(
            Some(Hash::compute_format("x", b"not a version", old.format_code()).unwrap()),
            old
        )
        .await
        .unwrap_err(),
        ClosureMiss::NotServed,
        "a version outside the history answers as not held"
    );
    // And through the reader every caller uses: the older side of a compare.
    let bytes = live::file_bytes(&d, &author_pid, &demo, "f.txt", Some(&v1), &old)
        .await
        .expect("the compare's older side");
    assert_eq!(bytes, b"one\n");
}

/// ⛔ **C30**: a record bound in `demo` names a blob the author holds only for `other`, placed with no
/// lift (as a merge of another party's version would place it). Neither road serves it to a reader of
/// `demo`, while the same bytes stay served for `other`. Red when the bound record is taken as proof.
#[tokio::test(flavor = "multi_thread")]
async fn c30_a_bound_record_is_not_proof_the_host_admitted_its_bytes() {
    let (demo, other) = (repo("demo"), repo("other"));
    let (author, author_pid, d, _held) =
        author_and_reader((0x83, 0x84), &[demo.clone(), other.clone()]).await;

    let secret_dir = scratch("c30-other");
    std::fs::write(secret_dir.join("secret.txt"), b"held for other\n").unwrap();
    create_from_dir(&author, &other, &secret_dir, Some("other"), 1)
        .await
        .unwrap();
    let demo_dir = scratch("c30-demo");
    std::fs::write(demo_dir.join("a.txt"), b"a\n").unwrap();
    create_from_dir(&author, &demo, &demo_dir, Some("demo"), 2)
        .await
        .unwrap();

    let author_d = DispatchHandle::Direct(author.clone());
    let other_head =
        entity_sdk_repos::read::head(&live::source(&author_d, &author_pid), &author_pid, &other)
            .await
            .unwrap()
            .unwrap();
    let secret = blob_of(
        &entity_sdk_repos::bundle::version_files(&author_d, &other_head)
            .await
            .unwrap()
            .entries["secret.txt"],
    );
    // The merge's shape: a record naming the blob, bound in `demo` without the bytes arriving for it.
    author_d
        .put(
            format!("/{author_pid}/src/demo/x.txt"),
            BundleEntry::File {
                content: secret,
                executable: false,
            }
            .to_entity()
            .unwrap(),
        )
        .await
        .unwrap();
    let merged = create::commit(&author_d, author.as_ref(), &demo, Some("merge"), 3)
        .await
        .unwrap()
        .version;

    let at = |path: String, v: Option<Hash>| {
        let (d, a) = (d.clone(), author_pid.clone());
        async move { closure_through_at(&d, &a, serve::PATTERN, &path, v.as_ref(), &secret).await }
    };
    let x = format!("/{author_pid}/src/demo/x.txt");
    assert_eq!(
        at(x.clone(), None).await.unwrap_err(),
        ClosureMiss::NotServed,
        "head road"
    );
    assert_eq!(
        at(x, Some(merged)).await.unwrap_err(),
        ClosureMiss::NotServed,
        "version road"
    );
    // Control: the bytes are held and served where they were admitted.
    let served = at(format!("/{author_pid}/src/other/secret.txt"), None)
        .await
        .expect("served for `other`");
    assert_eq!(served[0].content_hash, secret);
}

/// The ledger begins over what is already there: a repository committed before `app/repos` was
/// installed (before 13f.2) has every version's files admitted once, so its history still reads.
#[tokio::test(flavor = "multi_thread")]
async fn a_history_committed_before_the_ledger_is_admitted_once() {
    let demo = repo("demo");
    let (to_author, to_reader) = (
        MemoryTransportRegistry::new(),
        MemoryTransportRegistry::new(),
    );
    let (a_seed, r_seed) = (0x85, 0x86);
    let author_pid = pid(a_seed);
    let author = peer(
        a_seed,
        &to_reader,
        vec![(pid(r_seed), serve::read_grants(&author_pid, &demo))],
    );
    let src = scratch("begun");
    std::fs::write(src.join("f.txt"), b"one\n").unwrap();
    let v1 = create_from_dir(&author, &demo, &src, None, 1)
        .await
        .unwrap()
        .committed
        .version;
    std::fs::write(src.join("f.txt"), b"two\n").unwrap();
    commit_dir(&author, &demo.id, &src, None, 2).await.unwrap();
    // Wipe what the lifts admitted, as on a peer whose history predates the ledger.
    let author_d = DispatchHandle::Direct(author.clone());
    let old = blob_of(
        &entity_sdk_repos::bundle::version_files(&author_d, &v1)
            .await
            .unwrap()
            .entries["f.txt"],
    );
    author_d
        .remove(serve::admitted_path(&author_pid, &demo.id, &old))
        .await
        .unwrap();

    let _held = serve::install_on(&author, &author_pid).await.unwrap();
    listen(&author, &to_author);
    let reader = peer(r_seed, &to_author, vec![]);
    reader
        .connect_to(&format!("memory://{author_pid}"))
        .await
        .unwrap();
    let d = DispatchHandle::Direct(reader);
    let bytes = live::file_bytes(&d, &author_pid, &demo, "f.txt", Some(&v1), &old)
        .await
        .expect("v1 is admitted by the ledger's beginning");
    assert_eq!(bytes, b"one\n");
}
