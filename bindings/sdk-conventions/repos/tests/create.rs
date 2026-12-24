//! Creating a repository and committing to it on a live peer (`APP-CONVENTION-REPOS` §13.3, C19), and
//! what a create refuses before it writes anything.

use std::sync::Arc;

use entity_crypto::{IdentityKeypair, Keypair};
use entity_entity::Entity;
use entity_hash::Hash;
use entity_peer::PeerConfig;
use entity_sdk::{PeerContext, PeerContextBuilder};
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_repos::commit::{read_commit, CommitRead};
use entity_sdk_repos::create::{commit, create, read_repo, RepoActError};
use entity_sdk_repos::records::*;

const SEED: u8 = 0x52;

fn peer() -> Arc<PeerContext> {
    let ctx = Arc::new(
        PeerContextBuilder::new()
            .keypair(Keypair::from_seed([SEED; 32]))
            .config(PeerConfig {
                debug_open_grants: false,
                ..PeerConfig::default()
            })
            .build()
            .expect("the peer builds"),
    );
    ctx.start_engines();
    ctx
}

fn signer() -> IdentityKeypair {
    IdentityKeypair::Ed25519(Keypair::from_seed([SEED; 32]))
}

fn repo(prefix: &str) -> Repo {
    Repo {
        id: RepoId::new("demo").unwrap(),
        name: "Demo".into(),
        description: None,
        prefix: prefix.into(),
        default_branch: BranchName::parse("main").unwrap(),
        readme: Some("README.md".into()),
        license: None,
        upstream: None,
    }
}

/// A file-bundle file entry (`app/file-bundle/file`, §2.2) naming `bytes`' hash.
fn file_entry(bytes: &[u8]) -> Entity {
    let content = Hash::sha256_over_bytes(bytes);
    Entity::new(
        "app/file-bundle/file",
        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
            entity_ecf::text("content"),
            entity_ecf::bytes(content.to_bytes()),
        )])),
    )
    .unwrap()
}

async fn at(d: &DispatchHandle, path: &str) -> Option<Entity> {
    d.load_at(path).await.expect("the store answers")
}

fn branch_path(me: &str, prefix: &str, name: &str) -> String {
    let ph = entity_revision::prefix_hash(&format!("/{me}/{prefix}"));
    format!("/{me}/system/revision/{ph}/branches/{name}")
}

/// §13.3 and C19: creating a repository creates its default branch from the first version and checks
/// it out, so a second commit advances it. Each commit with a message carries a record its author's
/// signature attributes; the catalog lists the repository; the log is newest first.
#[tokio::test(flavor = "multi_thread")]
async fn c19_a_repository_created_and_committed_twice_names_the_second_version_on_its_branch() {
    let ctx = peer();
    let d = DispatchHandle::Direct(ctx.clone());
    let me = d.local_peer_id();
    let r = repo("wt/");
    d.put(format!("/{me}/wt/README.md"), file_entry(b"hello"))
        .await
        .unwrap();

    let first = create(&d, &signer(), &r, Some("Create Demo"), 1_000)
        .await
        .expect("created");
    let main = branch_path(&me, "wt/", "main");
    assert_eq!(
        at(&d, &main).await.map(|e| e.content_hash),
        Some(first.version),
        "main is the first version"
    );

    let record = at(&d, &format!("/{me}/{}", commit_key(&first.version)))
        .await
        .expect("a commit record");
    assert_eq!(Some(record.content_hash), first.commit);
    let sig = at(
        &d,
        &format!("/{me}/{}", signature_key(&me, &record.content_hash)),
    )
    .await;
    assert!(
        matches!(read_commit(&me, &first.version, &record, sig.as_ref()), CommitRead::Attributed(ref c) if c.message.as_deref() == Some("Create Demo")),
        "the commit record is attributed to its author"
    );
    assert_eq!(read_repo(&d, &r.id).await.unwrap(), Some(r.clone()));
    let (_, rows) = Catalog::read(
        &at(&d, &format!("/{me}/{}", catalog_key()))
            .await
            .expect("a catalog"),
    )
    .unwrap();
    assert!(
        matches!(rows.as_slice(), [CatalogRow::Entry(e)] if e.id == r.id),
        "the catalog lists it: {rows:?}"
    );

    d.put(format!("/{me}/wt/src/main.rs"), file_entry(b"fn main() {}"))
        .await
        .unwrap();
    let second = commit(&d, &signer(), &r, None, 2_000)
        .await
        .expect("committed");
    assert_ne!(second.version, first.version);
    assert_eq!(second.commit, None, "no message, no record (§3.3.3)");
    assert!(at(&d, &format!("/{me}/{}", commit_key(&second.version)))
        .await
        .is_none());
    assert_eq!(
        at(&d, &main).await.map(|e| e.content_hash),
        Some(second.version),
        "C19: main names the second version"
    );

    let page = LogPage::from_entity(
        &at(&d, &format!("/{me}/{}", log_page_key(&r.id, 0)))
            .await
            .expect("a log page"),
        0,
    )
    .unwrap();
    assert_eq!(
        page.versions,
        vec![second.version, first.version],
        "newest first"
    );
}

/// ⛔ **C25 (§13d.1): one writer commits an unchanged directory twice, with two messages: one version,
/// one record, the first; the record's path is bound once.** go `R-15j-1`: the second message used to
/// mint a second record for the head at `commit_key(head)`.
#[tokio::test(flavor = "multi_thread")]
async fn c25_an_unchanged_commit_writes_no_second_record_and_says_nothing_changed() {
    let ctx = peer();
    let d = DispatchHandle::Direct(ctx.clone());
    let me = d.local_peer_id();
    let r = repo("wt/");
    d.put(format!("/{me}/wt/README.md"), file_entry(b"hello"))
        .await
        .unwrap();
    let first = create(&d, &signer(), &r, Some("first"), 1_000)
        .await
        .expect("created");
    let key = format!("/{me}/{}", commit_key(&first.version));
    let record = at(&d, &key).await.expect("the first record");

    for (message, now) in [(Some("second"), 2_000), (None, 3_000)] {
        let again = commit(&d, &signer(), &r, message, now)
            .await
            .expect("an unchanged commit is not an error");
        assert!(
            again.unchanged,
            "{message:?}: nothing changed, and it says so"
        );
        assert_eq!(again.version, first.version, "one version");
        assert_eq!(again.commit, None, "no record for it");
    }
    let still = at(&d, &key).await.expect("the record");
    assert_eq!(
        still.content_hash, record.content_hash,
        "the first record stands, never rebound"
    );
    let page = LogPage::from_entity(
        &at(&d, &format!("/{me}/{}", log_page_key(&r.id, 0)))
            .await
            .expect("a log page"),
        0,
    )
    .unwrap();
    assert_eq!(page.versions, vec![first.version], "the log names it once");

    // A change after it commits as before: a new version, its own record.
    d.put(format!("/{me}/wt/src/main.rs"), file_entry(b"fn main() {}"))
        .await
        .unwrap();
    let changed = commit(&d, &signer(), &r, Some("third"), 4_000)
        .await
        .expect("committed");
    assert!(!changed.unchanged && changed.version != first.version);
    assert!(changed.commit.is_some());
}

/// Refused before anything is written: a second create of one id, a prefix that would hold the records
/// (§2.1, C2), a signer that is not this peer, and a commit to a repository that is not here.
#[tokio::test(flavor = "multi_thread")]
async fn a_create_that_would_not_conform_writes_nothing() {
    let ctx = peer();
    let d = DispatchHandle::Direct(ctx.clone());
    let me = d.local_peer_id();

    let held = repo("app/repos/demo/src/");
    assert!(matches!(
        create(&d, &signer(), &held, None, 1).await,
        Err(RepoActError::Record(RepoError::PrefixHoldsTheRecords(_)))
    ));
    let someone = IdentityKeypair::Ed25519(Keypair::from_seed([0x01; 32]));
    assert!(matches!(
        create(&d, &someone, &repo("wt/"), None, 1).await,
        Err(RepoActError::SignerIsNotThisPeer { .. })
    ));
    assert!(matches!(
        commit(&d, &signer(), &repo("wt/"), None, 1).await,
        Err(RepoActError::NotFound(_))
    ));
    assert!(
        at(&d, &format!("/{me}/{}", catalog_key())).await.is_none(),
        "nothing was written"
    );
    assert!(at(
        &d,
        &format!("/{me}/{}", repo_key(&RepoId::new("demo").unwrap()))
    )
    .await
    .is_none());

    create(&d, &signer(), &repo("wt/"), None, 1)
        .await
        .expect("created");
    assert_eq!(
        create(&d, &signer(), &repo("wt/"), None, 2).await,
        Err(RepoActError::Exists("demo".into()))
    );
}
