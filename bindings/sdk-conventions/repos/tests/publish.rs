//! **A static publication of a repository** (`APP-CONVENTION-REPOS` §13.1, §13a.2; browser-rust `B-374`):
//! the repositories named and no other, the default branch's ref, and a closure whole enough that a
//! reader holding only what was published reads every version and every file's bytes.

use std::collections::HashMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use entity_crypto::Keypair;
use entity_entity::Entity;
use entity_hash::Hash;
use entity_local_files::BundleEntry;
use entity_peer::PeerConfig;
use entity_sdk::{PeerContext, PeerContextBuilder};
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_repos::bundle::{
    entry_in, version_bindings_in, version_entry, version_files, version_files_in, Content,
};
use entity_sdk_repos::create::RepoActError;
use entity_sdk_repos::dir::{create_from_dir, sync_dir, Synced};
use entity_sdk_repos::publish::plan;
use entity_sdk_repos::records::*;
use entity_store::ContentStore;

fn peer(seed: u8) -> Arc<PeerContext> {
    let ctx = Arc::new(
        PeerContextBuilder::new()
            .keypair(Keypair::from_seed([seed; 32]))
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

fn repo(id: &str, prefix: &str) -> Repo {
    Repo {
        id: RepoId::new(id).unwrap(),
        name: format!("Repo {id}"),
        description: None,
        prefix: prefix.into(),
        default_branch: BranchName::parse("main").unwrap(),
        readme: Some("README.md".into()),
        license: None,
        upstream: None,
    }
}

fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("repos-publish-{name}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write(dir: &Path, rel: &str, bytes: &[u8]) {
    let p = dir.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, bytes).unwrap();
}

/// What a reader with no peer has: the published bodies, by hash.
struct Served(HashMap<Hash, Entity>);

impl Content for Served {
    fn load(&self, hash: Hash) -> impl Future<Output = Result<Option<Entity>, String>> {
        let e = self.0.get(&hash).cloned();
        async move { Ok(e) }
    }
}

/// [`Served`], counting what was loaded.
struct Counted<'a>(&'a Served, std::cell::Cell<usize>);

impl Content for Counted<'_> {
    fn load(&self, hash: Hash) -> impl Future<Output = Result<Option<Entity>, String>> {
        self.1.set(self.1.get() + 1);
        self.0.load(hash)
    }
}

/// ⭐ `B-374`'s gate for §13.1. Two repositories here, one named. The publication binds the named one's
/// record, its `main` ref at the version two commits made, its log and both commit records with their
/// signatures; its catalog lists that repository and not the other, and nothing of the other is in it.
/// From the published bodies alone, both versions read as the bundles this peer reads them as, the
/// second's parent is the first, and a file of more than one chunk reassembles byte for byte.
#[tokio::test(flavor = "multi_thread")]
async fn a_publication_holds_the_named_repository_its_ref_and_a_closure_a_reader_needs_nothing_else_for(
) {
    let ctx = peer(0x71);
    let d = DispatchHandle::Direct(ctx.clone());
    let me = ctx.peer_id().to_string();

    let src = scratch("named");
    write(&src, "README.md", b"# published\n");
    let big: Vec<u8> = (0..1_300_000u32).map(|i| (i % 251) as u8).collect();
    write(&src, "data/big.bin", &big);
    let r = repo("named", "repos/named/");
    let first = create_from_dir(&ctx, &r, &src, Some("Create"), 1_000)
        .await
        .expect("created");
    write(&src, "src/lib.rs", b"pub fn f() {}\n");
    let Synced::Committed(second) = sync_dir(&ctx, &r, &src, Some("Add lib"), 2_000)
        .await
        .expect("synced")
    else {
        panic!("a changed directory is a new version");
    };

    let other_src = scratch("unnamed");
    write(&other_src, "secret.txt", b"not for publication\n");
    create_from_dir(
        &ctx,
        &repo("unnamed", "repos/unnamed/"),
        &other_src,
        Some("Create"),
        1_500,
    )
    .await
    .expect("created");

    let p = plan(&d, std::slice::from_ref(&r.id))
        .await
        .expect("planned");

    // The records, by key.
    assert_eq!(p.repos.len(), 1);
    let one = &p.repos[0];
    assert_eq!((one.versions, one.commits), (2, 2), "{one:?}");
    assert_eq!(
        one.head, second.committed.version,
        "the ref names the newest version"
    );
    let (_, rows) = Catalog::read(&p.keyed[&catalog_key()]).expect("the catalog reads");
    let ids: Vec<String> = rows
        .iter()
        .filter_map(|row| match row {
            CatalogRow::Entry(e) => Some(e.id.as_str().to_string()),
            _ => None,
        })
        .collect();
    assert_eq!(
        ids,
        ["named"],
        "the catalog lists what was published and nothing else"
    );
    assert!(p.keyed.contains_key(&repo_key(&r.id)));
    assert!(p.keyed.contains_key(&log_head_key(&r.id)));
    for v in [first.committed.version, second.committed.version] {
        let record = &p.keyed[&commit_key(&v)];
        assert!(
            p.keyed
                .contains_key(&signature_key(&me, &record.content_hash)),
            "the commit's signature"
        );
    }
    assert!(
        !p.keyed.keys().any(|k| k.contains("unnamed")),
        "nothing of a repository nobody named: {:?}",
        p.keyed.keys().collect::<Vec<_>>()
    );

    // The closure: what a reader holding only the published bodies reads.
    let served = Served(
        p.by_hash
            .iter()
            .map(|e| (e.content_hash, e.clone()))
            .collect(),
    );
    for v in [first.committed.version, second.committed.version] {
        let here = version_files(&d, &v).await.expect("this peer reads it");
        let there = version_files_in(&served, &v)
            .await
            .expect("the publication reads it");
        assert_eq!(there, here, "a version reads the same from the publication");
    }
    // ⭐ browser-rust `B-450`: a published version listed from its trie alone binds the paths the
    // whole read does, each entry read later is the one the whole read has, and the listing reads
    // exactly what the whole read does but the entries.
    for v in [first.committed.version, second.committed.version] {
        let counted = Counted(&served, std::cell::Cell::new(0));
        let whole = version_files_in(&counted, &v).await.unwrap();
        let whole_loads = counted.1.replace(0);
        let listed = version_bindings_in(&counted, &v)
            .await
            .expect("the trie lists it");
        assert_eq!(
            listed.bindings.keys().collect::<Vec<_>>(),
            whole.entries.keys().collect::<Vec<_>>()
        );
        assert_eq!(listed.deleted, whole.deleted);
        assert_eq!(
            counted.1.get() + whole.entries.len(),
            whole_loads,
            "no entry is read to list"
        );
        for (rel, h) in &listed.bindings {
            assert_eq!(
                &entry_in(&served, h, rel).await.unwrap(),
                &whole.entries[rel]
            );
        }
    }
    // What changed between them, from the published versions alone: one file added.
    let (v1, v2) = (
        version_files_in(&served, &first.committed.version)
            .await
            .unwrap(),
        version_files_in(&served, &second.committed.version)
            .await
            .unwrap(),
    );
    let changes = entity_sdk_repos::diff::between(&v1, &v2);
    assert_eq!(
        changes.keys().collect::<Vec<_>>(),
        ["src/lib.rs"],
        "{changes:?}"
    );
    assert!(matches!(
        changes["src/lib.rs"],
        entity_sdk_repos::diff::Change::Added(_)
    ));
    assert!(entity_sdk_repos::diff::between(&v2, &v2).is_empty());
    let parents = version_entry(&served, &second.committed.version)
        .await
        .unwrap()
        .parents;
    assert_eq!(
        parents,
        vec![first.committed.version],
        "history is published: the first is the parent"
    );
    let files = version_files_in(&served, &second.committed.version)
        .await
        .unwrap();
    let BundleEntry::File { content, .. } = files.entries["data/big.bin"] else {
        panic!("a file");
    };
    let store = entity_store::MemoryContentStore::new();
    for e in &p.by_hash {
        store.put(e.clone()).unwrap();
    }
    let store: Arc<dyn ContentStore> = Arc::new(store);
    let bytes = entity_content::reassemble_async(&store, &content)
        .await
        .expect("the bytes are whole");
    assert_eq!(
        bytes, big,
        "a file of more than one chunk reassembles from the publication"
    );
    assert!(
        !p.by_hash
            .iter()
            .any(|e| e.data.windows(9).any(|w| w == b"not for p")),
        "no byte of the unnamed repository is served"
    );
}

/// A repository that is not here is refused, and nothing is answered: a publication of a name that
/// holds nothing would publish a catalog row whose record fails.
#[tokio::test(flavor = "multi_thread")]
async fn naming_a_repository_that_is_not_here_is_refused() {
    let ctx = peer(0x72);
    let d = DispatchHandle::Direct(ctx.clone());
    let err = plan(&d, &[RepoId::new("absent").unwrap()])
        .await
        .expect_err("refused");
    assert!(
        matches!(err, RepoActError::NotFound(ref id) if id == "absent"),
        "{err:?}"
    );
}

/// ⭐ browser-rust `B-450`, over a trie of more than one level: 300 files across folders (a node holds
/// 32 slots of at most 3), published, then listed from the trie alone. The listing binds every path
/// the whole read does, reads more than one node (so a level's links were followed), and reads no
/// entry; a deleted file is counted, never listed.
#[tokio::test(flavor = "multi_thread")]
async fn a_published_version_of_many_files_is_listed_from_its_trie_alone() {
    let ctx = peer(0x72);
    let d = DispatchHandle::Direct(ctx.clone());
    let src = scratch("many");
    for i in 0..300 {
        write(
            &src,
            &format!("dir{}/file{i}.txt", i % 7),
            format!("file {i}\n").as_bytes(),
        );
    }
    let r = repo("many", "repos/many/");
    create_from_dir(&ctx, &r, &src, Some("Create"), 1_000)
        .await
        .expect("created");
    std::fs::remove_file(src.join("dir0/file0.txt")).unwrap();
    let Synced::Committed(second) = sync_dir(&ctx, &r, &src, Some("Remove one"), 2_000)
        .await
        .expect("synced")
    else {
        panic!("a changed directory is a new version");
    };
    let p = plan(&d, std::slice::from_ref(&r.id))
        .await
        .expect("planned");
    let served = Served(
        p.by_hash
            .iter()
            .map(|e| (e.content_hash, e.clone()))
            .collect(),
    );
    let v = second.committed.version;
    let counted = Counted(&served, std::cell::Cell::new(0));
    let whole = version_files_in(&counted, &v).await.unwrap();
    let whole_loads = counted.1.replace(0);
    let listed = version_bindings_in(&counted, &v).await.unwrap();
    assert_eq!(whole.entries.len(), 299);
    assert_eq!(
        listed.bindings.keys().collect::<Vec<_>>(),
        whole.entries.keys().collect::<Vec<_>>()
    );
    assert!(!listed.bindings.contains_key("dir0/file0.txt"));
    assert_eq!(listed.deleted, whole.deleted);
    let nodes = counted.1.get() - 1; // the version entry, then the trie
    assert!(nodes > 1, "a trie of one node walks no level: {nodes}");
    assert_eq!(
        counted.1.get() + whole.entries.len(),
        whole_loads,
        "no entry is read to list"
    );
    for (rel, h) in &listed.bindings {
        assert_eq!(
            &entry_in(&served, h, rel).await.unwrap(),
            &whole.entries[rel]
        );
    }
}
