//! **Committing a directory** (`APP-CONVENTION-REPOS` §2.2, §7; browser-rust `B-374` item 1): the
//! version a commit makes holds exactly the directory's files, and its bundle name is the lift's.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use entity_crypto::Keypair;
use entity_local_files::BundleEntry;
use entity_peer::PeerConfig;
use entity_sdk::{PeerContext, PeerContextBuilder};
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_repos::bundle::{bind_bundle, version_files};
use entity_sdk_repos::commit::read_commit;
use entity_sdk_repos::create::RepoActError;
use entity_sdk_repos::dir::{commit_dir, create_from_dir, stage, sync_dir, Synced};
use entity_sdk_repos::records::*;
use entity_sdk_repos::{live, read};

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
        name: "Demo".into(),
        description: None,
        prefix: prefix.into(),
        default_branch: BranchName::parse("main").unwrap(),
        readme: Some("README.md".into()),
        license: None,
        upstream: None,
    }
}

/// A fresh directory under the test target, never `/tmp`.
fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("repos-dir-{name}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write(dir: &Path, rel: &str, bytes: &[u8]) {
    let p = dir.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, bytes).unwrap();
}

/// ⭐ `B-374`'s gate. The first version's bundle name is the lift's, recomputed from the version; a
/// file removed from the directory is gone from the next version, which records it as deleted, and
/// whose bundle name is the second lift's. Two versions, one history: the commit is on `main`.
#[tokio::test(flavor = "multi_thread")]
async fn a_committed_directory_is_its_bundle_and_a_removed_file_is_gone_from_the_next_version() {
    let ctx = peer(0x61);
    let d = DispatchHandle::Direct(ctx.clone());
    let src = scratch("gate");
    write(&src, "README.md", b"# demo\n");
    write(&src, "src/main.rs", b"fn main() {}\n");
    write(&src, "src/old.rs", b"// going\n");
    std::fs::create_dir_all(src.join("empty")).unwrap();

    let r = repo("demo", "src-tree/");
    let first = create_from_dir(&ctx, &r, &src, Some("Create"), 1_000)
        .await
        .expect("created from the directory");
    assert!(first.report.is_empty(), "lossless: {:?}", first.report);
    assert_eq!(first.bound.bound, 4, "three files and one empty directory");
    let v1 = version_files(&d, &first.committed.version)
        .await
        .expect("the first version reads as a bundle");
    assert_eq!(
        v1.bundle, first.bundle,
        "§7: the version's bundle name is the lift's"
    );
    assert_eq!(v1.deleted, 0);
    assert_eq!(
        v1.entries.keys().map(String::as_str).collect::<Vec<_>>(),
        ["README.md", "empty", "src/main.rs", "src/old.rs"]
    );
    assert_eq!(v1.entries["empty"], BundleEntry::Directory);
    // Signed by the peer that holds the context, never a key handed to the caller: attributed.
    let me = d.local_peer_id();
    let record = d
        .load_at(&format!("/{me}/{}", commit_key(&first.committed.version)))
        .await
        .unwrap()
        .expect("a commit record");
    let sig = d
        .load_at(&format!(
            "/{me}/{}",
            signature_key(&me, &record.content_hash)
        ))
        .await
        .unwrap();
    assert!(
        read_commit(&me, &first.committed.version, &record, sig.as_ref()).may_name_the_author(),
        "the context's signature attributes the commit"
    );

    std::fs::remove_file(src.join("src/old.rs")).unwrap();
    write(&src, "src/main.rs", b"fn main() { println!(\"hi\"); }\n");
    let second = commit_dir(&ctx, &r.id, &src, Some("Drop old.rs"), 2_000)
        .await
        .expect("committed");
    assert_eq!(second.bound.removed, 1, "old.rs unbound");
    assert_eq!(second.bound.bound, 1, "main.rs changed");
    assert_eq!(
        second.bound.unchanged, 2,
        "README.md and empty/ as they were"
    );
    assert_ne!(second.committed.version, first.committed.version);
    let v2 = version_files(&d, &second.committed.version)
        .await
        .expect("the second version reads as a bundle");
    assert!(
        !v2.entries.contains_key("src/old.rs"),
        "§2.2: a deletion is a deletion"
    );
    assert_eq!(v2.deleted, 1, "the version records it as deleted");
    assert_eq!(v2.bundle, second.bundle, "the second lift's name");
    assert_ne!(v2.bundle, v1.bundle);

    // What a window and the verb read back: the head on `main` is the second version, and the log
    // lists both, newest first, each attributed by the peer's own signature.
    let me = d.local_peer_id();
    let records = live::source(&d, &me);
    assert_eq!(
        read::head(&records, &me, &r).await.unwrap(),
        Some(second.committed.version)
    );
    let log = read::log(&records, &me, &r.id, None)
        .await
        .unwrap()
        .expect("a log");
    assert_eq!(
        log.entries.iter().map(|e| e.version).collect::<Vec<_>>(),
        [second.committed.version, first.committed.version]
    );
    assert!(log
        .entries
        .iter()
        .all(|e| e.commit.as_ref().is_some_and(|c| c.may_name_the_author())));
    let (_, rows) = read::catalog(&records).await.unwrap().expect("a catalog");
    assert!(matches!(rows.as_slice(), [CatalogRow::Entry(e)] if e.id == r.id));
}

/// C14's shape: the same files with different deletion histories are one bundle name. Committing the
/// first directory again after the removal names the first bundle, from a version that is not the first.
#[tokio::test(flavor = "multi_thread")]
async fn the_same_files_after_a_deletion_are_the_same_bundle_and_another_version() {
    let ctx = peer(0x62);
    let d = DispatchHandle::Direct(ctx.clone());
    let src = scratch("c14");
    write(&src, "a.txt", b"a");
    write(&src, "b.txt", b"b");
    let r = repo("c14", "wt/");
    let first = create_from_dir(&ctx, &r, &src, None, 1).await.unwrap();
    std::fs::remove_file(src.join("b.txt")).unwrap();
    commit_dir(&ctx, &r.id, &src, None, 2).await.unwrap();
    write(&src, "b.txt", b"b");
    let third = commit_dir(&ctx, &r.id, &src, None, 3).await.unwrap();

    assert_eq!(third.bundle, first.bundle, "one bundle name");
    assert_ne!(
        third.committed.version, first.committed.version,
        "two versions"
    );
    let v3 = version_files(&d, &third.committed.version).await.unwrap();
    assert_eq!(v3.bundle, first.bundle);
    assert_eq!(
        third.committed.commit, None,
        "§3.3.3: no message, no record"
    );
}

/// A refused create binds nothing: the id is taken, so the directory is never lifted into the prefix.
#[tokio::test(flavor = "multi_thread")]
async fn a_create_refused_as_existing_binds_nothing_under_the_prefix() {
    let ctx = peer(0x63);
    let d = DispatchHandle::Direct(ctx.clone());
    let me = d.local_peer_id();
    let src = scratch("exists");
    write(&src, "one.txt", b"1");
    create_from_dir(&ctx, &repo("taken", "first/"), &src, None, 1)
        .await
        .unwrap();
    let other = scratch("exists-other");
    write(&other, "two.txt", b"2");
    let again = create_from_dir(&ctx, &repo("taken", "second/"), &other, None, 2).await;
    assert!(matches!(again, Err(RepoActError::Exists(_))), "{again:?}");
    assert!(
        d.bound_paths_under(&format!("/{me}/second/"))
            .await
            .unwrap()
            .is_empty(),
        "nothing bound under the refused prefix"
    );
}

/// W3 is refused before a write: an entry below a file is not a bundle.
#[tokio::test(flavor = "multi_thread")]
async fn a_bundle_that_is_not_well_formed_is_refused_before_anything_is_bound() {
    let ctx = peer(0x64);
    let d = DispatchHandle::Direct(ctx.clone());
    let me = d.local_peer_id();
    let blob = entity_hash::Hash::sha256_over_bytes(b"x");
    let mut entries = std::collections::BTreeMap::new();
    entries.insert(
        "a".to_string(),
        BundleEntry::File {
            content: blob,
            executable: false,
        },
    );
    entries.insert(
        "a/b".to_string(),
        BundleEntry::File {
            content: blob,
            executable: false,
        },
    );
    let r = bind_bundle(&d, &repo("bad", "bad/"), &entries).await;
    assert!(matches!(r, Err(RepoActError::Bundle(_))), "{r:?}");
    assert!(d
        .bound_paths_under(&format!("/{me}/bad/"))
        .await
        .unwrap()
        .is_empty());
}

/// `sync_dir`, what a host that versions a directory on every start calls: created when absent, no
/// version when the files are the head's, a version when they changed. Falsified by a stray bind:
/// a file bound under the prefix and never committed does not make the directory read as committed.
#[tokio::test(flavor = "multi_thread")]
async fn a_synced_directory_makes_a_version_only_when_its_files_change() {
    let ctx = peer(0x64);
    let d = DispatchHandle::Direct(ctx.clone());
    let me = d.local_peer_id();
    let src = scratch("sync");
    write(&src, "a.txt", b"a");
    let r = repo("synced", "sync/");

    let Synced::Created(first) = sync_dir(&ctx, &r, &src, None, 1).await.unwrap() else {
        panic!("absent: created")
    };
    assert_eq!(
        sync_dir(&ctx, &r, &src, None, 2).await.unwrap(),
        Synced::Unchanged {
            version: first.committed.version,
            bundle: first.bundle
        },
        "the same files: no version"
    );

    write(&src, "b.txt", b"b");
    let Synced::Committed(second) = sync_dir(&ctx, &r, &src, Some("b"), 3).await.unwrap() else {
        panic!("a file added: a version")
    };
    assert_ne!(second.committed.version, first.committed.version);
    let records = live::source(&d, &me);
    assert_eq!(
        read::head(&records, &me, &r).await.unwrap(),
        Some(second.committed.version)
    );

    // A bind with no commit after it (a stopped commit): the directory still differs from the head.
    write(&src, "c.txt", b"c");
    let repo_here = entity_sdk_repos::create::read_repo(&d, &r.id)
        .await
        .unwrap()
        .unwrap();
    let lifted = entity_sdk_workload::bundle::lift_dir(&ctx, &src)
        .await
        .unwrap();
    bind_bundle(&d, &repo_here, &lifted.entries).await.unwrap();
    assert!(
        matches!(
            sync_dir(&ctx, &r, &src, None, 4).await.unwrap(),
            Synced::Committed(_)
        ),
        "bound and not committed is not committed"
    );
}

fn staged(dest: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut pending = vec![PathBuf::new()];
    while let Some(rel) = pending.pop() {
        for child in std::fs::read_dir(dest.join(&rel)).unwrap() {
            let child = child.unwrap();
            let r = rel.join(child.file_name());
            if child.file_type().unwrap().is_dir() {
                pending.push(r);
            } else {
                out.push(r.to_string_lossy().into_owned());
            }
        }
    }
    out.sort();
    out
}

/// Not a checkout: everything but what a build writes, and what was staged before is gone.
#[test]
fn a_plain_directory_is_staged_without_what_a_build_writes() {
    let (src, dest) = (scratch("stage-plain-src"), scratch("stage-plain-dest"));
    for f in [
        "a.txt",
        "sub/b.txt",
        "target/debug/x",
        "node_modules/m/i.js",
    ] {
        write(&src, f, f.as_bytes());
    }
    write(&dest, "stale.txt", b"old");
    assert_eq!(stage(&src, &dest).unwrap().files, 2);
    assert_eq!(staged(&dest), ["a.txt", "sub/b.txt"]);
}

/// ⛔ go `R-15j-2`: a plain directory's empty directories are versioned (FILE-BUNDLE §2), so go and
/// rust name one bundle for `a.txt` + `empty/`; a build's directory still is not.
#[tokio::test(flavor = "multi_thread")]
async fn a_plain_directory_keeps_its_empty_directories_and_skips_what_a_build_writes() {
    let (src, dest) = (scratch("stage-empty-src"), scratch("stage-empty-dest"));
    write(&src, "a.txt", b"a");
    std::fs::create_dir_all(src.join("empty/deeper")).unwrap();
    std::fs::create_dir_all(src.join("target/debug")).unwrap();
    assert_eq!(stage(&src, &dest).unwrap().files, 1);
    assert!(
        dest.join("empty/deeper").is_dir(),
        "an empty directory is staged"
    );
    assert!(!dest.join("target").exists(), "what a build writes is not");
    let lifted = entity_sdk_workload::bundle::lift_dir(&peer(41), &dest)
        .await
        .expect("lifts");
    let dirs: Vec<_> = lifted
        .entries
        .iter()
        .filter(|(_, e)| matches!(e, entity_local_files::BundleEntry::Directory))
        .map(|(k, _)| k.as_str())
        .collect();
    assert_eq!(
        dirs,
        ["empty/deeper"],
        "one empty directory in the bundle, the deepest"
    );
    assert_eq!(
        lifted.entries.len(),
        2,
        "a.txt and empty/deeper: {:?}",
        lifted.entries.keys()
    );
}

/// A checkout: as its git sees it, so what `.gitignore` excludes is not versioned and an untracked
/// file it does not exclude is.
#[test]
fn a_checkout_is_staged_as_its_git_sees_it() {
    let (src, dest) = (scratch("stage-git-src"), scratch("stage-git-dest"));
    let git = std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(&src)
        .status();
    assert!(
        git.is_ok_and(|s| s.success()),
        "git runs where this is built: this arm is measured, never skipped"
    );
    for f in ["a.txt", "build/out.bin", "new.txt"] {
        write(&src, f, f.as_bytes());
    }
    std::fs::write(src.join(".gitignore"), "build/\n").unwrap();
    assert_eq!(stage(&src, &dest).unwrap().files, 3);
    assert_eq!(staged(&dest), [".gitignore", "a.txt", "new.txt"]);
}
