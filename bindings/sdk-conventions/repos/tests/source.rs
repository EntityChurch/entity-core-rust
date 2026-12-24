//! **One source, the reads a browser makes** (`source`; browser-rust `B-374`): a version's files, a
//! file's bytes and a file's diff between two versions, over a live source. The published arm is the
//! same three calls over a static origin, gated where a signed root is written (browser-rust's
//! `a_repository_published_statically_reads_back_with_no_peer_and_keeps_its_history`).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use entity_crypto::Keypair;
use entity_local_files::BundleEntry;
use entity_peer::PeerConfig;
use entity_sdk::{PeerContext, PeerContextBuilder};
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_repos::dir::{create_from_dir, sync_dir, Synced};
use entity_sdk_repos::records::*;
use entity_sdk_repos::source::{file_bytes, file_diff, version, FileDiff, Side, Source};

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

fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("repos-source-{name}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write(dir: &Path, rel: &str, bytes: &[u8]) {
    let p = dir.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, bytes).unwrap();
}

/// The side a compare reads: `rel` in `files`, which is version `v`.
fn side(
    v: entity_hash::Hash,
    files: &entity_sdk_repos::bundle::VersionFiles,
    rel: &str,
) -> Option<Side> {
    content(files, rel).map(|blob| Side { version: v, blob })
}

fn content(files: &entity_sdk_repos::bundle::VersionFiles, rel: &str) -> Option<entity_hash::Hash> {
    match files.entries.get(rel) {
        Some(BundleEntry::File { content, .. }) => Some(*content),
        _ => None,
    }
}

/// ⭐ Two versions read through one source: a changed file is its line diff, an added one all `+`, a
/// file that is not text is named by its size, and the bytes read are the bytes committed.
#[tokio::test(flavor = "multi_thread")]
async fn a_source_reads_two_versions_their_bytes_and_what_changed() {
    let ctx = peer(0x73);
    let d = DispatchHandle::Direct(ctx.clone());
    let me = ctx.peer_id().to_string();
    let src = scratch("two");
    write(&src, "README.md", b"one\ntwo\n");
    write(&src, "logo.bin", &[0xff, 0x00, 0xfe]);
    let r = Repo {
        id: RepoId::new("demo").unwrap(),
        name: "Demo".into(),
        description: None,
        prefix: "src/demo/".into(),
        default_branch: BranchName::parse("main").unwrap(),
        readme: None,
        license: None,
        upstream: None,
    };
    let first = create_from_dir(&ctx, &r, &src, Some("one"), 1_000)
        .await
        .unwrap();
    write(&src, "README.md", b"one\n2\n");
    write(&src, "logo.bin", &[0xff, 0x01, 0xfe]);
    write(&src, "NEW.md", b"new\n");
    let Synced::Committed(second) = sync_dir(&ctx, &r, &src, Some("two"), 2_000).await.unwrap()
    else {
        panic!("a new version");
    };

    let s = Source::Live(entity_sdk_repos::live::source(&d, &me));
    assert!(!s.is_published());
    let (va, vb) = (first.committed.version, second.committed.version);
    let (a, b) = (
        version(&s, &r, &first.committed.version).await.unwrap(),
        version(&s, &r, &second.committed.version).await.unwrap(),
    );
    assert_eq!(
        file_bytes(
            &s,
            &r,
            "README.md",
            None,
            &content(&b, "README.md").unwrap()
        )
        .await
        .unwrap(),
        b"one\n2\n"
    );
    let changed = file_diff(
        &s,
        &r,
        "README.md",
        side(va, &a, "README.md"),
        side(vb, &b, "README.md"),
    )
    .await
    .unwrap();
    assert_eq!(changed, FileDiff::Text(" one\n-two\n+2\n".into()));
    let added = file_diff(&s, &r, "NEW.md", None, side(vb, &b, "NEW.md"))
        .await
        .unwrap();
    assert_eq!(added, FileDiff::Text("+new\n".into()));
    let binary = file_diff(
        &s,
        &r,
        "logo.bin",
        side(va, &a, "logo.bin"),
        side(vb, &b, "logo.bin"),
    )
    .await
    .unwrap();
    assert_eq!(binary, FileDiff::Binary(3));
}
