//! FILE-BUNDLE for a run (`PROPOSAL-APP-CONVENTION-SOFTWARE-TREE` §2–§3, RUNNER 12.1): an `out`
//! lifted and named, held by its name, read back, and presented on an `in` mount.
//!
//! Every row asserts values (names, entries, modes, times, bytes), never only `Ok`. Scratch
//! directories live under `~/.cache/scratch/wl-bundle-test/`, never `/tmp`, and are removed.

use std::collections::BTreeMap;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use ciborium::Value;
use entity_entity::Entity;
use entity_hash::{Hash, HASH_ALGORITHM_SHA256};
use entity_local_files::BundleEntry;
use entity_sdk::{PeerContext, PeerContextBuilder};
use entity_sdk_workload::bundle::{self, Bundle};

fn peer() -> PeerContext {
    PeerContextBuilder::new()
        .generate_keypair()
        .build()
        .expect("the peer builds")
}

/// A fresh scratch directory for one row, removed by [`Scratch`]'s drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(row: &str) -> Self {
        let home = std::env::var("HOME").expect("HOME");
        let at = PathBuf::from(home)
            .join(".cache/scratch/wl-bundle-test")
            .join(format!("{row}-{}", std::process::id()));
        if at.exists() {
            unlock_and_remove(&at);
        }
        std::fs::create_dir_all(&at).expect("scratch");
        Scratch(at)
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        unlock_and_remove(&self.0);
    }
}

/// A presented tree is `0555` throughout, so its directories are made writable (never following a
/// link) before it can be removed.
fn unlock_and_remove(root: &Path) {
    fn unlock(p: &Path) {
        let Ok(meta) = std::fs::symlink_metadata(p) else {
            return;
        };
        if meta.file_type().is_dir() {
            let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755));
            if let Ok(listing) = std::fs::read_dir(p) {
                for child in listing.flatten() {
                    unlock(&child.path());
                }
            }
        }
    }
    unlock(root);
    let _ = std::fs::remove_dir_all(root);
}

fn write(path: &Path, bytes: &[u8], mode: u32) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("parent");
    }
    std::fs::write(path, bytes).expect("write");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
}

/// Deterministic bytes that do not compress into one chunk: xorshift64.
fn noise(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.extend_from_slice(&x.to_le_bytes());
    }
    out.truncate(len);
    out
}

const RUN: &[u8] = b"#!/bin/sh\necho built\n";
const TEXT: &[u8] = b"hello, bundle\n";

/// The tree every directory row lifts: an executable, a multi-chunk file, a plain file, a link
/// inside the tree, a link that leaves it, and an empty directory below an otherwise-empty one.
/// `plain_mode` lets two copies differ in bits the bundle does not carry.
fn make_tree(root: &Path, plain_mode: u32) {
    write(&root.join("bin/run"), RUN, 0o755);
    write(&root.join("lib/data.bin"), &noise(4 << 20, 7), plain_mode);
    write(&root.join("lib/x.txt"), TEXT, plain_mode);
    std::os::unix::fs::symlink("lib/x.txt", root.join("lnk")).expect("link");
    std::os::unix::fs::symlink("../../outside", root.join("escape")).expect("link");
    std::fs::create_dir_all(root.join("empty/inner")).expect("empty dir");
}

fn file_entry<'a>(b: &'a Bundle, rel: &str) -> (&'a Hash, bool) {
    match b.entries.get(rel) {
        Some(BundleEntry::File {
            content,
            executable,
        }) => (content, *executable),
        other => panic!("{rel}: not a file entry: {other:?}"),
    }
}

/// EXTENSION-TREE §3's empty-root node, spelled out: `{map: h'00000000', data: []}`.
fn hand_empty_root() -> Hash {
    let data = entity_ecf::to_ecf(&Value::Map(vec![
        (Value::Text("map".into()), Value::Bytes(vec![0; 4])),
        (Value::Text("data".into()), Value::Array(vec![])),
    ]));
    Entity::new("system/tree/snapshot/node", data)
        .expect("node")
        .content_hash
}

/// The `app/file-bundle/file` entry over `content`, spelled out (§2): `executable` only when true.
fn hand_file_entry(content: &Hash, executable: bool) -> Hash {
    let mut fields = vec![(
        Value::Text("content".into()),
        Value::Bytes(content.to_bytes()),
    )];
    if executable {
        fields.push((Value::Text("executable".into()), Value::Bool(true)));
    }
    Entity::new(
        "app/file-bundle/file",
        entity_ecf::to_ecf(&Value::Map(fields)),
    )
    .expect("entry")
    .content_hash
}

// (1) ------------------------------------------------------------------------------------------

#[tokio::test]
async fn two_directories_with_identical_bytes_have_one_name() {
    let s = Scratch::new("one-name");
    make_tree(&s.path("a"), 0o644);
    // Same bytes, same flags, other non-carried bits and other times.
    make_tree(&s.path("b"), 0o600);
    std::fs::File::open(s.path("b/lib/x.txt"))
        .unwrap()
        .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(12345))
        .unwrap();

    let ctx = peer();
    let a = bundle::lift_dir(&ctx, &s.path("a")).await.expect("lift a");
    let b = bundle::lift_dir(&ctx, &s.path("b")).await.expect("lift b");

    assert_eq!(a.name, b.name, "identical bytes and flags are one name");
    assert_eq!(a.entries, b.entries);
    assert_eq!(
        a.name.format_code(),
        HASH_ALGORITHM_SHA256,
        "named at the floor"
    );
    assert_ne!(a.name, hand_empty_root());
    assert!(a.report.is_empty(), "a lossless lift: {:?}", a.report);
    assert!(b.report.is_empty(), "a lossless lift: {:?}", b.report);

    let keys: Vec<&str> = a.entries.keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        [
            "bin/run",
            "empty/inner",
            "escape",
            "lib/data.bin",
            "lib/x.txt",
            "lnk"
        ]
    );
    assert!(file_entry(&a, "bin/run").1);
    assert!(!file_entry(&a, "lib/x.txt").1);
    assert_eq!(
        a.entries["lnk"],
        BundleEntry::Link {
            target: b"lib/x.txt".to_vec()
        }
    );
    assert_eq!(
        a.entries["escape"],
        BundleEntry::Link {
            target: b"../../outside".to_vec()
        },
        "a link that leaves the tree is carried as written, never followed"
    );
    assert_eq!(a.entries["empty/inner"], BundleEntry::Directory);

    // Each file's content is the canonical blob of its bytes (W6), multi-chunk where it is large.
    let (x, _) = file_entry(&a, "lib/x.txt");
    assert_eq!(
        *x,
        entity_content::blob_hash_of(TEXT, 1, entity_content::CANONICAL_CHUNK_SIZE as u64).unwrap()
    );
    let (data, _) = file_entry(&a, "lib/data.bin");
    let blob = ctx
        .store()
        .load_by_hash(data)
        .await
        .unwrap()
        .expect("the blob is stored");
    let (total, chunks) = entity_content::blob_entity_chunk_hashes(&blob).unwrap();
    assert_eq!(total, 4 << 20);
    assert!(
        chunks.len() >= 2,
        "a 4 MiB file is several chunks: {}",
        chunks.len()
    );
    for c in &chunks {
        assert!(ctx.store().has_content(c), "every chunk is stored");
    }
}

// (2) ------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_one_file_output_differing_only_in_its_flag_has_another_name() {
    let s = Scratch::new("flag");
    write(&s.path("plain"), RUN, 0o644);
    write(&s.path("exec"), RUN, 0o755);
    write(&s.path("owner-only"), RUN, 0o744);
    write(&s.path("not-owner"), RUN, 0o611);

    let ctx = peer();
    let plain = bundle::lift_file(&ctx, &s.path("plain")).await.unwrap();
    let exec = bundle::lift_file(&ctx, &s.path("exec")).await.unwrap();
    let owner_only = bundle::lift_file(&ctx, &s.path("owner-only"))
        .await
        .unwrap();
    let not_owner = bundle::lift_file(&ctx, &s.path("not-owner")).await.unwrap();

    assert!(plain.is_single() && exec.is_single());
    let (plain_content, plain_x) = file_entry(&plain, "");
    let (exec_content, exec_x) = file_entry(&exec, "");
    assert_eq!(plain_content, exec_content, "one file's bytes are one blob");
    assert!(!plain_x && exec_x);
    assert_ne!(plain.name, exec.name, "WL-9: the flag is part of the name");

    // §3.1: the owner-execute bit, and only it.
    assert_eq!(owner_only.name, exec.name, "0744 is executable, as 0755");
    assert_eq!(not_owner.name, plain.name, "0611 is not executable");
    assert!(
        not_owner.report.iter().any(|l| l.contains("dropped")),
        "a non-owner execute bit is reported dropped: {:?}",
        not_owner.report
    );
    assert!(plain.report.is_empty() && exec.report.is_empty());

    // §2.2's second case, by hand: the name IS the `app/file-bundle/file` entry's hash, over the
    // canonical blob of the bytes.
    let blob =
        entity_content::blob_hash_of(RUN, 1, entity_content::CANONICAL_CHUNK_SIZE as u64).unwrap();
    assert_eq!(*plain_content, blob);
    assert_eq!(bundle::store_blob(&ctx, RUN).await.unwrap(), blob);
    assert_eq!(plain.name, hand_file_entry(&blob, false));
    assert_eq!(exec.name, hand_file_entry(&blob, true));
}

// (3) ------------------------------------------------------------------------------------------

#[tokio::test]
async fn lift_hold_read_held_round_trips_the_name_and_entries() {
    let s = Scratch::new("round-trip");
    make_tree(&s.path("out"), 0o644);
    write(&s.path("one"), RUN, 0o755);

    let ctx = peer();
    let me = ctx.peer_id().to_string();
    let dir = bundle::lift_dir(&ctx, &s.path("out")).await.unwrap();
    let one = bundle::lift_file(&ctx, &s.path("one")).await.unwrap();

    assert!(
        bundle::read_held(&ctx, &dir.name).await.unwrap().is_none(),
        "not held before hold"
    );

    bundle::hold(&ctx, &dir)
        .await
        .expect("hold the directory bundle");
    bundle::hold(&ctx, &dir)
        .await
        .expect("holding again is the same hold");
    bundle::hold(&ctx, &one)
        .await
        .expect("hold the one-file bundle");

    // §2.3's places.
    let prefix = bundle::held_tree_prefix(&me, &dir.name);
    let bound: Vec<String> = ctx
        .store()
        .list(&prefix)
        .into_iter()
        .map(|e| e.path.strip_prefix(&prefix).unwrap().to_string())
        .collect();
    assert_eq!(
        bound,
        dir.entries.keys().cloned().collect::<Vec<_>>(),
        "exactly the entries, under the name"
    );
    assert!(ctx.store().has(&bundle::held_entry_path(&me, &one.name)));

    // The prefix is committed as a version with no parent, whose root is the name.
    let status = ctx.revision().status(prefix.clone()).await.unwrap();
    let head = status.head.expect("the held prefix is committed");
    let version = ctx.store().load_by_hash(&head).await.unwrap().unwrap();
    let v: Value = ciborium::from_reader(version.data.as_slice()).unwrap();
    let map = v.as_map().unwrap();
    let field = |k: &str| map.iter().find(|(key, _)| key.as_text() == Some(k));
    let root = field("root")
        .and_then(|(_, r)| r.as_bytes().cloned())
        .unwrap();
    assert_eq!(Hash::from_bytes(&root).unwrap(), dir.name);
    let parents = field("parents").map(|(_, p)| p.as_array().unwrap().len());
    assert!(matches!(parents, None | Some(0)), "parentless: {parents:?}");

    let back = bundle::read_held(&ctx, &dir.name)
        .await
        .unwrap()
        .expect("held");
    assert_eq!(back.name, dir.name);
    assert_eq!(back.entries, dir.entries);
    assert!(back.report.is_empty(), "{:?}", back.report);

    let back_one = bundle::read_held(&ctx, &one.name)
        .await
        .unwrap()
        .expect("held");
    assert_eq!(back_one.name, one.name);
    assert_eq!(back_one.entries, one.entries);
    assert!(back_one.is_single());
}

// (4) ------------------------------------------------------------------------------------------

#[tokio::test]
async fn materialize_presents_runner_12_1s_table() {
    let s = Scratch::new("present");
    make_tree(&s.path("out"), 0o600);
    write(&s.path("tool"), RUN, 0o700);

    let ctx = peer();
    let dir = bundle::lift_dir(&ctx, &s.path("out")).await.unwrap();
    bundle::hold(&ctx, &dir).await.unwrap();
    let held = bundle::read_held(&ctx, &dir.name).await.unwrap().unwrap();

    let dest = s.path("in");
    let not_presented = bundle::materialize(&ctx, &held, &dest).await.unwrap();

    // Only the links' own times are not presented, one line each.
    let mut lines = not_presented.clone();
    lines.sort();
    assert_eq!(lines.len(), 2, "{not_presented:?}");
    assert!(
        lines[0].starts_with("escape: link times not set"),
        "{lines:?}"
    );
    assert!(lines[1].starts_with("lnk: link times not set"), "{lines:?}");

    let mode = |rel: &str| std::fs::symlink_metadata(dest.join(rel)).unwrap().mode() & 0o7777;
    assert_eq!(mode("bin/run"), 0o555);
    assert_eq!(
        mode("lib/x.txt"),
        0o444,
        "0600 on the source is presented 0444"
    );
    assert_eq!(mode("lib/data.bin"), 0o444);
    for d in ["", "bin", "lib", "empty", "empty/inner"] {
        assert_eq!(mode(d), 0o555, "directory {d:?}");
    }
    for p in [
        "",
        "bin",
        "bin/run",
        "lib",
        "lib/x.txt",
        "lib/data.bin",
        "empty",
        "empty/inner",
    ] {
        let m = std::fs::symlink_metadata(dest.join(p)).unwrap();
        assert_eq!((m.mtime(), m.mtime_nsec()), (1, 0), "mtime of {p:?}");
        assert_eq!((m.atime(), m.atime_nsec()), (1, 0), "atime of {p:?}");
    }

    // A link is a link, its target the entry's bytes, and it is not followed.
    let lnk = std::fs::symlink_metadata(dest.join("lnk")).unwrap();
    assert!(lnk.file_type().is_symlink());
    assert_eq!(
        std::fs::read_link(dest.join("lnk")).unwrap(),
        Path::new("lib/x.txt")
    );
    let escape = std::fs::symlink_metadata(dest.join("escape")).unwrap();
    assert!(escape.file_type().is_symlink());
    assert_eq!(
        std::fs::read_link(dest.join("escape")).unwrap(),
        Path::new("../../outside")
    );

    assert_eq!(std::fs::read(dest.join("bin/run")).unwrap(), RUN);
    assert_eq!(std::fs::read(dest.join("lib/x.txt")).unwrap(), TEXT);
    assert_eq!(
        std::fs::read(dest.join("lib/data.bin")).unwrap(),
        noise(4 << 20, 7)
    );
    assert_eq!(
        std::fs::read_dir(dest.join("empty/inner")).unwrap().count(),
        0,
        "an empty directory is presented empty"
    );

    // A one-file bundle is presented AT dest.
    let tool = bundle::lift_file(&ctx, &s.path("tool")).await.unwrap();
    let at = s.path("in-tool/tool");
    let none = bundle::materialize(&ctx, &tool, &at).await.unwrap();
    assert!(none.is_empty(), "{none:?}");
    let m = std::fs::symlink_metadata(&at).unwrap();
    assert!(m.file_type().is_file());
    assert_eq!(m.mode() & 0o7777, 0o555);
    assert_eq!((m.mtime(), m.mtime_nsec()), (1, 0));
    assert_eq!(std::fs::read(&at).unwrap(), RUN);

    // Never written over: a second presentation at the same, now non-empty, root is refused.
    assert!(bundle::materialize(&ctx, &held, &dest).await.is_err());
}

// (5) ------------------------------------------------------------------------------------------

#[tokio::test]
async fn an_empty_directory_is_a_directory_entry_and_an_empty_root_is_the_empty_root_name() {
    let s = Scratch::new("empty");
    write(&s.path("out/a/keep.txt"), TEXT, 0o644);
    std::fs::create_dir_all(s.path("out/a/b")).unwrap();
    std::fs::create_dir_all(s.path("nothing")).unwrap();

    let ctx = peer();
    let b = bundle::lift_dir(&ctx, &s.path("out")).await.unwrap();
    let keys: Vec<&str> = b.entries.keys().map(String::as_str).collect();
    assert_eq!(keys, ["a/b", "a/keep.txt"], "`a` is inferred, never bound");
    assert_eq!(b.entries["a/b"], BundleEntry::Directory);

    let empty = bundle::lift_dir(&ctx, &s.path("nothing")).await.unwrap();
    assert!(
        empty.entries.is_empty(),
        "never a `directory` at the root (W4)"
    );
    assert_eq!(empty.name, hand_empty_root());
    assert!(empty.report.is_empty());

    bundle::hold(&ctx, &empty)
        .await
        .expect("the empty bundle holds");
    let back = bundle::read_held(&ctx, &empty.name)
        .await
        .unwrap()
        .expect("held");
    assert!(back.entries.is_empty());
    assert_eq!(back.name, hand_empty_root());

    let dest = s.path("in");
    let none = bundle::materialize(&ctx, &empty, &dest).await.unwrap();
    assert!(none.is_empty());
    let m = std::fs::symlink_metadata(&dest).unwrap();
    assert!(m.file_type().is_dir());
    assert_eq!(m.mode() & 0o7777, 0o555);
    assert_eq!(std::fs::read_dir(&dest).unwrap().count(), 0);
}

// (6) ------------------------------------------------------------------------------------------

#[tokio::test]
async fn read_held_refuses_a_held_prefix_whose_recomputed_name_differs() {
    let s = Scratch::new("tamper");
    make_tree(&s.path("out"), 0o644);
    write(&s.path("one"), RUN, 0o644);

    let ctx = peer();
    let me = ctx.peer_id().to_string();
    let dir = bundle::lift_dir(&ctx, &s.path("out")).await.unwrap();
    let one = bundle::lift_file(&ctx, &s.path("one")).await.unwrap();
    bundle::hold(&ctx, &dir).await.unwrap();
    bundle::hold(&ctx, &one).await.unwrap();

    // One entry under the held prefix rebound: the same path, the executable flag flipped.
    let (x, _) = file_entry(&dir, "lib/x.txt");
    let tampered = BundleEntry::File {
        content: *x,
        executable: true,
    };
    let path = format!("{}lib/x.txt", bundle::held_tree_prefix(&me, &dir.name));
    ctx.store()
        .put_async(&path, tampered.to_entity().unwrap())
        .await
        .unwrap();
    let refused = bundle::read_held(&ctx, &dir.name).await.unwrap_err();
    assert!(refused.contains("names"), "{refused}");

    // The one-file form: the held entry replaced by another file's.
    let other = bundle::store_blob(&ctx, b"other bytes").await.unwrap();
    ctx.store()
        .put_async(
            &bundle::held_entry_path(&me, &one.name),
            BundleEntry::File {
                content: other,
                executable: false,
            }
            .to_entity()
            .unwrap(),
        )
        .await
        .unwrap();
    let refused = bundle::read_held(&ctx, &one.name).await.unwrap_err();
    assert!(refused.contains("names"), "{refused}");

    // And a bundle whose `name` is not its entries' is refused by hold and by materialize.
    let lying = Bundle {
        name: one.name,
        entries: dir.entries.clone(),
        report: vec![],
    };
    assert!(bundle::hold(&ctx, &lying).await.is_err());
    assert!(bundle::materialize(&ctx, &lying, &s.path("lying"))
        .await
        .is_err());
}

// (7) ------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_fifo_and_an_inadmissible_name_are_refused_and_reported() {
    let s = Scratch::new("refused");
    write(&s.path("out/ok.txt"), TEXT, 0o644);
    let made = std::process::Command::new("mkfifo")
        .arg(s.path("out/pipe"))
        .status()
        .expect("mkfifo runs");
    assert!(made.success());
    // A C0 control character: ENTITY-CORE-PROTOCOL §1.4 does not admit it.
    write(&s.path("out/bad\u{1}name"), TEXT, 0o644);

    let ctx = peer();
    let b = bundle::lift_dir(&ctx, &s.path("out")).await.unwrap();
    let keys: Vec<&str> = b.entries.keys().map(String::as_str).collect();
    assert_eq!(keys, ["ok.txt"]);
    let mut report = b.report.clone();
    report.sort();
    assert_eq!(report.len(), 2, "{report:?}");
    assert!(
        report
            .iter()
            .any(|l| l.starts_with("pipe: refused: a FIFO")),
        "{report:?}"
    );
    assert!(report.iter().any(|l| l.contains("W5")), "{report:?}");

    // W3–W5 refuse at naming: a file below a file, and `..`.
    let blob = bundle::store_blob(&ctx, TEXT).await.unwrap();
    let f = BundleEntry::File {
        content: blob,
        executable: false,
    };
    let below = Bundle {
        name: b.name,
        entries: BTreeMap::from([("a".to_string(), f.clone()), ("a/b".to_string(), f.clone())]),
        report: vec![],
    };
    let e = bundle::hold(&ctx, &below).await.unwrap_err();
    assert!(e.contains("W3"), "{e}");
    let dots = Bundle {
        name: b.name,
        entries: BTreeMap::from([("a/../b".to_string(), f)]),
        report: vec![],
    };
    let e = bundle::hold(&ctx, &dots).await.unwrap_err();
    assert!(e.contains("W5"), "{e}");
}

/// ⭐ **T1 across two implementations** (`PROPOSAL-APP-CONVENTION-SOFTWARE-TREE` §9 T1; go `-15-d` G-15d-2): go's
/// six-binding fixture, lifted off a disk here, has go's name. A file, an executable file, a link, its target, a name
/// whose `é` is DECOMPOSED (`e` + U+0301, kept as the disk spells it: a producer MUST NOT normalize), and an empty
/// directory. go reached `001222392f…` from the entries and from the same files lifted; this is the rust side.
#[tokio::test]
async fn t1_gos_fixture_lifted_here_has_gos_name() {
    const GO: &str = "001222392f3df04b0656436a90f5feb5dba3ca704633a3f42b20f0e51c76843dc1";
    let s = Scratch::new("t1-go");
    let root = s.path("t1");
    let write = |rel: &str, bytes: &[u8], mode: u32| {
        let at = root.join(rel);
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::fs::write(&at, bytes).unwrap();
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    write("README.md", b"hello\n", 0o644);
    write("bin/tool", b"#!/bin/sh\necho tool\n", 0o755);
    write("lib/libx.so.1", b"x", 0o644);
    std::os::unix::fs::symlink("libx.so.1", root.join("lib/libx.so")).unwrap();
    let decomposed = "cafe\u{301}.txt";
    write(decomposed, b"decomposed\n", 0o644);
    std::fs::create_dir_all(root.join("empty")).unwrap();

    let lifted = bundle::lift_dir(&peer(), &root).await.expect("lift");
    assert!(
        lifted.report.is_empty(),
        "a lossless lift: {:?}",
        lifted.report
    );
    let keys: Vec<&str> = lifted.entries.keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        [
            "README.md",
            "bin/tool",
            decomposed,
            "empty",
            "lib/libx.so",
            "lib/libx.so.1"
        ],
        "the six bindings, the decomposed name as the disk spells it"
    );
    assert_eq!(
        lifted.name.to_hex(),
        GO,
        "T1: rust's name for go's fixture is {}, go's is {GO}",
        lifted.name.to_hex()
    );
}
