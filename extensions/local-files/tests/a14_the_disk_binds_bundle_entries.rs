//! ⛔ **FILES Amendment 14 at the disk bridge** (A14-1, A14-2, A14-3, A14-6's
//! third row, A14-7; `APP-CONVENTION-FILE-BUNDLE` §2, §3, §3.1): what the disk
//! binds into the tree. Retakes `the_bound_record_is_app_files_file.rs` (L-1,
//! L-2), whose record Amendment 14 retires.
//!
//! - A file binds `app/file-bundle/file` `{content, ? executable: true}`:
//!   the CANONICAL blob, and the owner-execute bit by a fresh stat where the
//!   file system keeps modes, else the bound entry's flag.
//! - A link binds `app/file-bundle/link` `{target}` as written, never followed;
//!   an empty directory binds `app/file-bundle/directory` `{}`.
//! - F-3: an unchanged ENTRY is not a write; a flag-only change is.
//! - The disk's time is a declaration beside a new entry, once, and only under
//!   `files/{id}/`; nothing at or below `.folder` is indexed.
//!
//! Every row drives a real road: the handler's `read` and `write`
//! (`Handler::handle`), or the watcher's seed and events (`start_watcher`).
//! The overflow rescan shares the seed's `scan_into` and is not driven here.
//! The reverse write's rows are in `a_tree_write_names_a_hash.rs`.

#![allow(clippy::disallowed_methods)]

mod common;

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use ciborium::Value;
use entity_capability::ResourceTarget;
use entity_content::{blob_hash_of, create_blob_fastcdc};
use entity_ecf::text;
use entity_entity::Entity;
use entity_handler::{Handler, HandlerContext, HandlerResult};
use entity_hash::Hash;
use entity_local_files::{
    declared_prefix, floor_hex, BundleEntry, DeclarationData, LocalFilesHandler, ModeProbe,
    RootConfigData, TYPE_BUNDLE_FILE, TYPE_FILE_DECLARATION,
};
use entity_store::{ContentStore, LocationIndex, MemoryContentStore, MemoryLocationIndex};
use entity_types::{CONTENT_CHUNKING_FASTCDC, CONTENT_MIN_CHUNK_SIZE};
use tempfile::TempDir;

/// A canonical peer id (`Keypair::from_seed([0x11; 32])`): §7.1 judges a path by its peer segment,
/// and a string that is not a peer id names no peer\'s path.
const PEER: &str = "2KHoAk7A5JmhygZJAdBua8iRD1CnBoJRfUBHgZeXNRTeFg";

/// The canonical blob of `raw` (W6): FastCDC at 1 MiB.
fn canonical(raw: &[u8]) -> Hash {
    blob_hash_of(raw, CONTENT_CHUNKING_FASTCDC, 1 << 20).unwrap()
}

fn file(raw: &[u8], executable: bool) -> BundleEntry {
    BundleEntry::File {
        content: canonical(raw),
        executable,
    }
}

struct Rig {
    h: Arc<LocalFilesHandler>,
    cs: Arc<dyn ContentStore>,
    li: Arc<dyn LocationIndex>,
    tmp: TempDir,
    prefix: String,
    name: String,
}

impl Rig {
    /// A root mounted at `prefix`, over fresh stores.
    async fn at(prefix: &str, modes: ModeProbe) -> Self {
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        Self::over(prefix, modes, cs, li, tempfile::tempdir().unwrap()).await
    }

    /// A root mounted at `prefix` over `cs`, `li` and the directory `tmp`.
    async fn over(
        prefix: &str,
        modes: ModeProbe,
        cs: Arc<dyn ContentStore>,
        li: Arc<dyn LocationIndex>,
        tmp: TempDir,
    ) -> Self {
        let h = Arc::new(
            LocalFilesHandler::new(
                PEER.to_string(),
                cs.clone(),
                li.clone(),
                entity_local_files::OwnState::nothing_on_disk(),
            )
            .with_mode_probe(modes),
        );
        // §8.1: the root's prefix is its name's. A row asks for `prefix`; it gets the root named by
        // its last segment (a folder row's `files/{id}/` is held: a folder is never a root, arch -13-n).
        let name = prefix.trim_end_matches('/').rsplit('/').next().unwrap();
        h.add_root_async(
            name,
            RootConfigData {
                filesystem_root: tmp.path().to_string_lossy().to_string(),
                ..Default::default()
            },
        )
        .await
        .expect("add_root");
        Rig {
            h,
            cs,
            li,
            tmp,
            prefix: entity_local_files::config::root_prefix(name),
            name: name.into(),
        }
    }

    fn disk(&self, name: &str) -> std::path::PathBuf {
        self.tmp.path().join(name)
    }

    fn qualified(&self, name: &str) -> String {
        format!("/{PEER}/{}{name}", self.prefix)
    }

    async fn handle(&self, op: &str, name: &str, params: Entity) -> HandlerResult {
        let execute = Entity::new(
            "system/protocol/execute",
            entity_ecf::to_ecf(&Value::Map(vec![])),
        )
        .unwrap();
        let ctx = HandlerContext::builder(execute, params)
            .operation(op)
            .pattern(format!("/{PEER}/host/filesystem"))
            .resource_target(ResourceTarget {
                targets: vec![format!("{}{name}", self.prefix)],
                exclude: vec![],
            })
            .build();
        let ctx = common::literal(ctx, &self.h, PEER);
        self.h.handle(&ctx).await.unwrap()
    }

    async fn read(&self, name: &str) {
        let empty = Entity::new(
            "host/filesystem/empty",
            entity_ecf::to_ecf(&Value::Map(vec![])),
        )
        .unwrap();
        let res = self.handle("read", name, empty).await;
        assert_eq!(res.status, 200, "read {name}");
    }

    async fn write(&self, name: &str, bytes: &[u8], media_type: Option<&str>) {
        let mut m = vec![(text("bytes"), Value::Bytes(bytes.to_vec()))];
        if let Some(mt) = media_type {
            m.push((text("media_type"), text(mt)));
        }
        let params = Entity::new(
            "host/filesystem/write-request",
            entity_ecf::to_ecf(&Value::Map(m)),
        )
        .unwrap();
        let res = self.handle("write", name, params).await;
        assert_eq!(res.status, 200, "write {name}");
    }

    fn bound_hash(&self, name: &str) -> Option<Hash> {
        self.li.get(&self.qualified(name))
    }

    async fn bound(&self, name: &str) -> Option<BundleEntry> {
        let h = self.bound_hash(name)?;
        let e = self
            .cs
            .load(&h)
            .await
            .unwrap()
            .expect("the bound entity is held");
        Some(BundleEntry::from_entity(&e).expect("a file-bundle entry, W2-clean"))
    }

    /// Plant `entity` bound at `name`, as another writer would have.
    fn plant(&self, name: &str, entity: Entity) -> Hash {
        let h = self.cs.put(entity).unwrap();
        self.li.set(&self.qualified(name), h);
        h
    }

    fn put_file(&self, name: &str, raw: &[u8], mode: u32, mtime_secs: u64) {
        let path = self.disk(name);
        if let Some(p) = path.parent() {
            std::fs::create_dir_all(p).unwrap();
        }
        std::fs::write(&path, raw).unwrap();
        chmod(&path, mode);
        set_mtime(&path, mtime_secs);
    }

    /// Every declaration bound in folder `folder` for the entry keyed `entry_hex`.
    fn declarations(&self, folder: &str, entry_hex: &str) -> Vec<(String, Hash)> {
        let prefix = format!("/{PEER}/{}", declared_prefix(folder, entry_hex));
        self.li
            .list(&prefix)
            .into_iter()
            .map(|e| (e.path[prefix.len()..].to_string(), e.hash))
            .collect()
    }
}

fn chmod(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn set_mtime(path: &Path, secs: u64) {
    std::fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(UNIX_EPOCH + Duration::from_secs(secs))
        .unwrap();
}

fn members(e: &Entity) -> Vec<String> {
    let v: Value = ciborium::from_reader(e.data.as_slice()).unwrap();
    let mut out: Vec<String> = v
        .as_map()
        .unwrap()
        .iter()
        .map(|(k, _)| k.as_text().unwrap().to_string())
        .collect();
    out.sort();
    out
}

/// The blob over `raw` chunked at 64 KiB (not canonical), and every entity of
/// it, built in a scratch store.
async fn non_canonical(raw: &[u8]) -> (Hash, HashMap<Hash, Entity>) {
    let scratch: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let blob = create_blob_fastcdc(&scratch, raw, CONTENT_MIN_CHUNK_SIZE as usize).unwrap();
    let blob_entity = scratch.load(&blob).await.unwrap().unwrap();
    let (_, chunks) = entity_content::blob_entity_chunk_hashes(&blob_entity).unwrap();
    let mut all = HashMap::from([(blob, blob_entity)]);
    for c in chunks {
        all.insert(c, scratch.load(&c).await.unwrap().unwrap());
    }
    (blob, all)
}

/// A payload big enough that 64 KiB chunking and 1 MiB chunking differ.
fn several_chunks() -> Vec<u8> {
    let mut raw = Vec::with_capacity(512 * 1024);
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    while raw.len() < 512 * 1024 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        raw.push((x >> 24) as u8);
    }
    raw
}

/// ⛔ **Row 1 (A14-1, W6): every road binds a file-bundle entry, and nothing
/// else** — the watcher's seed, its event, `read`, `write` in bytes mode and in
/// content mode. Each binding is `app/file-bundle/file` holding exactly
/// `content` (a `0644` file has no flag), and `content` is the canonical blob.
/// Content mode names a blob chunked at 64 KiB: the RESULT keeps the named blob
/// (§4.3), the binding is re-chunked.
#[tokio::test]
async fn a_mounted_file_binds_a_bundle_entry_and_nothing_else() {
    let rig = Rig::at("host/filesystem/shared/", ModeProbe::new()).await;
    rig.put_file("seeded.txt", b"seeded", 0o644, 1_700_000_000);
    rig.h.start_watcher(&rig.name, 20).await.unwrap();

    rig.put_file("evented.txt", b"evented", 0o644, 1_700_000_000);
    rig.put_file("read.txt", b"read", 0o644, 1_700_000_000);
    rig.read("read.txt").await;
    rig.write("written.txt", b"written", Some("text/x-declared"))
        .await;

    let raw = several_chunks();
    let (named, carried) = non_canonical(&raw).await;
    assert_ne!(
        named,
        canonical(&raw),
        "fixture: the named blob is not canonical"
    );
    let params = Entity::new(
        "host/filesystem/write-request",
        entity_ecf::to_ecf(&Value::Map(vec![(
            text("content"),
            Value::Bytes(named.to_bytes()),
        )])),
    )
    .unwrap();
    let execute = Entity::new(
        "system/protocol/execute",
        entity_ecf::to_ecf(&Value::Map(vec![])),
    )
    .unwrap();
    let ctx = HandlerContext::builder(execute, params)
        .operation("write")
        .pattern(format!("/{PEER}/host/filesystem"))
        .resource_target(ResourceTarget {
            targets: vec!["host/filesystem/shared/content.bin".into()],
            exclude: vec![],
        })
        .included(carried)
        .build();
    let ctx = common::literal(ctx, &rig.h, PEER);
    let res = rig.h.handle(&ctx).await.unwrap();
    assert_eq!(res.status, 200);
    let result: Value = ciborium::from_reader(res.result.data.as_slice()).unwrap();
    let result_content = result
        .as_map()
        .unwrap()
        .iter()
        .find(|(k, _)| k.as_text() == Some("content"))
        .and_then(|(_, v)| v.as_bytes())
        .map(|b| Hash::from_bytes(b).unwrap());
    assert_eq!(
        result_content,
        Some(named),
        "§4.3: the result names the caller's blob"
    );

    for _ in 0..300 {
        if rig.bound_hash("evented.txt").is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    for (name, bytes) in [
        ("seeded.txt", b"seeded".as_slice()),
        ("evented.txt", b"evented"),
        ("read.txt", b"read"),
        ("written.txt", b"written"),
        ("content.bin", &raw),
    ] {
        let e = rig
            .cs
            .load(
                &rig.bound_hash(name)
                    .unwrap_or_else(|| panic!("{name} was not bound")),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(e.entity_type, TYPE_BUNDLE_FILE, "{name}");
        assert_eq!(
            members(&e),
            ["content"],
            "{name}: nothing a disk observed, no false flag"
        );
        assert_eq!(
            rig.bound(name).await,
            Some(file(bytes, false)),
            "{name}: the canonical blob"
        );
    }
}

/// ⛔ **Row 2 (§3.1, A14-1): the flag is the owner-execute bit, by a fresh stat,
/// on a file system that keeps modes.** `0744` and `0700` bind `executable:
/// true`; `0654`, `0645` and `0611` bind no flag (and `false` is never
/// written: W2 refuses it on decode). `u+x` alone rebinds; `g+x` alone does
/// not (F-3: the entry did not change).
#[tokio::test]
async fn an_owner_execute_file_binds_executable_by_a_fresh_stat() {
    let rig = Rig::at("host/filesystem/shared/", ModeProbe::new()).await;
    assert!(
        ModeProbe::new().keeps_modes(rig.tmp.path()),
        "fixture: the test file system keeps modes"
    );
    for (mode, executable) in [
        (0o744, true),
        (0o700, true),
        (0o654, false),
        (0o645, false),
        (0o611, false),
    ] {
        let name = format!("m{mode:o}");
        rig.put_file(&name, name.as_bytes(), mode, 1_700_000_000);
        rig.read(&name).await;
        assert_eq!(
            rig.bound(&name).await,
            Some(file(name.as_bytes(), executable)),
            "mode {mode:o}"
        );
    }

    rig.put_file("flip", b"flip", 0o644, 1_700_000_000);
    rig.read("flip").await;
    let before = rig.bound_hash("flip");
    chmod(&rig.disk("flip"), 0o654);
    rig.read("flip").await;
    assert_eq!(
        rig.bound_hash("flip"),
        before,
        "g+x is not the flag: nothing rebound"
    );
    chmod(&rig.disk("flip"), 0o754);
    rig.read("flip").await;
    assert_eq!(
        rig.bound("flip").await,
        Some(file(b"flip", true)),
        "A14-3: a flag-only change IS a write"
    );
}

/// ⛔ **Row 3 (§3's second row, A14-1): on a file system that keeps no modes the
/// flag comes from the bound entry**, whether or not the content changed — a
/// content edit keeps the flag. A new path there is *flag unknown*: no flag.
/// Control: the same disk on a file system that keeps modes reads the `0644`
/// and clears it.
#[tokio::test]
async fn a_modeless_mount_takes_the_flag_from_the_bound_entry() {
    let rig = Rig::at("host/filesystem/shared/", ModeProbe::fixed(false)).await;
    rig.plant(
        "run.sh",
        file(b"#!/bin/sh\necho one\n", true).to_entity().unwrap(),
    );
    rig.put_file("run.sh", b"#!/bin/sh\necho two\n", 0o644, 1_700_000_000);
    rig.read("run.sh").await;
    assert_eq!(
        rig.bound("run.sh").await,
        Some(file(b"#!/bin/sh\necho two\n", true)),
        "a content edit on a modeless mount keeps the flag"
    );
    rig.put_file("new.sh", b"new", 0o755, 1_700_000_000);
    rig.read("new.sh").await;
    assert_eq!(
        rig.bound("new.sh").await,
        Some(file(b"new", false)),
        "flag unknown: none bound"
    );

    let control = Rig::over(
        "host/filesystem/shared/",
        ModeProbe::fixed(true),
        rig.cs.clone(),
        rig.li.clone(),
        tempfile::tempdir().unwrap(),
    )
    .await;
    control.put_file("run.sh", b"#!/bin/sh\necho two\n", 0o644, 1_700_000_000);
    control.read("run.sh").await;
    assert_eq!(
        control.bound("run.sh").await,
        Some(file(b"#!/bin/sh\necho two\n", false)),
        "control: where modes are kept, the fresh stat decides"
    );
}

/// ⛔ **Row 4 (A14-1, §2): a link is bound as written and never followed** — to
/// a file inside the root, outside it, dangling, to a directory, and with a
/// target that is not UTF-8. Nothing is bound below a link to a directory, and
/// no link's target's bytes are read.
#[tokio::test]
async fn a_link_is_bound_as_written_and_never_followed() {
    use std::os::unix::ffi::OsStrExt;
    let rig = Rig::at("host/filesystem/shared/", ModeProbe::new()).await;
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("secret"), b"not the root's").unwrap();
    std::fs::create_dir(outside.path().join("dir")).unwrap();
    std::fs::write(outside.path().join("dir/inner"), b"below a linked dir").unwrap();
    rig.put_file("target.txt", b"inside", 0o644, 1_700_000_000);
    let secret = outside.path().join("secret");
    let dir = outside.path().join("dir");
    let links: Vec<(&str, Vec<u8>)> = vec![
        ("inside", b"target.txt".to_vec()),
        ("outside", secret.as_os_str().as_bytes().to_vec()),
        ("dangling", b"no/such/file".to_vec()),
        ("to-dir", dir.as_os_str().as_bytes().to_vec()),
        ("not-utf8", vec![b'x', 0xff, 0xfe]),
    ];
    for (name, target) in &links {
        std::os::unix::fs::symlink(std::ffi::OsStr::from_bytes(target), rig.disk(name)).unwrap();
    }
    rig.h.start_watcher(&rig.name, 20).await.unwrap();

    for (name, target) in &links {
        assert_eq!(
            rig.bound(name).await,
            Some(BundleEntry::Link {
                target: target.clone()
            }),
            "{name}"
        );
    }
    assert_eq!(
        rig.bound_hash("to-dir/inner"),
        None,
        "a link to a directory is not walked"
    );
    assert!(
        rig.cs
            .load(&canonical(b"not the root's"))
            .await
            .unwrap()
            .is_none(),
        "a link's target was read"
    );
}

/// ⛔ **Row 5 (A14-1, §2): an empty directory binds `{}`, and only an empty
/// one.** On the seed and on events: a directory made empty binds, filling it
/// unbinds it, and the root never binds one (W4).
#[tokio::test]
async fn an_empty_directory_binds_a_directory_entry() {
    let rig = Rig::at("host/filesystem/shared/", ModeProbe::new()).await;
    std::fs::create_dir_all(rig.disk("empty")).unwrap();
    rig.put_file("full/f", b"f", 0o644, 1_700_000_000);
    rig.h.start_watcher(&rig.name, 20).await.unwrap();
    assert_eq!(rig.bound("empty").await, Some(BundleEntry::Directory));
    assert_eq!(
        rig.bound_hash("full"),
        None,
        "a directory with a file in it is inferred"
    );
    assert_eq!(rig.li.get(&format!("/{PEER}/host/filesystem/shared")), None);
    assert_eq!(
        rig.li.get(&format!("/{PEER}/host/filesystem/shared/")),
        None
    );

    std::fs::create_dir(rig.disk("later")).unwrap();
    let wait = async |name: &str, want: Option<BundleEntry>| {
        for _ in 0..300 {
            if rig.bound(name).await == want {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("{name} never became {want:?}");
    };
    wait("later", Some(BundleEntry::Directory)).await;
    std::fs::write(rig.disk("later/g"), b"g").unwrap();
    wait("later", None).await;
    wait("later/g", Some(file(b"g", false))).await;
    std::fs::remove_file(rig.disk("later/g")).unwrap();
    wait("later/g", None).await;
    wait("later", Some(BundleEntry::Directory)).await;
}

/// ⛔ **Row 7 (A14-4 Q2): a write that replaces a file keeps its mode.** An
/// executable file saved through `write` (temp file, rename) is still `0755`
/// on disk, and its entry still carries the flag. Without the carry the rename
/// left a `0644` file and the next fresh stat cleared the flag.
#[tokio::test]
async fn a_replacing_write_keeps_the_mode() {
    use std::os::unix::fs::PermissionsExt;
    let rig = Rig::at("host/filesystem/shared/", ModeProbe::new()).await;
    rig.put_file("tool", b"v1", 0o755, 1_700_000_000);
    rig.read("tool").await;
    rig.write("tool", b"v2", None).await;
    let mode = std::fs::metadata(rig.disk("tool"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o755, "the replacing write dropped the mode");
    assert_eq!(rig.bound("tool").await, Some(file(b"v2", true)));
}

/// ⛔ **Row 9 (A14-2, A14-7): the disk's time is a declaration beside the
/// entry, once per entry, keyed in the floor format.** Under `files/{id}/`:
/// the entry carries no time; one declaration at
/// `.folder/declared/{entry_hex}/{declaration_hex}`, both 66-digit floor hex;
/// a re-read under a new disk time — and a fresh handler over the same tree,
/// as after a restart — adds none; an edit is a new entry with its own.
#[tokio::test]
#[ignore = "withdrawn row: a folder is never a root (arch -13-n; HOST-FILESYSTEM proposal Am. 4 §15.1, FILES Am. 19). Held, not deleted, for the root-folder link (G-13q-1, §15.3) to re-take or retire"]
async fn the_first_index_time_is_a_declaration_beside_the_entry() {
    let rig = Rig::at("files/f1/", ModeProbe::new()).await;
    rig.put_file("doc.md", b"# one\n", 0o644, 1_700_000_000);
    rig.read("doc.md").await;
    let entry = rig.bound("doc.md").await.unwrap();
    let entry_hex = floor_hex(entry.entity_type(), &entry.data()).unwrap();
    assert_eq!(entry_hex.len(), 66, "the format byte and the digest");
    let decls = rig.declarations("files/f1/", &entry_hex);
    assert_eq!(decls.len(), 1, "one declaration: {decls:?}");
    let (key, hash) = &decls[0];
    let decl = rig.cs.load(hash).await.unwrap().unwrap();
    assert_eq!(decl.entity_type, TYPE_FILE_DECLARATION);
    assert_eq!(*key, floor_hex(TYPE_FILE_DECLARATION, &decl.data).unwrap());
    assert_eq!(
        DeclarationData::from_entity(&decl).unwrap(),
        DeclarationData {
            media_type: None,
            modified_at: Some(1_700_000_000_000)
        }
    );

    set_mtime(&rig.disk("doc.md"), 1_700_000_500);
    rig.read("doc.md").await;
    let restarted = Rig::over(
        "files/f1/",
        ModeProbe::new(),
        rig.cs.clone(),
        rig.li.clone(),
        tempfile::TempDir::new_in(rig.tmp.path().parent().unwrap()).unwrap(),
    )
    .await;
    restarted.put_file("doc.md", b"# one\n", 0o644, 1_700_000_900);
    restarted.read("doc.md").await;
    assert_eq!(
        rig.declarations("files/f1/", &entry_hex).len(),
        1,
        "once per entry"
    );

    rig.put_file("doc.md", b"# two\n", 0o644, 1_700_001_000);
    rig.read("doc.md").await;
    let edited = rig.bound("doc.md").await.unwrap();
    let edited_hex = floor_hex(edited.entity_type(), &edited.data()).unwrap();
    assert_eq!(
        rig.declarations("files/f1/", &edited_hex).len(),
        1,
        "a new entry has its own"
    );
}

/// ⛔ **Row 9's other half (A14-7): outside a person's folder the time has no
/// home and is not written**; and a write's declared media type is a
/// declaration, never a member of the entry.
#[tokio::test]
#[ignore = "withdrawn row: a folder is never a root (arch -13-n; HOST-FILESYSTEM proposal Am. 4 §15.1, FILES Am. 19). Held, not deleted, for the root-folder link (G-13q-1, §15.3) to re-take or retire"]
async fn outside_a_folder_no_declaration_is_written() {
    let rig = Rig::at("host/filesystem/shared/", ModeProbe::new()).await;
    rig.write("a.txt", b"a", Some("text/x-declared")).await;
    assert_eq!(rig.bound("a.txt").await, Some(file(b"a", false)));
    assert!(
        rig.li
            .list(&format!("/{PEER}/host/filesystem/shared/.folder"))
            .is_empty(),
        "a declaration was written outside a folder"
    );

    let folder = Rig::at("files/f2/", ModeProbe::new()).await;
    folder.write("a.txt", b"a", Some("text/x-declared")).await;
    let hex = floor_hex(TYPE_BUNDLE_FILE, &file(b"a", false).data()).unwrap();
    let decls = folder.declarations("files/f2/", &hex);
    assert_eq!(decls.len(), 1);
    let decl = folder.cs.load(&decls[0].1).await.unwrap().unwrap();
    assert_eq!(
        DeclarationData::from_entity(&decl)
            .unwrap()
            .media_type
            .as_deref(),
        Some("text/x-declared")
    );
}

/// ⛔ **Row 10 (`FILES-RECORD-PORTABLE` widened, `FILES-DECLARATION-BESIDE`):
/// two devices with the same bytes at different times bind ONE entry**, and
/// their declarations sit at two keys, so no merge sees two changes at one
/// path. A reader shows the lowest key on both.
#[tokio::test]
#[ignore = "withdrawn row: a folder is never a root (arch -13-n; HOST-FILESYSTEM proposal Am. 4 §15.1, FILES Am. 19). Held, not deleted, for the root-folder link (G-13q-1, §15.3) to re-take or retire"]
async fn two_devices_with_the_same_bytes_bind_one_entry() {
    let a = Rig::at("files/f3/", ModeProbe::new()).await;
    let b = Rig::at("files/f3/", ModeProbe::new()).await;
    a.put_file("same.txt", b"the same bytes", 0o644, 1_600_000_000);
    b.put_file("same.txt", b"the same bytes", 0o644, 1_700_000_000);
    a.read("same.txt").await;
    b.read("same.txt").await;
    assert_eq!(
        a.bound_hash("same.txt"),
        b.bound_hash("same.txt"),
        "one entry"
    );
    let hex = floor_hex(TYPE_BUNDLE_FILE, &file(b"the same bytes", false).data()).unwrap();
    let (ka, kb) = (
        a.declarations("files/f3/", &hex)[0].0.clone(),
        b.declarations("files/f3/", &hex)[0].0.clone(),
    );
    assert_ne!(ka, kb, "two writers' declarations, two keys");
    let lowest = entity_local_files::lowest_declaration([ka.as_str(), kb.as_str()]);
    assert_eq!(
        lowest,
        entity_local_files::lowest_declaration([kb.as_str(), ka.as_str()])
    );
}

/// ⛔ **Row 11 (F-1, A14-2): nothing at or below a folder's `.folder` is a
/// file.** A disk entry named `.folder` at the mount's root, and one below it,
/// are never indexed (the folder's record planted there stays); `read`,
/// `write` and `delete` of the reserved path answer `400 invalid_params`.
#[tokio::test]
#[ignore = "withdrawn row: a folder is never a root (arch -13-n; HOST-FILESYSTEM proposal Am. 4 §15.1, FILES Am. 19). Held, not deleted, for the root-folder link (G-13q-1, §15.3) to re-take or retire"]
async fn the_folder_reservation_is_neither_indexed_nor_materialized() {
    let rig = Rig::at("files/f4/", ModeProbe::new()).await;
    let record = rig.plant(
        ".folder",
        Entity::new("app/files/folder", entity_ecf::to_ecf(&Value::Map(vec![]))).unwrap(),
    );
    std::fs::create_dir_all(rig.disk(".folder/declared")).unwrap();
    std::fs::write(
        rig.disk(".folder/declared/x"),
        b"a disk file in the reservation",
    )
    .unwrap();
    rig.put_file("ok.txt", b"ok", 0o644, 1_700_000_000);
    rig.h.start_watcher(&rig.name, 20).await.unwrap();
    assert!(rig.bound_hash("ok.txt").is_some(), "control: the seed ran");
    assert_eq!(
        rig.bound_hash(".folder"),
        Some(record),
        "the folder's record was replaced"
    );
    assert_eq!(rig.bound_hash(".folder/declared/x"), None);

    let empty = Entity::new(
        "host/filesystem/empty",
        entity_ecf::to_ecf(&Value::Map(vec![])),
    )
    .unwrap();
    let write = Entity::new(
        "host/filesystem/write-request",
        entity_ecf::to_ecf(&Value::Map(vec![(
            text("bytes"),
            Value::Bytes(b"x".to_vec()),
        )])),
    )
    .unwrap();
    for (op, params) in [("read", empty.clone()), ("write", write), ("delete", empty)] {
        let res = rig.handle(op, ".folder", params).await;
        let v: Value = ciborium::from_reader(res.result.data.as_slice()).unwrap();
        let code = v
            .as_map()
            .unwrap()
            .iter()
            .find(|(k, _)| k.as_text() == Some("code"))
            .and_then(|(_, c)| c.as_text().map(String::from));
        assert_eq!(
            (res.status, code.as_deref()),
            (400, Some("invalid_params")),
            "{op}"
        );
    }
    assert_eq!(rig.bound_hash(".folder"), Some(record));
}

/// ⛔ **The folder's rule record is reserved like `.folder`** (REVISION DRAFT 2
/// R-4 §4.3 item 1; browser-rust `-11-a`'s ask): a disk file named
/// `.merge-rule` at the folder's top is reported and never bound, so the record
/// the merge reads from the base is never replaced from a disk, and the bridge's
/// `read`/`write`/`delete` refuse the name. `notes/.merge-rule` is an ordinary
/// file (control).
///
/// Mutation: `is_folder_reserved` without the `.merge-rule` arm → RED (the
/// record is replaced by the disk file's entry).
#[tokio::test]
#[ignore = "withdrawn row: a folder is never a root (arch -13-n; HOST-FILESYSTEM proposal Am. 4 §15.1, FILES Am. 19). Held, not deleted, for the root-folder link (G-13q-1, §15.3) to re-take or retire"]
async fn the_rule_record_at_a_folders_top_is_neither_indexed_nor_materialized() {
    let rig = Rig::at("files/f6/", ModeProbe::new()).await;
    let record = rig.plant(
        ".merge-rule",
        Entity::new(
            "system/revision/merge-rule",
            entity_ecf::to_ecf(&Value::Map(vec![(text("rules"), Value::Array(vec![]))])),
        )
        .unwrap(),
    );
    rig.put_file(
        ".merge-rule",
        b"a disk file at the rule's name",
        0o644,
        1_700_000_000,
    );
    rig.put_file(
        "notes/.merge-rule",
        b"an ordinary file",
        0o644,
        1_700_000_000,
    );
    rig.h.start_watcher(&rig.name, 20).await.unwrap();
    assert!(
        rig.bound_hash("notes/.merge-rule").is_some(),
        "control: below the top it is a file, and the seed ran"
    );
    assert_eq!(
        rig.bound_hash(".merge-rule"),
        Some(record),
        "the folder's rule record was replaced from the disk"
    );
    let empty = Entity::new(
        "host/filesystem/empty",
        entity_ecf::to_ecf(&Value::Map(vec![])),
    )
    .unwrap();
    let write = Entity::new(
        "host/filesystem/write-request",
        entity_ecf::to_ecf(&Value::Map(vec![(
            text("bytes"),
            Value::Bytes(b"x".to_vec()),
        )])),
    )
    .unwrap();
    for (op, params) in [("read", empty.clone()), ("write", write), ("delete", empty)] {
        let res = rig.handle(op, ".merge-rule", params).await;
        let v: Value = ciborium::from_reader(res.result.data.as_slice()).unwrap();
        let code = v
            .as_map()
            .unwrap()
            .iter()
            .find(|(k, _)| k.as_text() == Some("code"))
            .and_then(|(_, c)| c.as_text().map(String::from));
        assert_eq!(
            (res.status, code.as_deref()),
            (400, Some("invalid_params")),
            "{op}"
        );
    }
    assert_eq!(rig.bound_hash(".merge-rule"), Some(record));
}

/// ⛔ **Row 13 (A14-6, A-FB-1): a mounted record from before Amendment 14 is
/// rebound once as an entry**, and the declarations it carried inside it move
/// beside the entry; a second read rebinds nothing (no bounce in the mixed
/// window: F-3 compares entries, and the migrated one is unchanged).
#[tokio::test]
#[ignore = "withdrawn row: a folder is never a root (arch -13-n; HOST-FILESYSTEM proposal Am. 4 §15.1, FILES Am. 19). Held, not deleted, for the root-folder link (G-13q-1, §15.3) to re-take or retire"]
#[allow(deprecated)]
async fn a_mounted_legacy_record_migrates_on_reindex() {
    let rig = Rig::at("files/f5/", ModeProbe::new()).await;
    rig.put_file("old.md", b"# old\n", 0o644, 1_700_000_000);
    rig.read("old.md").await;
    let legacy = entity_local_files::AppFileData {
        content: canonical(b"# old\n"),
        size: 6,
        media_type: Some("text/markdown".into()),
        modified_at: Some(5),
    }
    .to_entity()
    .unwrap();
    let planted = rig.plant("old.md", legacy);
    // A fresh handler: what a cold cache after an upgrade does.
    let fresh = Rig::over(
        "files/f5/",
        ModeProbe::new(),
        rig.cs.clone(),
        rig.li.clone(),
        tempfile::TempDir::new_in(rig.tmp.path().parent().unwrap()).unwrap(),
    )
    .await;
    fresh.put_file("old.md", b"# old\n", 0o644, 1_700_000_000);
    fresh.read("old.md").await;
    assert_ne!(fresh.bound_hash("old.md"), Some(planted), "migrated");
    assert_eq!(fresh.bound("old.md").await, Some(file(b"# old\n", false)));
    let hex = floor_hex(TYPE_BUNDLE_FILE, &file(b"# old\n", false).data()).unwrap();
    // The first read (before the plant) declared the disk's time already, so
    // the migrated record's own declaration is not added beside it.
    assert_eq!(fresh.declarations("files/f5/", &hex).len(), 1);

    let migrated = fresh.bound_hash("old.md");
    fresh.read("old.md").await;
    assert_eq!(fresh.bound_hash("old.md"), migrated, "no bounce");

    // A legacy record over an entry no declaration describes yet carries its
    // own members across.
    let other = Rig::at("files/f6/", ModeProbe::new()).await;
    other.plant(
        "old.md",
        entity_local_files::AppFileData {
            content: canonical(b"# old\n"),
            size: 6,
            media_type: Some("text/markdown".into()),
            modified_at: Some(5),
        }
        .to_entity()
        .unwrap(),
    );
    other.put_file("old.md", b"# old\n", 0o644, 1_700_000_000);
    other.read("old.md").await;
    let decls = other.declarations("files/f6/", &hex);
    assert_eq!(decls.len(), 1);
    let decl = other.cs.load(&decls[0].1).await.unwrap().unwrap();
    assert_eq!(
        DeclarationData::from_entity(&decl).unwrap(),
        DeclarationData {
            media_type: Some("text/markdown".into()),
            modified_at: Some(5)
        },
        "the writer's time and type, not the disk's"
    );
}

/// ⛔ **F-3 (A14-3, retakes L-2): a re-read or a re-save of the bytes already
/// bound WRITES nothing**, under a new disk time; and a bound entry over a blob
/// chunked otherwise (W6 failure) is repaired once by a re-read, then stable.
/// Control: changed bytes rebind.
///
/// ⚠ Counted at the index (`ScopeProbe`), not read off the binding: the entry
/// holds no time, so a rebind of an unchanged entry binds the SAME hash, and a
/// row comparing bound hashes passed with the comparison deleted (measured). The
/// write is what replicas, versions and the reverse write see.
#[tokio::test]
async fn an_unchanged_entry_is_not_a_write() {
    let probe = Arc::new(entity_store::testing::ScopeProbe::new());
    let rig = Rig::over(
        "host/filesystem/shared/",
        ModeProbe::new(),
        Arc::new(MemoryContentStore::new()),
        probe.clone(),
        tempfile::tempdir().unwrap(),
    )
    .await;
    let writes_at = |name: &str| {
        let q = rig.qualified(name);
        probe.writes().iter().filter(|(p, _)| *p == q).count()
    };
    rig.put_file("a.txt", b"on disk", 0o644, 1_600_000_000);
    rig.read("a.txt").await;
    assert_eq!(writes_at("a.txt"), 1, "fixture: the first read binds");
    let before = rig.bound_hash("a.txt");
    set_mtime(&rig.disk("a.txt"), 1_600_000_500);
    rig.read("a.txt").await;
    rig.write("a.txt", b"on disk", None).await;
    assert_eq!(
        writes_at("a.txt"),
        1,
        "an unchanged entry was written again"
    );
    rig.write("a.txt", b"edited", None).await;
    assert_eq!(writes_at("a.txt"), 2, "control: changed bytes write");
    assert_ne!(rig.bound_hash("a.txt"), before);

    let raw = several_chunks();
    let (other, _) = non_canonical(&raw).await;
    let planted = rig.plant(
        "big.bin",
        BundleEntry::File {
            content: other,
            executable: false,
        }
        .to_entity()
        .unwrap(),
    );
    rig.put_file("big.bin", &raw, 0o644, 1_600_000_000);
    rig.read("big.bin").await;
    assert_ne!(rig.bound_hash("big.bin"), Some(planted), "W6: repaired");
    assert_eq!(rig.bound("big.bin").await, Some(file(&raw, false)));
    let repaired = rig.bound_hash("big.bin");
    rig.read("big.bin").await;
    assert_eq!(rig.bound_hash("big.bin"), repaired, "and then stable");
}
