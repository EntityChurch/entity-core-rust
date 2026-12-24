//! EXTENSION-HOST-FILESYSTEM 0.3+ §8.5a: names are bound NFC; a name that is not UTF-8 is not
//! bound; two disk names with one NFC form are a collision, bound for the entry indexed first.
//! Local evidence: each needs a planted disk name, which no wire probe can place.

#![allow(clippy::disallowed_methods)]

mod common;

use std::path::PathBuf;
use std::sync::Arc;

use ciborium::Value;
use entity_capability::ResourceTarget;
use entity_ecf::ValueExt;
use entity_entity::Entity;
use entity_handler::{Handler, HandlerContext, HandlerResult};
use entity_local_files::{BundleEntry, DirectoryData, LocalFilesHandler, RootConfigData};
use entity_store::{ContentStore, LocationIndex, MemoryContentStore, MemoryLocationIndex};

const PEER: &str = "2KHoAk7A5JmhygZJAdBua8iRD1CnBoJRfUBHgZeXNRTeFg";
const NFC: &str = "\u{e9}"; // é: C3 A9
const NFD: &str = "e\u{301}"; // é: 65 CC 81 — sorts first by bytes

struct Rig {
    h: Arc<LocalFilesHandler>,
    cs: Arc<dyn ContentStore>,
    li: Arc<dyn LocationIndex>,
    _tmp: tempfile::TempDir,
    root: PathBuf,
}

impl Rig {
    async fn new(
        cs: Arc<dyn ContentStore>,
        li: Arc<dyn LocationIndex>,
        root: PathBuf,
        tmp: tempfile::TempDir,
    ) -> Self {
        let h = Arc::new(LocalFilesHandler::new(
            PEER,
            cs.clone(),
            li.clone(),
            entity_local_files::OwnState::nothing_on_disk(),
        ));
        Rig {
            h,
            cs,
            li,
            _tmp: tmp,
            root,
        }
    }

    async fn fresh() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        std::fs::create_dir(&root).unwrap();
        let rig = Self::new(
            Arc::new(MemoryContentStore::new()),
            Arc::new(MemoryLocationIndex::new()),
            root,
            tmp,
        )
        .await;
        rig.h
            .add_root_async(
                "r",
                RootConfigData {
                    filesystem_root: rig.root.to_string_lossy().into_owned(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        rig
    }

    async fn op(&self, op: &str, rel: &str, params: Entity) -> HandlerResult {
        let execute = Entity::new(
            "system/protocol/execute",
            entity_ecf::to_ecf(&Value::Map(vec![])),
        )
        .unwrap();
        let ctx = HandlerContext::builder(execute, params)
            .operation(op)
            .pattern(format!("/{PEER}/host/filesystem"))
            .resource_target(ResourceTarget {
                targets: vec![format!("/{PEER}/host/filesystem/r/{rel}")],
                exclude: vec![],
            })
            .build();
        self.h.handle(&common::literal_as(ctx, PEER)).await.unwrap()
    }

    /// The blob the entry bound at `rel` names.
    async fn bound_blob(&self, rel: &str) -> Option<entity_hash::Hash> {
        let h = self.li.get(&format!("/{PEER}/host/filesystem/r/{rel}"))?;
        let e = self.cs.load(&h).await.unwrap()?;
        match BundleEntry::from_entity(&e).ok()? {
            BundleEntry::File { content, .. } => Some(content),
            _ => None,
        }
    }

    /// §5.6's record, read off the tree.
    async fn record(&self) -> Value {
        let h = self
            .li
            .get(&format!(
                "/{PEER}/system/config/host/filesystem/watch/r/disk-state"
            ))
            .expect("a disk-state record");
        let e = self.cs.load(&h).await.unwrap().unwrap();
        ciborium::from_reader(e.data.as_slice()).unwrap()
    }
}

fn none() -> Entity {
    Entity::new("primitive/any", entity_ecf::to_ecf(&Value::Null)).unwrap()
}

fn blob(bytes: &[u8]) -> entity_hash::Hash {
    entity_content::blob_hash_of(
        bytes,
        entity_types::CONTENT_CHUNKING_FASTCDC,
        entity_content::CANONICAL_CHUNK_SIZE as u64,
    )
    .unwrap()
}

fn code(r: &HandlerResult) -> String {
    let v: Value = ciborium::from_reader(r.result.data.as_slice()).unwrap();
    v.as_map()
        .and_then(|m| {
            m.iter()
                .find(|(k, _)| k.as_text() == Some("code"))
                .and_then(|(_, v)| v.as_text().map(str::to_string))
        })
        .unwrap_or_default()
}

/// ⛔ §8.5a: a disk name in another form (NFD) is bound under its NFC form, and the NFC name
/// reaches THAT file: `read` serves it, `write` replaces it and makes no second file beside it.
/// A request naming the NFD form is `400 malformed_resource` (go `-14-j` reading 1).
///
/// Falsified: `names::disk_rel` taking the name as given → RED (`read` is `404`, and `write`
/// makes a second file).
#[tokio::test]
async fn a_name_in_another_form_is_bound_nfc_and_reached_by_it() {
    let rig = Rig::fresh().await;
    std::fs::write(rig.root.join(format!("{NFD}.txt")), b"decomposed").unwrap();
    rig.h.start_watcher("r", 10).await.unwrap();
    assert_eq!(
        rig.bound_blob(&format!("{NFC}.txt")).await,
        Some(blob(b"decomposed")),
        "bound NFC"
    );
    assert_eq!(
        rig.bound_blob(&format!("{NFD}.txt")).await,
        None,
        "never under the NFD form"
    );

    let read = rig.op("read", &format!("{NFC}.txt"), none()).await;
    assert_eq!(
        read.status,
        200,
        "the NFC name reaches the file: {}",
        code(&read)
    );

    let bytes = Entity::new(
        "host/filesystem/write-request",
        entity_ecf::to_ecf(&Value::Map(vec![(
            entity_ecf::text("bytes"),
            Value::Bytes(b"rewritten".to_vec()),
        )])),
    )
    .unwrap();
    assert_eq!(
        rig.op("write", &format!("{NFC}.txt"), bytes).await.status,
        200
    );
    let names: Vec<_> = std::fs::read_dir(&rig.root)
        .unwrap()
        .flatten()
        .map(|e| e.file_name())
        .filter(|n| !n.to_string_lossy().starts_with('.'))
        .collect();
    assert_eq!(names.len(), 1, "no second file beside it: {names:?}");
    assert_eq!(
        std::fs::read(rig.root.join(format!("{NFD}.txt"))).unwrap(),
        b"rewritten"
    );

    let refused = rig.op("read", &format!("{NFD}.txt"), none()).await;
    assert_eq!(
        (refused.status, code(&refused).as_str()),
        (400, "malformed_resource")
    );
}

/// ⛔ §8.5a: two disk names with one NFC form are a collision. The name is bound for the entry
/// indexed first (bytes order: the NFD form), neither file is changed, `list` shows the name
/// once, and the collision is recorded. When the bound entry goes, the other takes the name.
/// After a restart the record decides.
///
/// Falsified: the flush binding every holder in turn (no collision) → RED on the bound blob.
#[tokio::test]
async fn a_collision_is_bound_for_the_first_and_recorded() {
    let rig = Rig::fresh().await;
    std::fs::write(rig.root.join(NFD), b"first").unwrap();
    std::fs::write(rig.root.join(NFC), b"second").unwrap();
    rig.h.start_watcher("r", 10).await.unwrap();
    assert_eq!(
        rig.bound_blob(NFC).await,
        Some(blob(b"first")),
        "bound for the first"
    );
    assert_eq!(
        std::fs::read(rig.root.join(NFC)).unwrap(),
        b"second",
        "neither changed"
    );
    assert_eq!(std::fs::read(rig.root.join(NFD)).unwrap(), b"first");

    let listing = rig.op("list", "", none()).await;
    let (dir, _) = DirectoryData::from_entity(&listing.result).unwrap();
    let names: Vec<_> = dir.children.iter().map(|c| c.name.clone()).collect();
    assert_eq!(names, [NFC], "listed once, NFC");

    let rec = rig.record().await;
    let collisions = rec.get("collisions").and_then(|c| c.as_array().cloned());
    assert_eq!(collisions.map(|c| c.len()), Some(1), "recorded");

    // A restart: the record decides, whatever order a fresh scan would pick.
    let again = Rig::new(
        rig.cs.clone(),
        rig.li.clone(),
        rig.root.clone(),
        tempfile::tempdir().unwrap(),
    )
    .await;
    again.h.load_async().await.unwrap();
    assert_eq!(
        again.bound_blob(NFC).await,
        Some(blob(b"first")),
        "the record decided"
    );

    std::fs::remove_file(rig.root.join(NFD)).unwrap();
    rig.h.rescan_root("r").await.unwrap();
    assert_eq!(
        rig.bound_blob(NFC).await,
        Some(blob(b"second")),
        "the other takes the name"
    );
}

/// ⛔ §8.5a: a disk name that is not valid UTF-8 is not bound and not listed; it is recorded.
#[cfg(unix)]
#[tokio::test]
async fn a_name_that_is_not_utf8_is_recorded_and_not_bound() {
    use std::os::unix::ffi::OsStrExt;
    let rig = Rig::fresh().await;
    let bad = std::ffi::OsStr::from_bytes(b"bad\xff");
    std::fs::write(rig.root.join(bad), b"x").unwrap();
    std::fs::write(rig.root.join("good"), b"y").unwrap();
    rig.h.start_watcher("r", 10).await.unwrap();
    assert!(rig.bound_blob("good").await.is_some());
    let bound: Vec<_> = rig
        .li
        .list(&format!("/{PEER}/host/filesystem/r/"))
        .into_iter()
        .map(|e| e.path)
        .collect();
    assert_eq!(bound.len(), 1, "only the UTF-8 name is bound: {bound:?}");
    let listing = rig.op("list", "", none()).await;
    let (dir, _) = DirectoryData::from_entity(&listing.result).unwrap();
    assert_eq!(dir.children.len(), 1, "not listed");
    let rec = rig.record().await;
    let not_utf8 = rec.get("not_utf8").and_then(|c| c.as_array().cloned());
    assert_eq!(
        not_utf8,
        Some(vec![Value::Bytes(b"bad\xff".to_vec())]),
        "recorded"
    );
}
