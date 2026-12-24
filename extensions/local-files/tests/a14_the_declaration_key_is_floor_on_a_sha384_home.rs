//! ⛔ **Row 14 (FILES A14-2; `APP-CONVENTION-FILE-BUNDLE` §2.2): the
//! declaration's key is the FLOOR hash, on a peer whose home is not the
//! floor.** Every other row runs home = floor, where the home hash and the
//! floor hash are one value, so a key computed in the home format passes them
//! by coincidence. Here the home is SHA-384: the entry and its blob are stored
//! in it, and `{entry_hex}` is still the SHA-256 hash of the entry built over
//! the SHA-256 blob — floor all the way down — re-derived from the bytes and
//! stored nowhere.
//!
//! Its own test binary: the home format is process-wide
//! (`entity_hash::set_default_hash_format`), and no other row may run under it.

#![allow(clippy::disallowed_methods)]

use std::sync::Arc;

use ciborium::Value;
use entity_capability::ResourceTarget;
use entity_entity::Entity;
use entity_handler::{Handler, HandlerContext};
use entity_hash::{HASH_ALGORITHM_SHA256, HASH_ALGORITHM_SHA384};
use entity_local_files::{
    declared_prefix, floor_hex, BundleEntry, LocalFilesHandler, ModeProbe, RootConfigData,
};
use entity_store::{ContentStore, LocationIndex, MemoryContentStore, MemoryLocationIndex};
use entity_types::CONTENT_CHUNKING_FASTCDC;

/// A canonical peer id (`Keypair::from_seed([0x11; 32])`): §7.1 judges a path by its peer segment,
/// and a string that is not a peer id names no peer\'s path.
const PEER: &str = "2KHoAk7A5JmhygZJAdBua8iRD1CnBoJRfUBHgZeXNRTeFg";

#[tokio::test]
#[ignore = "withdrawn row: a folder is never a root (arch -13-n; HOST-FILESYSTEM proposal Am. 4 §15.1, FILES Am. 19). Held, not deleted, for the root-folder link (G-13q-1, §15.3) to re-take or retire"]
async fn the_declaration_key_is_the_floor_hash_on_a_non_floor_home() {
    entity_hash::set_default_hash_format(HASH_ALGORITHM_SHA384);
    let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
    let tmp = tempfile::tempdir().unwrap();
    let h = LocalFilesHandler::new(
        PEER,
        cs.clone(),
        li.clone(),
        entity_local_files::OwnState::nothing_on_disk(),
    )
    .with_mode_probe(ModeProbe::fixed(false));
    h.add_root_async(
        "folder",
        RootConfigData {
            filesystem_root: tmp.path().to_string_lossy().to_string(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let raw = b"the bytes of one file";
    std::fs::write(tmp.path().join("a.txt"), raw).unwrap();

    let execute = Entity::new(
        "system/protocol/execute",
        entity_ecf::to_ecf(&Value::Map(vec![])),
    )
    .unwrap();
    let empty = Entity::new(
        "host/filesystem/empty",
        entity_ecf::to_ecf(&Value::Map(vec![])),
    )
    .unwrap();
    let ctx = HandlerContext::builder(execute, empty)
        .operation("read")
        .pattern(format!("/{PEER}/host/filesystem"))
        .resource_target(ResourceTarget {
            targets: vec!["files/f/a.txt".into()],
            exclude: vec![],
        })
        .build();
    assert_eq!(h.handle(&ctx).await.unwrap().status, 200);

    let bound = li.get(&format!("/{PEER}/files/f/a.txt")).expect("bound");
    assert_eq!(
        bound.format_code(),
        HASH_ALGORITHM_SHA384,
        "fixture: the entry is home"
    );
    let entry = BundleEntry::from_entity(&cs.load(&bound).await.unwrap().unwrap()).unwrap();
    let BundleEntry::File { content, .. } = entry else {
        panic!("a file entry")
    };
    assert_eq!(
        content.format_code(),
        HASH_ALGORITHM_SHA384,
        "fixture: the blob is home"
    );

    let floor_blob = entity_content::blob_hash_in_format(
        raw,
        CONTENT_CHUNKING_FASTCDC,
        1 << 20,
        HASH_ALGORITHM_SHA256,
    )
    .unwrap();
    let floor_entry = BundleEntry::File {
        content: floor_blob,
        executable: false,
    };
    let want = floor_hex(floor_entry.entity_type(), &floor_entry.data()).unwrap();
    assert_eq!(want.len(), 66);
    let home_key = bound.to_hex();
    assert_ne!(
        want, home_key,
        "fixture: the floor key is not the home hash"
    );

    let under = |entry_hex: &str| {
        li.list(&format!(
            "/{PEER}/{}",
            declared_prefix("files/f/", entry_hex)
        ))
    };
    assert_eq!(
        under(&want).len(),
        1,
        "the declaration sits under the floor key"
    );
    assert!(
        under(&home_key).is_empty(),
        "a declaration was keyed in the home format"
    );
    assert!(
        cs.load(&floor_blob).await.unwrap().is_none(),
        "the floor blob was stored (§1.2: state is uniformly home)"
    );
}
