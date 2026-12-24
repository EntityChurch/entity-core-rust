//! ⛔ **`REV-CONFLICTS-RESERVED`** (per-file DRAFT 2 §9.5 item 1, §8): in a
//! build whose merge keeps its conflict records at a folder's `.conflicts/`,
//! the files convention refuses a person's file or directory of that name at
//! the folder's top and lists nothing bound there; `notes/.conflicts` is an
//! ordinary file. In a build that runs 3.21's merge the name is a person's,
//! and the same row asserts it is accepted. Runs in `make test` twice: the
//! default lane, and the per-file lane (`entity-revision/perfile`).
//!
//! Driven through [`person_files::place_bytes`] (a person's write) and
//! [`person_files::read_own_folder`] (what a person is shown).
//!
//! **Mutations:** `normalize_relative` without the `.conflicts` arm → RED in the
//! per-file lane (the file is placed); `is_folder_reserved` without it → RED
//! (the record is listed as a file).

use std::sync::Arc;

use entity_peer::transport::MemoryTransportRegistry;
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_files::person_files;

mod common;

#[tokio::test]
async fn a_top_level_conflicts_is_the_merges_where_the_merge_writes_it() {
    let reg = MemoryTransportRegistry::new();
    let a = common::peer(41, &reg);
    let d = DispatchHandle::Direct(Arc::clone(&a));
    let made = person_files::create_folder(&d, "Notes")
        .await
        .expect("a folder");
    let reserved = entity_types::CONFLICTS_RESERVED.is_some();

    for rel in [".conflicts", ".conflicts/notes.txt"] {
        let placed = person_files::place_bytes(&d, &made.id, rel, b"x", None, None, None).await;
        assert_eq!(
            placed.is_err(),
            reserved,
            "{rel}: refused exactly where the merge keeps its records ({placed:?})"
        );
    }
    let ordinary =
        person_files::place_bytes(&d, &made.id, "notes/.conflicts", b"y", None, None, None)
            .await
            .expect("control: below the top it is an ordinary file");

    // ⚠ A file entry bound there by another road (a peer whose build runs
    // 3.21's merge wrote one, and a pull brought it) is never shown as a
    // person's file. A file entry, not a conflict record: the listing drops a
    // record that is no file whatever its path, so only an entry witnesses the
    // reservation.
    if reserved {
        person_files::bind_file(&d, &made.id, ".conflicts/notes.txt", &ordinary)
            .await
            .expect("bound past the convention's write");
    }
    let listed: Vec<String> = person_files::read_own_folder(&d, &made.id)
        .await
        .expect("listed")
        .files
        .into_iter()
        .map(|f| f.rel)
        .collect();
    assert!(
        listed.contains(&"notes/.conflicts".to_string()),
        "control: {listed:?}"
    );
    assert_eq!(
        listed.iter().any(|r| r.starts_with(".conflicts")),
        !reserved,
        "{listed:?}"
    );
}
