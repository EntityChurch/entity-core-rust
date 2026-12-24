//! EXTENSION-HOST-FILESYSTEM 0.3+ §3.4 / §4.2: `list` pages ascending by the UTF-8 bytes of the
//! name, the cursor is the last name returned, and `total` counts every admitted entry. The local
//! half of `HFS-11` (two implementations paging one directory of NFC names return the same pages).

#![allow(clippy::disallowed_methods)]

mod common;

use std::sync::Arc;

use ciborium::Value;
use entity_capability::ResourceTarget;
use entity_entity::Entity;
use entity_handler::{Handler, HandlerContext, HandlerResult};
use entity_local_files::{DirectoryData, ListRequestData, LocalFilesHandler, RootConfigData};
use entity_store::{MemoryContentStore, MemoryLocationIndex};

const PEER: &str = "2KHoAk7A5JmhygZJAdBua8iRD1CnBoJRfUBHgZeXNRTeFg";

async fn root(dir: &std::path::Path) -> Arc<LocalFilesHandler> {
    let h = Arc::new(LocalFilesHandler::new(
        PEER,
        Arc::new(MemoryContentStore::new()),
        Arc::new(MemoryLocationIndex::new()),
        entity_local_files::OwnState::nothing_on_disk(),
    ));
    h.add_root_async(
        "shared",
        RootConfigData {
            filesystem_root: dir.to_string_lossy().into_owned(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    h
}

async fn list(h: &LocalFilesHandler, page: Option<ListRequestData>) -> HandlerResult {
    let execute = Entity::new(
        "system/protocol/execute",
        entity_ecf::to_ecf(&Value::Map(vec![])),
    )
    .unwrap();
    let params = match page {
        Some(p) => p.to_entity().unwrap(),
        None => Entity::new("primitive/any", entity_ecf::to_ecf(&Value::Null)).unwrap(),
    };
    let ctx = HandlerContext::builder(execute, params)
        .operation("list")
        .pattern(format!("/{PEER}/host/filesystem"))
        .resource_target(ResourceTarget {
            targets: vec![format!("/{PEER}/host/filesystem/shared/")],
            exclude: vec![],
        })
        .build();
    h.handle(&common::literal_as(ctx, PEER)).await.unwrap()
}

fn page(r: &HandlerResult) -> (Vec<String>, Option<u64>, Option<String>) {
    assert_eq!(r.status, 200, "{:?}", r.result);
    let (d, malformed) = DirectoryData::from_entity(&r.result).unwrap();
    assert!(malformed.is_empty());
    (
        d.children.into_iter().map(|c| c.name).collect(),
        d.total,
        d.cursor,
    )
}

fn at(cursor: Option<&str>, limit: Option<u64>) -> Option<ListRequestData> {
    Some(ListRequestData {
        cursor: cursor.map(str::to_string),
        limit,
    })
}

/// ⛔ **The order is the bytes of the name** — `B` (0x42) before `a` (0x61), `a.txt` (`.` 0x2E)
/// before `b`, `é` (0xC3 0xA9) last; files and directories interleaved — and the cursor is the
/// last name returned, present iff entries remain. Three pages of two. A cursor naming an entry
/// that is not there still pages: it is compared, never resolved (`a0` sorts after `a.txt`).
///
/// Falsified: `page_of` without its sort (read_dir's order) → RED on the first page; a cursor
/// written on the last page → RED on its `None`.
#[tokio::test]
async fn pages_ascend_by_the_bytes_of_the_name_and_the_cursor_is_the_last_name() {
    let dir = tempfile::tempdir().unwrap();
    for f in ["b", "é", "a.txt", "B", "a"] {
        std::fs::write(dir.path().join(f), f).unwrap();
    }
    std::fs::create_dir(dir.path().join("c")).unwrap();
    let h = root(dir.path()).await;

    let one = page(&list(&h, at(None, Some(2))).await);
    assert_eq!(
        one,
        (vec!["B".into(), "a".into()], Some(6), Some("a".into()))
    );
    let two = page(&list(&h, at(Some("a"), Some(2))).await);
    assert_eq!(
        two,
        (vec!["a.txt".into(), "b".into()], Some(6), Some("b".into()))
    );
    let three = page(&list(&h, at(Some("b"), Some(2))).await);
    assert_eq!(
        three,
        (vec!["c".into(), "é".into()], Some(6), None),
        "no cursor: nothing remains"
    );

    let gone = page(&list(&h, at(Some("a0"), Some(2))).await);
    assert_eq!(gone.0, ["b", "c"], "a cursor is compared, never resolved");
}

/// §3.4's limits: absent params are the first page at `LIST_DEFAULT_LIMIT` (256); a `limit` above
/// `LIST_MAX_LIMIT` is that (1000); `limit: 0` is `400 invalid_params`. Over 1001 entries.
#[tokio::test]
async fn the_default_the_ceiling_and_a_zero_limit() {
    let dir = tempfile::tempdir().unwrap();
    for i in 0..1001 {
        std::fs::write(dir.path().join(format!("f{i:04}")), b"").unwrap();
    }
    let h = root(dir.path()).await;

    let (names, total, cursor) = page(&list(&h, None).await);
    assert_eq!(
        (names.len(), total),
        (256, Some(1001)),
        "absent params: the default"
    );
    assert_eq!(cursor.as_deref(), Some("f0255"));

    let (names, _, cursor) = page(&list(&h, at(None, Some(5000))).await);
    assert_eq!(names.len(), 1000, "above the ceiling: the ceiling");
    assert_eq!(cursor.as_deref(), Some("f0999"));

    let zero = list(&h, at(None, Some(0))).await;
    let v: Value = ciborium::from_reader(zero.result.data.as_slice()).unwrap();
    let code = v
        .as_map()
        .unwrap()
        .iter()
        .find(|(k, _)| k.as_text() == Some("code"))
        .and_then(|(_, v)| v.as_text().map(str::to_string));
    assert_eq!(
        (zero.status, code.as_deref()),
        (400, Some("invalid_params"))
    );
}
