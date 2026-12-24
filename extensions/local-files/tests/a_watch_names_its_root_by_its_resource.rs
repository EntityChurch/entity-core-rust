//! EXTENSION-HOST-FILESYSTEM 0.2+ §4.5: `watch`'s resource names the root, and §2.6's watcher state
//! keeps what the owner wrote.

#![allow(clippy::disallowed_methods)]

mod common;

use std::sync::Arc;

use ciborium::Value;
use entity_capability::ResourceTarget;
use entity_entity::Entity;
use entity_handler::{Handler, HandlerContext, HandlerResult};
use entity_local_files::{LocalFilesHandler, RootConfigData, WatcherConfigData};
use entity_store::{ContentStore, LocationIndex, MemoryContentStore, MemoryLocationIndex};

const PEER: &str = "2KHoAk7A5JmhygZJAdBua8iRD1CnBoJRfUBHgZeXNRTeFg";

fn watch_ctx(resource: &str, fields: Vec<(&str, Value)>) -> HandlerContext {
    let execute = Entity::new(
        "system/protocol/execute",
        entity_ecf::to_ecf(&Value::Map(vec![])),
    )
    .unwrap();
    let params = Entity::new(
        "host/filesystem/watch-request",
        entity_ecf::to_ecf(&Value::Map(
            fields
                .into_iter()
                .map(|(k, v)| (entity_ecf::text(k), v))
                .collect(),
        )),
    )
    .unwrap();
    let ctx = HandlerContext::builder(execute, params)
        .operation("watch")
        .pattern(format!("/{PEER}/host/filesystem"))
        .resource_target(ResourceTarget {
            targets: vec![resource.to_string()],
            exclude: vec![],
        })
        .build();
    common::literal_as(ctx, PEER)
}

fn status_and_code(r: &HandlerResult) -> (u32, Option<String>) {
    let v: Value = ciborium::from_reader(r.result.data.as_slice()).unwrap();
    let code = v.as_map().and_then(|m| {
        m.iter()
            .find(|(k, _)| k.as_text() == Some("code"))
            .and_then(|(_, v)| v.as_text().map(str::to_string))
    });
    (r.status, code)
}

async fn handler() -> (
    Arc<LocalFilesHandler>,
    Arc<dyn ContentStore>,
    Arc<dyn LocationIndex>,
    tempfile::TempDir,
) {
    let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
    let dir = tempfile::tempdir().unwrap();
    let h = Arc::new(LocalFilesHandler::new(
        PEER,
        cs.clone(),
        li.clone(),
        entity_local_files::OwnState::nothing_on_disk(),
    ));
    h.add_root_async(
        "shared",
        RootConfigData {
            filesystem_root: dir.path().to_string_lossy().into_owned(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    (h, cs, li, dir)
}

async fn watcher_state(
    cs: &Arc<dyn ContentStore>,
    li: &Arc<dyn LocationIndex>,
) -> WatcherConfigData {
    let h = li
        .get(&format!(
            "/{PEER}/system/config/host/filesystem/watch/shared"
        ))
        .expect("the watcher state is at watch/{root} (§2.6)");
    WatcherConfigData::from_entity(&cs.load(&h).await.unwrap().unwrap()).unwrap()
}

/// ⛔ §4.5: **the resource names the root**, never a field of the request. `host/filesystem/shared`
/// starts it; the bare namespace and a path below a root are `400 invalid_request`; a root nobody
/// configured is `404 root_mapping_not_found` — even when the params carry 0.1's `root_name`
/// naming a root that IS configured, which is the arm that tells the resource from the params.
/// Asserted as the pair.
///
/// Falsified: `handle_watch` taking the root from a `root_name` param again → RED on the last arm.
#[tokio::test]
async fn watch_reads_its_root_from_the_resource_and_nothing_else() {
    let (h, cs, li, _dir) = handler().await;
    let ns = format!("/{PEER}/host/filesystem");
    for (resource, want) in [
        (ns.clone(), (400, Some("invalid_request"))),
        (format!("{ns}/shared/sub"), (400, Some("invalid_request"))),
        (format!("{ns}/nope"), (404, Some("root_mapping_not_found"))),
    ] {
        let r = h
            .handle(&watch_ctx(
                &resource,
                vec![("root_name", entity_ecf::text("shared"))],
            ))
            .await
            .unwrap();
        let (status, code) = status_and_code(&r);
        assert_eq!(
            (status, code.as_deref()),
            want,
            "{resource}: the resource decides, never `root_name`"
        );
    }
    let started = h
        .handle(&watch_ctx(&format!("{ns}/shared"), vec![]))
        .await
        .unwrap();
    assert_eq!(
        started.status, 200,
        "control: the root's own path starts it"
    );
    assert_eq!(watcher_state(&cs, &li).await.status, "active");
    let stopped = h
        .handle(&watch_ctx(
            &format!("{ns}/shared"),
            vec![("action", entity_ecf::text("stop"))],
        ))
        .await
        .unwrap();
    assert_eq!(stopped.status, 200);
}

/// ⛔ §2.6: **the handler's writes keep the fields the owner writes** — a status write after the
/// owner set `max_unbind_fraction` and `confirm_hold` leaves both. Falsified: a status write that
/// builds the watcher state afresh (0.1's literal) → RED.
#[tokio::test]
async fn a_watcher_status_write_keeps_what_the_owner_wrote() {
    let (h, cs, li, _dir) = handler().await;
    let owner = WatcherConfigData {
        root_name: "shared".into(),
        status: "stopped".into(),
        confirm_hold: Some("h-1".into()),
        max_unbind_fraction: Some(0.25),
        ..Default::default()
    };
    let hash = cs.put(owner.to_entity().unwrap()).unwrap();
    li.set(
        &format!("/{PEER}/system/config/host/filesystem/watch/shared"),
        hash,
    );
    let ns = format!("/{PEER}/host/filesystem/shared");
    assert_eq!(h.handle(&watch_ctx(&ns, vec![])).await.unwrap().status, 200);
    let after = watcher_state(&cs, &li).await;
    assert_eq!(after.status, "active");
    assert_eq!(
        after.max_unbind_fraction,
        Some(0.25),
        "the owner's fraction"
    );
    assert_eq!(
        after.confirm_hold.as_deref(),
        Some("h-1"),
        "the owner's confirmation"
    );
    h.handle(&watch_ctx(&ns, vec![("action", entity_ecf::text("stop"))]))
        .await
        .unwrap();
}
