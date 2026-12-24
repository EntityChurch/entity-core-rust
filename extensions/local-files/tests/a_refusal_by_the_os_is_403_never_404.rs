//! `HFS-12` (EXTENSION-HOST-FILESYSTEM 0.3+ §4.0): the operating system refusing an access the
//! grant covered is `403 filesystem_refused` — never `404`, which means only that the OS said
//! ENOENT or ENOTDIR — and never `read_only_root` or `path_traversal_rejected`.
//!
//! ⛔ **A refusal needs a process the OS refuses.** Root reads a mode-`000` file, and `make test`
//! runs as root in its container, so a row that only `chmod`s passes vacuously there (the watcher
//! row beside this one skips its assertion when privileged). This row re-executes ITSELF as uid
//! 65534 when it finds itself root, so the refusals are the kernel's, met at the real call sites;
//! if it cannot drop, it fails rather than skip.

#![cfg(unix)]
#![allow(clippy::disallowed_methods)]

mod common;

use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;

use ciborium::Value;
use entity_capability::ResourceTarget;
use entity_entity::Entity;
use entity_handler::{Handler, HandlerContext, HandlerResult};
use entity_local_files::{LocalFilesHandler, RootConfigData};
use entity_store::{MemoryContentStore, MemoryLocationIndex};

const PEER: &str = "2KHoAk7A5JmhygZJAdBua8iRD1CnBoJRfUBHgZeXNRTeFg";

fn ctx(op: &str, resource: &str, params: Entity) -> HandlerContext {
    let execute = Entity::new(
        "system/protocol/execute",
        entity_ecf::to_ecf(&Value::Map(vec![])),
    )
    .unwrap();
    let ctx = HandlerContext::builder(execute, params)
        .operation(op)
        .pattern(format!("/{PEER}/host/filesystem"))
        .resource_target(ResourceTarget {
            targets: vec![format!("/{PEER}/host/filesystem/r/{resource}")],
            exclude: vec![],
        })
        .build();
    common::literal_as(ctx, PEER)
}

fn none() -> Entity {
    Entity::new("primitive/any", entity_ecf::to_ecf(&Value::Null)).unwrap()
}

fn bytes(b: &[u8]) -> Entity {
    Entity::new(
        "host/filesystem/write-request",
        entity_ecf::to_ecf(&Value::Map(vec![(
            entity_ecf::text("bytes"),
            Value::Bytes(b.to_vec()),
        )])),
    )
    .unwrap()
}

fn pair(r: &HandlerResult) -> (u32, String) {
    let v: Value = ciborium::from_reader(r.result.data.as_slice()).unwrap();
    let code = v
        .as_map()
        .and_then(|m| {
            m.iter()
                .find(|(k, _)| k.as_text() == Some("code"))
                .and_then(|(_, v)| v.as_text().map(str::to_string))
        })
        .unwrap_or_default();
    (r.status, code)
}

/// `HFS-12`: as a process the OS refuses — `read` of a mode-000 file, `list` of a mode-000
/// directory, `read` of a file BENEATH it (the walk's own lstat is refused: never `404`, never
/// `path_traversal_rejected`), `write` and `delete` in a mode-555 directory — each is
/// `403 filesystem_refused`, asserted as the pair. Controls: a readable file is `200`, a
/// missing one `404 file_not_found`, a path through a FILE (ENOTDIR) `404 file_not_found`.
///
/// Falsified: `FsRefusal::of` reading PermissionDenied as absence → RED (`404`); the walk's
/// refusal back to `path_traversal_rejected` → RED on the beneath arm.
#[tokio::test]
async fn the_os_refusing_is_403_filesystem_refused_and_never_404() {
    if common::as_nobody("the_os_refusing_is_403_filesystem_refused_and_never_404") {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    std::fs::write(d.join("open"), b"o").unwrap();
    std::fs::write(d.join("secret"), b"s").unwrap();
    std::fs::create_dir(d.join("locked")).unwrap();
    std::fs::write(d.join("locked/f"), b"f").unwrap();
    std::fs::create_dir(d.join("ro")).unwrap();
    std::fs::write(d.join("ro/x"), b"x").unwrap();
    let mode = |p: &str, m: u32| {
        std::fs::set_permissions(d.join(p), std::fs::Permissions::from_mode(m)).unwrap()
    };
    mode("secret", 0o000);
    mode("locked", 0o000);
    mode("ro", 0o555);
    assert_eq!(
        std::fs::File::open(d.join("secret"))
            .map_err(|e| e.kind())
            .err(),
        Some(std::io::ErrorKind::PermissionDenied),
        "fixture: this process must be one the OS refuses"
    );

    let h = Arc::new(LocalFilesHandler::new(
        PEER,
        Arc::new(MemoryContentStore::new()),
        Arc::new(MemoryLocationIndex::new()),
        entity_local_files::OwnState::nothing_on_disk(),
    ));
    h.add_root_async(
        "r",
        RootConfigData {
            filesystem_root: d.to_string_lossy().into_owned(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let refused = (403, "filesystem_refused".to_string());
    let cases: Vec<(&str, &str, Entity, (u32, String))> = vec![
        ("read", "open", none(), (200, String::new())),
        ("read", "missing", none(), (404, "file_not_found".into())),
        ("read", "open/under", none(), (404, "file_not_found".into())),
        ("read", "secret", none(), refused.clone()),
        ("list", "locked/", none(), refused.clone()),
        ("read", "locked/f", none(), refused.clone()),
        ("write", "ro/new", bytes(b"n"), refused.clone()),
        ("delete", "ro/x", none(), refused.clone()),
    ];
    for (op, path, params, want) in cases {
        let r = h.handle(&ctx(op, path, params)).await.unwrap();
        let got = pair(&r);
        let got = if want.0 == 200 {
            (got.0, String::new())
        } else {
            got
        };
        assert_eq!(got, want, "{op} {path}");
    }
    mode("locked", 0o755);
    mode("ro", 0o755);
    mode("secret", 0o644);
}

/// `HFS-12`'s watcher half (§6.2): **the watcher never binds a file it could not read** — no empty
/// blob, no stale one — and records the refusal. A mode-000 file under a root is listed by the
/// walk and refused on read: not bound, and `last_refusal` names it with `filesystem_refused`.
/// Control: its readable sibling is bound.
#[tokio::test]
async fn the_watcher_never_binds_a_file_it_could_not_read() {
    if common::as_nobody("the_watcher_never_binds_a_file_it_could_not_read") {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    std::fs::write(d.join("open"), b"o").unwrap();
    std::fs::write(d.join("secret"), b"s").unwrap();
    std::fs::set_permissions(d.join("secret"), std::fs::Permissions::from_mode(0o000)).unwrap();
    assert!(
        std::fs::read(d.join("secret")).is_err(),
        "fixture: the OS refuses"
    );
    let cs: Arc<dyn entity_store::ContentStore> = Arc::new(MemoryContentStore::new());
    let li: Arc<dyn entity_store::LocationIndex> = Arc::new(MemoryLocationIndex::new());
    let h = Arc::new(LocalFilesHandler::new(
        PEER,
        cs.clone(),
        li.clone(),
        entity_local_files::OwnState::nothing_on_disk(),
    ));
    h.add_root_async(
        "r",
        RootConfigData {
            filesystem_root: d.to_string_lossy().into_owned(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    h.start_watcher("r", 10).await.unwrap();
    let at = |f: &str| li.get(&format!("/{PEER}/host/filesystem/r/{f}"));
    assert!(at("open").is_some(), "control: the readable file is bound");
    assert_eq!(
        at("secret"),
        None,
        "⛔ a file it could not read is never bound"
    );
    let rec = li
        .get(&format!(
            "/{PEER}/system/config/host/filesystem/watch/r/disk-state"
        ))
        .expect("the record");
    let v: Value =
        ciborium::from_reader(cs.load(&rec).await.unwrap().unwrap().data.as_slice()).unwrap();
    let refusal = v
        .as_map()
        .unwrap()
        .iter()
        .find(|(k, _)| k.as_text() == Some("last_refusal"))
        .map(|(_, v)| v.clone())
        .expect("the refusal is recorded");
    let field = |k: &str| {
        refusal
            .as_map()
            .unwrap()
            .iter()
            .find(|(key, _)| key.as_text() == Some(k))
            .and_then(|(_, v)| v.as_text().map(str::to_string))
    };
    assert_eq!(field("path").as_deref(), Some("host/filesystem/r/secret"));
    assert_eq!(field("code").as_deref(), Some("filesystem_refused"));
    std::fs::set_permissions(d.join("secret"), std::fs::Permissions::from_mode(0o644)).unwrap();
}
