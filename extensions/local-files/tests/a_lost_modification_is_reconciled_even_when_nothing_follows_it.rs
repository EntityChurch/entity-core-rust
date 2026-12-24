//! ⛔ `ReverseWriteSink::lose_modified` (the wire form of `HFS-26`/`HFS-28`: go's
//! `-files-event-drop-modified`, ours `--files-event-drop-modified`) loses a file modification
//! before the reverse write's queue and reports it as a drop; A14-2's reconcile finds it from
//! state. Two cases: a lost change among others, and **a lost change that ends the burst** —
//! nothing follows it, so a loop that reconciles only after a later change never ran.
//!
//! **Mutations:** the sink not waking the loop on a drop → the second case never reconciles
//! (nothing pending); `lose_modified` ignored → the change is written (nothing pending).

#![allow(clippy::disallowed_methods)]

mod common;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use ciborium::Value;
use entity_capability::ResourceTarget;
use entity_entity::Entity;
use entity_handler::{Handler, HandlerContext, WriterSnapshot};
use entity_hash::Hash;
use entity_local_files::{
    start_reverse_write_on, BundleEntry, LocalFilesHandler, ReverseWriteSink, RootConfigData,
};
use entity_store::{
    ChangeType, ContentStore, ExecutionContext, LocationIndex, MemoryContentStore,
    MemoryLocationIndex, NotifyingLocationIndex, TreeChangeEvent, WriterAuthority,
};

const PEER: &str = "2KHoAk7A5JmhygZJAdBua8iRD1CnBoJRfUBHgZeXNRTeFg";

struct Rig {
    cs: Arc<dyn ContentStore>,
    inner: Arc<MemoryLocationIndex>,
    li: Arc<NotifyingLocationIndex>,
    sink: ReverseWriteSink,
    _tmp: tempfile::TempDir,
    root: PathBuf,
}

fn path(rel: &str) -> String {
    format!("/{PEER}/host/filesystem/r/{rel}")
}

impl Rig {
    /// Files `a.txt`, `b.txt`, `c.txt` at v1, indexed by a watch; the reverse write over a sink
    /// the index fills at emit, as a peer wires it.
    async fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        std::fs::create_dir_all(&root).unwrap();
        for f in ["a", "b", "c"] {
            std::fs::write(root.join(format!("{f}.txt")), format!("v1 {f}")).unwrap();
        }
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let inner = Arc::new(MemoryLocationIndex::new());
        let sink = ReverseWriteSink::default();
        let fill = sink.clone();
        let li = Arc::new(NotifyingLocationIndex::new(
            inner.clone(),
            Arc::new(move |e| fill.deliver(&e)),
        ));
        let h = Arc::new(
            LocalFilesHandler::new(
                PEER,
                cs.clone(),
                li.clone(),
                entity_local_files::OwnState::nothing_on_disk(),
            )
            .with_pipeline(li.clone()),
        );
        h.add_root_async(
            "r",
            RootConfigData {
                filesystem_root: root.to_string_lossy().into_owned(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let execute = Entity::new(
            "system/protocol/execute",
            entity_ecf::to_ecf(&Value::Map(vec![])),
        )
        .unwrap();
        let params = Entity::new(
            "host/filesystem/watch-request",
            entity_ecf::to_ecf(&Value::Map(vec![(
                entity_ecf::text("action"),
                entity_ecf::text("start"),
            )])),
        )
        .unwrap();
        let ctx = HandlerContext::builder(execute, params)
            .operation("watch")
            .pattern(format!("/{PEER}/host/filesystem"))
            .resource_target(ResourceTarget {
                targets: vec![format!("/{PEER}/host/filesystem/r")],
                exclude: vec![],
            })
            .build();
        let r = h.handle(&common::literal_as(ctx, PEER)).await.unwrap();
        assert_eq!(r.status, 200, "fixture: indexed");
        start_reverse_write_on(h, &sink);
        Rig {
            cs,
            inner,
            li,
            sink,
            _tmp: tmp,
            root,
        }
    }

    async fn entry_of(&self, bytes: &[u8]) -> Hash {
        let blob = entity_content::create_blob(&self.cs, bytes).unwrap();
        let blob_entity = self.cs.load(&blob).await.unwrap().unwrap();
        let (_, chunks) = entity_content::blob_entity_chunk_hashes(&blob_entity).unwrap();
        for h in std::iter::once(blob).chain(chunks) {
            let hex: String = h.to_bytes().iter().map(|b| format!("{b:02x}")).collect();
            self.inner.set(&format!("/{PEER}/system/content/{hex}"), h);
        }
        let e = BundleEntry::File {
            content: blob,
            executable: false,
        };
        self.cs.put(e.to_entity().unwrap()).unwrap()
    }

    /// `rel` bound to `entry` by a pull the peer made for itself, its change delivered at emit.
    fn pulled(&self, rel: &str, entry: Hash) {
        let previous = self.inner.get(&path(rel));
        self.inner.set(&path(rel), entry);
        let execute = Entity::new(
            "system/protocol/execute",
            entity_ecf::to_ecf(&Value::Map(vec![])),
        )
        .unwrap();
        let ctx = HandlerContext::builder(execute.clone(), execute)
            .peer_root(true)
            .build();
        self.sink.deliver(&TreeChangeEvent {
            path: path(rel),
            hash: entry,
            previous_hash: previous,
            new_hash: Some(entry),
            change_type: ChangeType::Modified,
            context: Some(ExecutionContext {
                writer: Some(WriterAuthority::new(WriterSnapshot::of(&ctx, PEER))),
                ..Default::default()
            }),
        });
    }

    async fn pending(&self) -> Vec<String> {
        // One record per pending write, beneath the head (§5.6's split).
        let mut out = Vec::new();
        for e in self.li.list(&format!(
            "/{PEER}/system/config/host/filesystem/watch/r/disk-state/pending/"
        )) {
            let ent = self.cs.load(&e.hash).await.unwrap().unwrap();
            let v: Value = ciborium::from_reader(ent.data.as_slice()).unwrap();
            if let Some(p) = v
                .as_map()
                .unwrap()
                .iter()
                .find(|(k, _)| k.as_text() == Some("path"))
                .and_then(|(_, p)| p.as_text().map(str::to_string))
            {
                out.push(p);
            }
        }
        out
    }

    fn on_disk(&self, f: &str) -> String {
        std::fs::read_to_string(self.root.join(format!("{f}.txt"))).unwrap()
    }

    /// Wait until `want` is pending, or time out.
    async fn pending_becomes(&self, want: &[&str]) -> Vec<String> {
        let want: Vec<String> = want
            .iter()
            .map(|f| format!("host/filesystem/r/{f}.txt"))
            .collect();
        let mut got = Vec::new();
        for _ in 0..60 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            got = self.pending().await;
            got.sort();
            if got == want {
                break;
            }
        }
        got
    }
}

#[tokio::test]
async fn a_lost_modification_among_others_is_pending_and_the_rest_land() {
    let rig = Rig::new().await;
    let (a, b) = (rig.entry_of(b"v2 a").await, rig.entry_of(b"v2 b").await);
    rig.sink.lose_modified(1);
    rig.pulled("a.txt", a);
    rig.pulled("b.txt", b);
    assert_eq!(
        rig.pending_becomes(&["a"]).await,
        vec!["host/filesystem/r/a.txt".to_string()],
        "the lost modification is pending for nobody (A14-2), and nothing else is"
    );
    assert_eq!(
        rig.on_disk("a"),
        "v1 a",
        "a lost change is never written for anyone"
    );
    for _ in 0..40 {
        if rig.on_disk("b") == "v2 b" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(rig.on_disk("b"), "v2 b", "the change after it lands");
}

#[tokio::test]
async fn a_lost_modification_that_ends_the_burst_is_still_reconciled() {
    let rig = Rig::new().await;
    let c = rig.entry_of(b"v2 c").await;
    rig.sink.lose_modified(1);
    rig.pulled("c.txt", c);
    assert_eq!(
        rig.pending_becomes(&["c"]).await,
        vec!["host/filesystem/r/c.txt".to_string()],
        "⛔ nothing followed the lost change, and the reverse write never reconciled it"
    );
    assert_eq!(rig.on_disk("c"), "v1 c");
}
