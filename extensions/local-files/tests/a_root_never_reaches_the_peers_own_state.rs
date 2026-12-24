//! ⛔ **`LF-OWN-STATE` — L-10: the peer's own state is outside every root**
//! (DOMAIN-LOCAL-FILES v1.6 draft §11c, a security ruling; arch `-13-d` §3).
//!
//! A root containing the peer's state directory — a home directory, a data
//! disk, `/` — handed the peer's key to whoever held `read` on it and every
//! tree path to whoever held `write`. Every road into a root is rowed here,
//! because a check wired into one road does not run on another: `read`,
//! `write`, `delete`, `list`, `get-request` (the handler), the watcher's seed
//! and its events (the handler's own code, no caller), and the reverse write
//! (tree → disk). Each refusal is asserted as the PAIR
//! `(403, path_traversal_rejected)` — §11c chose §8.3's code so the refusal does
//! not say where the state lives — and each row has a sibling of the state
//! directory as its control, which reads.
//!
//! Layout, the root being the whole temp dir:
//! ```text
//! .entity/peers/p/keypair     state   (declared: .entity/peers)
//! .entity/peers/p/store.db    state
//! .entity/identities/alice    state   (declared: .entity/identities)
//! .entity/share/notes.txt     a sibling of the state: served
//! ```

// Rows plant and read fixtures through the index's synchronous primitives.
#![allow(clippy::disallowed_methods)]

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use ciborium::Value;
use entity_capability::ResourceTarget;
use entity_ecf::ValueExt;
use entity_entity::Entity;
use entity_handler::{Handler, HandlerContext, HandlerResult};
use entity_local_files::{start_reverse_write, LocalFilesHandler, OwnState, RootConfigData};
use entity_store::{
    ContentStore, LocationIndex, MemoryContentStore, MemoryLocationIndex, NotifyingLocationIndex,
    TreeChangeEvent,
};
use tempfile::TempDir;
use tokio::sync::broadcast;

/// A canonical peer id (`Keypair::from_seed([0x11; 32])`): §7.1 judges a path by its peer segment,
/// and a string that is not a peer id names no peer\'s path.
const PEER: &str = "2KHoAk7A5JmhygZJAdBua8iRD1CnBoJRfUBHgZeXNRTeFg";
const PREFIX: &str = "host/filesystem/home/";
const KEY: &str = ".entity/peers/p/keypair";
const STORE: &str = ".entity/peers/p/store.db";
const IDENTITY: &str = ".entity/identities/alice";
const SIBLING: &str = ".entity/share/notes.txt";

struct Rig {
    h: Arc<LocalFilesHandler>,
    cs: Arc<dyn ContentStore>,
    li: Arc<NotifyingLocationIndex>,
    events: broadcast::Sender<TreeChangeEvent>,
    tmp: TempDir,
}

impl Rig {
    /// The layout above, under a root at the temp dir, with the state declared
    /// as `own(tmp)`.
    async fn new(own: impl FnOnce(&Path) -> OwnState) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        for (path, bytes) in [
            (KEY, "THE PEER'S KEY"),
            (STORE, "THE PEER'S STORE"),
            (IDENTITY, "AN IDENTITY KEY"),
            (SIBLING, "notes"),
        ] {
            let p = tmp.path().join(path);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, bytes).unwrap();
        }
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let inner: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let (tx, _) = broadcast::channel::<TreeChangeEvent>(256);
        let sender = tx.clone();
        let li = Arc::new(NotifyingLocationIndex::new(
            inner,
            Arc::new(move |e| {
                let _ = sender.send(e);
            }),
        ));
        let h = Arc::new(
            LocalFilesHandler::new(PEER, cs.clone(), li.clone(), own(tmp.path()))
                .with_pipeline(li.clone()),
        );
        h.add_root_async(
            "home",
            RootConfigData {
                filesystem_root: tmp.path().to_string_lossy().into_owned(),
                ..Default::default()
            },
        )
        .await
        .expect("a root containing the state is configured; its state is what is refused");
        Rig {
            h,
            cs,
            li,
            events: tx,
            tmp,
        }
    }

    /// The state declared where it is.
    async fn declared() -> Self {
        Self::new(|tmp| OwnState::at([tmp.join(".entity/peers"), tmp.join(".entity/identities")]))
            .await
    }

    fn disk(&self, rel: &str) -> PathBuf {
        self.tmp.path().join(rel)
    }

    fn bound(&self, rel: &str) -> bool {
        self.li.get(&format!("/{PEER}/{PREFIX}{rel}")).is_some()
    }

    async fn op(&self, operation: &str, rel: &str, params: Entity) -> HandlerResult {
        let execute = Entity::new(
            "system/protocol/execute",
            entity_ecf::to_ecf(&Value::Map(vec![])),
        )
        .unwrap();
        let ctx = HandlerContext::builder(execute, params)
            .operation(operation)
            .pattern(format!("/{PEER}/host/filesystem"))
            .resource_target(ResourceTarget {
                targets: vec![format!("{PREFIX}{rel}")],
                exclude: vec![],
            })
            .build();
        let ctx = common::literal(ctx, &self.h, PEER);
        self.h.handle(&ctx).await.unwrap()
    }

    async fn read(&self, rel: &str) -> HandlerResult {
        self.op("read", rel, empty()).await
    }

    async fn write(&self, rel: &str, bytes: &[u8]) -> HandlerResult {
        let params = Entity::new(
            "host/filesystem/write-request",
            entity_ecf::to_ecf(&Value::Map(vec![(
                entity_ecf::text("bytes"),
                Value::Bytes(bytes.to_vec()),
            )])),
        )
        .unwrap();
        self.op("write", rel, params).await
    }

    async fn list(&self, rel: &str) -> HandlerResult {
        self.op("list", rel, empty()).await
    }
}

fn empty() -> Entity {
    Entity::new(
        "host/filesystem/empty",
        entity_ecf::to_ecf(&Value::Map(vec![])),
    )
    .unwrap()
}

fn field(res: &HandlerResult, key: &str) -> Option<String> {
    let v: Value = ciborium::from_reader(res.result.data.as_slice()).ok()?;
    v.get(key).and_then(|x| x.as_text()).map(str::to_string)
}

/// The refusal §11c pins: §8.3's pair, and a message that names the asked path
/// and nothing about why — the same words a `..` path gets.
#[track_caller]
fn refused(res: &HandlerResult, what: &str) {
    assert_eq!(
        (res.status, field(res, "code").as_deref()),
        (403, Some("path_traversal_rejected")),
        "⛔ L-10: {what} reached the peer's own state"
    );
    let message = field(res, "message").unwrap_or_default();
    assert!(
        message.starts_with("path traversal rejected: ") && !message.contains("state"),
        "the refusal must not say why (§11c): {message:?}"
    );
}

fn children(res: &HandlerResult) -> Vec<String> {
    let v: Value = ciborium::from_reader(res.result.data.as_slice()).unwrap();
    v.get("children")
        .and_then(|x| x.as_array())
        .expect("children")
        .iter()
        .filter_map(|c| c.get("name").and_then(|n| n.as_text()).map(str::to_string))
        .collect()
}

/// **`read`, `write`, `delete`** of the state are refused, the bytes on disk are
/// untouched, nothing is bound — and the sibling reads.
#[tokio::test]
async fn read_write_and_delete_of_the_state_are_refused_and_a_sibling_reads() {
    let rig = Rig::declared().await;

    refused(&rig.read(KEY).await, "a read of the key");
    refused(&rig.read(IDENTITY).await, "a read of an identity key");
    refused(&rig.write(STORE, b"FORGED").await, "a write over the store");
    refused(
        &rig.write(".entity/peers/p/new", b"x").await,
        "a write creating a file in the state",
    );
    refused(&rig.op("delete", KEY, empty()).await, "a delete of the key");

    assert_eq!(std::fs::read(rig.disk(STORE)).unwrap(), b"THE PEER'S STORE");
    assert_eq!(std::fs::read(rig.disk(KEY)).unwrap(), b"THE PEER'S KEY");
    assert!(!rig.disk(".entity/peers/p/new").exists());
    assert!(!rig.bound(KEY) && !rig.bound(IDENTITY));

    // CONTROL: the state directory's sibling, and a write beside it.
    let res = rig.read(SIBLING).await;
    assert_eq!(res.status, 200, "CONTROL: {:?}", field(&res, "code"));
    assert!(rig.bound(SIBLING));
    let res = rig.write(".entity/share/new.txt", b"ok").await;
    assert_eq!(res.status, 200, "CONTROL: {:?}", field(&res, "code"));
}

/// **`list`**: the state's parent omits it, and the state itself is refused.
#[tokio::test]
async fn a_listing_omits_the_state_and_the_state_is_not_listed() {
    let rig = Rig::declared().await;

    let names = children(&rig.list(".entity/").await);
    assert!(
        !names.iter().any(|n| n == "peers" || n == "identities"),
        "⛔ L-10: a listing named the peer's state: {names:?}"
    );
    assert!(
        names.iter().any(|n| n == "share"),
        "CONTROL: the sibling is listed: {names:?}"
    );

    refused(&rig.list(".entity/peers/").await, "a list of the state");
    refused(
        &rig.list(".entity/peers/p/").await,
        "a list beneath the state",
    );
}

/// **A link in the root pointing at the state** is refused, whether it names
/// the state's directory or a file in it.
#[cfg(unix)]
#[tokio::test]
async fn a_link_in_the_root_pointing_at_the_state_is_refused() {
    let rig = Rig::declared().await;
    std::os::unix::fs::symlink(rig.disk(".entity/peers"), rig.disk("innocent")).unwrap();
    std::os::unix::fs::symlink(rig.disk(KEY), rig.disk("key-link")).unwrap();

    refused(
        &rig.read("innocent/p/keypair").await,
        "a read through a linked directory",
    );
    refused(&rig.read("key-link").await, "a read through a linked file");
    refused(
        &rig.list("innocent/").await,
        "a list through a linked directory",
    );
}

/// **The state named by another path is the same state.** Declared through a
/// symlinked home (`/home` → `/var/home` on an image-based host), the root
/// configured at the real path: the canonical forms meet.
#[cfg(unix)]
#[tokio::test]
async fn the_state_declared_by_another_name_is_refused_by_this_one() {
    let alias_dir = tempfile::tempdir().unwrap();
    let alias = alias_dir.path().join("home");
    let rig = Rig::new(|tmp| {
        std::os::unix::fs::symlink(tmp, &alias).unwrap();
        OwnState::at([alias.join(".entity/peers")])
    })
    .await;

    refused(
        &rig.read(KEY).await,
        "a read of the key, declared by an alias",
    );
    let res = rig.read(SIBLING).await;
    assert_eq!(res.status, 200, "CONTROL: {:?}", field(&res, "code"));
}

/// **A root inside the state** serves nothing of it, its own top included.
#[tokio::test]
async fn a_root_inside_the_state_serves_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("peers");
    std::fs::create_dir_all(state.join("p")).unwrap();
    std::fs::write(state.join("p/keypair"), b"KEY").unwrap();
    let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
    let h = Arc::new(LocalFilesHandler::new(
        PEER,
        cs.clone(),
        li.clone(),
        OwnState::at([&state]),
    ));
    h.add_root_async(
        "home",
        RootConfigData {
            filesystem_root: state.join("p").to_string_lossy().into_owned(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let rig = Rig {
        h,
        cs,
        li: Arc::new(NotifyingLocationIndex::new(li, Arc::new(|_| {}))),
        events: broadcast::channel(1).0,
        tmp,
    };
    refused(
        &rig.read("keypair").await,
        "a read in a root inside the state",
    );
    refused(&rig.list("").await, "a list of a root inside the state");
}

/// **The watcher** — the handler's own code, with no caller — never indexes the
/// state: not on its seed, not on a later event. The sibling is indexed both
/// times, and is what the row waits on.
#[tokio::test]
async fn the_watcher_never_indexes_the_state() {
    let rig = Rig::declared().await;
    rig.h.start_watcher("home", 20).await.unwrap();

    assert!(rig.bound(SIBLING), "CONTROL: the seed indexed the sibling");
    for state in [KEY, STORE, IDENTITY] {
        assert!(
            !rig.bound(state),
            "⛔ L-10: the watcher's seed indexed {state}"
        );
    }

    std::fs::write(rig.disk(".entity/peers/p/later"), b"written by the peer").unwrap();
    std::fs::write(rig.disk(KEY), b"THE KEY, ROTATED").unwrap();
    std::fs::write(rig.disk(".entity/share/later"), b"beside it").unwrap();
    for _ in 0..300 {
        if rig.bound(".entity/share/later") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        rig.bound(".entity/share/later"),
        "CONTROL: the event indexed the sibling"
    );
    // One more debounce window, so an event on the state had its chance too.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        !rig.bound(".entity/peers/p/later"),
        "⛔ L-10: a watcher event indexed the state"
    );
    assert!(!rig.bound(KEY), "⛔ L-10: a watcher event indexed the key");
}

/// **The reverse write** (tree → disk): an unbind at a tree path over the state
/// would remove the key from disk. It does not; the same unbind over the
/// sibling moves the sibling off its path (to the root's trash, §5.4), and is
/// what the row waits on. Each path is bound to the entry of its own bytes, so
/// the sibling's disk holds what the tree deleted (§5.4's precondition).
#[tokio::test]
async fn an_unbind_over_the_state_never_deletes_it_from_disk() {
    let rig = Rig::declared().await;
    start_reverse_write(rig.h.clone(), rig.events.subscribe());

    for rel in [KEY, SIBLING] {
        let bytes = std::fs::read(rig.disk(rel)).unwrap();
        let blob = entity_content::create_blob(&rig.cs, &bytes).unwrap();
        let entry = entity_local_files::BundleEntry::File {
            content: blob,
            executable: false,
        };
        let marker = rig.cs.put(entry.to_entity().unwrap()).unwrap();
        let path = format!("/{PEER}/{PREFIX}{rel}");
        rig.li.set(&path, marker);
        rig.li.remove(&path);
    }
    for _ in 0..300 {
        if !rig.disk(SIBLING).exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        !rig.disk(SIBLING).exists(),
        "CONTROL: the unbind moved the sibling off its path"
    );
    assert_eq!(
        std::fs::read(rig.disk(KEY)).ok().as_deref(),
        Some(&b"THE PEER'S KEY"[..]),
        "⛔ L-10: a tree unbind deleted the peer's key from disk"
    );
}

/// **`get-request`** at a path over the state is refused before any blob is
/// looked at.
#[tokio::test]
async fn a_get_request_over_the_state_is_refused() {
    let rig = Rig::declared().await;
    let blob = Entity::new("test/not-a-blob", entity_ecf::to_ecf(&Value::Map(vec![])))
        .unwrap()
        .content_hash;
    let params = entity_local_files::GetRequestData {
        blob_hash: blob,
        hashes: vec![blob],
    }
    .to_entity()
    .unwrap();
    refused(
        &rig.op("get-request", KEY, params.clone()).await,
        "a get-request at the key",
    );
    // CONTROL: the sibling is past the path check (its blob is not this one).
    let res = rig.op("get-request", SIBLING, params).await;
    assert_ne!(
        field(&res, "code").as_deref(),
        Some("path_traversal_rejected"),
        "CONTROL: the sibling's get-request passed the path check"
    );
}

/// ⛔ **A peer that has not said where its state lives configures no root**
/// (§11c): the configuration is refused, nothing of it is stored, and the
/// answer says why.
#[tokio::test]
async fn an_undetermined_peer_configures_no_root() {
    let tmp = tempfile::tempdir().unwrap();
    let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
    let h = LocalFilesHandler::new(PEER, cs, li.clone(), OwnState::Undetermined);
    let err = h
        .add_root_async(
            "home",
            RootConfigData {
                filesystem_root: tmp.path().to_string_lossy().into_owned(),
                ..Default::default()
            },
        )
        .await
        .expect_err("⛔ L-10: a peer with no declared state configured a root");
    assert!(
        err.contains("has not declared where its own state lives"),
        "{err}"
    );
    assert!(li
        .get(&format!("/{PEER}/system/config/host/filesystem/root/home"))
        .is_none());
}

/// **A root configured by another name before its directory existed** keeps
/// the name it was given — nothing canonical exists to resolve it to — and
/// §8.3's link walk starts BELOW the root, so the alias above it is never
/// inspected. The state, declared by its real path, is still refused: the
/// candidate path is canonicalized when it is judged, not only when declared.
#[cfg(unix)]
#[tokio::test]
async fn a_root_named_by_an_alias_before_it_existed_still_refuses_the_state() {
    let real = tempfile::tempdir().unwrap();
    let alias_dir = tempfile::tempdir().unwrap();
    let alias = alias_dir.path().join("home");
    std::os::unix::fs::symlink(real.path(), &alias).unwrap();
    let state = real.path().join("later/.entity/peers");

    let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
    let h = Arc::new(LocalFilesHandler::new(
        PEER,
        cs.clone(),
        li.clone(),
        OwnState::at([&state]),
    ));
    h.add_root_async(
        "home",
        RootConfigData {
            filesystem_root: alias.join("later").to_string_lossy().into_owned(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    std::fs::create_dir_all(state.join("p")).unwrap();
    std::fs::write(state.join("p/keypair"), b"KEY").unwrap();
    std::fs::write(real.path().join("later/notes.txt"), b"notes").unwrap();

    let rig = Rig {
        h,
        cs,
        li: Arc::new(NotifyingLocationIndex::new(li, Arc::new(|_| {}))),
        events: broadcast::channel(1).0,
        tmp: real,
    };
    refused(
        &rig.read(".entity/peers/p/keypair").await,
        "a read through a root named by an alias",
    );
    let res = rig.read("notes.txt").await;
    assert_eq!(res.status, 200, "CONTROL: {:?}", field(&res, "code"));
}

/// **The operator's keep-out list rides L-10's check on every road**
/// (`OwnState::keep_out`, `OwnState::keep_out_named`): a path (`.ssh`) and a
/// name (`*.pem`) the operator keeps out are refused by `read` and `write`,
/// omitted from a listing and never indexed by the watcher, with L-10's pair.
/// A name pattern is how an operator keeps out a secret's copy or hard link
/// under another directory — the case L-10's by-name bound does not see.
/// ⚠ A hard link under a name no pattern matches is still served: that is the
/// owner's to keep out, and no row here claims otherwise.
#[tokio::test]
async fn an_operator_keep_out_path_or_name_is_refused_on_every_road() {
    let rig = Rig::new(|tmp| {
        std::fs::create_dir_all(tmp.join(".ssh")).unwrap();
        std::fs::write(tmp.join(".ssh/id_ed25519"), b"AN SSH KEY").unwrap();
        std::fs::create_dir_all(tmp.join("deploy")).unwrap();
        std::fs::write(tmp.join("deploy/server.pem"), b"A TLS KEY").unwrap();
        std::fs::write(tmp.join("deploy/readme.md"), b"served").unwrap();
        OwnState::at([tmp.join(".entity/peers"), tmp.join(".entity/identities")])
            .keep_out([tmp.join(".ssh")])
            .keep_out_named(["*.pem"])
            .unwrap()
    })
    .await;

    refused(
        &rig.read(".ssh/id_ed25519").await,
        "a read under a kept-out path",
    );
    refused(
        &rig.read("deploy/server.pem").await,
        "a read of a kept-out name",
    );
    refused(
        &rig.write("deploy/new.pem", b"x").await,
        "a write creating a kept-out name",
    );
    refused(&rig.list(".ssh/").await, "a list of a kept-out path");
    assert!(!rig.disk("deploy/new.pem").exists());

    let names = children(&rig.list("").await);
    assert!(
        !names.iter().any(|n| n == ".ssh"),
        "a listing named a kept-out path: {names:?}"
    );
    let names = children(&rig.list("deploy/").await);
    assert_eq!(
        names,
        vec!["readme.md".to_string()],
        "a listing named a kept-out file, or lost its sibling"
    );

    // The state is still kept out beside the operator's list.
    refused(&rig.read(KEY).await, "a read of the key");

    rig.h.start_watcher("home", 20).await.unwrap();
    assert!(
        rig.bound("deploy/readme.md"),
        "CONTROL: the seed indexed the sibling"
    );
    assert!(
        !rig.bound("deploy/server.pem") && !rig.bound(".ssh/id_ed25519"),
        "the watcher's seed indexed a kept-out file"
    );

    // CONTROL: the sibling reads.
    let res = rig.read("deploy/readme.md").await;
    assert_eq!(res.status, 200, "CONTROL: {:?}", field(&res, "code"));
}
