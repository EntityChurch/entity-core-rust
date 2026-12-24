//! ⛔ **EXTENSION-HOST-FILESYSTEM 0.2 §7.1: a grant reaches this extension as the core reads it**
//! (core §5.2): dispatch admits on the first entry that covers the request, and the handler adds no
//! check of its own. 0.1's *"a wildcard never reaches this extension, at any link"* is withdrawn
//! (arch `-13-k`); these rows re-take its rows, each red if that check is put back. And §2.5/§8.1's
//! roots. Through the entry point the dispatcher calls (`Handler::handle`), each row asserting the
//! `(status, code)` pair, never the status alone.
//!
//! `HFS-1` no configured root is `404 root_mapping_not_found` · `HFS-2` (inverted) a grant dispatch
//! admitted is served, a wildcard one and a literal leaf under a wildcard parent included ·
//! `HFS-5` a root name that is not one lowercase segment, or is a peer id, is not configured.

use std::sync::Arc;

use ciborium::Value;
use entity_capability::{
    CapabilityToken, GrantEntry, Granter, IdScope, PathScope, ResourceTarget, ServeBound,
};
use entity_entity::Entity;
use entity_handler::{Handler, HandlerContext, HandlerResult};
use entity_hash::Hash;
use entity_local_files::{LocalFilesHandler, RootConfigData};
use entity_store::{ContentStore, LocationIndex, MemoryContentStore, MemoryLocationIndex};

struct Rig {
    h: LocalFilesHandler,
    peer: String,
    cs: Arc<dyn ContentStore>,
    li: Arc<dyn LocationIndex>,
    _tmp: tempfile::TempDir,
}

impl Rig {
    async fn new() -> Self {
        let peer = entity_crypto::Keypair::from_seed([0x71; 32])
            .peer_id()
            .to_string();
        let cs: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let li: Arc<dyn LocationIndex> = Arc::new(MemoryLocationIndex::new());
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("a.txt"), b"a").unwrap();
        let h = LocalFilesHandler::new(
            peer.clone(),
            cs.clone(),
            li.clone(),
            entity_local_files::OwnState::nothing_on_disk(),
        );
        h.add_root_async(
            "shared",
            RootConfigData {
                filesystem_root: tmp.path().to_string_lossy().to_string(),
                ..Default::default()
            },
        )
        .await
        .expect("add_root");
        Rig {
            h,
            peer,
            cs,
            li,
            _tmp: tmp,
        }
    }

    /// A `read` of `resource`, presenting `chain` (leaf first; each link's granter identity in
    /// `included`), under the dispatcher's serve bound.
    async fn read(&self, resource: &str, chain: &[(CapabilityToken, Entity)]) -> HandlerResult {
        let empty = Entity::new(
            "host/filesystem/empty",
            entity_ecf::to_ecf(&Value::Map(vec![])),
        )
        .unwrap();
        let mut ctx = HandlerContext::builder(empty.clone(), empty)
            .operation("read")
            .pattern(format!("/{}/host/filesystem", self.peer))
            .resource_target(ResourceTarget {
                targets: vec![resource.to_string()],
                exclude: vec![],
            })
            .build();
        for (token, granter) in chain {
            let e = token.to_entity().unwrap();
            ctx.included.insert(e.content_hash, e);
            ctx.included.insert(granter.content_hash, granter.clone());
        }
        if let Some((leaf, _)) = chain.first() {
            ctx.principal_capability = Some(leaf.clone());
            ctx.caller_capability = Some(leaf.clone());
        }
        ctx.serve_bound = Some(ServeBound::declared(self.h.max_scope().unwrap()));
        self.h.handle(&ctx).await.unwrap()
    }
}

fn pair(res: &HandlerResult) -> (u32, Option<String>) {
    let code = entity_handler::decode_error_entity(&res.result).and_then(|(c, _)| c);
    (res.status, code)
}

fn entry(handler: &str, resource: &str, operation: &str) -> GrantEntry {
    GrantEntry {
        readable: true,
        handlers: PathScope::new(vec![handler.into()]),
        resources: PathScope::new(vec![resource.into()]),
        operations: IdScope::new(vec![operation.into()]),
        peers: None,
        constraints: None,
        allowances: None,
    }
}

/// A token from a fresh identity (`seed`) over `grants`, under `parent`, and that identity.
fn token(seed: u8, grants: Vec<GrantEntry>, parent: Option<Hash>) -> (CapabilityToken, Entity) {
    let granter = entity_crypto::Keypair::from_seed([seed; 32])
        .peer_entity()
        .unwrap();
    (
        CapabilityToken {
            minted_under: None,
            grants,
            granter: Granter::single(granter.content_hash),
            grantee: Hash::compute("system/peer", &[seed]),
            parent,
            created_at: 1,
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: None,
        },
        granter,
    )
}

fn is(res: &HandlerResult, want: (u32, Option<&str>), why: &str) {
    let (s, c) = pair(res);
    assert_eq!((s, c.as_deref()), want, "{why}");
}

/// `HFS-2`, inverted: a grant dispatch admitted is served, whatever its shape — `{*, /*/*, *}`, a
/// `/{peer}/*` resource, a `*` handler, a `*` operation, a `*` peer segment, a wildcard entry before a
/// literal one. Whether it covers the request is dispatch's question, already answered.
#[tokio::test]
async fn a_grant_dispatch_admitted_is_served_whatever_its_shape() {
    let r = Rig::new().await;
    let file = "host/filesystem/shared/a.txt";
    let p = &r.peer;
    for (why, grants) in [
        ("{*, /*/*, *}", vec![entry("*", "/*/*", "*")]),
        (
            "a `/{peer}/*` resource",
            vec![entry("host/filesystem", &format!("/{p}/*"), "read")],
        ),
        (
            "a `*` handler",
            vec![entry("*", &format!("/{p}/host/filesystem/*"), "read")],
        ),
        (
            "a `*` operation",
            vec![entry(
                "host/filesystem",
                &format!("/{p}/host/filesystem/*"),
                "*",
            )],
        ),
        (
            "a `*` peer segment",
            vec![entry("host/filesystem", "/*/host/filesystem/*", "read")],
        ),
        (
            "a wildcard entry before a literal one",
            vec![
                entry("*", "/*/*", "*"),
                entry(
                    "host/filesystem",
                    &format!("/{p}/host/filesystem/*"),
                    "read",
                ),
            ],
        ),
    ] {
        is(
            &r.read(file, &[token(1, grants, None)]).await,
            (200, None),
            why,
        );
    }
}

/// `HFS-2`, inverted, the chain: a literal leaf under a wildcard parent is served. No link above
/// the leaf is re-judged here; the chain is dispatch's to verify.
#[tokio::test]
async fn a_literal_leaf_under_a_wildcard_parent_is_served() {
    let r = Rig::new().await;
    let lit = entry(
        "host/filesystem",
        &format!("/{}/host/filesystem/*", r.peer),
        "read",
    );
    let (wild, wild_id) = token(2, vec![entry("*", "/*/*", "*")], None);
    let wild_hash = wild.to_entity().unwrap().content_hash;
    let leaf = token(3, vec![lit], Some(wild_hash));
    is(
        &r.read("host/filesystem/shared/a.txt", &[leaf, (wild, wild_id)])
            .await,
        (200, None),
        "the wildcard parent is not re-judged",
    );
}

/// The peer's own act is served: it reaches a handler with no check (§6.8), as at every other
/// handler. 0.1 refused it.
#[tokio::test]
async fn the_peers_own_act_is_served() {
    let r = Rig::new().await;
    let empty = Entity::new(
        "host/filesystem/empty",
        entity_ecf::to_ecf(&Value::Map(vec![])),
    )
    .unwrap();
    let mut ctx = HandlerContext::builder(empty.clone(), empty)
        .operation("read")
        .pattern(format!("/{}/host/filesystem", r.peer))
        .resource_target(ResourceTarget {
            targets: vec!["host/filesystem/shared/a.txt".into()],
            exclude: vec![],
        })
        .build();
    ctx.peer_root = true;
    is(
        &r.h.handle(&ctx).await.unwrap(),
        (200, None),
        "the peer's own act",
    );
}

/// `HFS-1`: under a literal grant, a path under no configured root is `404 root_mapping_not_found`;
/// a configured root's path reads.
#[tokio::test]
async fn a_path_under_no_configured_root_is_404() {
    let r = Rig::new().await;
    let lit = || {
        vec![token(
            1,
            vec![entry(
                "host/filesystem",
                &format!("/{}/host/filesystem/*", r.peer),
                "read",
            )],
            None,
        )]
    };
    is(
        &r.read("host/filesystem/nope/a.txt", &lit()).await,
        (404, Some("root_mapping_not_found")),
        "no root named `nope`",
    );
    is(
        &r.read("host/filesystem/shared/a.txt", &lit()).await,
        (200, None),
        "control",
    );
}

/// `HFS-5`: a root name that is not one lowercase segment, or that is a canonical peer id, is not
/// configured: `add_root_async` refuses it, and a configuration bound in the tree under such a name
/// is skipped at load, so its path answers `404 root_mapping_not_found`. Names a base58 decoder
/// accepts (`home`, `photos`) are names (`-13-i` A-13i-4).
#[tokio::test]
async fn a_root_name_that_breaks_section_2_5_is_not_configured() {
    let r = Rig::new().await;
    let cfg = || RootConfigData {
        filesystem_root: r._tmp.path().to_string_lossy().to_string(),
        ..Default::default()
    };
    let pid = entity_crypto::Keypair::from_seed([0x72; 32])
        .peer_id()
        .to_string();
    for bad in ["Shared", pid.as_str()] {
        assert!(
            r.h.add_root_async(bad, cfg()).await.is_err(),
            "{bad} configured"
        );
    }
    for good in ["home", "photos"] {
        r.h.add_root_async(good, cfg()).await.expect(good);
    }

    // Bound straight into the tree, as a store written by another tool would hold it.
    let e = cfg().to_entity().unwrap();
    let h = r.cs.put(e).unwrap();
    let bound = entity_store::WritePipeline::set_async(
        &entity_store::Unhooked::new(r.li.clone()),
        &format!("/{}/system/config/host/filesystem/root/Shared", r.peer),
        h,
        Default::default(),
    )
    .await;
    assert!(bound.is_complete(), "fixture: the config is bound");
    r.h.load_async().await.unwrap();
    let lit = vec![token(
        1,
        vec![entry(
            "host/filesystem",
            &format!("/{}/host/filesystem/*", r.peer),
            "read",
        )],
        None,
    )];
    is(
        &r.read("host/filesystem/Shared/a.txt", &lit).await,
        (404, Some("root_mapping_not_found")),
        "a loaded config under a refused name mounts nothing",
    );
    is(
        &r.read("host/filesystem/home/a.txt", &lit).await,
        (200, None),
        "control: `home` is a name",
    );
}
