//! ⛔ **L-10 at the peer** (DOMAIN-LOCAL-FILES v1.6 draft §11c): the builder is
//! handed a keypair and stores, never the files they came from, so a peer whose
//! deployer did not say where its state lives configures no `local/files` root;
//! one declared through [`PeerBuilder::own_state`] serves the root and refuses
//! the state inside it. The handler's own rows are
//! `extensions/local-files/tests/a_root_never_reaches_the_peers_own_state.rs`;
//! this row witnesses the road from the builder to the handler.

use ciborium::Value;
use entity_capability::ResourceTarget;
use entity_crypto::Keypair;
use entity_ecf::ValueExt;
use entity_entity::Entity;
use entity_handler::{Handler, HandlerContext};
use entity_peer::local_files::{OwnState, RootConfigData};
use entity_peer::{Peer, PeerBuilder};

fn root(dir: &std::path::Path) -> RootConfigData {
    RootConfigData {
        prefix: "local/files/home/".into(),
        filesystem_root: dir.to_string_lossy().into_owned(),
        ..Default::default()
    }
}

async fn read(peer: &Peer, rel: &str) -> (u32, Option<String>) {
    let empty =
        || Entity::new("local/files/empty", entity_ecf::to_ecf(&Value::Map(vec![]))).unwrap();
    let ctx = HandlerContext::builder(empty(), empty())
        .operation("read")
        .pattern(format!("/{}/local/files", peer.peer_id()))
        .resource_target(ResourceTarget {
            targets: vec![format!("local/files/home/{rel}")],
            exclude: vec![],
        })
        .build();
    let res = peer.local_files_handler().handle(&ctx).await.unwrap();
    let v: Value = ciborium::from_reader(res.result.data.as_slice()).unwrap();
    let code = v.get("code").and_then(|c| c.as_text()).map(str::to_string);
    (res.status, code)
}

#[tokio::test]
async fn a_peer_mounts_a_root_only_once_its_state_is_declared() {
    let home = tempfile::tempdir().unwrap();
    let state = home.path().join(".entity/peers/p");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::write(state.join("keypair"), b"KEY").unwrap();
    std::fs::write(home.path().join("notes.txt"), b"notes").unwrap();

    let undeclared = PeerBuilder::new()
        .keypair(Keypair::from_seed([0x1a; 32]))
        .build_async()
        .await
        .unwrap();
    let err = undeclared
        .local_files_handler()
        .add_root_async("home", root(home.path()))
        .await
        .expect_err("⛔ L-10: a peer that never said where its state lives configured a root");
    assert!(
        err.contains("has not declared where its own state lives"),
        "{err}"
    );

    let declared = PeerBuilder::new()
        .keypair(Keypair::from_seed([0x1b; 32]))
        .own_state(OwnState::at([home.path().join(".entity/peers")]))
        .build_async()
        .await
        .unwrap();
    declared
        .local_files_handler()
        .add_root_async("home", root(home.path()))
        .await
        .expect("a declared peer configures the root");
    assert_eq!(
        read(&declared, ".entity/peers/p/keypair").await,
        (403, Some("path_traversal_rejected".to_string())),
        "⛔ L-10: the builder's declaration did not reach the handler"
    );
    assert_eq!(
        read(&declared, "notes.txt").await.0,
        200,
        "CONTROL: the root serves"
    );
}
