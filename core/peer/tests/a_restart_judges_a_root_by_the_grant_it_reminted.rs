//! ⛔ `LF-ROOT-COVER-1` (LOCAL-FILES LF-2) on the RESTART road, as
//! `PeerBuilder::build` runs it: **a root is judged by the grant this start
//! installs, never by the one the store held before it.**
//!
//! `create_handler_grant` mints a stored self-grant again when its entries no
//! longer match the handler's declared scope (core `-C` Am. 8 §14.4). The
//! roots were rehydrated (`load_async`) BEFORE that loop, so a root the new
//! scope covers was judged by the stale grant, came up unmounted with
//! `status: "error"`, and stayed so until the next restart. The LF-2 rows
//! call `load_async` directly, which cannot see where the build calls it.
//!
//! Mutation: `load_async` moved back above the grant loop → RED (the root is
//! not mounted after the restart).

#![cfg(all(
    not(target_arch = "wasm32"),
    feature = "local-files",
    feature = "sqlite"
))]
// The stale grant is installed with the synchronous writes.
#![allow(clippy::disallowed_methods)]

use std::path::Path;

use entity_capability::{CapabilityToken, GrantEntry, Granter, IdScope, PathScope};
use entity_crypto::Keypair;
use entity_peer::{Peer, PeerBuilder};

const SEED: [u8; 32] = [0x6c; 32];

fn build(db: &Path) -> Peer {
    PeerBuilder::new()
        .keypair(Keypair::from_seed(SEED))
        .sqlite(db)
        .expect("sqlite open")
        .own_state(entity_peer::local_files::OwnState::at([db]))
        .build()
        .expect("peer build")
}

fn grant_path(peer: &Peer) -> String {
    format!(
        "/{}/system/capability/grants/host/filesystem",
        peer.peer_id()
    )
}

/// A VALID self-grant for `host/filesystem` over `grants`, installed as
/// `create_handler_grant` installs one (signed, its issuance recorded), so a
/// restart keeps it or mints it again by §14.4's rule alone.
async fn install_grant(peer: &Peer, grants: Vec<GrantEntry>) -> entity_hash::Hash {
    let kp = Keypair::from_seed(SEED);
    let identity = kp.peer_entity().unwrap().content_hash;
    let shared = peer.shared();
    let cap = CapabilityToken {
        minted_under: None,
        grants,
        granter: Granter::Single(identity),
        grantee: identity,
        parent: None,
        created_at: 0,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: Some(entity_capability::Nonce::fresh()),
    }
    .to_entity()
    .unwrap();
    shared.content_store.put(cap.clone()).unwrap();
    entity_handler::record_issuance_async(
        peer.peer_id().as_str(),
        &cap,
        shared.content_store.as_ref(),
        shared.pipeline.as_ref(),
    )
    .await
    .unwrap();
    let sig = entity_types::SignatureData {
        target: cap.content_hash,
        signer: identity,
        signature: kp.sign(&cap.content_hash.to_bytes()).to_vec(),
    }
    .to_entity()
    .unwrap();
    let sh = shared.content_store.put(sig).unwrap();
    shared.location_index.set(
        &entity_hash::invariant_signature_path(peer.peer_id().as_str(), &cap.content_hash),
        sh,
    );
    shared
        .location_index
        .set(&grant_path(peer), cap.content_hash);
    cap.content_hash
}

async fn grant_now(peer: &Peer) -> Option<entity_hash::Hash> {
    peer.shared()
        .location_index
        .lookup(&grant_path(peer))
        .await
        .unwrap()
}

#[tokio::test]
async fn a_restart_judges_a_root_by_the_grant_it_reminted() {
    let tmp = tempfile::tempdir().unwrap();
    let db = tmp.path().join("peer.db");
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    std::fs::write(root.join("ok"), b"ok").unwrap();

    // First start: a root, mounted under the default grant.
    let stale = {
        let peer = build(&db);
        peer.local_files_handler()
            .add_root_async(
                "f",
                entity_local_files::RootConfigData {
                    filesystem_root: root.to_string_lossy().into_owned(),
                    read_only: false,
                    exclude: vec![],
                    include: vec![],
                    publish_descriptors: false,
                },
            )
            .await
            .expect("mounted under the default grant");
        // The store's grant goes stale: a self-grant from before the move to
        // `host/filesystem` (a valid grant, covering only `local/files/*`),
        // which is what a store written before 0.1 holds.
        let entry = |handler: &str, ops: &[&str]| GrantEntry {
            readable: true,
            handlers: PathScope::new(vec![handler.into()]),
            resources: PathScope::new(vec!["local/files/*".into()]),
            operations: IdScope::new(ops.iter().map(|o| o.to_string()).collect()),
            peers: None,
            constraints: None,
            allowances: None,
        };
        install_grant(
            &peer,
            vec![
                entry("system/tree", &["get", "put"]),
                entry("system/subscription", &["subscribe", "unsubscribe"]),
            ],
        )
        .await
    };

    // Restart on the same store.
    let peer = build(&db);
    let reminted = grant_now(&peer).await.expect("a grant is bound");
    assert_ne!(
        reminted, stale,
        "precondition: this start minted the grant again (§14.4)"
    );
    peer.local_files_handler()
        .start_watcher("f", 10)
        .await
        .expect("the root is mounted: judged by the grant this start installed, not the stale one");
}
