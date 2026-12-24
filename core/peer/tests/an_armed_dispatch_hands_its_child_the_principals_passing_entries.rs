//! ⛔ **An in-process dispatch armed with a principal's capability judges that capability as the
//! wire judges a caller's, and hands the child every entry that passed** (core §5.2, `-P` DRAFT 4:
//! *"the authorizing entry is always an entry of the presented capability"*; §6.2: *"every such
//! dispatch also presents a capability"*; browser-rust CR-17l-1).
//!
//! The wire road's row is `every_entry_dispatch_passed_reaches_the_handler.rs`. This is the same
//! question on the other road a presented capability arrives by: `ExecuteOptions::capability`,
//! the standing principal a handler arms a sub-dispatch with (a build step's caller, a
//! continuation's `dispatch_capability`). Before it, that road checked only the dispatching
//! handler's grant and handed the child no entries at all, so a handler that selects its caller's
//! entry (`authorizing_entry`: QUERY's `scope`, the workload supervisor's `payload_kinds`) refused
//! every in-process caller whatever it held.
//!
//! Driven through the real dispatcher (`make_execute_fn_under`), because which entries reach the
//! child is the dispatcher's, and a row that hands the child its entries cannot witness that.

#![allow(clippy::disallowed_methods)]
#![cfg(all(not(target_arch = "wasm32"), feature = "query"))]

use std::collections::BTreeMap;

use entity_capability::{CapabilityToken, GrantEntry, Granter, IdScope, PathScope};
use entity_crypto::Keypair;
use entity_entity::Entity;
use entity_peer::PeerBuilder;

/// `handler:operation`, with `content_store` opening the content store for every type (QUERY's
/// allowance, read from the entry the handler selects).
fn grant(handler: &str, operation: &str, content_store: bool) -> GrantEntry {
    GrantEntry {
        readable: true,
        handlers: PathScope::new(vec![handler.into()]),
        resources: PathScope::new(vec!["/*/*".into()]),
        operations: IdScope::new(vec![operation.into()]),
        peers: None,
        constraints: None,
        allowances: content_store.then(|| {
            BTreeMap::from([
                (
                    "scope".to_string(),
                    ciborium::Value::Text("content_store".into()),
                ),
                (
                    "content_store_types".to_string(),
                    entity_ecf::cbor_map! {
                        "include" => ciborium::Value::Array(vec![entity_ecf::text("*")])
                    },
                ),
            ])
        }),
    }
}

/// A content-store `find` dispatched in-process by a handler whose own grant covers everything,
/// armed with a principal holding `principal` (or nothing armed): the status and the code.
async fn find_armed(seed: u8, principal: Option<Vec<GrantEntry>>) -> (u32, Option<String>) {
    let kp = Keypair::from_seed([seed; 32]);
    let identity = kp.peer_entity().unwrap().content_hash;
    let peer = PeerBuilder::new()
        .keypair(Keypair::from_seed([seed; 32]))
        .build()
        .unwrap();
    let pid = peer.peer_id().to_string();
    let shared = peer.shared();

    let token = |grants: Vec<GrantEntry>| CapabilityToken {
        minted_under: None,
        grants,
        granter: Granter::Single(identity),
        grantee: identity,
        parent: None,
        created_at: 0,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    };
    // The dispatching handler's own grant: the gate, wide, so the principal is what is measured.
    let ceiling = token(vec![GrantEntry {
        readable: true,
        handlers: PathScope::all(),
        resources: PathScope::new(vec!["/*/*".into()]),
        operations: IdScope::all(),
        peers: None,
        constraints: None,
        allowances: None,
    }]);
    let ceiling_hash = ceiling.to_entity().unwrap().content_hash;
    let execute_fn = entity_peer::connection::make_execute_fn_under(
        shared.clone(),
        Some(identity),
        std::collections::HashMap::new(),
        None,
        None,
        entity_peer::connection::DispatchCeiling::Handler(Some(Box::new(ceiling))),
        Some(ceiling_hash),
    );

    // A real armed capability: signed, its signature at the §3.5 pointer, its issuance recorded
    // (-K), so it verifies and the scope step is what this row measures.
    let armed = match principal {
        None => None,
        Some(g) => {
            let cap = token(g).to_entity().unwrap();
            let sig = entity_types::SignatureData {
                target: cap.content_hash,
                signer: identity,
                signature: kp.sign(&cap.content_hash.to_bytes()).to_vec(),
            }
            .to_entity()
            .unwrap();
            let sig_hash = shared.content_store.put(sig).unwrap();
            shared.location_index.set(
                &entity_hash::invariant_signature_path(&pid, &cap.content_hash),
                sig_hash,
            );
            entity_handler::record_issuance_async(
                &pid,
                &cap,
                shared.content_store.as_ref(),
                shared.pipeline.as_ref(),
            )
            .await
            .unwrap();
            Some(cap)
        }
    };

    let expr = Entity::new(
        "system/query/expression",
        entity_ecf::to_ecf(&entity_ecf::cbor_map! {
            "type_filter" => entity_ecf::text("app/p/note"),
            "scope" => entity_ecf::text("content_store")
        }),
    )
    .unwrap();
    let r = execute_fn(
        format!("entity://{pid}/system/query"),
        "find".into(),
        expr,
        entity_handler::ExecuteOptions {
            capability: armed,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let code = entity_handler::decode_error_entity(&r.result).and_then(|(c, _)| c);
    (r.status, code)
}

/// **Every entry the principal passed reaches the child, and a later one is not hidden.** A (no
/// `allowances`) first, B (opens the content store) after it: the content-store query is admitted
/// by B (`200`). **Control:** A alone is QUERY's own refusal (`403 scope_not_authorized`), so the
/// child ran and selected from the principal's entries.
///
/// **Mutation (measured):** the local branch not setting `passing_grants` from the principal; the
/// first assert goes red with `403 scope_not_authorized`, the child having no entry to select.
#[tokio::test]
async fn an_armed_dispatch_hands_the_child_every_entry_the_principal_passed() {
    let a = grant("system/query", "find", false);
    let b = grant("system/query", "find", true);
    assert_eq!(
        find_armed(0x61, Some(vec![a.clone(), b])).await,
        (200, None),
        "-P §5.2 on the in-process road: B, a later entry the principal passed, admits the \
         content-store query"
    );
    assert_eq!(
        find_armed(0x63, Some(vec![a])).await,
        (403, Some("scope_not_authorized".into())),
        "CONTROL: A alone is the child's own answer, selected from the principal's entry"
    );
}

/// **A principal that does not grant the child's operation is refused at the dispatch**, with the
/// dispatch's code, before the child runs: `403 capability_denied`, though the dispatching
/// handler's own grant admits everything (Level 1 passes; Level 2 does not). The principal holds
/// `system/tree:get` and nothing on `system/query`.
///
/// **Mutation (measured):** the local branch not refusing an empty passing set; the child then
/// runs with no entry and answers `403 scope_not_authorized`, so the PAIR moves although the
/// status does not.
#[tokio::test]
async fn a_principal_that_does_not_grant_the_childs_operation_is_refused_at_the_dispatch() {
    assert_eq!(
        find_armed(0x65, Some(vec![grant("system/tree", "get", true)])).await,
        (403, Some("capability_denied".into())),
        "core §5.2: the armed principal must admit the child's operation, as a wire caller must"
    );
}
