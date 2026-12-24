//! ⛔ **Core `-M` M1 — the initiator's `authenticate.grant` travels with what
//! verifies it, the responder presents it from what it was given, and EITHER
//! END serves `connect:renew` for the grant it issued** (`PROPOSAL-POST-0.8.4-M`
//! DRAFT 1 §0, §4, §6 rows AUTH-GRANT-1 and RENEW-DIALER-1).
//!
//! > *"An `authenticate` that carries `grant` carries what verifies it
//! > `[MUST]`: its `included` holds the token `grant.token` names, the
//! > signature over that token, and the initiator's `system/peer` … The
//! > responder presents the grant from what it was given, as any holder does
//! > (§6.5)."* — *"Either end serves `renew` for the grant it issued. … at the
//! > initiator, the grant its `authenticate` would carry now. Each counts
//! > against that end's §4.10(h) bound."*
//!
//! AUTH-GRANT-1's first half — the `authenticate` bytes carry the grant, its
//! token and a signature by the initiator that verifies — is
//! `a_serving_dialer_sends_its_grant_in_authenticate.rs` (a bare responder
//! reads what the real dial path wrote). The rows here are the halves that need
//! both peers real: A (a serving peer) dials B; **B presents A's grant back to
//! A over that session**, and **B asks A, the dialer, to renew it**. The
//! relay forwarder's response-only dial is rowed in `relay_forwarder.rs`.

#![cfg(not(target_arch = "wasm32"))]

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use entity_crypto::{IdentityKeypair, Keypair};
use entity_entity::Entity;
use entity_hash::HASH_ALGORITHM_SHA256 as FLOOR;
use entity_peer::remote::{self, RemoteEndpoint};
use entity_peer::transport::{MemoryConnector, MemoryListener, MemoryTransportRegistry};
use entity_peer::{server, Peer, PeerBuilder};

struct Pair {
    a: Peer,
    a_pid: String,
    b_kp: IdentityKeypair,
    /// B's end of the session A dialed.
    ep: Arc<dyn RemoteEndpoint>,
}

async fn a_dials_b(seed: u8) -> Pair {
    let registry = MemoryTransportRegistry::new();
    let mk = |s: u8| {
        PeerBuilder::new()
            .identity_keypair(IdentityKeypair::Ed25519(Keypair::from_seed([s; 32])))
            .connector(Arc::new(MemoryConnector::new(registry.clone())))
            .build()
            .unwrap()
    };
    let (a, b) = (mk(seed), mk(seed + 1));
    for p in [&a, &b] {
        let shared = p.shared();
        p.start_engines(&shared);
        let listener = MemoryListener::bind(p.peer_id().to_string(), registry.clone()).unwrap();
        tokio::spawn(async move {
            let _ = server::run(listener, shared).await;
        });
    }
    tokio::task::yield_now().await;
    let a_pid = a.peer_id().to_string();
    remote::connect_and_pool(&a.shared(), &format!("memory://{}", b.peer_id()))
        .await
        .expect("A dials B");
    let mut ep = None;
    for _ in 0..100 {
        ep = b.shared().remote.open_session(&a_pid);
        if ep
            .as_ref()
            .is_some_and(|e| e.originating_capability().is_some())
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    Pair {
        a,
        a_pid,
        b_kp: IdentityKeypair::Ed25519(Keypair::from_seed([seed + 1; 32])),
        ep: ep.expect("B holds the session A opened"),
    }
}

fn status_code(r: &entity_protocol::ParsedResponse) -> (u32, Option<String>) {
    (
        r.status,
        entity_handler::decode_error_entity(&r.result).and_then(|(c, _)| c),
    )
}

async fn ask(
    ep: &Arc<dyn RemoteEndpoint>,
    rid: &str,
    frame: Vec<u8>,
) -> entity_protocol::ParsedResponse {
    tokio::time::timeout(
        Duration::from_secs(10),
        ep.dispatch_raw(rid.to_string(), frame),
    )
    .await
    .unwrap_or_else(|_| panic!("{rid}: answered in time"))
    .unwrap_or_else(|e| panic!("{rid}: {e}"))
}

fn renew_frame(rid: &str) -> Vec<u8> {
    let params = Entity::new_with_format(
        "primitive/any",
        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![])),
        FLOOR,
    )
    .unwrap();
    let root = entity_protocol::build_connect_execute(rid, "renew", &params, FLOOR).unwrap();
    entity_wire::encode_envelope(&entity_entity::Envelope::new(root))
}

/// ⛔ **AUTH-GRANT-1's control: the grant A's `authenticate` carried is
/// presented back by B and admitted per its scope** — and only per its scope.
#[tokio::test]
async fn auth_grant_1_the_responder_presents_the_dialers_grant_back_and_is_admitted_per_its_scope()
{
    let p = a_dials_b(0xb1).await;
    let cap =
        p.ep.originating_capability()
            .expect("B holds the grant A's authenticate carried");
    let proof = p.ep.originating_included().unwrap_or_default();
    let token = entity_capability::CapabilityToken::from_entity(&cap).unwrap();
    assert_eq!(
        token.granter,
        entity_capability::Granter::Single(p.a.shared().identity_hash),
        "the held grant is A's"
    );

    let build = |rid: &str, op: &str, path: &str| {
        remote::build_authenticated_execute(
            &p.b_kp,
            &cap,
            &proof,
            &HashMap::new(),
            rid,
            &format!("/{}/system/tree", p.a_pid),
            &p.a_pid,
            op,
            &Entity::new(
                "system/params",
                entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![])),
            )
            .unwrap(),
            Some(&entity_capability::ResourceTarget {
                targets: vec![format!("/{}/{path}", p.a_pid)],
                exclude: vec![],
            }),
            None,
            None,
            FLOOR,
        )
        .unwrap()
    };
    let inside = ask(
        &p.ep,
        "ag-in",
        entity_wire::encode_envelope(&build("ag-in", "get", "system/type/")),
    )
    .await;
    assert_eq!(
        status_code(&inside),
        (200, None),
        "-M M1: the responder presents the dialer's grant from what it was given (§6.5), \
         and inside its scope it is admitted"
    );
    let outside = ask(
        &p.ep,
        "ag-out",
        entity_wire::encode_envelope(&build("ag-out", "put", "app/m1")),
    )
    .await;
    assert_eq!(
        status_code(&outside),
        (403, Some("capability_denied".to_string())),
        "…and outside it is refused at scope — the PAIR, so the control is not a peer \
         that admits everything"
    );
}

/// ⛔ **RENEW-DIALER-1: `connect:renew` sent to the DIALING peer → `200` with a
/// `system/capability/grant` verifiable from the response's `included`; past
/// its §4.10(h) bound → `429 rate_limited`.**
#[tokio::test]
async fn renew_dialer_1_the_dialer_renews_the_grant_its_authenticate_carried() {
    let p = a_dials_b(0xc1).await;
    let a_identity = p.a.shared().identity_hash;
    let b_identity = p.b_kp.peer_entity().unwrap().content_hash;

    let r = ask(&p.ep, "rn-1", renew_frame("rn-1")).await;
    assert_eq!(
        status_code(&r),
        (200, None),
        "-M M1: the dialer serves `renew`"
    );
    assert_eq!(
        r.result.entity_type,
        entity_types::TYPE_CAP_GRANT,
        "§4.4: `result` is a `system/capability/grant`"
    );
    let grant: ciborium::Value = ciborium::from_reader(r.result.data.as_slice()).unwrap();
    let token_hash = grant
        .as_map()
        .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("token")))
        .and_then(|(_, v)| v.as_bytes())
        .and_then(|b| entity_hash::Hash::from_bytes(b).ok())
        .expect("`result.data.token`");
    let token_entity = r
        .included
        .get(&token_hash)
        .expect("the token `grant.token` names is in `included`");
    let token = entity_capability::CapabilityToken::from_entity(token_entity).unwrap();
    assert_eq!(
        token.granter,
        entity_capability::Granter::Single(a_identity),
        "the dialer's grant"
    );
    assert_eq!(token.grantee, b_identity, "for the session's peer");
    // Verifiable from the response's `included` alone: the granter's identity
    // and a signature over the token by it that verifies.
    let granter = r
        .included
        .get(&a_identity)
        .expect("the granter's system/peer travels");
    let granter = entity_types::PeerData::from_entity(granter).unwrap();
    assert!(
        entity_handler::any_signature_verifies(
            r.included.values(),
            &token_hash,
            &a_identity,
            &granter
        ),
        "a signature over the token by the dialer, in `included`, verifies"
    );

    // Past §4.10(h): drain A's handshakes-begun-this-second, then renew — in
    // one wall-clock second, retried if the second rolls over mid-row.
    let rate = p.a.shared().handshake_rate.clone();
    let mut n = 0;
    let refused = loop {
        n += 1;
        let second = entity_peer::preauth::HandshakeRate::now_second();
        while rate.admit_at(second, "") {}
        let rid = format!("rn-h-{n}");
        let r = ask(&p.ep, &rid, renew_frame(&rid)).await;
        if entity_peer::preauth::HandshakeRate::now_second() == second {
            break r;
        }
    };
    assert_eq!(
        status_code(&refused),
        (429, Some("rate_limited".to_string())),
        "§4.10(h): the dialer's `renew` counts against ITS handshake-rate bound"
    );
}

/// ⛔ **RENEW-DIALER-1's control at the PER-SOURCE limb: at the dialing end the
/// source is the session's peer** (`-M` Amendment 1 §9.4: *"at the dialing
/// end, the per-source limb's source is the session's peer"*). A dials B and
/// C. B's bucket is drained in one second, and B's `renew` is `429
/// rate_limited` while C's, on A's other dialed session in that same second,
/// is still served: one bucket per peer, not one for every session A dialed.
///
/// Red before: a dialed session was keyed `""` (*"observed no source"*), so
/// only the total applied, B's drained bucket was never read, and go's
/// `renew_served_by_the_dialing_end` read 1500 renews in 3 s with no `429`
/// (WARN, inconclusive) at `9036ea41`.
#[tokio::test]
async fn renew_dialer_1_the_per_source_limb_at_the_dialing_end_counts_the_sessions_peer() {
    // A dials B and C: two sessions A opened, to two peers, on one registry.
    let registry = MemoryTransportRegistry::new();
    let mk = |s: u8| {
        PeerBuilder::new()
            .identity_keypair(IdentityKeypair::Ed25519(Keypair::from_seed([s; 32])))
            .connector(Arc::new(MemoryConnector::new(registry.clone())))
            .build()
            .unwrap()
    };
    let (a, b, c) = (mk(0xd1), mk(0xd2), mk(0xd3));
    for peer in [&a, &b, &c] {
        let shared = peer.shared();
        peer.start_engines(&shared);
        let listener = MemoryListener::bind(peer.peer_id().to_string(), registry.clone()).unwrap();
        tokio::spawn(async move {
            let _ = server::run(listener, shared).await;
        });
    }
    tokio::task::yield_now().await;
    let a_pid = a.peer_id().to_string();
    let a_shared = a.shared();
    let mut eps = Vec::new();
    for far in [&b, &c] {
        remote::connect_and_pool(&a_shared, &format!("memory://{}", far.peer_id()))
            .await
            .expect("A dials");
        let mut ep = None;
        for _ in 0..100 {
            ep = far.shared().remote.open_session(&a_pid);
            if ep.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        eps.push(ep.expect("the far end holds the session A opened"));
    }
    let (b_ep, c_ep) = (eps[0].clone(), eps[1].clone());

    let b_pid = b.peer_id().to_string();
    let rate = a_shared.handshake_rate.clone();
    let mut n = 0;
    let (b_answer, c_answer) = loop {
        n += 1;
        let second = entity_peer::preauth::HandshakeRate::now_second();
        let b_key = entity_peer::preauth::peer_source_key(&b_pid);
        while rate.admit_at(second, &b_key) {}
        let rid = format!("rn-src-b-{n}");
        let b_answer = ask(&b_ep, &rid, renew_frame(&rid)).await;
        let rid = format!("rn-src-c-{n}");
        let c_answer = ask(&c_ep, &rid, renew_frame(&rid)).await;
        if entity_peer::preauth::HandshakeRate::now_second() == second {
            break (b_answer, c_answer);
        }
    };
    assert_eq!(
        status_code(&b_answer),
        (429, Some("rate_limited".to_string())),
        "⛔ §9.4: B's renews counted against B — the session's peer — and its bucket is \
         spent this second"
    );
    assert_eq!(
        status_code(&c_answer),
        (200, None),
        "…and C's, on A's other dialed session in the same second, is served: the limb \
         is per peer, not one bucket for every session A dialed"
    );
}
