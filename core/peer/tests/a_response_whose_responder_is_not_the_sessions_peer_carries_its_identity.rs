//! ⛔ **Core `-M` M2 — a response whose responder is not the session's peer
//! carries the responder's `system/peer`, and the caller verifies it under the
//! key that derives to the request's `audience`** (`PROPOSAL-POST-0.8.4-M`
//! DRAFT 1 §0, §4, §6 row RESP-IDENT-1; go `-09-e` G-09e-7, FAIL here).
//!
//! > §3.3 *The responder's identity* gains: *"A response whose responder is
//! > not the session's peer carries the responder's `system/peer` in
//! > `included` `[MUST]` — when the request's `author` is not the session's
//! > peer, or `deliver_to` is present."* The acceptance rule gains: *"— on a
//! > session, the key the session established; otherwise the key of a carried
//! > `system/peer` whose derived `peer_id` (§7.4) is the request's
//! > `audience`"*.
//!
//! The roads, each driven through the real entry point (two parties over a
//! real `ecs` link, never a call to the deciding function):
//!
//! | row | road | the responder's site |
//! |---|---|---|
//! | RESP-IDENT-1 (Ed25519 and Ed448 responders) | a request by a second author on the accepting peer's session | `connection.rs`'s message loop |
//! | `deliver_to` | a request naming `deliver_to`, its `202` | the same loop, the other clause |
//! | the dialer's road | a request by a second author on a session the RESPONDER dialed | `remote.rs`'s reader dispatch |
//! | the caller half | an answer forwarded by a carrier, read by our dialer's reader | `verify_response_for_audience` |
//!
//! ⚠ **What the responder SENT is read at its wire boundary** (a `Send` wire
//! hook), not off the caller's parse: the row is about the bytes the peer
//! signed, and the caller in the middle is the session's peer, which accepts
//! either way.

#![cfg(not(target_arch = "wasm32"))]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use entity_capability::{
    CapabilityToken, GrantEntry, Granter, IdScope, Nonce, PathScope, ResourceTarget,
};
use entity_crypto::{Ed448Keypair, IdentityKeypair, Keypair};
use entity_entity::{Entity, Envelope};
use entity_hash::{Hash, HASH_ALGORITHM_SHA256 as FLOOR};
use entity_peer::remote::RemoteEndpoint as _;
use entity_peer::transport::{MemoryConnector, MemoryListener, MemoryTransportRegistry};
use entity_peer::{remote, PeerBuilder, WireDirection};

type Sent = Arc<Mutex<HashMap<String, Vec<u8>>>>;

/// How a bare carrier answers a request it read.
type Answer = Arc<dyn Fn(&Envelope) -> Option<Envelope> + Send + Sync>;

/// A server peer that records every frame it sends, and a client session to it.
struct Linked {
    client: IdentityKeypair,
    server_pid: String,
    server_identity: Entity,
    remote: remote::RemoteConnection,
    sent: Sent,
    _server: tokio::task::JoinHandle<()>,
}

async fn linked(server_kp: IdentityKeypair, client_seed: u8) -> Linked {
    use entity_peer::transport::Connector as _;
    let registry = MemoryTransportRegistry::new();
    let sent: Sent = Default::default();
    let record = sent.clone();
    let server_identity = server_kp.peer_entity().unwrap();
    let server = PeerBuilder::new()
        .identity_keypair(server_kp)
        .with_wire_hook("test/sent", move |ev| {
            if ev.direction == WireDirection::Send {
                record
                    .lock()
                    .unwrap()
                    .insert(ev.request_id.clone(), ev.frame_bytes.clone());
            }
        })
        .build()
        .unwrap();
    let server_pid = server.peer_id().to_string();
    let listener = MemoryListener::bind(server_pid.clone(), registry.clone()).unwrap();
    let shared = server.shared();
    server.start_engines(&shared);
    let handle = tokio::spawn(async move {
        let _ = entity_peer::server::run(listener, shared).await;
    });
    tokio::task::yield_now().await;

    let client = IdentityKeypair::Ed25519(Keypair::from_seed([client_seed; 32]));
    let conn = MemoryConnector::new(registry)
        .connect(&format!("memory://{server_pid}"))
        .await
        .unwrap();
    let remote = remote::perform_connect(conn, &client, FLOOR)
        .await
        .expect("§4.0 completes and `authenticate` is admitted");
    Linked {
        client,
        server_pid,
        server_identity,
        remote,
        sent,
        _server: handle,
    }
}

fn now_ms() -> u64 {
    web_time::SystemTime::now()
        .duration_since(web_time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn empty_params() -> Entity {
    Entity::new(
        "system/params",
        entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![])),
    )
    .unwrap()
}

/// A target inside the connection grant's floor, so an admitted request is
/// served rather than refused at scope.
fn in_grant(pid: &str) -> ResourceTarget {
    ResourceTarget {
        targets: vec![format!("/{pid}/system/type/")],
        exclude: vec![],
    }
}

/// §7.4's `peer_id_of`, derived and never read.
fn derived_pid(e: &Entity) -> Option<String> {
    let d = entity_types::PeerData::from_entity(e).ok()?;
    let kt = entity_crypto::KeyType::from_label(&d.key_type).ok()?;
    entity_crypto::PeerId::from_public_key_with_key_type(&d.public_key, kt)
        .ok()
        .map(|p| p.to_string())
}

/// Every `system/peer` in `included` that derives to `pid` — all of them, not
/// a first match (the F160 question).
fn identities_deriving_to(included: &HashMap<Hash, Entity>, pid: &str) -> Vec<Entity> {
    included
        .values()
        .filter(|e| e.entity_type == entity_types::TYPE_PEER)
        .filter(|e| derived_pid(e).as_deref() == Some(pid))
        .cloned()
        .collect()
}

fn included_map(env: &Envelope) -> HashMap<Hash, Entity> {
    env.included.iter().map(|(h, e)| (*h, e.clone())).collect()
}

/// The frame the server sent in answer to `rid`, decoded.
fn sent_answer(sent: &Sent, rid: &str) -> Envelope {
    let frame = sent
        .lock()
        .unwrap()
        .get(rid)
        .cloned()
        .unwrap_or_else(|| panic!("the server answered {rid}"));
    entity_wire::decode_envelope(&frame).expect("the answer decodes")
}

/// The session's grant delegated by the client (the session's peer) to
/// `author`, with the link's signature and the client's identity.
fn delegated(
    client: &IdentityKeypair,
    session_cap: &Entity,
    parent_root_owner: &str,
    author: &IdentityKeypair,
) -> (Entity, HashMap<Hash, Entity>) {
    let parent = CapabilityToken::from_entity(session_cap).expect("the session grant decodes");
    let client_identity = client.peer_entity().unwrap();
    let now = now_ms();
    // The floor's `tree:get` over type definitions, spelled absolutely: a
    // relative resource canonicalizes under ITS granter (§5.5a), and this
    // link's granter is the client, not the server the parent's paths name.
    let server_pid = parent_root_owner;
    let grants = vec![GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["system/tree".into()]),
        resources: PathScope::new(vec![format!("/{server_pid}/system/type/*")]),
        operations: IdScope::new(vec!["get".into()]),
        peers: Some(IdScope::new(vec![server_pid.to_string()])),
        constraints: None,
        allowances: None,
    }];
    let child = CapabilityToken {
        grants,
        granter: Granter::Single(client_identity.content_hash),
        grantee: author.peer_entity().unwrap().content_hash,
        parent: Some(session_cap.content_hash),
        minted_under: None,
        created_at: now.max(parent.created_at + 1),
        expires_at: Some(now + 300_000),
        not_before: None,
        delegation_caveats: None,
        nonce: Some(Nonce::fresh()),
    }
    .to_entity()
    .expect("the link");
    let sig = entity_types::SignatureData {
        target: child.content_hash,
        signer: client_identity.content_hash,
        signature: client.sign(&child.content_hash.to_bytes()),
    }
    .to_entity_with_format(FLOOR)
    .unwrap();
    let mut extra = HashMap::new();
    for e in [sig, client_identity] {
        extra.insert(e.content_hash, e);
    }
    (child, extra)
}

/// `tree:get` under the floor, authored by `author` and addressed to the server.
fn request_by(link: &Linked, author: &IdentityKeypair, rid: &str) -> Envelope {
    let (cap, extra) = if author.peer_id() == link.client.peer_id() {
        (link.remote.capability.clone(), HashMap::new())
    } else {
        delegated(
            &link.client,
            &link.remote.capability,
            &link.server_pid,
            author,
        )
    };
    remote::build_authenticated_execute_with(
        author,
        &cap,
        &link.remote.auth_included,
        &extra,
        rid,
        &format!("/{}/system/tree", link.server_pid),
        &link.server_pid,
        "get",
        &empty_params(),
        Some(&in_grant(&link.server_pid)),
        None,
        None,
        // A carried request is unprotected and carries its author's deadline
        // (§4.2a); the session's own peer's carries one too, harmlessly.
        remote::AuthoredTerms {
            expires_at: Some(now_ms() + 60_000),
        },
        FLOOR,
    )
    .expect("build")
}

async fn send(link: &Linked, rid: &str, env: &Envelope) -> entity_protocol::ParsedResponse {
    tokio::time::timeout(
        Duration::from_secs(10),
        link.remote
            .dispatch_raw(rid.to_string(), entity_wire::encode_envelope(env)),
    )
    .await
    .unwrap_or_else(|_| panic!("{rid}: answered in time"))
    .unwrap_or_else(|e| panic!("{rid}: {e}"))
}

/// ⛔ **RESP-IDENT-1, at an Ed25519 and at an Ed448 responder.** The Ed448 run
/// is the case M2 exists for: a SHA-256-form `peer_id` does not contain its
/// key (§1.5), so an author that never met this responder has nothing else to
/// verify the answer under.
#[tokio::test]
async fn resp_ident_1_a_second_authors_answer_carries_the_responders_identity() {
    let servers = [
        IdentityKeypair::Ed25519(Keypair::from_seed([0x71; 32])),
        IdentityKeypair::Ed448(Ed448Keypair::from_seed(&[0x72; 57]).unwrap()),
    ];
    for (i, server_kp) in servers.into_iter().enumerate() {
        let key_type = server_kp.key_type();
        let link = linked(server_kp, 0x73 + i as u8).await;

        // CONTROL — authored by the session's peer: no requirement on
        // `included`, and nothing is added (M2-c, every response carrying it,
        // is the rejected alternative; the bytes stay what they were).
        let own = request_by(&link, &link.client, "ri-own");
        let resp = send(&link, "ri-own", &own).await;
        assert_eq!(resp.status, 200, "{key_type:?}: control admitted");
        let answer = sent_answer(&link.sent, "ri-own");
        assert!(
            identities_deriving_to(&included_map(&answer), &link.server_pid).is_empty(),
            "{key_type:?}: a response to the session's own peer carries no responder \
             identity — the caller holds the session key"
        );

        // A SECOND AUTHOR on the same session, under a grant delegated to it.
        let stranger = IdentityKeypair::Ed25519(Keypair::from_seed([0x7a + i as u8; 32]));
        let carried = request_by(&link, &stranger, "ri-carried");
        let resp = send(&link, "ri-carried", &carried).await;
        assert_eq!(
            resp.status,
            200,
            "{key_type:?}: the row is driven only if the second author is admitted: {:?}",
            entity_handler::decode_error_entity(&resp.result)
        );
        let answer = sent_answer(&link.sent, "ri-carried");
        let carried_ids = identities_deriving_to(&included_map(&answer), &link.server_pid);
        assert!(
            !carried_ids.is_empty(),
            "{key_type:?}: -M M2 — the response's `included` holds a `system/peer` whose \
             derived `peer_id` is `audience` ({}); it held {} entities",
            link.server_pid,
            answer.included.len()
        );
        assert!(
            carried_ids
                .iter()
                .any(|e| e.content_hash == link.server_identity.content_hash),
            "{key_type:?}: and it is the responder's identity entity (the floor hash \
             `signature.signer` names)"
        );
        // ⭐ The AUTHOR's view: it holds no session with the responder, only
        // with the carrier (the client), so it verifies under what travelled.
        assert_eq!(
            entity_protocol::verify_response_for_audience(
                &answer,
                &link.client.peer_entity().unwrap(),
                link.client.peer_id().as_str(),
                Some(&link.server_pid),
                entity_wire::envelope_name(&carried),
            ),
            Ok(()),
            "{key_type:?}: the response verifies under the carried system/peer"
        );
    }
}

/// ⛔ **RESP-IDENT-2 — a REFUSAL to a second author carries the responder's
/// identity too** (`-M` Amendment 1 §9.2: *"the `202`, and every refusal from
/// member types on"*, §5.2). Two arms, each a refusal at a different step, and
/// both asserted on the bytes the responder SENT: **(a)** the carried
/// request's chain fails (its link's signature tampered) → `403
/// capability_denied`; **(b)** a member mistyped (`params` a text string, not
/// an entity) → `400 invalid_request`, §5.2's first step. Each answer carries
/// `request`, holds the identity entity whose derived `peer_id` is `audience`
/// and whose hash is the signature's `signer`, and verifies under it. Control:
/// RESP-IDENT-1's (the unaltered request is admitted).
///
/// ⭐ **Why arm (b) is the one that bites:** a responder that decides M2 from a
/// DECODED request has no `author` to read when the decode is what failed.
/// `responder_identity_for` reads the root's raw `author` member, which is why
/// both arms hold here; this row is what says so.
#[tokio::test]
async fn resp_ident_2_a_refusal_to_a_second_author_carries_the_responders_identity() {
    let link = linked(
        IdentityKeypair::Ed25519(Keypair::from_seed([0x91; 32])),
        0x92,
    )
    .await;
    let stranger = IdentityKeypair::Ed25519(Keypair::from_seed([0x93; 32]));

    // Control: the unaltered request by the second author is admitted.
    let control = request_by(&link, &stranger, "ri2-ctl");
    assert_eq!(
        send(&link, "ri2-ctl", &control).await.status,
        200,
        "control"
    );

    // Arm (a): the delegated link's signature, one byte flipped. It still names
    // the link and its signer, and verifies under nothing.
    let mut arm_a = request_by(&link, &stranger, "ri2-a");
    let sig_of_link = arm_a
        .included
        .values()
        .filter(|e| e.entity_type == entity_types::TYPE_SIGNATURE)
        .filter_map(|e| {
            entity_types::SignatureData::from_entity(e)
                .ok()
                .map(|d| (e.clone(), d))
        })
        .find(|(_, d)| d.signer == link.client.peer_entity().unwrap().content_hash)
        .expect("the link's signature, by the session's peer, travels");
    let mut tampered = sig_of_link.1.clone();
    tampered.signature[0] ^= 0xff;
    let tampered = tampered.to_entity_with_format(FLOOR).unwrap();
    arm_a.included.remove(&sig_of_link.0.content_hash);
    arm_a.include(tampered);

    // Arm (b): `params` a text string — no entity — and the root re-signed by
    // its author, so the refusal is member types' and nothing earlier's.
    let mut arm_b = request_by(&link, &stranger, "ri2-b");
    let old_root = arm_b.root.content_hash;
    let mut data: entity_ecf::Value = ciborium::from_reader(arm_b.root.data.as_slice()).unwrap();
    if let entity_ecf::Value::Map(m) = &mut data {
        for (k, v) in m.iter_mut() {
            if k.as_text() == Some("params") {
                *v = entity_ecf::text("x");
            }
        }
    }
    arm_b.root =
        Entity::new_with_format(entity_types::TYPE_EXECUTE, entity_ecf::to_ecf(&data), FLOOR)
            .unwrap();
    let authors_sig = arm_b
        .included
        .iter()
        .find(|(_, e)| {
            entity_types::SignatureData::from_entity(e).is_ok_and(|d| d.target == old_root)
        })
        .map(|(h, _)| *h)
        .expect("the author's signature over the root");
    arm_b.included.remove(&authors_sig);
    arm_b.include(
        entity_types::SignatureData {
            target: arm_b.root.content_hash,
            signer: stranger.peer_entity().unwrap().content_hash,
            signature: stranger.sign(&arm_b.root.content_hash.to_bytes()),
        }
        .to_entity_with_format(FLOOR)
        .unwrap(),
    );

    for (rid, env, want) in [
        ("ri2-a", &arm_a, (403, "capability_denied")),
        ("ri2-b", &arm_b, (400, "invalid_request")),
    ] {
        let resp = send(&link, rid, env).await;
        let code = entity_handler::decode_error_entity(&resp.result)
            .and_then(|(c, _)| c)
            .unwrap_or_default();
        assert_eq!(
            (resp.status, code.as_str()),
            want,
            "{rid}: the refusal the arm drives — assert the PAIR"
        );
        let answer = sent_answer(&link.sent, rid);
        let ids = identities_deriving_to(&included_map(&answer), &link.server_pid);
        assert!(
            ids.iter()
                .any(|e| e.content_hash == link.server_identity.content_hash),
            "{rid}: ⛔ -M Am. 1 §9.2 — a refusal to a request whose author is not the \
             session's peer carries the responder's identity entity in `included`"
        );
        assert_eq!(
            entity_protocol::verify_response_for_audience(
                &answer,
                &link.client.peer_entity().unwrap(),
                link.client.peer_id().as_str(),
                Some(&link.server_pid),
                entity_wire::envelope_name(env),
            ),
            Ok(()),
            "{rid}: the refusal carries `request` and verifies under the carried identity"
        );
    }
}

/// ⛔ **The other clause: `deliver_to` present**, authored by the session's
/// own peer. Its answer on the session is the `202`; the result goes to the
/// delivery target, whose reader may never have met this responder.
#[tokio::test]
async fn a_request_naming_deliver_to_is_answered_with_the_responders_identity() {
    let link = linked(
        IdentityKeypair::Ed25519(Keypair::from_seed([0x81; 32])),
        0x82,
    )
    .await;
    let dt = remote::generate_result_deliver_token(
        &link.client,
        link.server_identity.content_hash,
        &format!("/{}/system/inbox/m2", link.client.peer_id()),
        "receive",
        None,
    )
    .unwrap();
    let env = remote::build_authenticated_execute(
        &link.client,
        &link.remote.capability,
        &link.remote.auth_included,
        &HashMap::new(),
        "dt-1",
        &format!("/{}/system/tree", link.server_pid),
        &link.server_pid,
        "get",
        &empty_params(),
        Some(&in_grant(&link.server_pid)),
        Some(&dt),
        None,
        FLOOR,
    )
    .unwrap();
    let resp = send(&link, "dt-1", &env).await;
    assert_eq!(
        resp.status, 202,
        "the row is the `deliver_to` road only if the request was accepted for delivery"
    );
    let answer = sent_answer(&link.sent, "dt-1");
    assert!(
        !identities_deriving_to(&included_map(&answer), &link.server_pid).is_empty(),
        "-M M2: a request naming `deliver_to` is answered with the responder's \
         system/peer in `included`, whoever authored it"
    );
}

/// ⛔ **The dialer's road** — the responder is the peer that DIALED, serving a
/// request its counterpart sent back over the session (`remote.rs`'s reader
/// dispatch, the second signing site). A dials B; B sends A a request by a
/// second author over the session B accepted.
#[tokio::test]
async fn the_dialing_peer_answers_a_second_author_with_its_identity_too() {
    use entity_peer::server;
    let registry = MemoryTransportRegistry::new();
    let mk = |seed: u8| {
        PeerBuilder::new()
            .identity_keypair(IdentityKeypair::Ed25519(Keypair::from_seed([seed; 32])))
            .connector(Arc::new(MemoryConnector::new(registry.clone())))
            .build()
            .unwrap()
    };
    let (a, b) = (mk(0x91), mk(0x92));
    for p in [&a, &b] {
        let shared = p.shared();
        p.start_engines(&shared);
        let listener = MemoryListener::bind(p.peer_id().to_string(), registry.clone()).unwrap();
        tokio::spawn(async move {
            let _ = server::run(listener, shared).await;
        });
    }
    tokio::task::yield_now().await;
    let (a_pid, b_pid) = (a.peer_id().to_string(), b.peer_id().to_string());
    remote::connect_and_pool(&a.shared(), &format!("memory://{b_pid}"))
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
    let ep = ep.expect("B holds the session A opened");
    let cap = ep
        .originating_capability()
        .expect("B holds the grant A's authenticate carried");
    let proof = ep.originating_included().unwrap_or_default();
    let b_kp = IdentityKeypair::Ed25519(Keypair::from_seed([0x92; 32]));

    let build = |author: &IdentityKeypair, rid: &str| {
        remote::build_authenticated_execute_with(
            author,
            &cap,
            &proof,
            &HashMap::new(),
            rid,
            &format!("/{a_pid}/system/tree"),
            &a_pid,
            "get",
            &empty_params(),
            Some(&in_grant(&a_pid)),
            None,
            None,
            remote::AuthoredTerms {
                expires_at: Some(now_ms() + 60_000),
            },
            FLOOR,
        )
        .unwrap()
    };
    let ask = |env: Envelope, rid: &'static str| {
        let ep = ep.clone();
        async move {
            tokio::time::timeout(
                Duration::from_secs(10),
                ep.dispatch_raw(rid.to_string(), entity_wire::encode_envelope(&env)),
            )
            .await
            .expect("answered in time")
            .expect("a response")
        }
    };

    // CONTROL — B's own request: nothing carried.
    let own = ask(build(&b_kp, "dr-own"), "dr-own").await;
    assert_eq!(
        own.status, 200,
        "control: A serves B over the session A dialed"
    );
    assert!(
        identities_deriving_to(&own.included, &a_pid).is_empty(),
        "control: an answer to the session's own peer carries no responder identity"
    );

    // A second author presenting B's grant: refused at the chain (it is not
    // the grantee) — and a refusal is a response, so it carries the identity.
    let stranger = IdentityKeypair::Ed25519(Keypair::from_seed([0x93; 32]));
    let refused = ask(build(&stranger, "dr-carried"), "dr-carried").await;
    assert_eq!(
        refused.status, 403,
        "fixture: the second author holds no grant of its own"
    );
    assert!(
        !identities_deriving_to(&refused.included, &a_pid).is_empty(),
        "-M M2 on the dialer's road: A's answer to a second author carries A's system/peer"
    );
    let _ = b_pid;
}

// ---------------------------------------------------------------------------
// The caller half: an answer forwarded back by a carrier
// ---------------------------------------------------------------------------

/// A bare carrier `H`: it completes the handshake our dialer runs, then answers
/// each request with whatever `answer` builds — standing in for a carrier that
/// forwarded the request to its `audience` and relays the answer back.
async fn carrier_link(
    h_kp: IdentityKeypair,
    client: &IdentityKeypair,
    answer: Answer,
) -> remote::RemoteConnection {
    use entity_peer::transport::{Connector as _, Listener as _};
    use entity_protocol::{
        build_responder_first_frame, default_advertised_hash_formats, default_advertised_key_types,
        default_advertised_protocols, hello_timestamp_now, HelloData,
    };
    use entity_wire::{decode_envelope, encode_envelope, read_frame, write_frame};

    let registry = MemoryTransportRegistry::new();
    let h_pid = h_kp.peer_id().to_string();
    let listener = MemoryListener::bind(h_pid.clone(), registry.clone()).unwrap();
    let client_identity = client.peer_entity().unwrap();
    tokio::spawn(async move {
        let conn = listener.accept().await.expect("the client dials");
        let link = entity_peer::session_link::respond_any(
            conn.reader,
            conn.writer,
            entity_peer::session_link::Accepting {
                plain: false,
                tls13: false,
            },
        )
        .await
        .expect("the channel");
        let hello = HelloData {
            peer_id: h_kp.peer_id().to_string(),
            protocols: default_advertised_protocols(),
            hash_formats: default_advertised_hash_formats(FLOOR),
            key_types: default_advertised_key_types(),
            timestamp: hello_timestamp_now(),
            skew_ms: None,
        };
        let first =
            build_responder_first_frame(&h_kp, &link.binding, &hello, link.channel).unwrap();
        let (mut reader, mut writer) = (link.reader, link.writer);
        write_frame(&mut writer, &encode_envelope(&first))
            .await
            .unwrap();
        let auth = decode_envelope(&read_frame(&mut reader, 1 << 24).await.unwrap()).unwrap();
        let auth_rid = entity_protocol::decode_execute_fields(&auth.root.data)
            .unwrap()
            .request_id;
        // The grant: a token from H to the client (H judges nothing here).
        let h_identity = h_kp.peer_entity().unwrap();
        let token = CapabilityToken {
            grants: vec![],
            granter: Granter::Single(h_identity.content_hash),
            grantee: client_identity.content_hash,
            parent: None,
            minted_under: None,
            created_at: now_ms(),
            expires_at: None,
            not_before: None,
            delegation_caveats: None,
            nonce: Some(Nonce::fresh()),
        }
        .to_entity()
        .unwrap();
        let grant = Entity::new_with_format(
            entity_types::TYPE_CAP_GRANT,
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![(
                entity_ecf::text("token"),
                entity_ecf::Value::Bytes(token.content_hash.to_bytes().to_vec()),
            )])),
            FLOOR,
        )
        .unwrap();
        let mut resp = entity_protocol::build_execute_response(&auth_rid, 200, grant).unwrap();
        resp.include(token);
        resp.include(h_identity.clone());
        let resp = entity_protocol::sign_response(
            &h_kp,
            h_identity.content_hash,
            resp,
            Some(entity_wire::envelope_name(&auth)),
            FLOOR,
        )
        .unwrap();
        write_frame(&mut writer, &encode_envelope(&resp))
            .await
            .unwrap();
        while let Ok(bytes) = read_frame(&mut reader, 1 << 24).await {
            let Ok(req) = decode_envelope(&bytes) else {
                continue;
            };
            if let Some(out) = answer(&req) {
                if write_frame(&mut writer, &encode_envelope(&out))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        }
    });
    tokio::task::yield_now().await;
    let conn = MemoryConnector::new(registry)
        .connect(&format!("memory://{h_pid}"))
        .await
        .unwrap();
    remote::perform_connect(conn, client, FLOOR)
        .await
        .expect("the carrier's handshake completes")
}

/// An answer to `req`, signed by `signer`, carrying `carry`.
fn answer_by(signer: &IdentityKeypair, carry: &[Entity], req: &Envelope) -> Envelope {
    let rid = entity_protocol::decode_execute_fields(&req.root.data)
        .unwrap()
        .request_id;
    let result = Entity::new(
        "primitive/any",
        entity_ecf::to_ecf(&entity_ecf::text("forwarded")),
    )
    .unwrap();
    let mut env = entity_protocol::build_execute_response(&rid, 200, result).unwrap();
    for e in carry {
        env.include(e.clone());
    }
    entity_protocol::sign_response(
        signer,
        signer.peer_entity().unwrap().content_hash,
        env,
        Some(entity_wire::envelope_name(req)),
        FLOOR,
    )
    .unwrap()
}

/// A `system/peer` with `honest`'s key and one more data member: it derives
/// the same `peer_id` under another content hash, ground until it SORTS FIRST
/// in `included` — so a reader that judged the first candidate judges it.
fn decoy_sorting_before(honest: &Entity) -> Entity {
    let data = entity_types::PeerData::from_entity(honest).unwrap();
    for i in 0u32.. {
        let decoy = Entity::new(
            entity_types::TYPE_PEER,
            entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
                (
                    entity_ecf::text("key_type"),
                    entity_ecf::text(&data.key_type),
                ),
                (
                    entity_ecf::text("public_key"),
                    entity_ecf::Value::Bytes(data.public_key.clone()),
                ),
                (
                    entity_ecf::text("zz_decoy"),
                    entity_ecf::text(i.to_string()),
                ),
            ])),
        )
        .unwrap();
        if decoy.content_hash < honest.content_hash {
            return decoy;
        }
    }
    unreachable!()
}

/// ⛔ **The caller half (M2's acceptance rule), on our dialer's reader.** The
/// client asks `X` through the carrier `H`: the request's `audience` is `X`,
/// the session's peer is `H`. `X` is an Ed448 identity — its `peer_id` does not
/// contain its key, so the carried `system/peer` is the only way to verify.
///
/// | answer | expected |
/// |---|---|
/// | signed by X, X's system/peer carried | **accepted** |
/// | the same, with a decoy of X's key sorting first | **accepted** — nothing selected before the verify |
/// | signed by H, the carrier (the session's peer), H's system/peer carried | **discarded** (P-8: only a key deriving to `audience`) |
/// | signed by X, nothing carried | **discarded** |
/// | signed by a third party Y, Y's system/peer carried | **discarded** |
/// | control: a request whose `audience` IS H, answered by H, nothing carried | **accepted** under the session key |
#[tokio::test]
async fn the_caller_verifies_a_forwarded_answer_under_the_identity_deriving_to_its_audience() {
    let client = IdentityKeypair::Ed25519(Keypair::from_seed([0xa1; 32]));
    let h_kp = IdentityKeypair::Ed25519(Keypair::from_seed([0xa2; 32]));
    let x_kp = Arc::new(IdentityKeypair::Ed448(
        Ed448Keypair::from_seed(&[0xa3; 57]).unwrap(),
    ));
    let y_kp = Arc::new(IdentityKeypair::Ed25519(Keypair::from_seed([0xa4; 32])));
    let x_pid = x_kp.peer_id().to_string();
    let h_pid = h_kp.peer_id().to_string();
    let x_identity = x_kp.peer_entity().unwrap();
    let decoy = decoy_sorting_before(&x_identity);
    assert_eq!(
        derived_pid(&decoy).as_deref(),
        Some(x_pid.as_str()),
        "fixture: the decoy derives X's peer_id"
    );

    let h_for_answer = Arc::new(IdentityKeypair::Ed25519(Keypair::from_seed([0xa2; 32])));
    let answer: Answer = Arc::new({
        let (x_kp, y_kp, h) = (x_kp.clone(), y_kp.clone(), h_for_answer);
        let (x_identity, decoy) = (x_identity.clone(), decoy.clone());
        move |req: &Envelope| {
            let rid = entity_protocol::decode_execute_fields(&req.root.data)
                .ok()?
                .request_id;
            Some(match rid.as_str() {
                "fw-ok" => answer_by(&x_kp, std::slice::from_ref(&x_identity), req),
                "fw-decoy" => answer_by(&x_kp, &[decoy.clone(), x_identity.clone()], req),
                "fw-carrier" => answer_by(&h, &[h.peer_entity().unwrap()], req),
                "fw-bare" => answer_by(&x_kp, &[], req),
                "fw-third" => answer_by(&y_kp, &[y_kp.peer_entity().unwrap()], req),
                "fw-session" => answer_by(&h, &[], req),
                _ => return None,
            })
        }
    });
    let link = carrier_link(h_kp, &client, answer).await;

    let ask = |rid: &'static str, audience: &str| {
        let env = remote::build_authenticated_execute(
            &client,
            &link.capability,
            &link.auth_included,
            &HashMap::new(),
            rid,
            &format!("/{audience}/system/tree"),
            audience,
            "get",
            &empty_params(),
            None,
            None,
            None,
            FLOOR,
        )
        .unwrap();
        let link = &link;
        async move {
            tokio::time::timeout(
                Duration::from_millis(1500),
                link.dispatch_raw(rid.to_string(), entity_wire::encode_envelope(&env)),
            )
            .await
        }
    };

    for rid in ["fw-ok", "fw-decoy"] {
        let got = ask(rid, &x_pid).await;
        assert!(
            matches!(got, Ok(Ok(ref r)) if r.status == 200),
            "{rid}: -M M2 — an answer signed by the identity deriving to `audience`, \
             carried, is accepted on the carrier's session: {:?}",
            got.map(|r| r.map(|p| p.status))
        );
    }
    for rid in ["fw-carrier", "fw-bare", "fw-third"] {
        let before = link.discarded_responses();
        let got = ask(rid, &x_pid).await;
        assert!(
            got.is_err(),
            "{rid}: P-8 — only a carried key deriving to `audience` answers a request \
             for another peer; this must end nothing, got {:?}",
            got.map(|r| r.map(|p| p.status))
        );
        assert_eq!(
            link.discarded_responses(),
            before + 1,
            "{rid}: discarded, and counted (§3.3)"
        );
    }
    let got = ask("fw-session", &h_pid).await;
    assert!(
        matches!(got, Ok(Ok(ref r)) if r.status == 200),
        "control: a request to the session's peer verifies under the session key, \
         with nothing carried: {:?}",
        got.map(|r| r.map(|p| p.status))
    );
}

/// A refusal `status`/`code` to `req`, signed by `signer`, carrying nothing,
/// naming `req` unless `named` is false.
fn refusal_by(
    signer: &IdentityKeypair,
    req: &Envelope,
    status: u32,
    code: &str,
    named: bool,
) -> Envelope {
    let rid = entity_protocol::decode_execute_fields(&req.root.data)
        .unwrap()
        .request_id;
    let env = entity_protocol::build_execute_response(
        &rid,
        status,
        entity_handler::error_entity(code, "the carrier is draining"),
    )
    .unwrap();
    entity_protocol::sign_response(
        signer,
        signer.peer_entity().unwrap().content_hash,
        env,
        named.then(|| entity_wire::envelope_name(req)),
        FLOOR,
    )
    .unwrap()
}

/// ⛔ **RESP-IDENT-2 arm b's caller half (`-M` Amendment 2 §10.1, R-M1): a
/// DRAINING carrier's `503 session_closing` to a request for another peer is
/// accepted under the SESSION's key, and ends the wait promptly.** §10.1: *"A
/// refusal judged before member types, the drain's `503 session_closing` among
/// them, is the session's peer's own, and M2 does not bind it."* No peer the
/// `audience` names judged anything, so there is no responder's identity to
/// carry. Before this, M2's `audience` rule discarded it and the caller waited
/// out its deadline for a request that was never admitted (go `-10-b` §5 defect
/// 4, the same defect at go).
///
/// | answer from H (the session's peer) to a request for X | expected |
/// |---|---|
/// | `503 session_closing`, signed by H, named | **accepted**, as `503` `session_closing` |
/// | `503` with another code, signed by H, named | **discarded** — only the drain's refusal |
/// | `503 session_closing`, signed by a third party Y, Y carried | **discarded** — the session's key only |
/// | `503 session_closing`, signed by H, naming nothing | **discarded** — every response is named |
///
/// The reentry direction (`connection.rs`) reads the same function; this row
/// drives the dialer's reader, the road a carrier's forwarded answer takes.
#[tokio::test]
async fn the_caller_accepts_a_draining_carriers_session_closing_under_the_session_key() {
    let client = IdentityKeypair::Ed25519(Keypair::from_seed([0xb1; 32]));
    let h_kp = IdentityKeypair::Ed25519(Keypair::from_seed([0xb2; 32]));
    let x_kp = IdentityKeypair::Ed448(Ed448Keypair::from_seed(&[0xb3; 57]).unwrap());
    let y_kp = Arc::new(IdentityKeypair::Ed25519(Keypair::from_seed([0xb4; 32])));
    let x_pid = x_kp.peer_id().to_string();

    let h = Arc::new(IdentityKeypair::Ed25519(Keypair::from_seed([0xb2; 32])));
    let answer: Answer = Arc::new({
        let y_kp = y_kp.clone();
        move |req: &Envelope| {
            let rid = entity_protocol::decode_execute_fields(&req.root.data)
                .ok()?
                .request_id;
            Some(match rid.as_str() {
                "dr-closing" => refusal_by(&h, req, 503, "session_closing", true),
                "dr-other-503" => refusal_by(&h, req, 503, "storage_error", true),
                "dr-third" => {
                    let mut env = refusal_by(&y_kp, req, 503, "session_closing", true);
                    env.include(y_kp.peer_entity().unwrap());
                    env
                }
                "dr-unnamed" => refusal_by(&h, req, 503, "session_closing", false),
                _ => return None,
            })
        }
    });
    let link = carrier_link(h_kp, &client, answer).await;

    let ask = |rid: &'static str| {
        let env = remote::build_authenticated_execute(
            &client,
            &link.capability,
            &link.auth_included,
            &HashMap::new(),
            rid,
            &format!("/{x_pid}/system/tree"),
            &x_pid,
            "get",
            &empty_params(),
            None,
            None,
            None,
            FLOOR,
        )
        .unwrap();
        let link = &link;
        async move {
            tokio::time::timeout(
                Duration::from_millis(1500),
                link.dispatch_raw(rid.to_string(), entity_wire::encode_envelope(&env)),
            )
            .await
        }
    };

    let before = link.discarded_responses();
    let got = ask("dr-closing").await;
    let pair = match &got {
        Ok(Ok(r)) => Some((
            r.status,
            entity_handler::decode_error_entity(&r.result).and_then(|(code, _)| code),
        )),
        _ => None,
    };
    assert_eq!(
        pair,
        Some((503, Some("session_closing".to_string()))),
        "-M Am. 2 §10.1: a draining carrier's `503 session_closing` is the session's \
         peer's own, accepted under the session's key and surfaced promptly — never \
         discarded to a `recv_timeout`; got {:?}",
        got.map(|r| r.map(|p| p.status))
    );
    assert_eq!(
        link.discarded_responses(),
        before,
        "the drain's refusal is not counted as discarded"
    );

    for rid in ["dr-other-503", "dr-third", "dr-unnamed"] {
        let before = link.discarded_responses();
        let got = ask(rid).await;
        assert!(
            got.is_err(),
            "{rid}: only the drain's `503 session_closing`, named and signed under the \
             session's key, is excepted from M2; this must end nothing, got {:?}",
            got.map(|r| r.map(|p| p.status))
        );
        assert_eq!(
            link.discarded_responses(),
            before + 1,
            "{rid}: discarded, and counted (§3.3)"
        );
    }
}
