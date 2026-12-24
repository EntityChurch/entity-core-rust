//! ⛔ **Core `PROPOSAL-POST-0.8.4-D` Amendment 4 §9.3 — the §7a
//! `dispatch-outbound` carries the mark, reaches a third peer at a
//! `dial_address` in its params, reaches this peer locally, and reaches
//! `maintain-peer`; and the handler, and anything it calls, WRITES NOTHING
//! from `dial_address`** (arch `-09-k`; go `-09-g` §4 G-09g-8, `-09-i` §1).
//!
//! go's rows (DO-MARK-1, DO-THIRD-1…3, NET-OPEN-ONLY-7) are at go `5796d722`;
//! these are ours, one per clause, each with its control, driven through the
//! handler's real entry (`Peer::execute` on `system/validate/dispatch-outbound`)
//! and the real dispatcher, over real TCP:
//!
//! - **A** is the peer under test (`with_conformance_handlers`, NETWORK
//!   installed by the default features).
//! - **B** is a third peer listening on `127.0.0.1:0` behind a listener that
//!   COUNTS what it accepts — a dial is an accept at B, and every row's
//!   control shows the count moving, so a zero under the mark is evidence.
//! - B mints A the credential for `echo` at B (§7a.2a's presented arm), so
//!   §1.4's gate admits the sub-dispatch and the only question left is how B
//!   is reached. A holds no profile for B: B is reached only by `dial_address`.

#![cfg(all(
    not(target_arch = "wasm32"),
    feature = "conformance",
    feature = "network"
))]

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use entity_capability::{CapabilityToken, GrantEntry, Granter, IdScope, PathScope};
use entity_crypto::Keypair;
use entity_entity::Entity;
use entity_peer::transport::{Connection, Listener, TcpTransportListener, TransportError};
use entity_peer::{Peer, PeerBuilder};

/// A TCP listener that counts every connection it accepts: the dials at B.
struct Counting {
    inner: TcpTransportListener,
    accepted: Arc<AtomicU64>,
}

#[async_trait::async_trait]
impl Listener for Counting {
    async fn accept(&self) -> Result<Connection, TransportError> {
        let c = self.inner.accept().await?;
        self.accepted.fetch_add(1, Ordering::SeqCst);
        Ok(c)
    }
    fn local_addr(&self) -> String {
        self.inner.local_addr()
    }
    fn transport_type(&self) -> &'static str {
        "tcp"
    }
}

/// The `--debug-grants` posture, plus an exact entry naming each seam handler
/// for `named` (§7 rev 10: a `system/validate/*` seam is reached only on a
/// root that names it).
fn policy(named: entity_hash::Hash) -> Vec<(String, Vec<GrantEntry>)> {
    let all = || GrantEntry {
        readable: true,
        handlers: PathScope::new(vec!["*".into()]),
        resources: PathScope::new(vec!["/*/*".into()]),
        operations: IdScope::new(vec!["*".into()]),
        peers: Some(IdScope::all()),
        constraints: None,
        allowances: None,
    };
    let mut grants = vec![all()];
    for seam in ["system/validate/echo", "system/validate/dispatch-outbound"] {
        grants.push(GrantEntry {
            handlers: PathScope::new(vec![seam.into()]),
            resources: PathScope::new(vec!["*".into(), "/*/*".into()]),
            ..all()
        });
    }
    vec![
        ("default".to_string(), vec![all()]),
        (named.to_hex(), grants),
    ]
}

struct Third {
    peer: Peer,
    pid: String,
    addr: String,
    accepted: Arc<AtomicU64>,
    /// EXECUTEs of `echo` this peer received — what was SENT to it, whatever
    /// it answered.
    echoes: Arc<AtomicU64>,
}

impl Third {
    fn accepted(&self) -> u64 {
        self.accepted.load(Ordering::SeqCst)
    }
    fn echoes(&self) -> u64 {
        self.echoes.load(Ordering::SeqCst)
    }
}

/// A listening peer serving `system/validate/echo`, whose policy names `a`.
async fn third(seed: u8, a: entity_hash::Hash) -> Third {
    let echoes = Arc::new(AtomicU64::new(0));
    let seen = echoes.clone();
    let peer = PeerBuilder::new()
        .keypair(Keypair::from_seed([seed; 32]))
        .with_conformance_handlers()
        .with_seed_policy(policy(a))
        .with_wire_hook("test/echoes", move |ev| {
            if ev.direction != entity_peer::WireDirection::Recv {
                return;
            }
            let Ok(env) = entity_wire::decode_envelope(&ev.frame_bytes) else {
                return;
            };
            if env.root.entity_type == entity_types::TYPE_EXECUTE
                && entity_wire::cbor_map_field_raw(&env.root.data, "operation")
                    == Some(entity_ecf::to_ecf(&entity_ecf::text("echo")).as_slice())
            {
                seen.fetch_add(1, Ordering::SeqCst);
            }
        })
        .build()
        .expect("B builds");
    let accepted = Arc::new(AtomicU64::new(0));
    let inner = TcpTransportListener::bind("127.0.0.1:0").await.unwrap();
    let addr = inner.socket_addr().to_string();
    let shared = peer.shared();
    peer.start_engines(&shared);
    let listener = Counting {
        inner,
        accepted: accepted.clone(),
    };
    tokio::spawn(async move {
        let _ = entity_peer::server::run(listener, shared).await;
    });
    tokio::task::yield_now().await;
    let pid = peer.peer_id().to_string();
    Third {
        peer,
        pid,
        addr,
        accepted,
        echoes,
    }
}

struct Rig {
    a: Peer,
    a_pid: String,
    b: Third,
    /// B's credential for A: `echo` at B, minted and signed by B, recorded at B.
    cred: (Entity, Entity, Entity),
}

async fn rig(seed: u8) -> Rig {
    let a_kp = Keypair::from_seed([seed; 32]);
    let a_identity = a_kp.peer_entity().unwrap().content_hash;
    let b = third(seed.wrapping_add(1), a_identity).await;
    let b_identity_entity = b.peer.shared().keypair.peer_entity().unwrap();
    let a = PeerBuilder::new()
        .keypair(a_kp)
        .with_conformance_handlers()
        .with_seed_policy(policy(b_identity_entity.content_hash))
        .build()
        .expect("A builds");
    let a_shared = a.shared();
    a.start_engines(&a_shared);
    let a_pid = a.peer_id().to_string();

    let b_shared = b.peer.shared();
    let cap = CapabilityToken {
        minted_under: None,
        grants: vec![GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["system/validate/echo".into()]),
            resources: PathScope::new(vec![format!("/{}/system/validate/echo", b.pid)]),
            operations: IdScope::new(vec!["echo".into()]),
            peers: Some(IdScope::all()),
            constraints: None,
            allowances: None,
        }],
        granter: Granter::Single(b_shared.identity_hash),
        grantee: a_identity,
        parent: None,
        created_at: 0,
        expires_at: None,
        not_before: None,
        delegation_caveats: None,
        nonce: None,
    }
    .to_entity()
    .unwrap();
    entity_handler::record_issuance_async(
        &b.pid,
        &cap,
        b_shared.content_store.as_ref(),
        b_shared.pipeline.as_ref(),
    )
    .await
    .expect("B records the root it signed");
    let sig = entity_types::SignatureData {
        target: cap.content_hash,
        signer: b_shared.identity_hash,
        signature: b_shared.keypair.sign(&cap.content_hash.to_bytes()),
    }
    .to_entity_with_format(entity_hash::HASH_ALGORITHM_SHA256)
    .unwrap();
    Rig {
        a,
        a_pid,
        b,
        cred: (cap, b_identity_entity, sig),
    }
}

/// One `dispatch-outbound` request's params, ECF key order.
struct Ask<'a> {
    target: String,
    operation: &'a str,
    value: entity_ecf::Value,
    mark: Option<entity_ecf::Value>,
    dial: Option<entity_ecf::Value>,
    cred: Option<&'a (Entity, Entity, Entity)>,
}

fn params(ask: &Ask<'_>) -> Entity {
    let mut members: Vec<(&str, Vec<u8>)> = vec![
        ("value", entity_ecf::to_ecf(&ask.value)),
        ("target", entity_ecf::to_ecf(&entity_ecf::text(&ask.target))),
        (
            "operation",
            entity_ecf::to_ecf(&entity_ecf::text(ask.operation)),
        ),
    ];
    if let Some(m) = &ask.mark {
        members.push(("open_connection_only", entity_ecf::to_ecf(m)));
    }
    if let Some(d) = &ask.dial {
        members.push(("dial_address", entity_ecf::to_ecf(d)));
    }
    if let Some((cap, granter, sig)) = ask.cred {
        let one = |e: &Entity| {
            let mut v = vec![0x81u8];
            v.extend_from_slice(&entity_wire::encode_entity(e));
            v
        };
        members.push(("reentry_capability", entity_wire::encode_entity(cap)));
        members.push(("reentry_granters", one(granter)));
        members.push(("reentry_cap_signatures", one(sig)));
    }
    members.sort_by(|x, y| (x.0.len(), x.0).cmp(&(y.0.len(), y.0)));
    let mut body = vec![0xA0u8 | members.len() as u8];
    for (k, raw) in members {
        entity_ecf::encode_cbor_text(&mut body, k);
        body.extend_from_slice(&raw);
    }
    Entity::new("primitive/any", body).unwrap()
}

fn tcp(addr: &str) -> entity_ecf::Value {
    entity_ecf::Value::Map(vec![
        (entity_ecf::text("address"), entity_ecf::text(addr)),
        (entity_ecf::text("protocol"), entity_ecf::text("tcp")),
    ])
}

/// `(outer status, outer code, inner status, inner code)`.
type Outcome = (u32, String, i128, String);

fn code_of(e: &Entity) -> String {
    entity_handler::decode_error_entity(e)
        .and_then(|(c, _)| c)
        .unwrap_or_default()
}

impl Rig {
    async fn ask(&self, ask: Ask<'_>) -> Outcome {
        let r = self
            .a
            .execute(
                "system/validate/dispatch-outbound",
                "dispatch",
                params(&ask),
            )
            .await
            .expect("dispatch-outbound answers");
        if r.status != 200 {
            return (r.status, code_of(&r.result), 0, String::new());
        }
        let v: ciborium::Value = ciborium::from_reader(r.result.data.as_slice()).unwrap();
        let get = |k: &str| {
            v.as_map()
                .and_then(|m| m.iter().find(|(x, _)| x.as_text() == Some(k)))
                .map(|(_, v)| v.clone())
                .unwrap()
        };
        let inner_status = i128::from(get("status").as_integer().unwrap());
        let inner = entity_wire::decode_entity(&entity_ecf::to_ecf(&get("result"))).unwrap();
        let inner_code = if inner_status == 200 {
            String::new()
        } else {
            code_of(&entity_entity::Entity {
                entity_type: inner.entity_type,
                data: inner.data,
                content_hash: inner.content_hash,
            })
        };
        (200, String::new(), inner_status, inner_code)
    }

    /// `echo` at B, through B's credential, marked as `mark` says.
    fn echo_at_b(
        &self,
        mark: Option<entity_ecf::Value>,
        dial: Option<entity_ecf::Value>,
    ) -> Ask<'_> {
        Ask {
            target: format!("entity://{}/system/validate/echo", self.b.pid),
            operation: "echo",
            value: entity_ecf::text("ping"),
            mark,
            dial,
            cred: Some(&self.cred),
        }
    }

    /// What A holds about `pid` where the amendment says nothing is written:
    /// its transport profiles, its status, and (NETWORK) its relationship and
    /// lifecycle continuations.
    async fn writes_about(&self, pid: &str, identity: entity_hash::Hash) -> Vec<String> {
        let shared = self.a.shared();
        let mut found = Vec::new();
        for prefix in [
            format!(
                "/{}/system/peer/transport/{}/",
                self.a_pid,
                identity.to_hex()
            ),
            format!("/{}/system/network/peers/{pid}/", self.a_pid),
            format!("/{}/system/inbox/network/{pid}/", self.a_pid),
        ] {
            for e in entity_store::scan_all(shared.location_index.as_ref(), &prefix)
                .await
                .unwrap()
            {
                found.push(e.path);
            }
        }
        for e in entity_store::scan_all(
            shared.location_index.as_ref(),
            &format!("/{}/system/peer/status/", self.a_pid),
        )
        .await
        .unwrap()
        {
            if e.path.contains(&identity.to_hex()) || e.path.contains(pid) {
                found.push(e.path);
            }
        }
        found
    }

    async fn writes_about_b(&self) -> Vec<String> {
        let id = self.b.peer.shared().identity_hash;
        self.writes_about(&self.b.pid, id).await
    }

    fn transport_writes(w: &[String]) -> Vec<&String> {
        w.iter()
            .filter(|p| p.contains("/system/peer/transport/"))
            .collect()
    }
}

fn refused(o: &Outcome) -> bool {
    (o.0 == 503 && o.1 == "no_open_connection")
        || (o.0 == 200 && o.2 == 503 && o.3 == "no_open_connection")
}

/// A sub-dispatch whose target could not be reached: the §7a scaffold answers
/// its own `502 reentry_dispatch_failed` (unchanged by Amendment 4, which pins
/// only the marked refusal's code).
const UNREACHED: (u32, &str) = (502, "reentry_dispatch_failed");

/// A dial is a TCP accept at B; let any in flight land before reading it.
async fn settle() {
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
}

/// ⛔ **DO-MARK-1: `open_connection_only` is one boolean** — `"yes"` and `null`
/// are `400 invalid_params` and nothing is dispatched; `false` is absent.
/// Control: `true` with no session → `no_open_connection`, wrapped, and still
/// no dial — without it the 400 is not attributable to the value.
#[tokio::test]
async fn do_mark_1_a_mark_that_is_not_a_boolean_is_400_invalid_params() {
    let r = rig(0x21).await;
    let dial = Some(tcp(&r.b.addr));
    for bad in [
        entity_ecf::text("yes"),
        entity_ecf::Value::Null,
        entity_ecf::Value::Integer(1.into()),
    ] {
        let o = r.ask(r.echo_at_b(Some(bad.clone()), dial.clone())).await;
        assert_eq!(
            (o.0, o.1.as_str()),
            (400, "invalid_params"),
            "open_connection_only {bad:?}: not a boolean (-D Am. 4 §9.3)"
        );
    }
    settle().await;
    assert_eq!(
        r.b.accepted(),
        0,
        "⛔ a malformed mark dispatched something"
    );

    let ctl = r
        .ask(r.echo_at_b(Some(entity_ecf::Value::Bool(true)), dial))
        .await;
    settle().await;
    assert!(
        refused(&ctl),
        "control: true, no session → no_open_connection; got {ctl:?}"
    );
    assert_eq!(r.b.accepted(), 0, "control: the marked dispatch dialed B");
}

/// ⛔ **DO-THIRD-1 (`-I` I-1) and DO-THIRD-2 (I-2), and "writes nothing from
/// `dial_address`".** Marked, with no session and B's listener only as
/// `dial_address`: `no_open_connection`, B accepts nothing, A holds nothing
/// about B. Unmarked control: B accepts one dial and answers `200`, and A
/// still holds no transport profile for B. Then marked again over the session
/// the control opened: answered by B, no new dial. And after that session is
/// gone, a dispatch with no `dial_address` cannot find B — nothing was kept
/// that would let it.
#[tokio::test]
async fn do_third_1_and_2_a_dial_address_reaches_b_once_and_is_kept_nowhere() {
    let r = rig(0x31).await;
    let dial = Some(tcp(&r.b.addr));
    assert!(
        r.writes_about_b().await.is_empty(),
        "setup: A has never met B"
    );

    let marked = r
        .ask(r.echo_at_b(Some(entity_ecf::Value::Bool(true)), dial.clone()))
        .await;
    settle().await;
    assert!(
        refused(&marked),
        "⛔ I-1: marked, no session → no_open_connection; got {marked:?}"
    );
    assert_eq!(
        r.b.accepted(),
        0,
        "⛔ under the mark dial_address is never dialed"
    );
    assert!(
        r.writes_about_b().await.is_empty(),
        "⛔ a marked refusal writes nothing about B: {:?}",
        r.writes_about_b().await
    );

    // CONTROL: unmarked (false is absent), B is dialed at the address.
    let ctl = r
        .ask(r.echo_at_b(Some(entity_ecf::Value::Bool(false)), dial.clone()))
        .await;
    assert_eq!(
        (ctl.0, ctl.2),
        (200, 200),
        "control: unmarked, B answers: {ctl:?}"
    );
    assert_eq!(r.b.accepted(), 1, "control: one dial, at dial_address");
    let w = r.writes_about_b().await;
    assert!(
        Rig::transport_writes(&w).is_empty(),
        "⛔ -D Am. 4 §9.3: nothing is written from dial_address — no transport profile: {w:?}"
    );

    // DO-THIRD-2: the session the control opened carries the marked dispatch.
    let again = r
        .ask(r.echo_at_b(Some(entity_ecf::Value::Bool(true)), dial))
        .await;
    assert_eq!(
        (again.0, again.2),
        (200, 200),
        "⛔ I-2: an open session carries it: {again:?}"
    );
    assert_eq!(r.b.accepted(), 1, "no new dial over the open session");

    // No later dispatch finds the address: with A's binding gone and no
    // `dial_address`, B is unreachable, and nothing dials it.
    r.a.shared().remote.remove(&r.b.pid);
    assert!(
        r.a.shared().remote.open_session(&r.b.pid).is_none(),
        "setup: no session"
    );
    let later = r.ask(r.echo_at_b(None, None)).await;
    settle().await;
    assert_eq!(
        (later.0, later.1.as_str()),
        UNREACHED,
        "⛔ a later dispatch found B: {later:?}"
    );
    assert_eq!(
        r.b.accepted(),
        1,
        "⛔ a later dispatch dialed an address it was never given"
    );
}

/// ⛔ **`dial_address` that is not `{protocol, address, channel?}` is `400
/// invalid_params`, and one well-formed but undialable is not dialed** (go
/// `-09-i` reading 4: an unknown `protocol` or `channel: ""` — no fallback).
#[tokio::test]
async fn a_dial_address_not_of_the_shape_is_400_and_an_undialable_one_dials_nothing() {
    let r = rig(0x41).await;
    let m = |pairs: Vec<(&str, entity_ecf::Value)>| {
        entity_ecf::Value::Map(
            pairs
                .into_iter()
                .map(|(k, v)| (entity_ecf::text(k), v))
                .collect(),
        )
    };
    for bad in [
        entity_ecf::text("127.0.0.1:1"),
        m(vec![("address", entity_ecf::text(&r.b.addr))]),
        m(vec![
            ("address", entity_ecf::Value::Integer(7.into())),
            ("protocol", entity_ecf::text("tcp")),
        ]),
        m(vec![
            ("address", entity_ecf::text(&r.b.addr)),
            ("channel", entity_ecf::Value::Bool(true)),
            ("protocol", entity_ecf::text("tcp")),
        ]),
    ] {
        let o = r.ask(r.echo_at_b(None, Some(bad.clone()))).await;
        assert_eq!(
            (o.0, o.1.as_str()),
            (400, "invalid_params"),
            "dial_address {bad:?}"
        );
    }
    for undialable in [
        m(vec![
            ("address", entity_ecf::text(&r.b.addr)),
            ("protocol", entity_ecf::text("pigeon")),
        ]),
        m(vec![
            ("address", entity_ecf::text(&r.b.addr)),
            ("channel", entity_ecf::text("")),
            ("protocol", entity_ecf::text("tcp")),
        ]),
    ] {
        let o = r.ask(r.echo_at_b(None, Some(undialable.clone()))).await;
        assert_eq!(
            (o.0, o.1.as_str()),
            UNREACHED,
            "{undialable:?} was dialed: {o:?}"
        );
    }
    settle().await;
    assert_eq!(
        r.b.accepted(),
        0,
        "⛔ a malformed or undialable address dialed B"
    );

    // Control: the well-formed address is dialed.
    let o = r.ask(r.echo_at_b(None, Some(tcp(&r.b.addr)))).await;
    assert_eq!((o.0, o.2), (200, 200), "control: {o:?}");
}

/// ⛔ **An address that answers as ANOTHER peer is not the target**: the
/// dispatch to B given C's listener is not delivered to C, and B is never
/// reached. The handshake proves who answered; the address does not.
#[tokio::test]
async fn a_dial_address_answered_by_another_peer_is_not_the_target() {
    let r = rig(0x51).await;
    let c = third(0x58, r.a.shared().identity_hash).await;
    let o = r.ask(r.echo_at_b(None, Some(tcp(&c.addr)))).await;
    settle().await;
    assert_eq!(
        (o.0, o.1.as_str()),
        UNREACHED,
        "⛔ B's echo was answered by C: {o:?}"
    );
    assert_eq!(r.b.accepted(), 0, "B was never dialed");
    assert_eq!(
        c.accepted(),
        1,
        "control: C was dialed, and answered as itself"
    );
    assert_eq!(
        c.echoes(),
        0,
        "⛔ the dispatch addressed to B was SENT to C, the peer the address answered as"
    );
}

/// ⛔ **A `target` that is this peer is a local sub-dispatch**, and a
/// `dial_address` beside it is ignored: nothing is dialed.
#[tokio::test]
async fn a_target_that_is_this_peer_is_a_local_sub_dispatch() {
    let r = rig(0x61).await;
    for dial in [None, Some(tcp(&r.b.addr))] {
        let o = r
            .ask(Ask {
                target: format!("/{}/system/validate/echo", r.a_pid),
                operation: "echo",
                value: entity_ecf::text("local"),
                mark: Some(entity_ecf::Value::Bool(true)),
                dial,
                cred: None,
            })
            .await;
        assert_eq!(
            (o.0, o.2),
            (200, 200),
            "a local echo, marked or not, is served here: {o:?}"
        );
    }
    settle().await;
    assert_eq!(
        r.b.accepted(),
        0,
        "⛔ a local target dialed the address beside it"
    );
}

/// ⛔ **NET-OPEN-ONLY-7: at a NETWORK peer `maintain-peer` is in the declared
/// set, and a MARKED one naming B with `address` changes nothing**:
/// `no_open_connection`, B accepts nothing, and A holds no profile, status,
/// relationship or continuation for B. Control: unmarked, B is dialed. And
/// **no other operation joins the set**: `release-peer` on `system/network`
/// is refused at A's own grant (the narrow-grant discriminator keeps its
/// input).
#[tokio::test]
async fn net_open_only_7_a_marked_maintain_peer_with_an_address_changes_nothing() {
    let r = rig(0x71).await;
    let maintain = |mark: bool| {
        let mut v = vec![
            (
                entity_ecf::text("address"),
                entity_ecf::text(format!("tcp://{}", r.b.addr)),
            ),
            (entity_ecf::text("peer_id"), entity_ecf::text(&r.b.pid)),
        ];
        if !mark {
            v.push((
                entity_ecf::text("reconnect"),
                entity_ecf::Value::Bool(false),
            ));
            v.push((
                entity_ecf::text("resubscribe"),
                entity_ecf::Value::Bool(false),
            ));
        }
        Ask {
            target: format!("/{}/system/network", r.a_pid),
            operation: "maintain-peer",
            value: entity_ecf::Value::Map(v),
            mark: mark.then_some(entity_ecf::Value::Bool(true)),
            dial: None,
            cred: None,
        }
    };
    let marked = r.ask(maintain(true)).await;
    settle().await;
    assert!(
        refused(&marked),
        "⛔ a marked maintain-peer, no session → no_open_connection: {marked:?}"
    );
    assert_eq!(r.b.accepted(), 0, "⛔ a marked maintain-peer dialed B");
    assert!(
        r.writes_about_b().await.is_empty(),
        "⛔ NET-OPEN-ONLY-7: nothing written for B: {:?}",
        r.writes_about_b().await
    );

    let ctl = r.ask(maintain(false)).await;
    settle().await;
    assert_eq!(
        (ctl.0, ctl.2),
        (200, 200),
        "control: unmarked maintain-peer connects: {ctl:?}"
    );
    assert!(r.b.accepted() >= 1, "control: and that took a dial");

    let other = r
        .ask(Ask {
            operation: "release-peer",
            ..maintain(true)
        })
        .await;
    assert_eq!(
        (other.0, other.2, other.3.as_str()),
        (200, 403, "capability_denied"),
        "⛔ no operation but maintain-peer joins the declared set: {other:?}"
    );
}
