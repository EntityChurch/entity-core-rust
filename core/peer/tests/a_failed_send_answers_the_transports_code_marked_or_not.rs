//! ⛔ **SDK-OPEN-ONLY-5 (was NET-OPEN-ONLY-2) / G-08j-2: a send that fails over an established
//! session answers the TRANSPORT'S code — `connection_broken` or
//! `recv_timeout`, `503` (§6.12) — marked `open_connection_only` or not, and
//! never `no_open_connection`** (core 0.8.4.12 §6.8: *"A send over such a
//! session that fails answers as any send does (§6.12: `connection_broken` or
//! `recv_timeout`, its outcome unknown), and the mark adds no resend
//! (§6.11(c))"*; arch `-08-n` §2; `SDK-OPERATIONS` §4.1.4).
//!
//! `no_open_connection` says *"No frame was sent"*, which is false once a send
//! failed under a request: the target may have admitted it. The marked road
//! answered it anyway; the unmarked road answered an `Err` that lost its code
//! at the handler boundary.
//!
//! Two in-process peers over the memory transport, A's connector wrapping
//! every connection it dials in a writer the row can CUT: the session stays
//! believed-open (its reader is untouched), and the next frame A writes on it
//! fails. Each row asserts the PAIR, that nothing was dialed (no resend, no
//! redial), and the seam's `suspect` write with reason `transport-error`.

#![cfg(all(not(target_arch = "wasm32"), feature = "network"))]

use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};

use entity_capability::{GrantEntry, IdScope, PathScope};
use entity_crypto::{IdentityKeypair, Keypair};
use entity_entity::Entity;
use entity_handler::{ExecuteOptions, Handler, HandlerContext, HandlerError, HandlerResult};
use entity_peer::transport::{
    Connection, Connector, MemoryConnector, MemoryListener, MemoryTransportRegistry, TransportError,
};
use entity_peer::{remote, server, transport_profile, Peer, PeerBuilder};
use tokio::io::AsyncWrite;

const LEG: &str = "app/leg";
const ECHO: &str = "app/echo";

/// A writer that fails every write once `cut` is set.
struct Cuttable {
    inner: Box<dyn AsyncWrite + Unpin + Send>,
    cut: Arc<AtomicBool>,
}

impl AsyncWrite for Cuttable {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.cut.load(Ordering::SeqCst) {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "the row cut this session's writer",
            )));
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// The memory connector, every connection's writer made [`Cuttable`].
struct CuttableConnector {
    inner: MemoryConnector,
    cut: Arc<AtomicBool>,
}

#[async_trait::async_trait]
impl Connector for CuttableConnector {
    async fn connect(&self, addr: &str) -> Result<Connection, TransportError> {
        let mut c = self.inner.connect(addr).await?;
        c.writer = Box::new(Cuttable {
            inner: c.writer,
            cut: self.cut.clone(),
        });
        Ok(c)
    }
    fn transport_type(&self) -> &'static str {
        "memory"
    }
}

/// At B: answers its params.
struct Echo;

#[async_trait::async_trait]
impl Handler for Echo {
    async fn handle(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        Ok(HandlerResult::ok(ctx.params.clone()))
    }
    fn pattern(&self) -> &str {
        ECHO
    }
    fn name(&self) -> &str {
        "echo"
    }
    fn operations(&self) -> &[&str] {
        &["echo"]
    }
}

/// At A: sub-dispatches `echo` to B and answers that sub-dispatch's
/// `(status, code)` — an `Err` as `(0, its text)`.
struct Leg {
    target: String,
}

#[async_trait::async_trait]
impl Handler for Leg {
    async fn handle(&self, ctx: &HandlerContext) -> Result<HandlerResult, HandlerError> {
        let execute_fn = ctx.execute_fn.as_ref().expect("a dispatcher");
        let params =
            Entity::new("primitive/any", entity_ecf::to_ecf(&entity_ecf::text("hi"))).unwrap();
        let (status, code) = match execute_fn(
            format!("entity://{}/{ECHO}", self.target),
            "echo".to_string(),
            params,
            ExecuteOptions::default(),
        )
        .await
        {
            Ok(r) => (
                u64::from(r.status),
                entity_handler::decode_error_entity(&r.result)
                    .and_then(|(c, _)| c)
                    .unwrap_or_default(),
            ),
            Err(e) => (0, e.to_string()),
        };
        let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(vec![
            (entity_ecf::text("code"), entity_ecf::text(&code)),
            (
                entity_ecf::text("status"),
                entity_ecf::Value::Integer(status.into()),
            ),
        ]));
        Ok(HandlerResult::ok(
            Entity::new("app/leg/answer", data).unwrap(),
        ))
    }
    fn pattern(&self) -> &str {
        LEG
    }
    fn name(&self) -> &str {
        "leg"
    }
    fn operations(&self) -> &[&str] {
        &["call"]
    }
    fn internal_scope(&self) -> Option<Vec<GrantEntry>> {
        Some(vec![GrantEntry {
            readable: true,
            handlers: PathScope::new(vec![ECHO.into()]),
            resources: PathScope::new(vec!["/*/*".into()]),
            operations: IdScope::new(vec!["echo".into()]),
            peers: Some(IdScope::all()),
            constraints: None,
            allowances: None,
        }])
    }
}

fn wildcard() -> Vec<(String, Vec<GrantEntry>)> {
    vec![(
        "default".to_string(),
        vec![GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["*".into()]),
            resources: PathScope::new(vec!["/*/*".into()]),
            operations: IdScope::new(vec!["*".into()]),
            peers: Some(IdScope::all()),
            constraints: None,
            allowances: None,
        }],
    )]
}

struct Pair {
    /// Held so B serves for the pair's lifetime.
    _b: Peer,
    registry: Arc<MemoryTransportRegistry>,
    cut: Arc<AtomicBool>,
    a: Peer,
    a_pid: String,
    b_pid: String,
    b_hex: String,
}

/// A (dialing through a [`CuttableConnector`]) and B, B's profile held at A.
async fn pair(seed: u8) -> Pair {
    let registry = MemoryTransportRegistry::new();
    let cut = Arc::new(AtomicBool::new(false));
    let serve = |peer: &Peer| {
        let shared = peer.shared();
        peer.start_engines(&shared);
        let listener = MemoryListener::bind(peer.peer_id().to_string(), registry.clone()).unwrap();
        tokio::spawn(async move {
            let _ = server::run(listener, shared).await;
        });
    };
    let b = PeerBuilder::new()
        .identity_keypair(IdentityKeypair::Ed25519(Keypair::from_seed(
            [seed.wrapping_add(1); 32],
        )))
        .connector(Arc::new(MemoryConnector::new(registry.clone())))
        .with_seed_policy(wildcard())
        .handler(Arc::new(Echo))
        .build()
        .expect("B builds");
    let b_pid = b.peer_id().to_string();
    let a = PeerBuilder::new()
        .identity_keypair(IdentityKeypair::Ed25519(Keypair::from_seed([seed; 32])))
        .connector(Arc::new(CuttableConnector {
            inner: MemoryConnector::new(registry.clone()),
            cut: cut.clone(),
        }))
        .with_seed_policy(wildcard())
        .handler(Arc::new(Leg {
            target: b_pid.clone(),
        }))
        .build()
        .expect("A builds");
    serve(&a);
    serve(&b);
    tokio::task::yield_now().await;

    let a_pid = a.peer_id().to_string();
    let shared = a.shared();
    let b_hex = remote::load_peer_id_hex(
        &b_pid,
        shared.content_store.as_ref(),
        shared.location_index.as_ref(),
        &a_pid,
    )
    .await
    .unwrap()
    .expect("an identity-form peer id derives its hex");
    let profile = transport_profile::TcpProfileData::for_local_listener_no_clock(
        &b_pid,
        format!("memory://{b_pid}"),
    )
    .to_entity();
    a.tree()
        .put_async(
            &format!("/{a_pid}/system/peer/transport/{b_hex}/primary"),
            profile,
        )
        .await
        .expect("B's profile written at A");
    Pair {
        _b: b,
        registry,
        cut,
        a,
        a_pid,
        b_pid,
        b_hex,
    }
}

impl Pair {
    async fn leg(&self, marked: bool) -> (u64, String) {
        let r = self
            .a
            .execute_with_options(
                LEG,
                "call",
                Entity::new("primitive/null", vec![0xf6]).unwrap(),
                ExecuteOptions {
                    open_connection_only: marked,
                    ..Default::default()
                },
            )
            .await
            .expect("the leg answers");
        assert_eq!(r.status, 200, "the leg itself is local and answers");
        let v: ciborium::Value = ciborium::from_reader(r.result.data.as_slice()).unwrap();
        let field = |name: &str| {
            v.as_map()
                .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some(name)))
                .map(|(_, v)| v.clone())
                .unwrap()
        };
        (
            u64::try_from(field("status").as_integer().unwrap()).unwrap(),
            field("code").as_text().unwrap().to_string(),
        )
    }

    /// B's `system/peer/status` at A: `(status, reason)`.
    async fn b_status(&self) -> Option<(String, Option<String>)> {
        let shared = self.a.shared();
        let h = shared
            .location_index
            .lookup(&format!(
                "/{}/system/peer/status/{}",
                self.a_pid, self.b_hex
            ))
            .await
            .unwrap()?;
        let e = shared.content_store.load(&h).await.unwrap()?;
        let d = entity_peer::peer_status::PeerStatusData::from_entity(&e).unwrap();
        Some((d.status, d.reason))
    }

    /// Open a session A→B (unmarked, it dials), then cut its writer.
    async fn open_then_cut(&self) -> u64 {
        assert_eq!(
            self.leg(false).await,
            (200, String::new()),
            "setup: the unmarked dispatch opens a session to B"
        );
        assert!(
            self.a.shared().remote.open_session(&self.b_pid).is_some(),
            "setup: the session is open"
        );
        self.cut.store(true, Ordering::SeqCst);
        self.registry.dial_count()
    }
}

/// The transport's answer for a send that failed on a write: §6.12's
/// *"transport closed before response … local close due to error"*.
const BROKEN: (u64, &str) = (503, "connection_broken");

#[tokio::test]
async fn net_open_only_2_a_failed_marked_send_answers_the_transports_code() {
    let p = pair(0x51).await;
    let dials = p.open_then_cut().await;

    let (status, code) = p.leg(true).await;
    assert_eq!(
        (status, code.as_str()),
        BROKEN,
        "⛔ a marked send that failed over an open session answers the transport's code, \
         never `no_open_connection` (\"no frame was sent\" is false)"
    );
    assert_eq!(
        p.registry.dial_count(),
        dials,
        "⛔ the mark adds no resend and the failure no redial"
    );
    assert_eq!(
        p.b_status().await,
        Some(("suspect".to_string(), Some("transport-error".to_string()))),
        "the seam's demotion is unchanged"
    );
}

#[tokio::test]
async fn net_open_only_2_control_an_unmarked_failed_send_answers_the_same_code() {
    let p = pair(0x53).await;
    let dials = p.open_then_cut().await;

    let (status, code) = p.leg(false).await;
    assert_eq!(
        (status, code.as_str()),
        BROKEN,
        "an unmarked send that failed answers the same pair (it was an `Err` whose code \
         the handler boundary lost)"
    );
    assert_eq!(
        p.registry.dial_count(),
        dials,
        "⛔ no resend: §6.11(c), a caller resends only as a new request"
    );
    assert_eq!(
        p.b_status().await,
        Some(("suspect".to_string(), Some("transport-error".to_string()))),
        "the same write"
    );
}
