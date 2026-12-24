//! ⭐⭐ **CR-19f-1 (`entity-browser-rust` `-19-f`): a kept member who is away does not hold another
//! member's ring behind its dial ladder** — on enforcing peers, through the duty a host runs.
//!
//! A holds a three-member room (A, B, C) and C never runs. B joins, so B keeps A's side and C's. B's
//! duty starts, and its start-up pass over C's side walks `remote_read`'s establish ladder (~9 s). A
//! writes in the room: A's doorbell on B rings for A's side, and A's message must reach B within a
//! ring's time (65 ms measured with nobody away), not after C's ladder.
//!
//! The unit rows (`entity_sdk::keep`'s `a_ring_for_one_subject_runs_beside_a_pass_stuck_on_another` and
//! its siblings) hold the rule on a fake port; this one holds it on the road browser-rust measured: a
//! real kernel, a real doorbell, a real ladder. **Falsified** (12-20): `KeptCurrent::plan` gated on any
//! subject in flight (the duty-wide `running` it had until 12-20) ⇒ heard after ~9 s, red at the bound.
//! The same case, at browser-rust: `backend/tests/a_room_is_found_joined_and_heard.rs`.

use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use entity_entity::Entity;
use entity_peer::transport::{Connector, MemoryConnector, MemoryListener, MemoryTransportRegistry};
use entity_peer::PeerConfig;
use entity_sdk::{PeerContext, PeerContextBuilder};
use entity_sdk_chat::kept::ConversationKind;
use entity_sdk_chat::records::Conversation;
use entity_sdk_chat::room;
use entity_sdk_convention::app_paths::conversation_messages_prefix;
use entity_sdk_convention::chat::CHAT_MESSAGE_TYPE;
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_exchange::kept_current::{HostPorts, KeptCurrent, KeptKind};
use entity_sdk_files::share;
use entity_sdk_port::port::{DirectPeer, HostPeer};

/// What a ring may cost over memory transports with a member away: well short of the ladder (~9 s)
/// and of the timer's floor (30 s), well over the 65 ms measured with nobody away.
const RING: Duration = Duration::from_secs(2);
/// Past the ladder, so a red run says how late the message came rather than only that it did not.
const HEARD: Duration = Duration::from_secs(20);
const SETUP: Duration = Duration::from_secs(20);
const TICK: Duration = Duration::from_millis(100);

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_member_who_is_away_does_not_delay_a_ring() {
    let to_a = MemoryTransportRegistry::new();
    let (a, b) = (peer(131, &MemoryTransportRegistry::new()), peer(132, &to_a));
    // C never runs: a member A names, kept by B, whose every dial walks the ladder.
    let c_pid = peer(133, &MemoryTransportRegistry::new())
        .peer_id()
        .to_string();
    let (a_pid, b_pid) = (a.peer_id().to_string(), b.peer_id().to_string());
    let listener = MemoryListener::bind(a_pid.clone(), to_a.clone()).expect("bind");
    let serving = a.serve(listener);
    let _a_listens = tokio::spawn(async move {
        let _ = serving.await;
    });

    let genesis = Conversation::room(
        a_pid.clone(),
        [b_pid.clone(), c_pid.clone()],
        1_766_000_000_000,
    )
    .titled("Weekend");
    let id = room::hold(
        DispatchHandle::Direct(a.clone()),
        a_pid.clone(),
        genesis.clone(),
        1,
    )
    .await
    .expect("A holds the room");
    grants_from_shares(&a).await;

    assert_eq!(
        b.connect_to(&format!("memory://{a_pid}"))
            .await
            .expect("B reaches A"),
        a_pid
    );
    let b_dispatch = DispatchHandle::Direct(b.clone());
    room::join(b_dispatch, a_pid.clone(), b_pid.clone(), id.clone(), 2)
        .await
        .expect("B joins");
    let b_held = DirectPeer::new(b.clone());
    for member in [&a_pid, &c_pid] {
        assert!(
            b_held
                .hash_at(&entity_sdk_chat::keep::keep_path(&b_pid, &id, member))
                .is_some(),
            "fixture: B keeps {member}'s side"
        );
    }
    grants_from_shares(&b).await;

    let local = tokio::task::LocalSet::new();
    let heard = local
        .run_until(async {
            use entity_sdk_port::spawn::{install, LocalFuture, Spawner};
            let spawner: Spawner = Rc::new(|f: LocalFuture| {
                tokio::task::spawn_local(f);
            });
            let _spawner = install(spawner);
            let b_kind = Rc::new(ConversationKind::new());
            let b_port = Rc::new(DirectPeer::new(b.clone()));
            let b_duty = Rc::new(std::cell::RefCell::new(KeptCurrent::new(
                &*b_port as &dyn HostPeer,
                vec![b_kind.clone() as Rc<dyn KeptKind<HostPorts>>],
            )));
            let _ticking = tokio::task::spawn_local({
                let (b_duty, b_port) = (b_duty.clone(), b_port.clone());
                async move {
                    loop {
                        let pass = b_duty
                            .borrow_mut()
                            .plan(&*b_port as &dyn HostPeer, now_ms());
                        if let Some(pass) = pass {
                            tokio::task::spawn_local(pass);
                        }
                        tokio::time::sleep(TICK).await;
                    }
                }
            });
            let start = Instant::now();
            while b_kind.ringing() < 1 && start.elapsed() < SETUP {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert!(
                b_kind.ringing() >= 1,
                "fixture: B's doorbell on A's side is held"
            );

            let said = message("in the room, from A");
            let path = format!(
                "{}{}",
                conversation_messages_prefix(&a_pid, &id),
                said.content_hash
            );
            let wrote = Instant::now();
            DispatchHandle::Direct(a.clone())
                .put(path.clone(), said.clone())
                .await
                .expect("A writes");
            while wrote.elapsed() < HEARD {
                if b_port
                    .read(&path)
                    .entity()
                    .is_some_and(|e| e.content_hash == said.content_hash)
                {
                    return Some(wrote.elapsed());
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            None
        })
        .await;
    assert!(
        heard.is_some_and(|d| d < RING),
        "A's message reached B after {heard:?}, not within a ring's {RING:?}: C's ladder held it"
    );
}

fn peer(seed: u8, dials: &Arc<MemoryTransportRegistry>) -> Arc<PeerContext> {
    let ctx = Arc::new(
        PeerContextBuilder::new()
            .keypair(entity_crypto::Keypair::from_seed([seed; 32]))
            .config(PeerConfig {
                debug_open_grants: false,
                ..PeerConfig::default()
            })
            .connector(Arc::new(MemoryConnector::new(dials.clone())) as Arc<dyn Connector>)
            .build()
            .expect("the peer builds"),
    );
    ctx.start_engines();
    ctx
}

fn now_ms() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as f64)
        .unwrap_or(0.0)
}

fn message(body: &str) -> Entity {
    let map = entity_ecf::Value::Map(vec![(
        entity_ecf::Value::Text("body".into()),
        entity_ecf::Value::Text(body.into()),
    )]);
    Entity::new(CHAT_MESSAGE_TYPE, entity_ecf::to_ecf(&map)).expect("encodes")
}

/// The app's `ShareSync`, run to quiescence: every share's grant written.
async fn grants_from_shares(p: &Arc<PeerContext>) {
    let d = DispatchHandle::Direct(p.clone());
    for _ in 0..4 {
        let _ = share::reconcile::reconcile_pass(&d, p.peer_id()).await;
    }
}
