//! ⭐⭐ **The lobby room travels along admissions — on enforcing peers** (CHAT DRAFT 3 §6a; browser-rust
//! `B-415`, arch `-19-i` A-19i-1, A-19i-3).
//!
//! A — B — C, and D beside B. B dials A; C and D dial B; **A and C never connect**. A, B and C join the
//! lobby room ([`lobby::join`]) and each grants its read to the peers it admitted ([`lobby::grant`],
//! written by the shares reconcile): A to B, B to A and C, C to B. D is connected to B and B grants it
//! nothing.
//!
//! - **CHAT-LOBBY-LINE** and **-NEWCOMER**: A writes; B catches up from A; C catches up from B, and C's
//!   fold of the roster holds A, whom C has never reached, and C holds A's message.
//! - **CHAT-LOBBY-BOUND**: D, whom B granted nothing, gets nothing from B.
//! - **A-19i-3**: C subscribes AT B with the any-author pattern `/*/app/chat/{L}/messages/*`; A writes
//!   again and B stores it; C is rung with A's path.
//!
//! **Falsified** (12-20): B granting `[A]` only (C left out) ⇒ red at C's catch-up, refused.

use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use entity_peer::transport::{Connector, MemoryConnector, MemoryListener, MemoryTransportRegistry};
use entity_peer::PeerConfig;
use entity_sdk::{PeerContext, PeerContextBuilder};
use entity_sdk_chat::lobby::{self, LOBBY_ROOM_TITLE};
use entity_sdk_chat::records::{compose, compose_signed};
use entity_sdk_convention::app_paths::conversation_messages_prefix;
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_exchange::kept_current::{HostPorts, KeptCurrent, KeptKind};
use entity_sdk_files::share;
use entity_sdk_port::port::{DirectPeer, HostPeer};
use entity_sdk_port::write::{rewrite_awaited, Rewrite};

const RUNG: Duration = Duration::from_secs(10);
/// What a ring costs over loopback (65 ms measured for a 1:1): the kept test's bound, short of the
/// absent holder's dial ladder (~9 s, `B-417`) and of the timer's next pass (>= 30 s).
const RING: Duration = Duration::from_secs(2);
const SETUP: Duration = Duration::from_secs(20);
const TICK: Duration = Duration::from_millis(50);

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

fn listen(p: &Arc<PeerContext>, on: &Arc<MemoryTransportRegistry>) {
    let listener = MemoryListener::bind(p.peer_id().to_string(), on.clone()).expect("bind");
    let serving = p.serve(listener);
    tokio::spawn(async move {
        let _ = serving.await;
    });
}

/// The app's `ShareSync`, run to quiescence: every share's grant written.
async fn grants_from_shares(p: &Arc<PeerContext>) {
    let d = DispatchHandle::Direct(p.clone());
    for _ in 0..4 {
        let _ = share::reconcile::reconcile_pass(&d, p.peer_id()).await;
    }
}

async fn joined_and_granting(p: &Arc<PeerContext>, admitted: &[&Arc<PeerContext>]) -> String {
    let me = p.peer_id().to_string();
    let id = lobby::join(DispatchHandle::Direct(p.clone()), &**p, LOBBY_ROOM_TITLE, 1)
        .await
        .expect("joins the lobby room");
    let admitted: Vec<String> = admitted.iter().map(|a| a.peer_id().to_string()).collect();
    assert!(
        lobby::grant(
            DispatchHandle::Direct(p.clone()),
            &me,
            &id,
            "Lobby room",
            &admitted,
            1
        )
        .await,
        "the grant share is written"
    );
    grants_from_shares(p).await;
    id
}

/// `p` writes `body` in the lobby room, signed (CHAT §3); the message's path.
async fn say(p: &Arc<PeerContext>, id: &str, body: &str, at: u64) -> String {
    let writes = compose_signed(&**p, id, body, at).expect("a message");
    let path = writes[0].0.clone();
    for (at, entity) in writes {
        put(p, at, entity).await;
    }
    path
}

/// A create at `at` in `p`'s own store (its own view, whoever's path it is).
async fn put(p: &Arc<PeerContext>, at: String, entity: entity_entity::Entity) {
    let wrote = rewrite_awaited(DispatchHandle::Direct(p.clone()), at.clone(), move |now| {
        now.is_none().then(|| entity.clone())
    })
    .await;
    assert!(
        !matches!(wrote, Rewrite::NotYet | Rewrite::Refused),
        "{at} is written"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_message_reaches_a_peer_its_author_never_met_and_stops_at_the_grant() {
    let (to_a, to_b) = (
        MemoryTransportRegistry::new(),
        MemoryTransportRegistry::new(),
    );
    let a = peer(201, &MemoryTransportRegistry::new());
    let b = peer(202, &to_a);
    let c = peer(203, &to_b);
    let d = peer(204, &to_b);
    let (a_pid, b_pid, c_pid) = (
        a.peer_id().to_string(),
        b.peer_id().to_string(),
        c.peer_id().to_string(),
    );

    // ── Each joins and grants the peers it admitted, before any link (a token is minted at the handshake).
    let id = joined_and_granting(&a, &[&b]).await;
    assert_eq!(
        id,
        lobby::lobby_room_id(),
        "CHAT-LOBBY-ID: the id joined is the one computed"
    );
    assert_eq!(joined_and_granting(&b, &[&a, &c]).await, id);
    assert_eq!(joined_and_granting(&c, &[&b]).await, id);

    listen(&a, &to_a);
    listen(&b, &to_b);
    assert_eq!(
        b.connect_to(&format!("memory://{a_pid}"))
            .await
            .expect("B reaches A"),
        a_pid
    );
    assert_eq!(
        c.connect_to(&format!("memory://{b_pid}"))
            .await
            .expect("C reaches B"),
        b_pid
    );
    assert_eq!(
        d.connect_to(&format!("memory://{b_pid}"))
            .await
            .expect("D reaches B"),
        b_pid
    );

    let first = say(&a, &id, "hello from A", 10).await;

    // ── B follows A.
    let (b_port, c_port, d_port) = (
        DirectPeer::new(b.clone()),
        DirectPeer::new(c.clone()),
        DirectPeer::new(d.clone()),
    );
    let at_b = lobby::catch_up(&DispatchHandle::Direct(b.clone()), &b_pid, &a_pid, &id)
        .await
        .expect("A answers B");
    eprintln!("[measure] B from A: {at_b:?}");
    assert!(
        b_port.read(&first).entity().is_some(),
        "B holds A's message"
    );

    // ── C follows B: CHAT-LOBBY-LINE and -NEWCOMER.
    let at_c = lobby::catch_up(&DispatchHandle::Direct(c.clone()), &c_pid, &b_pid, &id)
        .await
        .expect("B answers C");
    eprintln!("[measure] C from B: {at_c:?}");
    let roster = lobby::roster(&c_port, &c_pid, &id);
    assert!(
        roster.contains(&a_pid),
        "C's fold holds A, whom C never reached: {roster:?}"
    );
    assert!(
        roster.contains(&b_pid) && roster.contains(&c_pid),
        "and B and C: {roster:?}"
    );
    assert!(
        c_port.read(&first).entity().is_some(),
        "CHAT-LOBBY-LINE: A's message reached C through B"
    );

    // ── D, granted nothing by B: CHAT-LOBBY-BOUND.
    let d_pid = d.peer_id().to_string();
    match lobby::catch_up(&DispatchHandle::Direct(d.clone()), &d_pid, &b_pid, &id).await {
        Ok(caught) => assert_eq!(
            caught,
            lobby::Caught::default(),
            "D was given the lobby room"
        ),
        Err(refused) => eprintln!("[measure] D from B: refused, {refused}"),
    }
    assert!(
        d_port.read(&first).entity().is_none(),
        "CHAT-LOBBY-BOUND: D holds nothing of it"
    );

    // ── A-19i-3: the any-author pattern, subscribed AT B by C.
    let rung: Arc<Mutex<Vec<String>>> = Arc::default();
    let into = rung.clone();
    let pattern = format!("/*/app/chat/{id}/messages/*");
    let held = c_port
        .subscribe_remote(
            &b_pid,
            pattern.clone(),
            Box::new(move |path| into.lock().unwrap().push(path.unwrap_or_default())),
            true,
        )
        .expect("this arm subscribes")
        .await;
    eprintln!(
        "[measure] A-19i-3: C subscribes at B on {pattern}: {}",
        match &held {
            Ok(_) => "held".to_string(),
            Err(why) => format!("refused, {why}"),
        }
    );
    let _held = held.expect("B takes C's any-author subscription");
    let second = say(&a, &id, "again from A", 20).await;
    lobby::catch_up(&DispatchHandle::Direct(b.clone()), &b_pid, &a_pid, &id)
        .await
        .expect("A answers B again");
    let since = Instant::now();
    while since.elapsed() < RUNG && !rung.lock().unwrap().contains(&second) {
        tokio::time::sleep(TICK).await;
    }
    let rung = rung.lock().unwrap().clone();
    eprintln!(
        "[measure] A-19i-3: rung after {:?} with {rung:?}",
        since.elapsed()
    );
    assert!(
        rung.contains(&second),
        "C was not rung at B with A's path {second} (rung: {rung:?})"
    );
    assert!(second.starts_with(&conversation_messages_prefix(&a_pid, &id)));
}

fn now_ms() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as f64)
        .unwrap_or(0.0)
}

/// `p`'s duty over the follow kind alone, ticking on this `LocalSet`.
fn following(p: &Arc<PeerContext>) -> Rc<DirectPeer> {
    let kind = Rc::new(lobby::FollowKind::new());
    let port = Rc::new(DirectPeer::new(p.clone()));
    let duty = Rc::new(std::cell::RefCell::new(KeptCurrent::new(
        &*port as &dyn HostPeer,
        vec![kind as Rc<dyn KeptKind<HostPorts>>],
    )));
    let ticking = port.clone();
    tokio::task::spawn_local(async move {
        loop {
            let pass = duty.borrow_mut().plan(&*ticking as &dyn HostPeer, now_ms());
            if let Some(pass) = pass {
                tokio::task::spawn_local(pass);
            }
            tokio::time::sleep(TICK).await;
        }
    });
    port
}

/// ⭐⭐ **Kept, not caught up by hand**: B and C each run the follow kind (one follow per peer it
/// admitted), and A's message reaches C through B at ring latency — **with a holder B follows who never
/// runs** (`X`), so a holder who is away holds nothing behind its dial ladder (`B-417` is the SDK duty's;
/// the follow kind never dials).
///
/// **Falsified** (12-20): the doorbell's pattern narrowed to the holder's own messages
/// (`/{holder}/app/chat/{id}/*`) ⇒ red: C is rung only by B's own writes, and A's message waits for the
/// timer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_lobby_room_is_kept_by_following_and_a_holder_away_delays_nobody() {
    let (to_a, to_b) = (
        MemoryTransportRegistry::new(),
        MemoryTransportRegistry::new(),
    );
    let a = peer(211, &MemoryTransportRegistry::new());
    let b = peer(212, &to_a);
    let c = peer(213, &to_b);
    let x = peer(214, &MemoryTransportRegistry::new())
        .peer_id()
        .to_string();
    let (a_pid, b_pid, c_pid) = (
        a.peer_id().to_string(),
        b.peer_id().to_string(),
        c.peer_id().to_string(),
    );
    let id = joined_and_granting(&a, &[&b]).await;
    joined_and_granting(&b, &[&a, &c]).await;
    joined_and_granting(&c, &[&b]).await;
    assert!(
        lobby::follow_only(
            DispatchHandle::Direct(b.clone()),
            &b_pid,
            &id,
            &[a_pid.clone(), c_pid.clone(), x.clone()]
        )
        .await
    );
    assert!(
        lobby::follow_only(
            DispatchHandle::Direct(c.clone()),
            &c_pid,
            &id,
            std::slice::from_ref(&b_pid)
        )
        .await
    );

    listen(&a, &to_a);
    listen(&b, &to_b);
    assert_eq!(
        b.connect_to(&format!("memory://{a_pid}"))
            .await
            .expect("B reaches A"),
        a_pid
    );
    assert_eq!(
        c.connect_to(&format!("memory://{b_pid}"))
            .await
            .expect("C reaches B"),
        b_pid
    );

    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            use entity_sdk_port::spawn::{install, LocalFuture, Spawner};
            let spawner: Spawner = Rc::new(|f: LocalFuture| {
                tokio::task::spawn_local(f);
            });
            let _spawner = install(spawner);
            let _b = following(&b);
            let c_port = following(&c);

            // The first passes hold the bells; a message written before them is a catch-up's, not a ring's.
            let warm = say(&a, &id, "before the bells", 5).await;
            let start = Instant::now();
            while c_port.read(&warm).entity().is_none() && start.elapsed() < SETUP {
                tokio::time::sleep(TICK).await;
            }
            eprintln!("[measure] warm-up A -> C: {:?}", start.elapsed());
            assert!(
                c_port.read(&warm).entity().is_some(),
                "C never held A's first message"
            );

            let said = Instant::now();
            let path = say(&a, &id, "through B, at ring latency", 30).await;
            let mut heard = None;
            while said.elapsed() < SETUP {
                if c_port.read(&path).entity().is_some() {
                    heard = Some(said.elapsed());
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            eprintln!("[measure] A -> B -> C kept: {heard:?}");
            assert!(
                heard.is_some_and(|d| d < RING),
                "A's message reached C after {heard:?}, not within {RING:?}"
            );
        })
        .await;
}

/// ⭐⭐ **CHAT-LOBBY-SIGNED-AT-A-HOLDER** (CHAT DRAFT 4 §6a.3 step 3, §10; arch `-20-e` A-20e-1): B, in the
/// middle, holds entries in A's name that A never signed, and a self-add for a peer (`Z`) who never
/// joined. C catches up from B and holds none of them, and holds A's real message **with A's signature
/// at A's pointer**, fetched from B: A and C never connect.
///
/// Three forgeries of a message, one per way a signature fails (`attribution::Unattributed`): none at
/// all; one by B, at A's pointer; and A's real signature over another message, copied to the forgery's
/// pointer.
///
/// **Falsified** (12-20): [`lobby::attributed_at`] taking every entry as attributed ⇒ red: C holds the
/// unsigned forgery.
///
/// ⭐ **The listing arm** (CHAT DRAFT 5 §6a.4; arch `-20-g` A-20g-1): C lists `/{A}/system/signature/`
/// and `/{B}/system/signature/` at B and is refused `403`, while A's signature by exact path still
/// answers. The include alone admitted both listings (§5.4's `p/*` matches `p/`; measured 12-20 at 5
/// keys under A and 25 under B). **Falsified** (12-20 (e)): the grant without its exclude ⇒ red.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_holder_cannot_write_in_a_members_name() {
    use entity_hash::invariant_signature_path;
    use entity_sdk_chat::records::ChatMessage;

    let (to_a, to_b) = (
        MemoryTransportRegistry::new(),
        MemoryTransportRegistry::new(),
    );
    let a = peer(221, &MemoryTransportRegistry::new());
    let b = peer(222, &to_a);
    let c = peer(223, &to_b);
    let z = peer(224, &MemoryTransportRegistry::new())
        .peer_id()
        .to_string();
    let (a_pid, b_pid, c_pid) = (
        a.peer_id().to_string(),
        b.peer_id().to_string(),
        c.peer_id().to_string(),
    );
    let id = joined_and_granting(&a, &[&b]).await;
    joined_and_granting(&b, &[&a, &c]).await;
    joined_and_granting(&c, &[&b]).await;
    listen(&a, &to_a);
    listen(&b, &to_b);
    b.connect_to(&format!("memory://{a_pid}"))
        .await
        .expect("B reaches A");
    c.connect_to(&format!("memory://{b_pid}"))
        .await
        .expect("C reaches B");

    let real = say(&a, &id, "really A", 10).await;
    lobby::catch_up(&DispatchHandle::Direct(b.clone()), &b_pid, &a_pid, &id)
        .await
        .expect("A answers B");

    // ── B forges, in its own view, at A's paths.
    let forged = |body: &str, at: u64| {
        let (path, entity) = compose(&a_pid, &id, body, at).expect("a message");
        assert_eq!(ChatMessage::from_entity(&entity).unwrap().author, a_pid);
        (path, entity)
    };
    let (unsigned, e1) = forged("A never said this", 11);
    put(&b, unsigned.clone(), e1).await;
    let (by_b, e2) = forged("nor this", 12);
    let (_, b_sig) = entity_sdk_records::signer::detached(&*b, &e2).unwrap();
    put(
        &b,
        invariant_signature_path(&a_pid, &e2.content_hash),
        b_sig,
    )
    .await;
    put(&b, by_b.clone(), e2).await;
    let (copied, e3) = forged("nor this either", 13);
    let real_entity = DirectPeer::new(b.clone()).read(&real).entity().unwrap();
    let real_sig = DirectPeer::new(b.clone())
        .read(&invariant_signature_path(&a_pid, &real_entity.content_hash))
        .entity()
        .expect("B keeps A's signature at A's pointer");
    put(
        &b,
        invariant_signature_path(&a_pid, &e3.content_hash),
        real_sig,
    )
    .await;
    put(&b, copied.clone(), e3).await;
    let z_add = lobby::self_add(&z, &id, 14).to_entity();
    let z_key = z_add.content_hash.to_string();
    put(
        &b,
        format!("{}{z_key}", lobby::membership_prefix(&z, &id)),
        z_add.clone(),
    )
    .await;
    put(
        &b,
        format!("{}{z_key}", lobby::roster_prefix(&b_pid, &id)),
        z_add,
    )
    .await;

    // ── C follows B.
    let caught = lobby::catch_up(&DispatchHandle::Direct(c.clone()), &c_pid, &b_pid, &id)
        .await
        .expect("B answers C");
    eprintln!("[measure] CHAT-LOBBY-SIGNED-AT-A-HOLDER: C from B: {caught:?}");
    let c_port = DirectPeer::new(c.clone());
    assert!(
        c_port.read(&real).entity().is_some(),
        "C holds A's real message"
    );
    assert!(
        c_port
            .read(&invariant_signature_path(&a_pid, &real_entity.content_hash))
            .entity()
            .is_some(),
        "and A's signature over it, at A's pointer, for whoever reads C"
    );
    for (what, path) in [
        ("unsigned", &unsigned),
        ("signed by B", &by_b),
        ("a copied signature", &copied),
    ] {
        assert!(
            c_port.read(path).entity().is_none(),
            "C holds a message in A's name A never signed ({what})"
        );
    }
    let roster = lobby::roster(&c_port, &c_pid, &id);
    assert!(
        !roster.contains(&z),
        "C folded Z, who never signed a join: {roster:?}"
    );
    assert!(roster.contains(&a_pid), "C's fold holds A: {roster:?}");
    assert_eq!(caught.unattributed, 4, "{caught:?}");

    // ── The listing arm: a signature is fetched by the path a reader forms, never enumerated.
    let c_handle = DispatchHandle::Direct(c.clone());
    for whose in [&a_pid, &b_pid] {
        let at = format!("/{whose}/system/signature/");
        let listed = entity_sdk_dispatch::remote_read::list_keys_at(&c_handle, &b_pid, &at).await;
        assert!(
            matches!(
                listed,
                Err(entity_sdk_dispatch::remote_read::RemoteReadError::NotShared { .. })
            ),
            "C listed {at} at B: {listed:?}"
        );
    }
    let a_sig = invariant_signature_path(&a_pid, &real_entity.content_hash);
    let fetched = entity_sdk_dispatch::remote_read::read_entity_at(&c_handle, &b_pid, &a_sig).await;
    assert!(
        matches!(fetched, Ok(Some(_))),
        "B serves A's signature by exact path: {fetched:?}"
    );
}
