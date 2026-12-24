//! ⛔ **A two-peer folder run fits the stack a test thread is given** (`K-85`, `K-86`;
//! `entity-browser-rust` `-09-l` §3, §3b).
//!
//! Two SDK peers over in-memory transports: the follower F restarts holding no
//! connection to the holder H, and the duty's start-up pass over the folder's
//! kind ([`FolderKind`] under [`KeptCurrent`], `B-358`) on a [`DirectPeer`] dials H and brings the folder, record and bytes. This is
//! browser-rust's `files_resumes_without_a_link`, moved here because every crate
//! it touches is ours, and so is the growth that overflowed it: at `59b05bc6` and
//! `881a7769` a frame on this road grew past 2 MiB in a debug build.
//!
//! ⚠ **The stack is named, not inherited.** The body runs on a thread built
//! with [`STACK`], the libtest default, so `RUST_MIN_STACK` in an environment
//! cannot hide a regression. ⚠ **`make test` is `--release`, whose frames are
//! smaller**; this row is the one `make test-stack` runs in a debug build, which
//! is what a host's own test suite runs.

use std::sync::Arc;
use std::time::{Duration, Instant};

use entity_peer::transport::{Connector, MemoryConnector, MemoryListener, MemoryTransportRegistry};
use entity_peer::PeerConfig;
use entity_sdk::{PeerContext, PeerContextBuilder};
use entity_sdk_convention::app_paths::{self, CONVENTION_NS};
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_exchange::kept_current::{KeptCurrent, KeptKind};
use entity_sdk_files::kept::FolderKind;
use entity_sdk_files::port::DirectPeer;
use entity_sdk_files::share::{self, AudienceMember, Share};
use entity_sdk_files::{members, person_files};

/// libtest's default for a test thread, and a host's.
const STACK: usize = 2 * 1024 * 1024;
/// A look of the duty after another.
const LOOK_MS: f64 = 400.0;
const BUDGET: Duration = Duration::from_secs(30);

fn clock_ms() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_millis() as f64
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

fn listen(
    ctx: &Arc<PeerContext>,
    on: &Arc<MemoryTransportRegistry>,
) -> tokio::task::JoinHandle<()> {
    let listener = MemoryListener::bind(ctx.peer_id().to_string(), on.clone()).expect("bind");
    let serving = ctx.serve(listener);
    tokio::spawn(async move {
        let _ = serving.await;
    })
}

/// H: a folder with one file, its bytes served, shared with `with`. The
/// handler stays registered while its registration is held.
async fn holder(
    h: &Arc<PeerContext>,
    with: &str,
) -> (String, entity_sdk::register_handler::RegisteredHandler) {
    let pid = h.peer_id().to_string();
    let files = entity_sdk_files_handler::install_on(h, &pid)
        .await
        .expect("app/files registers");
    let d = DispatchHandle::Direct(h.clone());
    let made = person_files::create_folder(&d, "Notes")
        .await
        .expect("a folder");
    person_files::place_bytes(&d, &made.id, "notes.md", b"from H", None, None, None)
        .await
        .expect("placed");
    let now = share::now_epoch_ms();
    let s = Share::folder(
        &pid,
        &made.id,
        "Notes",
        vec![AudienceMember::direct(with, now)],
        now,
    )
    .with_versions(true);
    d.put(
        app_paths::share_path(CONVENTION_NS, &pid, &s.id()),
        share::share_entity(&s).expect("encodes"),
    )
    .await
    .expect("the share is written");
    for _ in 0..4 {
        let _ = share::reconcile::reconcile_pass(&d, &pid).await;
    }
    (made.id, files)
}

/// F keeps H's folder, H's address recorded as a dial that worked leaves it.
async fn keep(f: &Arc<PeerContext>, h_pid: &str, folder: &str) {
    let d = DispatchHandle::Direct(f.clone());
    let hex = entity_crypto::PeerId::from(h_pid)
        .identity_hex_local()
        .expect("an identity-form id");
    let path = format!("/{}/system/peer/transport/{hex}/primary", f.peer_id());
    let profile = entity_peer::transport_profile::TcpProfileData::for_local_listener_no_clock(
        h_pid,
        format!("memory://{h_pid}"),
    );
    d.put(path, profile.to_entity())
        .await
        .expect("H's address is recorded at F");
    members::add_member(&d, folder, h_pid, "Notes")
        .await
        .expect("F keeps the folder");
}

async fn bytes_on(d: &DispatchHandle, folder: &str) -> Option<Vec<u8>> {
    let listing = person_files::read_own_folder(d, folder).await.ok()?;
    let record = listing
        .files
        .into_iter()
        .find(|f| f.rel == "notes.md")?
        .record;
    person_files::read_bytes(d, folder, &record).await.ok()
}

/// The duty over the folder kind alone, as a host's roster holds it.
fn duty(port: &DirectPeer) -> KeptCurrent {
    let kinds: Vec<std::rc::Rc<dyn KeptKind<_>>> = vec![std::rc::Rc::new(FolderKind::new())];
    KeptCurrent::new(port, kinds)
}

/// One look of the duty at `now`, and its pass to the end. ⚠ The pass is the
/// duty's own future, boxed as a host's is, and awaited here in place.
async fn tick(ks: &mut KeptCurrent, port: &DirectPeer, now: f64) {
    if let Some(job) = ks.plan(port, now) {
        tokio::time::timeout(Duration::from_secs(20), job)
            .await
            .expect("one run took 20 s");
    }
}

async fn resumes_without_a_link() {
    let to_h = MemoryTransportRegistry::new();
    let to_f = MemoryTransportRegistry::new();
    let h = peer(93, &to_f);
    let f = peer(94, &to_h);
    let (h_pid, f_pid) = (h.peer_id().to_string(), f.peer_id().to_string());
    let _h_listens = listen(&h, &to_h);
    let (folder, _files) = holder(&h, &f_pid).await;
    keep(&f, &h_pid, &folder).await;
    let fd = DispatchHandle::Direct(f.clone());
    assert_eq!(to_h.dial_count(), 0, "fixture: F has not reached H");

    as_a_host(async move {
        let port = DirectPeer::new(f.clone());
        let mut ks = duty(&port);
        let t0 = clock_ms();
        tick(&mut ks, &port, t0).await;
        let started = Instant::now();
        let mut now = t0 + LOOK_MS;
        let mut arrived = false;
        while started.elapsed() < BUDGET {
            tick(&mut ks, &port, now).await;
            if bytes_on(&fd, &folder).await.as_deref() == Some(&b"from H"[..]) {
                arrived = true;
                break;
            }
            now += LOOK_MS;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            arrived,
            "start-up's run did not bring the folder within {BUDGET:?}"
        );
        assert!(
            to_h.dial_count() >= 1,
            "the folder arrived with no dial: the fixture had a link"
        );
    })
    .await;
}

/// ⛔ `body`, on a thread whose stack is libtest's default, named. A frame that
/// outgrows it aborts the process (`has overflowed its stack`), which fails the
/// binary: there is no assertion to write, and none is needed.
fn on_two_mib<F: std::future::Future<Output = ()> + 'static>(body: fn() -> F) {
    std::thread::Builder::new()
        .name("two-mib".into())
        .stack_size(STACK)
        .spawn(move || {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .thread_stack_size(STACK)
                .enable_all()
                .build()
                .expect("runtime")
                .block_on(body())
        })
        .expect("the thread starts")
        .join()
        .expect("the run completed");
}

/// Run `body` as a host's duty thread runs the loop: on a `LocalSet`, with the
/// host's spawner installed.
async fn as_a_host<F: std::future::Future<Output = ()>>(body: F) {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async move {
            use entity_sdk_files::spawn::{install, LocalFuture, Spawner};
            let spawner: Spawner = std::rc::Rc::new(|f: LocalFuture| {
                tokio::task::spawn_local(f);
            });
            let _spawner = install(spawner);
            body.await
        })
        .await;
}

/// F restarts holding no connection to H; start-up's run dials H and brings the
/// folder (browser-rust's `files_resumes_without_a_link`).
#[test]
fn a_run_that_dials_fits_a_two_mib_test_thread() {
    on_two_mib(resumes_without_a_link);
}

/// F holds no link to H; H dials in, and the run completes over the INBOUND
/// link (browser-rust's `files_no_timer_dial`; `K-86` overflowed here).
#[test]
fn a_run_over_an_inbound_link_fits_a_two_mib_test_thread() {
    on_two_mib(over_an_inbound_link);
}

async fn over_an_inbound_link() {
    let to_h = MemoryTransportRegistry::new();
    let to_f = MemoryTransportRegistry::new();
    let h = peer(91, &to_f);
    let f = peer(92, &to_h);
    let (h_pid, f_pid) = (h.peer_id().to_string(), f.peer_id().to_string());
    let _f_listens = listen(&f, &to_f);
    let (folder, _files) = holder(&h, &f_pid).await;
    keep(&f, &h_pid, &folder).await;
    let fd = DispatchHandle::Direct(f.clone());
    as_a_host(async move {
        let port = DirectPeer::new(f.clone());
        let mut ks = duty(&port);
        let t0 = clock_ms();
        tick(&mut ks, &port, t0).await;
        tick(&mut ks, &port, t0 + LOOK_MS).await;
        let h_listens = listen(&h, &to_h);
        // Four timer passes with no link open: each skips H and dials nothing.
        let mut now = t0 + LOOK_MS;
        for _ in 0..4 {
            now = ks.next_timer_at().expect("the timer is set") + 1.0;
            tick(&mut ks, &port, now).await;
            tick(&mut ks, &port, now + 1.0).await;
        }
        let dial_in = tokio::spawn(h.connect_to(&format!("memory://{f_pid}")));
        assert_eq!(
            dial_in.await.expect("the dial ran").expect("H reaches F"),
            f_pid
        );
        let next_timer = ks.next_timer_at().expect("the timer is set");
        let started = Instant::now();
        let mut arrived = false;
        while started.elapsed() < BUDGET && now + LOOK_MS < next_timer {
            now += LOOK_MS;
            tick(&mut ks, &port, now).await;
            if bytes_on(&fd, &folder).await.as_deref() == Some(&b"from H"[..]) {
                arrived = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            arrived,
            "H dialed in and the folder did not arrive within {BUDGET:?}"
        );
        h_listens.abort();
    })
    .await;
}
