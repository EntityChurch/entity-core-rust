//! ⭐ **A peer says what it serves to a peer it granted nothing** (browser-rust's Peer Network, 12-20 (f)).
//!
//! B connects to A and reads A's roster with A's grants enforced and nothing shared: core's default connection
//! grant covers `system/tree:get` under `system/handler/`. A native build of the kernel serves `host/filesystem`
//! by default (a browser build compiles it out), so A is native with a disk; A then serves a terminal
//! (`host/process` `spawn`) and the next read says so. The browser class is the unit rows': a native test cannot
//! build a peer without the filesystem handler.

use std::sync::Arc;

use entity_handler::{HandlerContext, HandlerError, HandlerResult};
use entity_peer::transport::{Connector, MemoryConnector, MemoryListener, MemoryTransportRegistry};
use entity_peer::PeerConfig;
use entity_sdk::register_handler::{HandlerBody, HandlerSpec, OperationSpec};
use entity_sdk::{PeerContext, PeerContextBuilder};
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_peer_network::{classify, read, PeerClass};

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

fn noop() -> HandlerBody {
    Arc::new(|_ctx: &HandlerContext| {
        Box::pin(async move {
            let data = entity_ecf::to_ecf(&entity_ecf::Value::Map(Vec::new()));
            let result = entity_entity::Entity::new("app/test/result", data)
                .map_err(|e| HandlerError::Internal(e.to_string()))?;
            Ok(HandlerResult::ok(result))
        })
    })
}

async fn serve(ctx: &Arc<PeerContext>, dials: &Arc<MemoryTransportRegistry>) -> String {
    let pid = ctx.peer_id().to_string();
    let listener = MemoryListener::bind(pid.clone(), dials.clone()).expect("bind");
    let serving = ctx.serve(listener);
    tokio::spawn(async move {
        let _ = serving.await;
    });
    pid
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_says_what_it_serves_to_a_peer_it_granted_nothing() {
    let dials = MemoryTransportRegistry::new();
    let a = peer(231, &MemoryTransportRegistry::new());
    let b = peer(232, &dials);

    let a_pid = serve(&a, &dials).await;
    assert_eq!(
        b.connect_to(&format!("memory://{a_pid}"))
            .await
            .expect("B reaches A"),
        a_pid
    );

    let handle = DispatchHandle::Direct(b.clone());
    let roster = read(&handle, &a_pid).await.expect("A says what it serves");
    assert!(
        roster
            .iter()
            .any(|(binding, _)| binding == "host/filesystem"),
        "{roster:?}"
    );
    assert!(
        roster.iter().any(|(binding, _)| binding == "system/tree"),
        "the kernel's handlers too: {roster:?}"
    );
    let caps = classify(&roster);
    assert_eq!(caps.class, PeerClass::Native);
    assert!(caps.disk && !caps.terminal, "{caps:?}");

    let spec = HandlerSpec::new(
        "host/process",
        "a terminal",
        vec![OperationSpec::new("spawn")],
    );
    let _terminal = a
        .register_handler(spec, noop())
        .await
        .expect("A serves a terminal");
    let again = classify(&read(&handle, &a_pid).await.expect("A says it again"));
    assert!(
        again.terminal,
        "a handler served since the last read is in the next one: {again:?}"
    );
    assert_eq!(again.handlers, caps.handlers + 1);
}
