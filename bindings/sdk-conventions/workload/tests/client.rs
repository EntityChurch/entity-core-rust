//! ⭐ **The typed client, driven as a caller drives it** (arch `-15-p` R-15p-4): a second peer, over
//! a live link, holding the grants a host writes for whoever runs its builds (one entry per handler,
//! K-24), calls only `entity_sdk_workload::client`. The host runs `host/workload` against a scripted
//! driver. The rows witness what only the client produces: the `202`/`200` reading, the typed
//! refusal, and *not shared* never read as *nothing there*.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use ciborium::Value;
use entity_capability::{GrantEntry, IdScope, PathScope};
use entity_hash::Hash;
use entity_peer::transport::{Connector, MemoryConnector, MemoryListener, MemoryTransportRegistry};
use entity_peer::PeerConfig;
use entity_sdk::{PeerContext, PeerContextBuilder};
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_dispatch::op_error::OpError;
use entity_sdk_workload::client::{self, JobAsk};
use entity_sdk_workload::records::{
    Description, Environment, Isolation, Mount, MountDir, Resources, RunnerRecord, Stack,
    KIND_CONTAINER_STACK,
};
use entity_sdk_workload::{
    bundle, BuildStep, Cancel, Described, Driver, EndedBy, RunEnd, RunSpec, Supervisor,
};

const DIGEST: &str = "sha256:3333333333333333333333333333333333333333333333333333333333333333";

/// Writes `out/done` and exits 0, or (`hang`) waits for the cancel.
struct Scripted {
    hang: AtomicBool,
}

#[async_trait::async_trait]
impl Driver for Scripted {
    fn environment_kind(&self) -> &'static str {
        "container"
    }
    async fn describe(&self) -> Result<Described, String> {
        Ok(Described {
            record: RunnerRecord {
                name: "scripted".into(),
                version: "1".into(),
                host_platform: "x86_64-linux".into(),
            },
            arch: vec!["amd64".into()],
            system: "x86_64-linux".into(),
        })
    }
    fn admit(&self, _stack: &Stack) -> Result<(), String> {
        Ok(())
    }
    async fn run(&self, spec: RunSpec, cancel: Arc<Cancel>) -> RunEnd {
        std::fs::write(&spec.log_path, b"").unwrap();
        if self.hang.load(Ordering::SeqCst) {
            cancel.notify.notified().await;
            return RunEnd::Ended {
                exit_code: None,
                ended_by: cancel.reason().unwrap_or(EndedBy::Supervisor),
                reason: None,
            };
        }
        if let Some(out) = spec.mounts.get("out") {
            std::fs::write(out.join("done"), b"ok").unwrap();
        }
        RunEnd::Ended {
            exit_code: Some(0),
            ended_by: EndedBy::Payload,
            reason: None,
        }
    }
    fn isolation(&self, _stack: &Stack) -> Isolation {
        Isolation {
            network: true,
            files: false,
            privilege: true,
        }
    }
    fn probe_stack(&self) -> Option<Stack> {
        Some(stack(false))
    }
}

fn stack(with_src: bool) -> Stack {
    let mut mounts = BTreeMap::from([(
        "out".to_string(),
        Mount {
            dir: MountDir::Out,
            at: "/out".into(),
            is_file: false,
        },
    )]);
    if with_src {
        mounts.insert(
            "src".into(),
            Mount {
                dir: MountDir::In,
                at: "/in/src".into(),
                is_file: false,
            },
        );
    }
    Stack {
        environment: Environment::ContainerOci(DIGEST.into()),
        command: vec!["/bin/build".into()],
        env: BTreeMap::new(),
        workdir: None,
        mounts,
    }
}

fn keypair(seed: u8) -> entity_crypto::Keypair {
    entity_crypto::Keypair::from_seed([seed; 32])
}

fn pid(seed: u8) -> String {
    entity_crypto::IdentityKeypair::Ed25519(keypair(seed))
        .peer_id()
        .to_string()
}

fn entry(handler: &str, ops: &[&str], resources: Vec<String>) -> GrantEntry {
    GrantEntry {
        readable: true,
        handlers: PathScope::new(vec![handler.into()]),
        resources: PathScope::new(resources),
        operations: IdScope::new(ops.iter().map(|o| o.to_string()).collect()),
        peers: None,
        constraints: None,
        allowances: None,
    }
}

/// Whoever runs this host's builds: `apply`/`stop` of a `container-stack`, and `get` over what a
/// build leaves and the bundles it is handed. One entry per handler (K-24).
fn builder_grants(host: &str) -> Vec<GrantEntry> {
    let mut apply = entry(
        "host/workload",
        &["apply", "stop"],
        vec![format!("/{host}/host/workload/*")],
    );
    apply.allowances = Some(BTreeMap::from([(
        "payload_kinds".to_string(),
        Value::Array(vec![Value::Text(KIND_CONTAINER_STACK.into())]),
    )]));
    let reads = entry(
        "system/tree",
        &["get"],
        vec![
            format!("/{host}/host/workload/*"),
            format!("/{host}/app/builds/*"),
            format!("/{host}/app/file-bundle/held/*"),
        ],
    );
    vec![apply, reads]
}

struct Rig {
    host: Arc<PeerContext>,
    host_pid: String,
    driver: Arc<Scripted>,
    builder: DispatchHandle,
    stranger: DispatchHandle,
    dir: std::path::PathBuf,
    _installed: entity_sdk::register_handler::RegisteredHandler,
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn peer(
    seed: u8,
    dials: &Arc<MemoryTransportRegistry>,
    policy: Vec<(String, Vec<GrantEntry>)>,
) -> Arc<PeerContext> {
    let ctx = Arc::new(
        PeerContextBuilder::new()
            .keypair(keypair(seed))
            .config(PeerConfig {
                debug_open_grants: false,
                ..PeerConfig::default()
            })
            .connector(Arc::new(MemoryConnector::new(dials.clone())) as Arc<dyn Connector>)
            .with_seed_policy(policy)
            .build()
            .expect("the peer builds"),
    );
    ctx.start_engines();
    ctx
}

async fn rig(name: &str, seeds: (u8, u8, u8)) -> Rig {
    let (to_host, back) = (
        MemoryTransportRegistry::new(),
        MemoryTransportRegistry::new(),
    );
    let host_pid = pid(seeds.0);
    let host = peer(
        seeds.0,
        &back,
        vec![(pid(seeds.1), builder_grants(&host_pid))],
    );
    let dir = std::path::PathBuf::from(std::env::var("HOME").unwrap())
        .join(".cache/scratch/wl-client")
        .join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let driver = Arc::new(Scripted {
        hang: AtomicBool::new(false),
    });
    let sup = Supervisor::new(&host, driver.clone(), dir.join("runs"));
    sup.probe(Resources::default(), None).await.expect("probe");
    let installed = entity_sdk_workload::install_on(&host, sup).await.unwrap();
    let listener = MemoryListener::bind(host_pid.clone(), to_host.clone()).unwrap();
    let serving = host.serve(listener);
    tokio::spawn(async move {
        let _ = serving.await;
    });
    tokio::task::yield_now().await;
    let mut dialers = Vec::new();
    for seed in [seeds.1, seeds.2] {
        let p = peer(seed, &to_host, vec![]);
        p.connect_to(&format!("memory://{host_pid}"))
            .await
            .expect("reaches the host");
        dialers.push(DispatchHandle::Direct(p));
    }
    let stranger = dialers.pop().unwrap();
    let builder = dialers.pop().unwrap();
    Rig {
        host,
        host_pid,
        driver,
        builder,
        stranger,
        dir,
        _installed: installed,
    }
}

impl Rig {
    async fn describe(&self, s: &Stack) -> Hash {
        let payload = self
            .host
            .store()
            .put_content_async(s.to_entity().unwrap())
            .await
            .unwrap();
        self.host
            .store()
            .put_content_async(
                Description {
                    payload_kind: KIND_CONTAINER_STACK.into(),
                    payload,
                    reserve: Resources::default(),
                    has_requests: false,
                }
                .to_entity()
                .unwrap(),
            )
            .await
            .unwrap()
    }

    /// A directory bundle held on the host, by name.
    async fn held_source(&self) -> Hash {
        let src = self.dir.join("src");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("main.c"), b"int main(){}").unwrap();
        let b = bundle::lift_dir(&self.host, &src).await.unwrap();
        bundle::hold(&self.host, &b).await.unwrap();
        b.name
    }

    async fn ended(&self, name: &str, run: &str) -> (String, entity_sdk_workload::records::Run) {
        for _ in 0..400 {
            let all = client::runs(&self.builder, &self.host_pid, name)
                .await
                .expect("the builder reads the runs");
            if let Some((at, r)) = all.into_iter().find(|(_, r)| r.id == run) {
                if r.state == "ended" {
                    return (at, r);
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("run {run} never ended");
    }
}

fn answered(e: &OpError) -> (Option<u32>, Option<&str>) {
    (e.status(), e.code())
}

/// ⭐ **The ladder a builds view climbs, through the client alone.** Apply a `container-stack`
/// build on a held source (`202`, a new run), repeat the key (`200`, `repeated`, the same run),
/// read the instance's runs and the run itself, the one record about its output (its request the
/// stack), and the run from its input (PACKAGE A6-2).
///
/// Mutations (`scripts/mutate.sh`, 2026-12-15): `apply_job` reading `200` as a new run → RED;
/// `runs_from` listing the provenance prefix → RED.
#[tokio::test(flavor = "multi_thread")]
async fn a_build_applied_through_the_client_is_found_from_its_input_and_its_output() {
    let r = rig("ladder", (0x71, 0x72, 0x73)).await;
    let src = r.held_source().await;
    let description = r.describe(&stack(true)).await;
    let ask = JobAsk {
        description,
        inputs: BTreeMap::from([("src".to_string(), src)]),
        idempotency_key: "k1".into(),
        timeout_ms: None,
        build: Some(BuildStep {
            request: None,
            source: "src".into(),
            format: KIND_CONTAINER_STACK.into(),
            target: None,
        }),
    };
    let first = client::apply_job(&r.builder, &r.host_pid, "build", &ask)
        .await
        .expect("applied");
    assert!(!first.repeated, "202: a new run");
    let (at, run) = r.ended("build", &first.run).await;
    let again = client::apply_job(&r.builder, &r.host_pid, "build", &ask)
        .await
        .expect("the repeated key answers");
    assert_eq!(
        (again.repeated, again.run.as_str()),
        (true, first.run.as_str()),
        "WL-3 through the client: 200, the same run, nothing started"
    );
    assert_eq!(
        client::read_run(&r.builder, &r.host_pid, &at)
            .await
            .unwrap()
            .id,
        run.id
    );

    let out = run.outputs["out"];
    let mut records = Vec::new();
    for _ in 0..300 {
        records = client::records_about(&r.builder, &r.host_pid, &out)
            .await
            .unwrap();
        if !records.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(records.len(), 1, "one record about the output");
    assert_eq!(records[0].statement.attested, out);
    assert_eq!(records[0].statement.kind(), Some("build-provenance"));

    let mut from = Vec::new();
    for _ in 0..300 {
        from = client::runs_from(&r.builder, &r.host_pid, &src)
            .await
            .unwrap();
        if !from.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        from.iter().map(|(_, k)| k.id.as_str()).collect::<Vec<_>>(),
        vec![run.id.as_str()],
        "A6-2: the run, found from its input"
    );
}

/// **A refusal arrives typed, and *not shared* is never *nothing there*.** A `container-stack` step
/// naming a request is the host's `400 invalid_params`, on the `OpError`'s fields. A stranger with
/// no grant listing the instance's runs gets the host's `403`, an error, while the builder listing an
/// instance that has none gets an empty list. `stop` ends a hanging run by the caller.
///
/// Mutation (`scripts/mutate.sh`, 2026-12-15): `tree_get` reading every non-`200` as `None` → RED
/// (the stranger's `403` reads as an empty list).
#[tokio::test(flavor = "multi_thread")]
async fn a_refusal_is_typed_a_stranger_is_refused_not_told_nothing_and_stop_ends_a_run() {
    let r = rig("typed", (0x74, 0x75, 0x76)).await;
    let src = r.held_source().await;
    let description = r.describe(&stack(true)).await;
    let bad = JobAsk {
        description,
        inputs: BTreeMap::from([("src".to_string(), src)]),
        idempotency_key: "bad".into(),
        timeout_ms: None,
        build: Some(BuildStep {
            request: Some("src".into()),
            source: "src".into(),
            format: KIND_CONTAINER_STACK.into(),
            target: None,
        }),
    };
    let e = client::apply_job(&r.builder, &r.host_pid, "bad", &bad)
        .await
        .expect_err("a request under container-stack is refused");
    assert_eq!(answered(&e), (Some(400), Some("invalid_params")), "{e}");

    assert_eq!(
        client::runs(&r.builder, &r.host_pid, "never-applied")
            .await
            .expect("an instance with no runs"),
        Vec::new(),
        "control: nothing there is an empty list"
    );
    let e = client::runs(&r.stranger, &r.host_pid, "never-applied")
        .await
        .expect_err("a stranger is refused, never told the instance is empty");
    assert_eq!(e.status(), Some(403), "{e}");

    r.driver.hang.store(true, Ordering::SeqCst);
    let plain = JobAsk {
        description: r.describe(&stack(false)).await,
        inputs: BTreeMap::new(),
        idempotency_key: "svc".into(),
        timeout_ms: None,
        build: None,
    };
    let applied = client::apply_job(&r.builder, &r.host_pid, "svc", &plain)
        .await
        .expect("applied");
    let mut stopped = false;
    for _ in 0..200 {
        client::stop(&r.builder, &r.host_pid, "svc").await.unwrap();
        let runs = client::runs(&r.builder, &r.host_pid, "svc").await.unwrap();
        if let Some((_, run)) = runs.iter().find(|(_, k)| k.id == applied.run) {
            if run.state == "ended" {
                assert_eq!(run.ended_by.as_deref(), Some("caller"));
                stopped = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(stopped, "stop ended the run, by the caller");
}
