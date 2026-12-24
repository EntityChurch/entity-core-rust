//! ⭐ **A build's bytes, read through its run** (browser-rust B-381): a second peer holding the grants
//! a host writes for whoever runs its builds, plus [`read_grant`], reads a run's log and a file deep
//! in its output from the host over a live link. The host runs `host/workload` against a scripted
//! driver and serves `app/builds`.
//!
//! The rows that make it safe: a blob the host holds and the run did not make — the source it was
//! HANDED, held exactly as an output is, and a blob the host keeps for itself — is answered as not
//! held; a peer with no grant is refused; a path that is not a kept run is `404`.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use ciborium::Value;
use entity_capability::{GrantEntry, IdScope, PathScope};
use entity_hash::Hash;
use entity_local_files::BundleEntry;
use entity_peer::transport::{Connector, MemoryConnector, MemoryListener, MemoryTransportRegistry};
use entity_peer::PeerConfig;
use entity_sdk::{PeerContext, PeerContextBuilder};
use entity_sdk_builds_handler::{install_on, kept_at, read_grant, run_bytes};
use entity_sdk_content_handler::client::ClosureMiss;
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_workload::client::{self, JobAsk};
use entity_sdk_workload::records::{
    Description, Environment, Isolation, Mount, MountDir, Resources, Run, RunnerRecord, Stack,
    KIND_CONTAINER_STACK,
};
use entity_sdk_workload::{
    bundle, BuildStep, Cancel, Described, Driver, EndedBy, RunEnd, RunSpec, Supervisor,
};

/// The group a build's step runs in (its repository's `{H}`), and the instance.
const GROUP: &str = "0a1b";
const INSTANCE: &str = "0a1b/tool";

const DIGEST: &str = "sha256:3333333333333333333333333333333333333333333333333333333333333333";
const LOG: &[u8] = b"compiling tool\nfinished\n";
const README: &[u8] = b"built by the scripted driver\n";

/// 1.2 MiB, so more than one chunk.
fn big() -> Vec<u8> {
    (0..1_200_000u32)
        .map(|i| (i.wrapping_mul(2654435761) >> 13) as u8)
        .collect()
}

/// Prints [`LOG`], writes `out/bin/tool` ([`big`]) and `out/README`, and exits 0.
struct Scripted;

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
    async fn run(&self, spec: RunSpec, _cancel: Arc<Cancel>) -> RunEnd {
        std::fs::write(&spec.log_path, LOG).unwrap();
        if let Some(out) = spec.mounts.get("out") {
            std::fs::create_dir_all(out.join("bin")).unwrap();
            std::fs::write(out.join("bin/tool"), big()).unwrap();
            std::fs::write(out.join("README"), README).unwrap();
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

/// What B grants whoever runs its builds (`apply`, the reads of what a build leaves and the bundles
/// it holds), and the bytes through the run.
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
    vec![apply, reads, read_grant(host)]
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

fn described(s: &Stack) -> (Hash, Vec<entity_entity::Entity>) {
    let stack = s.to_entity().unwrap();
    let description = Description {
        payload_kind: KIND_CONTAINER_STACK.into(),
        payload: stack.content_hash,
        reserve: Resources::default(),
        has_requests: false,
        reach: false,
    }
    .to_entity()
    .unwrap();
    (description.content_hash, vec![description, stack])
}

fn file_content(entries: &BTreeMap<String, BundleEntry>, rel: &str) -> Hash {
    match entries.get(rel) {
        Some(BundleEntry::File { content, .. }) => *content,
        other => panic!("{rel}: a file, not {other:?}"),
    }
}

/// ⭐ The log and a file two levels into the output arrive whole; what the run did not make does not,
/// and nobody without the grant reads either.
///
/// Falsify: `run_names` admitting every bundle the host holds under `app/file-bundle/held/` (the
/// input's blob is then served) ⇒ RED on the input row.
#[tokio::test(flavor = "multi_thread")]
async fn a_runs_log_and_output_files_are_read_through_the_run_and_nothing_else_is() {
    let (to_host, back) = (
        MemoryTransportRegistry::new(),
        MemoryTransportRegistry::new(),
    );
    let (host_seed, builder_seed, stranger_seed) = (0x81, 0x82, 0x83);
    let host_pid = pid(host_seed);
    let host = peer(
        host_seed,
        &back,
        vec![(pid(builder_seed), builder_grants(&host_pid))],
    );
    let dir = std::path::PathBuf::from(std::env::var("HOME").unwrap())
        .join(".cache/scratch/builds-handler")
        .join(format!("through-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sup = Supervisor::new(&host, Arc::new(Scripted), dir.join("runs"));
    sup.probe(Resources::default(), None).await.expect("probe");
    let _workload = entity_sdk_workload::install_on(&host, sup).await.unwrap();
    let _builds = install_on(&host, &host_pid)
        .await
        .expect("app/builds registers");
    let listener = MemoryListener::bind(host_pid.clone(), to_host.clone()).unwrap();
    let serving = host.serve(listener);
    tokio::spawn(async move {
        let _ = serving.await;
    });
    tokio::task::yield_now().await;

    // The source the run is handed: held exactly as an output is.
    let src = dir.join("src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("secret.c"), b"int handed_in(){}").unwrap();
    let source = bundle::lift_dir(&host, &src).await.unwrap();
    bundle::hold(&host, &source).await.unwrap();
    // A blob the host keeps for itself, named by nothing the run made.
    let private = bundle::store_blob(&host, b"the host's own").await.unwrap();

    let mut dialers = Vec::new();
    for seed in [builder_seed, stranger_seed] {
        let p = peer(seed, &to_host, vec![]);
        p.connect_to(&format!("memory://{host_pid}"))
            .await
            .expect("reaches the host");
        dialers.push(DispatchHandle::Direct(p));
    }
    let stranger = dialers.pop().unwrap();
    let builder = dialers.pop().unwrap();

    let (description, supplied) = described(&stack(true));
    let ask = JobAsk {
        description,
        inputs: BTreeMap::from([("src".to_string(), source.name)]),
        idempotency_key: "k".into(),
        timeout_ms: None,
        build: Some(BuildStep {
            request: None,
            source: "src".into(),
            format: KIND_CONTAINER_STACK.into(),
            target: None,
        }),
        supplied,
    };
    // A build's step runs grouped, `{H}/{step}` (BUILD-FILE Am. 6 §15.1): its run is kept in the group.
    let applied = client::apply_job(&builder, &host_pid, INSTANCE, &ask)
        .await
        .expect("applied");
    let mut ended: Option<(String, Run)> = None;
    for _ in 0..400 {
        let runs = client::runs(&builder, &host_pid, INSTANCE).await.unwrap();
        if let Some((at, r)) = runs.into_iter().find(|(_, r)| r.id == applied.run) {
            if r.state == "ended" {
                ended = Some((at, r));
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let (at, run) = ended.expect("the run ended");
    assert_eq!(run.exit_code, Some(0));
    let out = run.outputs["out"];
    let files = client::held_files(&builder, &host_pid, &out)
        .await
        .unwrap()
        .expect("the output is held");

    // ⭐ What the run printed and made.
    let log = run.log.expect("the run kept its log");
    assert_eq!(
        run_bytes(&builder, &host_pid, &at, &run, &log)
            .await
            .unwrap(),
        LOG
    );
    let tool = file_content(&files, "bin/tool");
    assert_eq!(
        run_bytes(&builder, &host_pid, &at, &run, &tool)
            .await
            .unwrap(),
        big(),
        "a multi-chunk file two levels into the output"
    );
    let readme = file_content(&files, "README");
    assert_eq!(
        run_bytes(&builder, &host_pid, &at, &run, &readme)
            .await
            .unwrap(),
        README
    );

    // ⛔ What the run did not make: the input it was handed, and a blob the host keeps for itself.
    let handed = file_content(&source.entries, "secret.c");
    assert_eq!(
        run_bytes(&builder, &host_pid, &at, &run, &handed).await,
        Err(ClosureMiss::NotServed),
        "an input is held as an output is, and is not the run's to serve"
    );
    assert_eq!(
        run_bytes(&builder, &host_pid, &at, &run, &private).await,
        Err(ClosureMiss::NotServed)
    );

    // ⛔ No grant: refused, never *not held*.
    match run_bytes(&stranger, &host_pid, &at, &run, &log).await {
        Err(ClosureMiss::Refused { status: 403, .. }) => {}
        other => panic!("a stranger is refused, not {other:?}"),
    }

    // ⛔ A path that is not a kept run, or a run kept under another name: `404`.
    let kept = kept_at(&host_pid, &at, &run).unwrap();
    assert!(
        kept.starts_with(&format!("/{host_pid}/app/builds/{GROUP}/runs/")),
        "a grouped run is kept in its group: {kept}"
    );
    assert!(
        host.store().load(&kept).await.unwrap().is_some(),
        "the run is kept where it is read"
    );
    let misnamed = format!(
        "/{host_pid}/app/builds/{GROUP}/runs/{}",
        Hash::compute("test", b"x").to_hex()
    );
    host.store()
        .put_async(&misnamed, run.to_entity().unwrap())
        .await
        .unwrap();
    for at in [
        misnamed.clone(),
        format!("/{host_pid}/app/builds/runs/nothex"),
        format!("/{host_pid}/app/builds/{GROUP}/runs/nothex"),
        // The run's own name, outside the group it is kept in.
        kept.replace(&format!("/{GROUP}/runs/"), "/runs/"),
        format!(
            "/{host_pid}/app/builds/{GROUP}/x/runs/{}",
            kept.rsplit('/').next().unwrap()
        ),
    ] {
        let miss = entity_sdk_content_handler::client::closure_through(
            &builder,
            &host_pid,
            entity_sdk_builds_handler::PATTERN,
            &at,
            &log,
        )
        .await;
        assert!(
            matches!(miss, Err(ClosureMiss::Refused { status: 404, .. })),
            "{at}: {miss:?}"
        );
    }

    // The host reading its own: from its store, no handler asked.
    let own = DispatchHandle::Direct(host.clone());
    assert_eq!(
        run_bytes(&own, &host_pid, &at, &run, &log).await.unwrap(),
        LOG
    );
    let _ = std::fs::remove_dir_all(&dir);
}
