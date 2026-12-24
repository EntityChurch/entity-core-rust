//! ⭐⭐ **Every step of a build is checked again on the caller's kept capability, and the door names
//! what it refuses** (`APP-CONVENTION-BUILD-FILE` Am. 2 §10, arch `-17-e`; rows `BF-12`, `BF-13`,
//! `BF-16`).
//!
//! The build file has two steps, `fetch` and `app`; `app` also reads a second repository, `lib`. The
//! driver holds the first run open until the test lets it go, so a revoke lands between the steps.
//!
//! - `BF-12`: the caller's capability is revoked while `fetch` runs. `fetch` ends; `app` is not
//!   applied, and the record ends `failed` at `app`, its `why` opening `capability_revoked`. A grant
//!   NARROWED here is a withdrawal, which writes revocation markers on the roots it narrows
//!   (`entity_sdk::capability`), so it is this row's road too.
//! - `BF-13` (at the call): a caller whose `apply` entry names another payload kind is refused at
//!   `build`, naming the step, and nothing is written.
//! - `BF-16`: a caller that may `apply` every step and read the version, but not `lib`, is refused at
//!   `build`, naming the step and the input, and nothing is written.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use ciborium::Value;
use entity_capability::{CapabilityToken, GrantEntry, IdScope, PathScope};
use entity_peer::transport::{Connector, MemoryConnector, MemoryListener, MemoryTransportRegistry};
use entity_peer::PeerConfig;
use entity_sdk::{PeerContext, PeerContextBuilder};
use entity_sdk_builds_handler::{
    build, build_grants, install_on, Started, State, StepState, BUILDS,
};
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_dispatch::op_error::OpError;
use entity_sdk_repos::build::BUILD_FILE;
use entity_sdk_repos::dir::create_from_dir;
use entity_sdk_repos::records::{BranchName, Repo, RepoId};
use entity_sdk_repos::serve;
use entity_sdk_workload::records::{
    Environment, Isolation, Mount, MountDir, Resources, RunnerRecord, Stack, KIND_CONTAINER_STACK,
};
use entity_sdk_workload::{Cancel, Described, Driver, EndedBy, RunEnd, RunSpec, Supervisor};
use tokio::sync::Notify;

const DIGEST: &str = "sha256:3333333333333333333333333333333333333333333333333333333333333333";

/// Exits 0 and writes `out/done`. The first build step waits at `gate`, and says so at `started`.
struct Gated {
    first: AtomicBool,
    started: Arc<Notify>,
    gate: Arc<Notify>,
}

#[async_trait::async_trait]
impl Driver for Gated {
    fn environment_kind(&self) -> &'static str {
        "container"
    }
    async fn describe(&self) -> Result<Described, String> {
        Ok(Described {
            record: RunnerRecord {
                name: "gated".into(),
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
        // A build step's command is `sh x`; the runner's probe (`/bin/true`) is never held.
        let a_step = spec.stack.command.first().map(String::as_str) == Some("sh");
        if a_step && self.first.swap(false, Ordering::SeqCst) {
            self.started.notify_one();
            self.gate.notified().await;
        }
        std::fs::write(&spec.log_path, b"").unwrap();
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
        Some(Stack {
            environment: Environment::ContainerOci(DIGEST.into()),
            command: vec!["/bin/true".into()],
            env: BTreeMap::new(),
            workdir: None,
            mounts: BTreeMap::from([(
                "out".to_string(),
                Mount {
                    dir: MountDir::Out,
                    at: "/out".into(),
                    is_file: false,
                },
            )]),
        })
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

/// `apply` of `kind` over every instance, with the network.
fn apply(host: &str, kind: &str) -> GrantEntry {
    let mut e = entry(
        "host/workload",
        &["apply", "stop"],
        vec![format!("/{host}/host/workload/*")],
    );
    e.allowances = Some(BTreeMap::from([
        (
            "payload_kinds".to_string(),
            Value::Array(vec![Value::Text(kind.into())]),
        ),
        (
            "reach".to_string(),
            Value::Map(vec![(
                Value::Text("connect".into()),
                Value::Text("any".into()),
            )]),
        ),
    ]));
    e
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

fn repo(id: &str, name: &str) -> Repo {
    Repo {
        id: RepoId::new(id).unwrap(),
        name: name.into(),
        description: None,
        prefix: format!("src/{id}/"),
        default_branch: BranchName::parse("main").unwrap(),
        readme: None,
        license: None,
        upstream: None,
    }
}

fn scratch(name: &str) -> std::path::PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("builds-again-{name}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// `fetch`, then `app` taking `fetch`'s output and the repository `lib`.
fn build_file() -> String {
    let step = |name: &str| {
        format!(
            "[steps.{name}]\ncommand = [\"sh\", \"x\"]\n\
             [steps.{name}.environment.container]\noci = \"{DIGEST}\"\n\
             [steps.{name}.mounts.src]\ndir = \"in\"\nat = \"/in/src\"\n\
             [steps.{name}.mounts.out]\ndir = \"out\"\nat = \"/out\"\n"
        )
    };
    format!(
        "{}{}[steps.app.mounts.deps]\ndir = \"in\"\nat = \"/in/deps\"\n\
         [steps.app.inputs.deps]\nstep = \"fetch\"\n\
         [steps.app.mounts.lib]\ndir = \"in\"\nat = \"/in/lib\"\n\
         [steps.app.inputs.lib]\nrepository = \"lib\"\n",
        step("fetch"),
        step("app")
    )
}

async fn on_host(host: &Arc<PeerContext>, at: &str) -> Option<Started> {
    host.store()
        .load(at)
        .await
        .unwrap()
        .map(|e| Started::from_entity(&e).unwrap())
}

async fn records(host: &Arc<PeerContext>, host_pid: &str) -> usize {
    host.store()
        .list_entities_async(&format!("/{host_pid}/{BUILDS}"))
        .await
        .unwrap()
        .into_iter()
        .filter(|(at, _)| at.contains("/started/"))
        .count()
}

fn refused_with(e: OpError, status: u32, says: &[&str]) {
    match &e {
        OpError::Answered {
            status: s,
            message: Some(m),
            ..
        } if *s == status && says.iter().all(|w| m.contains(w)) => {}
        other => panic!("expected {status} saying {says:?}, got {other:?}"),
    }
}

/// Every root `host` issued to `grantee`, revoked here as `system/capability:revoke` would.
async fn revoke_every_root_issued_to(
    host: &Arc<PeerContext>,
    host_pid: &str,
    grantee: &PeerContext,
) {
    let issued = host
        .store()
        .list_entities_async(&entity_sdk::capability::issued_prefix(host_pid))
        .await
        .unwrap();
    let shared = host.peer().shared();
    let mut revoked = 0;
    for (_, e) in issued {
        let Ok(token) = CapabilityToken::from_entity(&e) else {
            continue;
        };
        if token.grantee != grantee.identity_hash() {
            continue;
        }
        entity_handler::write_revocation_marker_async(
            host_pid,
            &e.content_hash,
            1,
            shared.content_store.as_ref(),
            shared.pipeline.as_ref(),
        )
        .await
        .expect("the marker is written");
        revoked += 1;
    }
    assert!(revoked > 0, "the caller holds a root issued here");
}

struct Host {
    host: Arc<PeerContext>,
    host_pid: String,
    to_host: Arc<MemoryTransportRegistry>,
    started: Arc<Notify>,
    gate: Arc<Notify>,
    version: entity_hash::Hash,
    _keep: Vec<Box<dyn std::any::Any + Send>>,
}

async fn host(seed: u8, name: &str, callers: Vec<(u8, Vec<GrantEntry>)>) -> Host {
    let (to_host, back) = (
        MemoryTransportRegistry::new(),
        MemoryTransportRegistry::new(),
    );
    let host_pid = pid(seed);
    let host = peer(
        seed,
        &back,
        callers.into_iter().map(|(s, g)| (pid(s), g)).collect(),
    );
    let repos = serve::install_on(&host, &host_pid)
        .await
        .expect("app/repos");
    let dir = scratch(name);
    let (started, gate) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    let sup = Supervisor::new(
        &host,
        Arc::new(Gated {
            first: AtomicBool::new(true),
            started: started.clone(),
            gate: gate.clone(),
        }),
        dir.join("runs"),
    );
    sup.probe(Resources::default(), None).await.expect("probe");
    let workload = entity_sdk_workload::install_on(&host, sup).await.unwrap();
    let builds = install_on(&host, &host_pid).await.expect("app/builds");
    let listener = MemoryListener::bind(host_pid.clone(), to_host.clone()).unwrap();
    let serving = host.serve(listener);
    tokio::spawn(async move {
        let _ = serving.await;
    });

    let hd = DispatchHandle::Direct(host.clone());
    let hold = |v: entity_hash::Hash| {
        let hd = hd.clone();
        let host = host.clone();
        async move {
            let files = entity_sdk_repos::bundle::version_files(&hd, &v)
                .await
                .unwrap();
            entity_sdk_workload::bundle::hold(
                &host,
                &entity_sdk_workload::bundle::Bundle {
                    name: files.bundle,
                    entries: files.entries,
                    report: Vec::new(),
                },
            )
            .await
            .unwrap();
        }
    };
    let lib_src = scratch(&format!("{name}-lib"));
    std::fs::write(lib_src.join("lib.rs"), b"pub fn f() {}").unwrap();
    let lib_v = create_from_dir(&host, &repo("lib", "Lib"), &lib_src, Some("lib"), 1)
        .await
        .expect("lib created")
        .committed
        .version;
    hold(lib_v).await;
    let src = scratch(&format!("{name}-src"));
    std::fs::write(src.join("main.c"), b"int main(){}").unwrap();
    std::fs::create_dir_all(src.join(".entity")).unwrap();
    std::fs::write(src.join(BUILD_FILE), build_file()).unwrap();
    let version = create_from_dir(&host, &repo("demo", "Demo"), &src, Some("two steps"), 1)
        .await
        .expect("created")
        .committed
        .version;
    hold(version).await;
    Host {
        host,
        host_pid,
        to_host,
        started,
        gate,
        version,
        _keep: vec![Box::new(repos), Box::new(workload), Box::new(builds)],
    }
}

impl Host {
    async fn caller(&self, seed: u8) -> (Arc<PeerContext>, DispatchHandle) {
        let p = peer(seed, &self.to_host, vec![]);
        p.connect_to(&format!("memory://{}", self.host_pid))
            .await
            .expect("reaches the host");
        (p.clone(), DispatchHandle::Direct(p))
    }
}

fn reads(host_pid: &str, ids: &[&str]) -> Vec<GrantEntry> {
    ids.iter()
        .flat_map(|id| serve::read_grants(host_pid, &repo(id, id)))
        .collect()
}

/// ⭐⭐ `BF-12`. See the module doc.
///
/// Falsify: the walk's `recheck` not called ⇒ `app` runs and the build ends `ended`, RED;
/// `recheck` skipping `stored_capability_verifies` (the step judged on the token's entries alone,
/// which a revoke does not change) ⇒ the same, RED.
#[tokio::test(flavor = "multi_thread")]
async fn bf_12_a_revoke_between_steps_refuses_the_next_step() {
    let (host_seed, full) = (0xa1, 0xa2);
    let host_pid = pid(host_seed);
    let grants = {
        let mut g = build_grants(&host_pid, None);
        g.push(entry(
            "system/tree",
            &["get"],
            vec![format!("/{host_pid}/host/workload/*")],
        ));
        g.extend(reads(&host_pid, &["demo", "lib"]));
        g.push(apply(&host_pid, KIND_CONTAINER_STACK));
        g
    };
    let h = host(host_seed, "bf12", vec![(full, grants)]).await;
    let (caller, d) = h.caller(full).await;

    let started = build(
        &d,
        &h.host_pid,
        &h.host_pid,
        &repo("demo", "Demo"),
        &h.version,
        "k",
    )
    .await
    .expect("202");
    let at = started.path(&h.host_pid);
    tokio::time::timeout(Duration::from_secs(10), h.started.notified())
        .await
        .expect("`fetch` started");
    revoke_every_root_issued_to(&h.host, &h.host_pid, &caller).await;
    h.gate.notify_one();

    let mut ended = None;
    for _ in 0..600 {
        let r = on_host(&h.host, &at).await.expect("the record");
        if r.state != State::Walking {
            ended = Some(r);
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let ended = ended.expect("the walk ended");
    assert_eq!(ended.state, State::Failed, "{ended:?}");
    let (fetch, app) = (&ended.steps[0], &ended.steps[1]);
    assert_eq!(fetch.step, "fetch");
    assert_eq!(
        fetch.state,
        StepState::Ran,
        "the step already running ends: {fetch:?}"
    );
    assert_eq!(app.step, "app");
    assert_eq!(app.state, StepState::Failed, "{app:?}");
    assert!(app.run.is_none(), "`app` was never applied: {app:?}");
    assert!(
        app.why
            .as_deref()
            .unwrap_or_default()
            .starts_with("capability_revoked"),
        "the step names the code: {app:?}"
    );
    let hd = DispatchHandle::Direct(h.host.clone());
    assert!(
        entity_sdk_workload::client::runs(
            &hd,
            &h.host_pid,
            &entity_sdk_repos::build::instance_of(&h.host_pid, &repo("demo", "Demo"), Some("app"))
        )
        .await
        .unwrap()
        .is_empty(),
        "nothing ran for `app`"
    );
}

/// ⭐ `BF-13` at the call, and `BF-16`. See the module doc.
///
/// Falsify: the door's `admits_kind` dropped ⇒ `other_kind` is `202`, RED; the door's input reads
/// dropped (the inputs read as the host does) ⇒ `no_lib` is `202`, RED; the read refusal not naming
/// its step and input ⇒ `no_lib`'s message, RED.
#[tokio::test(flavor = "multi_thread")]
async fn bf_13_and_bf_16_the_door_refuses_naming_the_step() {
    let (host_seed, other_kind, no_lib) = (0xa5, 0xa6, 0xa7);
    let host_pid = pid(host_seed);
    let with = |parts: Vec<Vec<GrantEntry>>| {
        let mut g = build_grants(&host_pid, None);
        g.push(entry(
            "system/tree",
            &["get"],
            vec![format!("/{host_pid}/host/workload/*")],
        ));
        g.extend(parts.into_iter().flatten());
        g
    };
    let h = host(
        host_seed,
        "bf13",
        vec![
            (
                other_kind,
                with(vec![
                    reads(&host_pid, &["demo", "lib"]),
                    vec![apply(&host_pid, "vm-image")],
                ]),
            ),
            (
                no_lib,
                with(vec![
                    reads(&host_pid, &["demo"]),
                    vec![apply(&host_pid, KIND_CONTAINER_STACK)],
                ]),
            ),
        ],
    )
    .await;

    let (_a, d) = h.caller(other_kind).await;
    refused_with(
        build(
            &d,
            &h.host_pid,
            &h.host_pid,
            &repo("demo", "Demo"),
            &h.version,
            "k",
        )
        .await
        .unwrap_err(),
        403,
        &["may not run a `container-stack` here", "(step `fetch`)"],
    );
    let (_b, d) = h.caller(no_lib).await;
    refused_with(
        build(
            &d,
            &h.host_pid,
            &h.host_pid,
            &repo("demo", "Demo"),
            &h.version,
            "k",
        )
        .await
        .unwrap_err(),
        403,
        &["may not read", "(step `app`, input `lib`)"],
    );
    assert_eq!(
        records(&h.host, &h.host_pid).await,
        0,
        "a refusal writes nothing"
    );
    let hd = DispatchHandle::Direct(h.host.clone());
    for step in ["fetch", "app"] {
        let instance =
            entity_sdk_repos::build::instance_of(&h.host_pid, &repo("demo", "Demo"), Some(step));
        assert!(
            entity_sdk_workload::client::runs(&hd, &h.host_pid, &instance)
                .await
                .unwrap()
                .is_empty(),
            "and runs nothing"
        );
    }
}
