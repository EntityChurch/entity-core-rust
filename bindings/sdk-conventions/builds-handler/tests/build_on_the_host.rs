//! ⭐⭐ **`build`: one request, the host walks it, and the caller's own grant is read at the door**
//! (browser-rust `AUDIT-2026-12-17-h` §3; `APP-CONVENTION-BUILD-FILE` Am. 1, named `build`).
//!
//! A host serves `app/repos`, `host/workload` on a scripted driver, and `app/builds`. Four peers are
//! connected to it, each granted `build` ([`build_grants`]) and some of what a build needs:
//! everything; no `apply`; no read of the repository; `apply` without the network. The repository's
//! build file has two steps, `fetch` (given the network) and `app` (taking `fetch`'s output).
//!
//! Rows: the three short peers are refused at the call, naming what they lack, and nothing is
//! written; the full one gets `202` and the record, and the host walks both steps to `ended` with no
//! further word from the caller; a repeat of its key answers the same build, and the key for another
//! version is refused; a second build reuses both steps; a build still `walking` when the host starts
//! is ended `failed`.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use ciborium::Value;
use entity_capability::{GrantEntry, IdScope, PathScope};
use entity_hash::Hash;
use entity_peer::transport::{Connector, MemoryConnector, MemoryListener, MemoryTransportRegistry};
use entity_peer::PeerConfig;
use entity_sdk::{PeerContext, PeerContextBuilder};
use entity_sdk_builds_handler::{
    build, build_grants, install_on, read_started, Started, State, StepState, BUILDS,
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

const DIGEST: &str = "sha256:3333333333333333333333333333333333333333333333333333333333333333";

/// Exits 0 and writes `out/done`, a little later.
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
        tokio::time::sleep(Duration::from_millis(50)).await;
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

/// `apply` of a `container-stack` over every instance, with the network when `reach`.
fn apply(host: &str, reach: bool) -> GrantEntry {
    let mut e = entry(
        "host/workload",
        &["apply", "stop"],
        vec![format!("/{host}/host/workload/*")],
    );
    let mut a = BTreeMap::from([(
        "payload_kinds".to_string(),
        Value::Array(vec![Value::Text(KIND_CONTAINER_STACK.into())]),
    )]);
    if reach {
        a.insert(
            "reach".to_string(),
            Value::Map(vec![(
                Value::Text("connect".into()),
                Value::Text("any".into()),
            )]),
        );
    }
    e.allowances = Some(a);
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

fn demo() -> Repo {
    Repo {
        id: RepoId::new("demo").unwrap(),
        name: "Demo".into(),
        description: None,
        prefix: "src/demo/".into(),
        default_branch: BranchName::parse("main").unwrap(),
        readme: None,
        license: None,
        upstream: None,
    }
}

fn scratch(name: &str) -> std::path::PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("builds-build-{name}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn build_file() -> String {
    let step = |name: &str, extra: &str| {
        format!(
            "[steps.{name}]\ncommand = [\"sh\", \"x\"]\n{extra}\n\
             [steps.{name}.environment.container]\noci = \"{DIGEST}\"\n\
             [steps.{name}.mounts.src]\ndir = \"in\"\nat = \"/in/src\"\n\
             [steps.{name}.mounts.out]\ndir = \"out\"\nat = \"/out\"\n"
        )
    };
    format!(
        "{}{}[steps.app.mounts.deps]\ndir = \"in\"\nat = \"/in/deps\"\n\
         [steps.app.inputs.deps]\nstep = \"fetch\"\n",
        step("fetch", "network = true"),
        step("app", "")
    )
}

/// The host's own word on a build: its record, read from its store.
async fn on_host(host: &Arc<PeerContext>, at: &str) -> Option<Started> {
    host.store()
        .load(at)
        .await
        .unwrap()
        .map(|e| Started::from_entity(&e).unwrap())
}

/// Every build record the host holds.
async fn records(host: &Arc<PeerContext>, host_pid: &str) -> usize {
    host.store()
        .list_entities_async(&format!("/{host_pid}/{BUILDS}"))
        .await
        .unwrap()
        .into_iter()
        .filter(|(at, _)| at.contains("/started/"))
        .count()
}

fn refused_with(e: OpError, status: u32, says: &str) {
    match &e {
        OpError::Answered {
            status: s,
            message: Some(m),
            ..
        } if *s == status && m.contains(says) => {}
        other => panic!("expected {status} saying `{says}`, got {other:?}"),
    }
}

/// ⭐⭐ See the module doc.
///
/// Falsify: the door's apply check dropped ⇒ `no_apply` is `202`, RED; `may_read` dropped ⇒
/// `no_read` is `202`, RED; the reach check dropped ⇒ `no_reach` is `202`, RED; the walk not waiting
/// on `app` (`settle` skipped for an untaken step) ⇒ the record never reads `ran` for `app`, RED;
/// the repeat check dropped ⇒ a second record for one key, RED.
#[tokio::test(flavor = "multi_thread")]
async fn a_build_is_walked_on_the_host_and_the_caller_is_checked_at_the_door() {
    let (to_host, back) = (
        MemoryTransportRegistry::new(),
        MemoryTransportRegistry::new(),
    );
    let (host_seed, full, no_apply, no_read, no_reach) = (0x71, 0x72, 0x73, 0x74, 0x75);
    let host_pid = pid(host_seed);
    let reads = serve::read_grants(&host_pid, &demo());
    let records_read = entry(
        "system/tree",
        &["get"],
        vec![format!("/{host_pid}/host/workload/*")],
    );
    let with = |parts: Vec<Vec<GrantEntry>>| -> Vec<GrantEntry> {
        let mut g = build_grants(&host_pid, None);
        g.push(records_read.clone());
        g.extend(parts.into_iter().flatten());
        g
    };
    let host = peer(
        host_seed,
        &back,
        vec![
            (
                pid(full),
                with(vec![reads.clone(), vec![apply(&host_pid, true)]]),
            ),
            (pid(no_apply), with(vec![reads.clone()])),
            (pid(no_read), with(vec![vec![apply(&host_pid, true)]])),
            (
                pid(no_reach),
                with(vec![reads.clone(), vec![apply(&host_pid, false)]]),
            ),
        ],
    );
    let _repos = serve::install_on(&host, &host_pid)
        .await
        .expect("app/repos");
    let dir = scratch("door");
    let sup = Supervisor::new(&host, Arc::new(Scripted), dir.join("runs"));
    sup.probe(Resources::default(), None).await.expect("probe");
    let _workload = entity_sdk_workload::install_on(&host, sup).await.unwrap();
    let _builds = install_on(&host, &host_pid).await.expect("app/builds");
    let listener = MemoryListener::bind(host_pid.clone(), to_host.clone()).unwrap();
    let serving = host.serve(listener);
    tokio::spawn(async move {
        let _ = serving.await;
    });

    let src = scratch("door-src");
    std::fs::write(src.join("main.c"), b"int main(){}").unwrap();
    std::fs::create_dir_all(src.join(".entity")).unwrap();
    std::fs::write(src.join(BUILD_FILE), build_file()).unwrap();
    let v = create_from_dir(&host, &demo(), &src, Some("two steps"), 1)
        .await
        .expect("created")
        .committed
        .version;
    // B holds each version it offers to build (REPOS 13g.3).
    let hd = DispatchHandle::Direct(host.clone());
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

    let caller = |seed: u8| {
        let to_host = to_host.clone();
        let host_pid = host_pid.clone();
        async move {
            let p = peer(seed, &to_host, vec![]);
            p.connect_to(&format!("memory://{host_pid}"))
                .await
                .expect("reaches the host");
            (p.clone(), DispatchHandle::Direct(p))
        }
    };

    // ── the door ──
    let (_a, d) = caller(no_apply).await;
    refused_with(
        build(&d, &host_pid, &host_pid, &demo(), &v, "k")
            .await
            .unwrap_err(),
        403,
        "may not run builds here",
    );
    let (_b, d) = caller(no_read).await;
    refused_with(
        build(&d, &host_pid, &host_pid, &demo(), &v, "k")
            .await
            .unwrap_err(),
        403,
        "may not read",
    );
    let (_c, d) = caller(no_reach).await;
    refused_with(
        build(&d, &host_pid, &host_pid, &demo(), &v, "k")
            .await
            .unwrap_err(),
        403,
        "asks for the network",
    );
    assert_eq!(
        records(&host, &host_pid).await,
        0,
        "a refusal writes nothing"
    );
    assert!(
        entity_sdk_workload::client::runs(
            &hd,
            &host_pid,
            &entity_sdk_repos::build::instance_of(&host_pid, &demo(), Some("fetch"))
        )
        .await
        .unwrap()
        .is_empty(),
        "and runs nothing"
    );

    // ── accepted, and walked on the host ──
    let (_f, d) = caller(full).await;
    let started = build(&d, &host_pid, &host_pid, &demo(), &v, "k1")
        .await
        .expect("202");
    let at = started.path(&host_pid);
    assert_eq!(started.by, pid(full));
    assert_eq!(
        started
            .steps
            .iter()
            .map(|s| s.step.as_str())
            .collect::<Vec<_>>(),
        vec!["fetch", "app"]
    );
    let mut ended = None;
    for _ in 0..600 {
        let r = on_host(&host, &at)
            .await
            .expect("the record is written first");
        if r.state != State::Walking {
            ended = Some(r);
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let ended = ended.expect("the host walked it to its end");
    assert_eq!(ended.state, State::Ended, "{ended:?}");
    assert!(
        ended
            .steps
            .iter()
            .all(|s| s.state == StepState::Ran && s.run.is_some()),
        "both ran, each naming its run: {:?}",
        ended.steps
    );
    let read = read_started(&d, &host_pid, &at)
        .await
        .expect("the caller reads its record")
        .expect("bound");
    assert_eq!(read, ended);
    // ⭐ BUILD-FILE Am. 6 §15.1: a build's space is its repository's `{H}` — each step's ended run is
    // kept, and indexed by input, under `app/builds/{H}/`, and none of it flat (the supervisor's own
    // probe, an instance of no group, is the one run kept there).
    let h = entity_sdk_repos::kept::subject_of(&host_pid, &demo());
    let group = format!("/{host_pid}/{BUILDS}{h}/");
    let kept: Vec<String> = host
        .store()
        .list_entities_async(&format!("/{host_pid}/{BUILDS}"))
        .await
        .unwrap()
        .into_iter()
        .map(|(at, _)| at)
        .collect();
    for step in &ended.steps {
        let at = step.run.as_deref().expect("named");
        let run = entity_sdk_workload::client::read_run(&hd, &host_pid, at)
            .await
            .unwrap();
        let k = entity_sdk_builds_handler::kept_at(&host_pid, at, &run).unwrap();
        assert!(
            k.starts_with(&format!("{group}runs/")),
            "{}: kept at {k}",
            step.step
        );
        assert!(
            kept.contains(&k),
            "{} is read at {k}, which is not where it is kept",
            step.step
        );
        let name = k.rsplit('/').next().unwrap();
        let outside: Vec<&String> = kept
            .iter()
            .filter(|p| p.ends_with(name) && !p.starts_with(&group))
            .collect();
        assert!(
            outside.is_empty(),
            "{}: kept or indexed outside its group: {outside:?}",
            step.step
        );
    }

    // ── a repeat, and a key reused ──
    let again = build(&d, &host_pid, &host_pid, &demo(), &v, "k1")
        .await
        .expect("200");
    assert_eq!(again.id, started.id, "the same build");
    let other = Hash::compute("test", b"another version");
    refused_with(
        build(&d, &host_pid, &host_pid, &demo(), &other, "k1")
            .await
            .unwrap_err(),
        409,
        "another build",
    );
    assert_eq!(records(&host, &host_pid).await, 1);

    // ── a second build reuses both steps ──
    let second = build(&d, &host_pid, &host_pid, &demo(), &v, "k2")
        .await
        .expect("202");
    let mut done = None;
    for _ in 0..600 {
        let r = on_host(&host, &second.path(&host_pid)).await.unwrap();
        if r.state != State::Walking {
            done = Some(r);
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let done = done.expect("ended");
    assert_eq!(done.state, State::Ended);
    assert!(
        done.steps.iter().all(|s| s.state == StepState::Reused),
        "{:?}",
        done.steps
    );
    assert_eq!(
        entity_sdk_workload::client::runs(
            &hd,
            &host_pid,
            &entity_sdk_repos::build::instance_of(&host_pid, &demo(), Some("app"))
        )
        .await
        .unwrap()
        .len(),
        1,
        "nothing ran again"
    );
}

/// ⭐ **A build still `walking` when the host starts is ended `failed`**, saying why: its walk lived
/// in the process that stopped. One already ended is left as it is.
///
/// Falsify: `install_on` not calling `fail_interrupted` ⇒ the record still reads `walking`, RED.
#[tokio::test(flavor = "multi_thread")]
async fn a_build_walking_when_the_host_starts_is_ended_failed() {
    let host = peer(0x76, &MemoryTransportRegistry::new(), vec![]);
    let host_pid = pid(0x76);
    let record = |id: &str, state: State| Started {
        id: id.into(),
        repository: format!("/{host_pid}/app/repos/demo"),
        subject: entity_sdk_repos::kept::subject_of(&host_pid, &demo()),
        version: Hash::compute("test", b"v"),
        key: id.into(),
        by: host_pid.clone(),
        started_at: 1,
        state,
        why: None,
        steps: vec![
            entity_sdk_builds_handler::Step {
                step: "fetch".into(),
                state: StepState::Running,
                run: Some("/x/run".into()),
                why: None,
            },
            entity_sdk_builds_handler::Step {
                step: "app".into(),
                state: StepState::Pending,
                run: None,
                why: None,
            },
        ],
        asked: None,
        plans: Default::default(),
        plan_runs: Default::default(),
    };
    for (id, state) in [("walking", State::Walking), ("ended", State::Ended)] {
        let r = record(id, state);
        host.store()
            .put_async(&r.path(&host_pid), r.to_entity().unwrap())
            .await
            .unwrap();
    }
    let _builds = install_on(&host, &host_pid).await.expect("app/builds");
    let w = on_host(&host, &record("walking", State::Walking).path(&host_pid))
        .await
        .unwrap();
    assert_eq!(w.state, State::Failed);
    assert!(
        w.why.as_deref().unwrap_or_default().contains("restarted"),
        "{w:?}"
    );
    assert_eq!(w.steps[0].state, StepState::Failed);
    assert_eq!(w.steps[1].state, StepState::Pending);
    let e = on_host(&host, &record("ended", State::Ended).path(&host_pid))
        .await
        .unwrap();
    assert_eq!(
        e,
        record("ended", State::Ended),
        "an ended build is left alone"
    );
}
