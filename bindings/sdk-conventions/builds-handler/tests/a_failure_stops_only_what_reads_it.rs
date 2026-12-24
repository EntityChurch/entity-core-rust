//! ⭐ **A failure stops only the steps that read it, and a build may name its steps** (BUILD-FILE 17.3,
//! 17.4; browser-rust `B-480` step 2; rows `BF-25`, `BF-26`). One file holds two chains, `deps` → `app`
//! and `deps-windows` → `windows`, as browser-rust's own does for Linux and Windows.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use entity_sdk::{PeerContext, PeerContextBuilder};
use entity_sdk_builds_handler::{build_steps, install_on, Started, State, StepState};
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_dispatch::op_error::OpError;
use entity_sdk_repos::build::BUILD_FILE;
use entity_sdk_repos::dir::{create_from_dir, sync_dir, Synced};
use entity_sdk_repos::records::{BranchName, Repo, RepoId};
use entity_sdk_workload::records::{
    Environment, Isolation, Mount, MountDir, Resources, RunnerRecord, Stack,
};
use entity_sdk_workload::{Cancel, Described, Driver, EndedBy, RunEnd, RunSpec, Supervisor};

const DIGEST: &str = "sha256:3333333333333333333333333333333333333333333333333333333333333333";

/// Runs `sh <step>`: exits 1 for a step named in `failing`, else 0 and writes `out/done`. Every
/// step it ran is counted in `ran`.
#[derive(Default, Clone)]
struct Scripted {
    failing: Arc<Mutex<BTreeSet<String>>>,
    ran: Arc<Mutex<Vec<String>>>,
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
    async fn run(&self, spec: RunSpec, _cancel: Arc<Cancel>) -> RunEnd {
        std::fs::write(&spec.log_path, b"").unwrap();
        let step = spec.stack.command.last().cloned().unwrap_or_default();
        if step != "/bin/true" {
            self.ran.lock().unwrap().push(step.clone());
        }
        if self.failing.lock().unwrap().contains(&step) {
            return RunEnd::Ended {
                exit_code: Some(1),
                ended_by: EndedBy::Payload,
                reason: None,
            };
        }
        if let Some(out) = spec.mounts.get("out") {
            std::fs::write(out.join("done"), step.as_bytes()).unwrap();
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
            env: Default::default(),
            workdir: None,
            mounts: [(
                "out".to_string(),
                Mount {
                    dir: MountDir::Out,
                    at: "/out".into(),
                    is_file: false,
                },
            )]
            .into(),
        })
    }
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
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("builds-keep-going-{name}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Two chains: `deps` → `app`, `deps-windows` → `windows`. `app_extra` is added to `app`.
fn two_chains(app_extra: &str) -> String {
    let step = |name: &str, extra: &str| {
        format!(
            "[steps.{name}]\ncommand = [\"sh\", \"{name}\"]\n{extra}\n\
             [steps.{name}.environment.container]\noci = \"{DIGEST}\"\n\
             [steps.{name}.mounts.src]\ndir = \"in\"\nat = \"/in/src\"\n\
             [steps.{name}.mounts.out]\ndir = \"out\"\nat = \"/out\"\n"
        )
    };
    let reads = |name: &str, from: &str| {
        format!(
            "[steps.{name}.mounts.deps]\ndir = \"in\"\nat = \"/in/deps\"\n\
             [steps.{name}.inputs.deps]\nstep = \"{from}\"\n"
        )
    };
    format!(
        "{}{}{}{}{}{}{app_extra}",
        step("deps", "network = true"),
        step("app", ""),
        reads("app", "deps"),
        step("deps-windows", "network = true"),
        step("windows", ""),
        reads("windows", "deps-windows"),
    )
}

async fn walked(host: &Arc<PeerContext>, at: &str) -> Started {
    for _ in 0..600 {
        if let Some(e) = host.store().load(at).await.unwrap() {
            let r = Started::from_entity(&e).unwrap();
            if r.state != State::Walking {
                return r;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let last = host
        .store()
        .load(at)
        .await
        .unwrap()
        .map(|e| Started::from_entity(&e).unwrap());
    panic!("the build at {at} never ended: {last:?}")
}

fn state(r: &Started, step: &str) -> (StepState, Option<String>) {
    let s = r
        .steps
        .iter()
        .find(|s| s.step == step)
        .unwrap_or_else(|| panic!("no step {step} in {r:?}"));
    (s.state, s.why.clone())
}

/// Holds `version` as B holds each version it offers to build (REPOS 13g.3).
async fn hold(host: &Arc<PeerContext>, version: &entity_hash::Hash) {
    let d = DispatchHandle::Direct(host.clone());
    let files = entity_sdk_repos::bundle::version_files(&d, version)
        .await
        .unwrap();
    entity_sdk_workload::bundle::hold(
        host,
        &entity_sdk_workload::bundle::Bundle {
            name: files.bundle,
            entries: files.entries,
            report: Vec::new(),
        },
    )
    .await
    .unwrap();
}

/// ⭐ **`BF-25`.** `deps` fails: `deps-windows` and `windows` run and end `ran`, `app` is `not-run`
/// naming `deps`, and the build ends `failed` naming `deps` and not `windows`. A second build once
/// `deps` succeeds reuses the Windows chain and runs only the Linux one.
///
/// ⭐ **`BF-26`.** `steps = ["windows"]` of a file whose `app` reads a repository the host does not
/// hold: the build runs `deps-windows` and `windows` and no other, is not refused for `app`'s input,
/// and its record names `["windows"]` as asked. The whole file is refused for that input; the same key
/// with `steps = ["app"]` is refused `409`; `steps = ["nope"]` is refused `400` naming it, with nothing
/// written.
///
/// Falsify (each measured RED): the walk returning at the first failure ⇒ `windows` is `pending`;
/// `prepare_steps_of` resolving every step's pins ⇒ the windows build is refused for `linux-only`;
/// the key's repeat check ignoring `steps` ⇒ the `app` repeat answers `200`.
#[tokio::test(flavor = "multi_thread")]
async fn one_platform_failing_leaves_the_other_built_and_a_build_may_name_its_steps() {
    let host = Arc::new(
        PeerContextBuilder::new()
            .keypair(entity_crypto::Keypair::from_seed([0xa5; 32]))
            .build()
            .unwrap(),
    );
    host.start_engines();
    let me = host.peer_id().to_string();
    let runner = Scripted::default();
    let dir = scratch("host");
    let sup = Supervisor::new(&host, Arc::new(runner.clone()), dir.join("runs"));
    sup.probe(Resources::default(), None).await.expect("probe");
    let _workload = entity_sdk_workload::install_on(&host, sup).await.unwrap();
    let _builds = install_on(&host, &me).await.expect("app/builds");
    let d = DispatchHandle::Direct(host.clone());

    let src = scratch("src");
    std::fs::write(src.join("main.c"), b"int main(){}").unwrap();
    std::fs::create_dir_all(src.join(".entity")).unwrap();
    std::fs::write(src.join(BUILD_FILE), two_chains("")).unwrap();
    let v = create_from_dir(&host, &demo(), &src, Some("two chains"), 1)
        .await
        .expect("created")
        .committed
        .version;
    hold(&host, &v).await;

    // BF-25: `deps` fails, and the Windows chain is built anyway.
    runner.failing.lock().unwrap().insert("deps".into());
    let s = build_steps(&d, &me, &me, &demo(), &v, "k1", None)
        .await
        .expect("accepted");
    let r = walked(&host, &s.path(&me)).await;
    assert_eq!(r.state, State::Failed);
    assert_eq!(state(&r, "deps").0, StepState::Failed);
    let (app, why) = state(&r, "app");
    assert_eq!(app, StepState::NotRun, "{r:?}");
    assert!(why.unwrap().contains("`deps`"));
    assert_eq!(state(&r, "deps-windows").0, StepState::Ran);
    assert_eq!(
        state(&r, "windows").0,
        StepState::Ran,
        "the other platform is built"
    );
    let why = r.why.clone().unwrap();
    assert!(
        why.contains("`deps`") && !why.contains("`windows`"),
        "{why}"
    );
    assert_eq!(r.asked, None);

    // …and once `deps` succeeds, only the Linux chain runs: the Windows one is reused.
    runner.failing.lock().unwrap().clear();
    runner.ran.lock().unwrap().clear();
    let s = build_steps(&d, &me, &me, &demo(), &v, "k2", None)
        .await
        .expect("accepted");
    let r = walked(&host, &s.path(&me)).await;
    assert_eq!(r.state, State::Ended, "{r:?}");
    assert_eq!(
        (state(&r, "deps-windows").0, state(&r, "windows").0),
        (StepState::Reused, StepState::Reused)
    );
    assert_eq!(
        *runner.ran.lock().unwrap(),
        vec!["deps".to_string(), "app".to_string()]
    );
    // D4: one plan (a file with no `[deliver]` is one target, `""`), bound before the walk, and one plan run.
    assert_eq!(r.plans.keys().collect::<Vec<_>>(), vec![""], "{r:?}");
    let h = entity_sdk_repos::kept::subject_of(&me, &demo());
    let plan_at = entity_sdk_repos::plan::plan_path(&me, &h, &r.plans[""]);
    let plan = host
        .store()
        .load(&plan_at)
        .await
        .unwrap()
        .expect("the plan is bound by its hash");
    assert_eq!(plan.content_hash, r.plans[""]);
    let run_at = &r.plan_runs[""];
    assert!(run_at.contains("/plan-runs/"), "{run_at}");
    assert!(
        host.store().load(run_at).await.unwrap().is_some(),
        "the plan run is written"
    );

    // BF-26: `app` now reads a repository this host does not hold.
    std::fs::write(
        src.join(BUILD_FILE),
        two_chains(
            "[steps.app.mounts.lib]\ndir = \"in\"\nat = \"/in/lib\"\n\
             [steps.app.inputs.lib]\nrepository = \"linux-only\"\n",
        ),
    )
    .unwrap();
    let v2 = match sync_dir(&host, &demo(), &src, Some("app reads linux-only"), 2)
        .await
        .unwrap()
    {
        Synced::Committed(c) => c.committed.version,
        other => panic!("a new version, not {other:?}"),
    };
    hold(&host, &v2).await;
    match build_steps(&d, &me, &me, &demo(), &v2, "k3", None).await {
        Err(e) => assert!(e.to_string().contains("linux-only"), "{e}"),
        Ok(s) => panic!("the whole file needs `linux-only`, not {s:?}"),
    }
    runner.ran.lock().unwrap().clear();
    let windows = ["windows".to_string()];
    let s = build_steps(&d, &me, &me, &demo(), &v2, "k4", Some(&windows))
        .await
        .expect("accepted");
    let r = walked(&host, &s.path(&me)).await;
    assert_eq!(r.state, State::Ended, "{r:?}");
    let names: Vec<&str> = r.steps.iter().map(|s| s.step.as_str()).collect();
    assert_eq!(
        names,
        vec!["deps-windows", "windows"],
        "only what `windows` reads"
    );
    assert_eq!(
        r.asked,
        Some(windows.to_vec()),
        "the steps asked are the request"
    );
    assert_eq!(
        r.plans.keys().collect::<Vec<_>>(),
        vec!["windows"],
        "a step asked is its own target (D4a)"
    );
    assert_eq!(
        runner.ran.lock().unwrap().len(),
        2,
        "a new version: both run"
    );

    let app = ["app".to_string()];
    match build_steps(&d, &me, &me, &demo(), &v2, "k4", Some(&app)).await {
        Err(OpError::Answered { status, .. }) => assert_eq!(status, 409),
        other => panic!("one key, other steps: refused 409, not {other:?}"),
    }
    let nope = ["nope".to_string()];
    match build_steps(&d, &me, &me, &demo(), &v2, "k5", Some(&nope)).await {
        Err(e) => assert!(e.to_string().contains("`nope`"), "{e}"),
        Ok(s) => panic!("no step `nope`, not {s:?}"),
    }
    let at = entity_sdk_builds_handler::started_path(
        &me,
        &entity_sdk_repos::kept::subject_of(&me, &demo()),
        &entity_sdk_builds_handler::record::started_id(&me, "k5"),
    );
    assert!(
        host.store().load(&at).await.unwrap().is_none(),
        "nothing written for `nope`"
    );
}
