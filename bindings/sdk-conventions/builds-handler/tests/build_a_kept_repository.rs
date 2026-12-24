//! ⭐⭐ **A host builds a repository it keeps for its publisher** (browser-rust `B-408`; keeping §8.5;
//! ours `-18-c` AR-18c-1). The operator, 12-18: *"you clone the repository. The build should come with
//! it. You can kick off a build."*
//!
//! The publisher has a repository whose version carries a two-step build file. The keeper keeps it
//! through `app/keep` (one pass of the `repository` kind), and is asked to build it with `build` naming
//! the record's absolute path (BUILD-FILE Am. 6 §15.2). Rows: `BF-21` — the keeper walks both steps to
//! `ended` on its own runner, from the copy it holds with no link to the publisher, filed under the
//! repository's `{H}`, and nothing is written in the publisher's namespace; `BF-20` — the keeper's OWN
//! repository with the same id and the same files is another `{H}`: its build reuses none of the
//! kept one's runs, and a caller granted `build` over one `{H}` cannot start the other's; a repository
//! the keeper does not hold is refused `404`.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use entity_capability::GrantEntry;
use entity_peer::transport::{Connector, MemoryConnector, MemoryListener, MemoryTransportRegistry};
use entity_peer::PeerConfig;
use entity_sdk::{PeerContext, PeerContextBuilder};
use entity_sdk_builds_handler::{build, build_grants, install_on, Started, State, StepState};
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_dispatch::op_error::OpError;
use entity_sdk_repos::build::BUILD_FILE;
use entity_sdk_repos::dir::create_from_dir;
use entity_sdk_repos::records::{BranchName, Repo, RepoId};
use entity_sdk_repos::serve;
use entity_sdk_workload::records::{
    Environment, Isolation, Mount, MountDir, Resources, RunnerRecord, Stack,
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
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("builds-kept-{name}"));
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

/// Read the record until it ends.
async fn ended(host: &Arc<PeerContext>, at: &str) -> Started {
    for _ in 0..400 {
        if let Some(r) = on_host(host, at).await {
            if r.state != State::Walking {
                return r;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("the build at {at} never ended")
}

fn listen(ctx: &Arc<PeerContext>, on: &Arc<MemoryTransportRegistry>) {
    let listener = MemoryListener::bind(ctx.peer_id().to_string(), on.clone()).unwrap();
    let serving = ctx.serve(listener);
    tokio::spawn(async move {
        let _ = serving.await;
    });
}

/// ⭐⭐ See the module doc.
///
/// Falsify: `build` reading the repository from the host's own records only ⇒ `404`, RED; the kept
/// version not held as a bundle ⇒ the first step fails at its input, RED.
#[tokio::test(flavor = "multi_thread")]
async fn a_host_builds_a_repository_it_keeps_from_the_copy_it_holds() {
    let (to_author, to_keeper) = (
        MemoryTransportRegistry::new(),
        MemoryTransportRegistry::new(),
    );
    let (author_seed, keeper_seed, caller_seed) = (0x91, 0x92, 0x93);
    let author_pid = pid(author_seed);
    let h_kept = entity_sdk_repos::kept::subject_of(&author_pid, &demo());
    let reads: Vec<GrantEntry> = serve::read_grants(&author_pid, &demo());
    let author = peer(author_seed, &to_keeper, vec![(pid(keeper_seed), reads)]);
    let _repos = serve::install_on(&author, &author_pid)
        .await
        .expect("app/repos");
    listen(&author, &to_author);
    let src = scratch("author-src");
    std::fs::write(src.join("main.c"), b"int main(){}").unwrap();
    std::fs::create_dir_all(src.join(".entity")).unwrap();
    std::fs::write(src.join(BUILD_FILE), build_file()).unwrap();
    let v = create_from_dir(&author, &demo(), &src, Some("two steps"), 1)
        .await
        .expect("created")
        .committed
        .version;

    // The keeper: a runner, `app/builds`, `app/keep` with the repository kind. A caller holds `build`
    // over the kept repository's `{H}` only.
    let keeper = peer(
        keeper_seed,
        &to_author,
        vec![(
            pid(caller_seed),
            build_grants(&pid(keeper_seed), Some(&h_kept)),
        )],
    );
    let keeper_pid = keeper.peer_id().to_string();
    let dir = scratch("keeper");
    let sup = Supervisor::new(&keeper, Arc::new(Scripted), dir.join("runs"));
    sup.probe(Resources::default(), None).await.expect("probe");
    let _workload = entity_sdk_workload::install_on(&keeper, sup).await.unwrap();
    let _builds = install_on(&keeper, &keeper_pid).await.expect("app/builds");
    let _keep = entity_sdk_keep::install_on(&keeper, vec![entity_sdk_repos::kept::rule()], None)
        .await
        .unwrap();
    let d = DispatchHandle::Direct(keeper.clone());

    // Clone: keep it, and one pass holds it.
    keeper
        .connect_to(&format!("memory://{author_pid}"))
        .await
        .expect("reaches the author");
    entity_sdk_repos::kept::ask_to_keep(&d, &keeper_pid, &author_pid, &demo(), None)
        .await
        .expect("kept");
    let kept = entity_sdk_repos::kept::keep_current(
        &d,
        &author_pid,
        &demo().id,
        entity_sdk_repos::kept::Leg::Live { open_only: false },
    )
    .await
    .expect("one pass");
    assert_eq!(kept.version, v, "the publisher's version, by hash");

    // ── BF-21: build it here, by the record's absolute path, with no link to the publisher ──
    keeper.disconnect(&author_pid);
    let started = build(&d, &keeper_pid, &author_pid, &demo(), &v, "k1")
        .await
        .expect("the build is accepted");
    assert_eq!(started.repository, format!("/{author_pid}/app/repos/demo"));
    assert_eq!(
        started.subject, h_kept,
        "filed under the kept prefix's {{H}}"
    );
    let at = started.path(&keeper_pid);
    assert!(at.starts_with(&format!("/{keeper_pid}/app/builds/{h_kept}/started/")));
    let done = ended(&keeper, &at).await;
    assert_eq!(done.state, State::Ended, "{:?}", done.why);
    assert_eq!(done.version, v);
    assert_eq!(done.steps.len(), 2);
    assert!(
        keeper
            .store()
            .list_entities_async(&format!("/{author_pid}/app/builds/"))
            .await
            .unwrap()
            .is_empty(),
        "nothing written in the publisher's namespace"
    );

    // ── BF-20: the keeper's own `demo`, the same files, is another `{H}` ──
    let own_v = create_from_dir(&keeper, &demo(), &src, Some("two steps"), 1)
        .await
        .expect("created")
        .committed
        .version;
    let h_own = entity_sdk_repos::kept::subject_of(&keeper_pid, &demo());
    assert_ne!(h_own, h_kept);
    let own = build(&d, &keeper_pid, &keeper_pid, &demo(), &own_v, "k2")
        .await
        .expect("the build is accepted");
    assert_eq!(own.subject, h_own);
    let own_done = ended(&keeper, &own.path(&keeper_pid)).await;
    assert_eq!(own_done.state, State::Ended, "{:?}", own_done.why);
    assert!(
        own_done.steps.iter().all(|s| s.state == StepState::Ran),
        "no run of the kept repository's build is reused for this one: {:?}",
        own_done.steps
    );

    // A caller granted `build` over the kept `{H}` reaches the host's door for it (and is refused
    // there, holding nothing more), and is refused before it for the keeper's own `{H}`.
    let to_keeper2 = MemoryTransportRegistry::new();
    listen(&keeper, &to_keeper2);
    let caller = peer(caller_seed, &to_keeper2, vec![]);
    caller
        .connect_to(&format!("memory://{keeper_pid}"))
        .await
        .expect("reaches the keeper");
    let cd = DispatchHandle::Direct(caller.clone());
    match build(&cd, &keeper_pid, &author_pid, &demo(), &v, "c1").await {
        Err(OpError::Answered {
            status: 403,
            message: Some(m),
            ..
        }) => assert!(m.contains("may not read"), "the host's door: {m}"),
        other => panic!("expected the host's 403, got {other:?}"),
    }
    match build(&cd, &keeper_pid, &keeper_pid, &demo(), &own_v, "c2").await {
        Err(OpError::Answered {
            status: 403,
            message,
            ..
        }) => assert!(
            !message.unwrap_or_default().contains("may not read"),
            "refused before the host's door"
        ),
        other => panic!("expected 403, got {other:?}"),
    }

    // A repository the keeper does not hold is refused, and nothing is written.
    let other = Repo {
        id: RepoId::new("other").unwrap(),
        ..demo()
    };
    match build(&d, &keeper_pid, &author_pid, &other, &v, "k3").await {
        Err(OpError::Answered { status: 404, .. }) => {}
        other => panic!("expected 404, got {other:?}"),
    }
}
