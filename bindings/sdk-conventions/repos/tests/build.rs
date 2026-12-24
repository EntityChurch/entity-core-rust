//! ⭐ **Building a version: read, then supply** (arch `-16-b` BR-16b-1; WORKLOAD Am. 10 §18.1): a second
//! peer reads a repository's `.entity/build.toml` at a version through the file's path, and applies a
//! build of the version's bundle on the repository's peer, supplying the description and the stack.
//! The host held neither, and holds the version's bundle as B does (`hold`). A scripted driver runs.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use ciborium::Value;
use entity_capability::{GrantEntry, IdScope, PathScope};
use entity_peer::transport::{Connector, MemoryConnector, MemoryListener, MemoryTransportRegistry};
use entity_peer::PeerConfig;
use entity_sdk::{PeerContext, PeerContextBuilder};
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_repos::build::{self, BuildError, BUILD_FILE};
use entity_sdk_repos::dir::create_from_dir;
use entity_sdk_repos::records::*;
use entity_sdk_repos::serve;
use entity_sdk_workload::records::{
    Environment, Isolation, Mount, MountDir, Resources, RunnerRecord, Stack, KIND_CONTAINER_STACK,
};
use entity_sdk_workload::{Cancel, Described, Driver, EndedBy, RunEnd, RunSpec, Supervisor};

const DIGEST: &str = "sha256:3333333333333333333333333333333333333333333333333333333333333333";

/// Exits 0 and writes `out/done`.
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

/// The repository's read grants, and `apply` of a `container-stack` with the reads of its runs and
/// the bundles it holds: what B grants the person's page (`manager_grant`).
fn builder_grants(host: &str, repo: &Repo) -> Vec<GrantEntry> {
    let mut apply = entry(
        "host/workload",
        &["apply", "stop"],
        vec![format!("/{host}/host/workload/*")],
    );
    apply.allowances = Some(BTreeMap::from([(
        "payload_kinds".to_string(),
        Value::Array(vec![Value::Text(KIND_CONTAINER_STACK.into())]),
    )]));
    let mut out = serve::read_grants(host, repo);
    out.push(apply);
    out.push(entry(
        "system/tree",
        &["get"],
        vec![
            format!("/{host}/host/workload/*"),
            format!("/{host}/app/file-bundle/held/*"),
        ],
    ));
    out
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
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("repos-build-{name}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

const BUILD_TOML: &str = "command = [\"make\", \"dist\"]\n\
    [environment.container]\noci = \"sha256:3333333333333333333333333333333333333333333333333333333333333333\"\n\
    [mounts.src]\ndir = \"in\"\nat = \"/in/src\"\n\
    [mounts.out]\ndir = \"out\"\nat = \"/out\"\n";

/// ⭐ The version is built on its peer from its build file, supplied by the caller, and the run is
/// handed the version's bundle. A version without the file is refused before anything is sent.
///
/// Falsify: `start` supplying nothing (`supplied: Vec::new()`) ⇒ the host answers `404` (17.1).
#[tokio::test(flavor = "multi_thread")]
async fn a_version_is_built_on_its_peer_from_the_build_file_it_holds() {
    let (to_host, back) = (
        MemoryTransportRegistry::new(),
        MemoryTransportRegistry::new(),
    );
    let (host_seed, builder_seed) = (0x61, 0x62);
    let host_pid = pid(host_seed);
    let host = peer(
        host_seed,
        &back,
        vec![(pid(builder_seed), builder_grants(&host_pid, &demo()))],
    );
    let _served = serve::install_on(&host, &host_pid)
        .await
        .expect("app/repos");
    let dir = scratch("host");
    let sup = Supervisor::new(&host, Arc::new(Scripted), dir.join("runs"));
    sup.probe(Resources::default(), None).await.expect("probe");
    let _installed = entity_sdk_workload::install_on(&host, sup).await.unwrap();
    let listener = MemoryListener::bind(host_pid.clone(), to_host.clone()).unwrap();
    let serving = host.serve(listener);
    tokio::spawn(async move {
        let _ = serving.await;
    });

    // Version 1 has no build file; version 2 does.
    let src = scratch("src");
    std::fs::write(src.join("main.c"), b"int main(){}").unwrap();
    let first = create_from_dir(&host, &demo(), &src, Some("first"), 1)
        .await
        .expect("created");
    std::fs::create_dir_all(src.join(".entity")).unwrap();
    std::fs::write(src.join(BUILD_FILE), BUILD_TOML).unwrap();
    let second = entity_sdk_repos::dir::sync_dir(&host, &demo(), &src, Some("build it"), 2)
        .await
        .expect("committed");
    let v2 = match second {
        entity_sdk_repos::dir::Synced::Committed(c) => c.committed.version,
        other => panic!("a new version, not {other:?}"),
    };
    // B holds each version it offers to build (REPOS 13g.3).
    let hd = DispatchHandle::Direct(host.clone());
    let files = entity_sdk_repos::bundle::version_files(&hd, &v2)
        .await
        .unwrap();
    let bundle = entity_sdk_workload::bundle::Bundle {
        name: files.bundle,
        entries: files.entries,
        report: Vec::new(),
    };
    entity_sdk_workload::bundle::hold(&host, &bundle)
        .await
        .unwrap();

    let builder = peer(builder_seed, &to_host, vec![]);
    builder
        .connect_to(&format!("memory://{host_pid}"))
        .await
        .expect("reaches the host");
    let d = DispatchHandle::Direct(builder.clone());

    let none = build::start(&d, &host_pid, &demo(), &first.committed.version, "k0")
        .await
        .expect_err("no build file in the first version");
    assert!(matches!(none, BuildError::NoBuildFile), "{none}");

    let s = build::start(&d, &host_pid, &demo(), &v2, "k1")
        .await
        .expect("WL-31 by a repository: read here, supplied, applied there");
    assert_eq!(s.bundle, bundle.name, "the version's bundle is the input");
    assert!(!s.applied.repeated);
    let one = entity_sdk_repos::build::instance_of(&host_pid, &demo(), None);
    assert_eq!(
        s.applied.name, one,
        "the instance is the repository's {{H}}"
    );
    assert!(s
        .run_path
        .starts_with(&format!("/{host_pid}/host/workload/{one}/runs/")));
    let mut ended = None;
    for _ in 0..400 {
        let runs = entity_sdk_workload::client::runs(
            &d,
            &host_pid,
            &entity_sdk_repos::build::instance_of(&host_pid, &demo(), None),
        )
        .await
        .unwrap();
        if let Some((_, r)) = runs.into_iter().find(|(_, r)| r.id == s.applied.run) {
            if r.state == "ended" {
                ended = Some(r);
                break;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let run = ended.expect("the run ended");
    assert_eq!(run.exit_code, Some(0));
    assert_eq!(run.inputs.get("src"), Some(&bundle.name));

    // ⭐ The run's input, read back as the version it was: the instance names the repository, the
    // input its bundle. An older version is found past the newest; a bundle no version has is not,
    // and neither is one past `look_at`.
    // Falsify: comparing the version hash with the bundle name ⇒ `None`, RED.
    let found = build::version_of(&d, &host_pid, &demo(), &run.inputs["src"], 10)
        .await
        .expect("the log reads")
        .expect("a version names the input");
    assert_eq!(found.version, v2);
    assert!(found.commit.is_some(), "with what its commit record says");
    let v1_bundle = entity_sdk_repos::bundle::version_files(&hd, &first.committed.version)
        .await
        .unwrap()
        .bundle;
    let older = build::version_of(&d, &host_pid, &demo(), &v1_bundle, 10)
        .await
        .unwrap()
        .expect("the older version");
    assert_eq!(older.version, first.committed.version);
    assert!(
        build::version_of(&d, &host_pid, &demo(), &v1_bundle, 1)
            .await
            .unwrap()
            .is_none(),
        "looked at the newest only"
    );
    // The same, from the run's own facts, as a Builds window asks: its instance names the repository.
    // Falsify: reading the repository by the input instead of the instance ⇒ NotARepository, RED.
    match &build::built_from(&d, &host_pid, &s.applied.name, &run.inputs, 10)
        .await
        .unwrap()["src"]
    {
        build::BuiltFrom::Version { repo, entry } => {
            assert_eq!(entry.version, v2);
            assert_eq!(repo.as_str(), "demo");
        }
        other => panic!("the version, not {other:?}"),
    }
    let nobody = entity_hash::Hash::compute("test", b"no version");
    assert!(build::version_of(&d, &host_pid, &demo(), &nobody, 10)
        .await
        .unwrap()
        .is_none());
    let handed = BTreeMap::from([("src".to_string(), nobody)]);
    assert_eq!(
        build::built_from(
            &d,
            &host_pid,
            &entity_sdk_repos::build::instance_of(&host_pid, &demo(), None),
            &handed,
            10
        )
        .await
        .unwrap()["src"],
        build::BuiltFrom::NotFound {
            repo: RepoId::new("demo").unwrap()
        }
    );
    assert_eq!(
        build::built_from(&d, &host_pid, "no-such-repo", &run.inputs, 10)
            .await
            .unwrap()["src"],
        build::BuiltFrom::NotARepository,
        "an instance that names no repository"
    );
}

fn lib() -> Repo {
    Repo {
        id: RepoId::new("lib").unwrap(),
        name: "Lib".into(),
        prefix: "src/lib/".into(),
        ..demo()
    }
}

/// Holds `version` of `repo` on `host` as B does for each version it offers to build (REPOS 13g.3).
async fn hold(host: &Arc<PeerContext>, version: &entity_hash::Hash) -> entity_hash::Hash {
    let hd = DispatchHandle::Direct(host.clone());
    let files = entity_sdk_repos::bundle::version_files(&hd, version)
        .await
        .unwrap();
    let bundle = entity_sdk_workload::bundle::Bundle {
        name: files.bundle,
        entries: files.entries,
        report: Vec::new(),
    };
    entity_sdk_workload::bundle::hold(host, &bundle)
        .await
        .unwrap();
    bundle.name
}

/// ⭐ **A build of several sources** (B-381): the build file binds a second `in` mount to another
/// repository on the host; the caller reads that repository's head there and hands its bundle by name
/// beside the version's, and the run is read back as both versions. A binding to a repository the
/// host does not have is refused before anything is sent, naming the mount.
///
/// Falsify: `start` dropping `others` from the request's inputs ⇒ the host refuses the apply (an `in`
/// mount with no input), RED; `built_from` skipping the build file ⇒ `lib` reads `NotARepository`, RED.
#[tokio::test(flavor = "multi_thread")]
async fn a_build_file_names_another_repository_as_an_input() {
    let (to_host, back) = (
        MemoryTransportRegistry::new(),
        MemoryTransportRegistry::new(),
    );
    let (host_seed, builder_seed) = (0x63, 0x64);
    let host_pid = pid(host_seed);
    let mut grants = builder_grants(&host_pid, &demo());
    grants.extend(serve::read_grants(&host_pid, &lib()));
    let host = peer(host_seed, &back, vec![(pid(builder_seed), grants)]);
    let _served = serve::install_on(&host, &host_pid)
        .await
        .expect("app/repos");
    let dir = scratch("several");
    let sup = Supervisor::new(&host, Arc::new(Scripted), dir.join("runs"));
    sup.probe(Resources::default(), None).await.expect("probe");
    let _installed = entity_sdk_workload::install_on(&host, sup).await.unwrap();
    let listener = MemoryListener::bind(host_pid.clone(), to_host.clone()).unwrap();
    let serving = host.serve(listener);
    tokio::spawn(async move {
        let _ = serving.await;
    });

    let lib_src = scratch("several-lib");
    std::fs::write(lib_src.join("lib.rs"), b"pub fn f() {}").unwrap();
    let lib_v = create_from_dir(&host, &lib(), &lib_src, Some("lib"), 1)
        .await
        .expect("lib created")
        .committed
        .version;
    let lib_bundle = hold(&host, &lib_v).await;

    let toml = |repo: &str| {
        format!(
            "{BUILD_TOML}[mounts.lib]\ndir = \"in\"\nat = \"/in/lib\"\n\
             [inputs.lib]\nrepository = \"{repo}\"\n"
        )
    };
    let src = scratch("several-src");
    std::fs::write(src.join("main.c"), b"int main(){}").unwrap();
    std::fs::create_dir_all(src.join(".entity")).unwrap();
    std::fs::write(src.join(BUILD_FILE), toml("lib")).unwrap();
    let v1 = create_from_dir(&host, &demo(), &src, Some("with lib"), 1)
        .await
        .expect("created")
        .committed
        .version;
    let demo_bundle = hold(&host, &v1).await;
    std::fs::write(src.join(BUILD_FILE), toml("missing")).unwrap();
    let v2 = match entity_sdk_repos::dir::sync_dir(&host, &demo(), &src, Some("no such"), 2)
        .await
        .expect("committed")
    {
        entity_sdk_repos::dir::Synced::Committed(c) => c.committed.version,
        other => panic!("a new version, not {other:?}"),
    };

    let builder = peer(builder_seed, &to_host, vec![]);
    builder
        .connect_to(&format!("memory://{host_pid}"))
        .await
        .expect("reaches the host");
    let d = DispatchHandle::Direct(builder.clone());

    match build::start(&d, &host_pid, &demo(), &v2, "k0").await {
        Err(BuildError::Input(mount, why)) => {
            assert_eq!(mount, "lib");
            assert!(why.contains("missing"), "{why}");
        }
        other => panic!("refused naming the input, not {other:?}"),
    }

    let s = build::start(&d, &host_pid, &demo(), &v1, "k1")
        .await
        .expect("both sources handed");
    assert_eq!(s.bundle, demo_bundle);
    let other = &s.others["lib"];
    assert_eq!(
        (other.repo.as_str(), other.version, other.bundle),
        ("lib", lib_v, lib_bundle)
    );

    let mut ended = None;
    for _ in 0..400 {
        let runs = entity_sdk_workload::client::runs(
            &d,
            &host_pid,
            &entity_sdk_repos::build::instance_of(&host_pid, &demo(), None),
        )
        .await
        .unwrap();
        if let Some((_, r)) = runs.into_iter().find(|(_, r)| r.id == s.applied.run) {
            if r.state == "ended" {
                ended = Some(r);
                break;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let run = ended.expect("the run ended");
    assert_eq!(run.exit_code, Some(0));
    assert_eq!(
        run.inputs,
        BTreeMap::from([
            ("lib".to_string(), lib_bundle),
            ("src".to_string(), demo_bundle)
        ])
    );

    let read = build::built_from(
        &d,
        &host_pid,
        &entity_sdk_repos::build::instance_of(&host_pid, &demo(), None),
        &run.inputs,
        10,
    )
    .await
    .unwrap();
    match (&read["src"], &read["lib"]) {
        (
            build::BuiltFrom::Version { repo: a, entry: ea },
            build::BuiltFrom::Version { repo: b, entry: eb },
        ) => {
            assert_eq!((a.as_str(), ea.version), ("demo", v1));
            assert_eq!((b.as_str(), eb.version), ("lib", lib_v));
        }
        other => panic!("both versions, not {other:?}"),
    }
}

/// The run of `run_path` once ended (a test's bound: 4 s).
async fn ended_run(
    d: &DispatchHandle,
    host: &str,
    run_path: &str,
) -> entity_sdk_workload::records::Run {
    for _ in 0..400 {
        let r = entity_sdk_workload::client::read_run(d, host, run_path)
            .await
            .unwrap();
        if r.ended_at.is_some() {
            return r;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("{run_path} did not end");
}

/// ⭐⭐ **Steps chain** (B-381): a build file of two steps, `fetch` (given the network) and `app`,
/// whose `deps` input is `fetch`'s output. The walk runs `fetch`, waits for it, hands its output to
/// `app` by name; the run of `app` reads `deps` back as *the output of `fetch`, that run*. Pressed
/// again under a new key, both steps are found done and nothing runs.
///
/// Falsify: `start` not waiting on `fetch` (no `ended`) ⇒ it has no output yet and `app` is never
/// applied, RED; the reuse filter dropped ⇒ the second press starts two new runs, RED; `built_from`
/// skipping step inputs ⇒ `deps` reads `NotARepository`, RED; the host's entry without
/// `allowances.reach` ⇒ `fetch` is `403`, RED.
#[tokio::test(flavor = "multi_thread")]
async fn steps_chain_and_a_second_press_reuses_what_succeeded() {
    let (to_host, back) = (
        MemoryTransportRegistry::new(),
        MemoryTransportRegistry::new(),
    );
    let (host_seed, builder_seed) = (0x65, 0x66);
    let host_pid = pid(host_seed);
    let mut grants = builder_grants(&host_pid, &demo());
    for g in grants.iter_mut() {
        if let Some(a) = g.allowances.as_mut() {
            a.insert(
                "reach".to_string(),
                Value::Map(vec![(
                    Value::Text("connect".into()),
                    Value::Text("any".into()),
                )]),
            );
        }
    }
    let host = peer(host_seed, &back, vec![(pid(builder_seed), grants)]);
    let _served = serve::install_on(&host, &host_pid)
        .await
        .expect("app/repos");
    let dir = scratch("chain");
    let sup = Supervisor::new(&host, Arc::new(Scripted), dir.join("runs"));
    sup.probe(Resources::default(), None).await.expect("probe");
    let _installed = entity_sdk_workload::install_on(&host, sup).await.unwrap();
    let listener = MemoryListener::bind(host_pid.clone(), to_host.clone()).unwrap();
    let serving = host.serve(listener);
    tokio::spawn(async move {
        let _ = serving.await;
    });

    let step = |name: &str, extra: &str| {
        format!(
            "[steps.{name}]\ncommand = [\"sh\", \"x\"]\n{extra}\n\
             [steps.{name}.environment.container]\noci = \"{DIGEST}\"\n\
             [steps.{name}.mounts.src]\ndir = \"in\"\nat = \"/in/src\"\n\
             [steps.{name}.mounts.out]\ndir = \"out\"\nat = \"/out\"\n"
        )
    };
    let toml = format!(
        "{}{}[steps.app.mounts.deps]\ndir = \"in\"\nat = \"/in/deps\"\n\
         [steps.app.inputs.deps]\nstep = \"fetch\"\n",
        step("fetch", "network = true"),
        step("app", "")
    );
    let src = scratch("chain-src");
    std::fs::write(src.join("main.c"), b"int main(){}").unwrap();
    std::fs::create_dir_all(src.join(".entity")).unwrap();
    std::fs::write(src.join(BUILD_FILE), toml).unwrap();
    let v = create_from_dir(&host, &demo(), &src, Some("chain"), 1)
        .await
        .expect("created")
        .committed
        .version;
    let version_bundle = hold(&host, &v).await;

    let builder = peer(builder_seed, &to_host, vec![]);
    builder
        .connect_to(&format!("memory://{host_pid}"))
        .await
        .expect("reaches the host");
    let d = DispatchHandle::Direct(builder.clone());

    let s = build::start(&d, &host_pid, &demo(), &v, "k1")
        .await
        .expect("the chain walked");
    let (fetch_at, app_at) = (
        entity_sdk_repos::build::instance_of(&host_pid, &demo(), Some("fetch")),
        entity_sdk_repos::build::instance_of(&host_pid, &demo(), Some("app")),
    );
    let names: Vec<_> = s
        .steps
        .iter()
        .map(|r| (r.step.as_str(), r.instance.as_str(), r.reused))
        .collect();
    assert_eq!(
        names,
        vec![
            ("fetch", fetch_at.as_str(), false),
            ("app", app_at.as_str(), false)
        ],
        "fetch first, each under `{{H}}-{{step}}`"
    );
    let fetch = ended_run(&d, &host_pid, &s.steps[0].run_path).await;
    assert_eq!(fetch.exit_code, Some(0));
    let app = ended_run(&d, &host_pid, &s.steps[1].run_path).await;
    assert_eq!(app.exit_code, Some(0));
    assert_eq!(
        app.inputs,
        BTreeMap::from([
            ("deps".to_string(), fetch.outputs["out"]),
            ("src".to_string(), version_bundle),
        ]),
        "app is handed fetch's output and the version"
    );
    assert_eq!(
        s.run_path, s.steps[1].run_path,
        "the last step is the build's"
    );

    let read = build::built_from(&d, &host_pid, &app_at, &app.inputs, 10)
        .await
        .unwrap();
    match &read["src"] {
        build::BuiltFrom::Version { repo, entry } => {
            assert_eq!((repo.as_str(), entry.version), ("demo", v))
        }
        other => panic!("the version, not {other:?}"),
    }
    assert_eq!(
        read["deps"],
        build::BuiltFrom::StepOutput {
            step: "fetch".into(),
            run_path: Some(s.steps[0].run_path.clone()),
        }
    );

    let again = build::start(&d, &host_pid, &demo(), &v, "k2")
        .await
        .expect("pressed again");
    assert!(
        again.steps.iter().all(|r| r.reused),
        "both found done: {:?}",
        again.steps
    );
    assert_eq!(again.steps[0].run_path, s.steps[0].run_path);
    assert_eq!(
        entity_sdk_workload::client::runs(&d, &host_pid, &app_at)
            .await
            .unwrap()
            .len(),
        1,
        "nothing ran again"
    );
}
