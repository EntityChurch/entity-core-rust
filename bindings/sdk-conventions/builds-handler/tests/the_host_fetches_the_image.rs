//! ⭐ **Before a step, the host makes its image held** (RUNNER §2: the host fetches; the runner never
//! pulls), by the two roads of BUILD-FILE D3e; `install_with_images` hands the walk the host's fetch,
//! here a scripted one.
//!
//! - **A foreign image**, by digest, pulled from `[image] pull`: a caller whose grant does not give a
//!   build the network is refused at the step when the image must be fetched, and nothing is fetched
//!   or run; a caller whose grant does gets it pulled and the step runs on it; held, nothing is fetched.
//! - ⭐⭐ **An image the build makes is a step** (§5): a `native` image step reads only its recipe (`paths`
//!   of the version), and the step above it runs on **the digest its layout holds, whatever it is**:
//!   nothing written is compared. The plan keeps `{container: {step, output}}`. A second build, and a
//!   version that moves only another file, reuse the image step: the image is built again only when
//!   the recipe moves.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ciborium::Value;
use entity_capability::{GrantEntry, IdScope, PathScope};
use entity_hash::Hash;
use entity_peer::transport::{Connector, MemoryConnector, MemoryListener, MemoryTransportRegistry};
use entity_peer::PeerConfig;
use entity_sdk::{PeerContext, PeerContextBuilder};
use entity_sdk_builds_handler::{build, build_grants, install_with_images, Started, State};
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_repos::build::BUILD_FILE;
use entity_sdk_repos::dir::{commit_dir, create_from_dir};
use entity_sdk_repos::records::{BranchName, Repo, RepoId};
use entity_sdk_repos::serve;
use entity_sdk_workload::images::{Images, Loaded, Obtained};
use entity_sdk_workload::manifest::ImageFrom;
use entity_sdk_workload::records::{
    host_target, Environment, Isolation, Mount, MountDir, Resources, RunnerRecord, Stack,
    KIND_CONTAINER_STACK, KIND_NATIVE_STACK,
};
use entity_sdk_workload::{Cancel, Described, Driver, EndedBy, RunEnd, RunSpec, Supervisor};

const DIGEST: &str = "sha256:3333333333333333333333333333333333333333333333333333333333333333";
/// What this host's image step built: a digest no file writes.
const BUILT: &str = "sha256:4444444444444444444444444444444444444444444444444444444444444444";

/// Exits 0 and writes `out/done`; remembers the image each run was handed.
struct Scripted {
    ran_on: Arc<Mutex<Vec<String>>>,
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
        if let Environment::ContainerOci(d) = &spec.stack.environment {
            if spec.stack.command != ["/bin/true"] {
                self.ran_on.lock().unwrap().push(d.clone());
            }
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

/// The image step's runner: lists what its `ctx` was handed, and writes a "layout" to `out`.
struct ScriptedNative {
    handed: Arc<Mutex<Vec<Vec<String>>>>,
}

#[async_trait::async_trait]
impl Driver for ScriptedNative {
    fn environment_kind(&self) -> &'static str {
        "native"
    }
    async fn describe(&self) -> Result<Described, String> {
        Ok(Described {
            record: RunnerRecord {
                name: "host".into(),
                version: "1".into(),
                host_platform: host_target(),
            },
            arch: vec!["amd64".into()],
            system: host_target(),
        })
    }
    fn admit(&self, _stack: &Stack) -> Result<(), String> {
        Ok(())
    }
    async fn run(&self, spec: RunSpec, _cancel: Arc<Cancel>) -> RunEnd {
        std::fs::write(&spec.log_path, b"").unwrap();
        if let Some(ctx) = spec.mounts.get("ctx") {
            let mut names: Vec<String> = std::fs::read_dir(ctx)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
                .collect();
            names.sort();
            self.handed.lock().unwrap().push(names);
        }
        if let Some(out) = spec.mounts.get("out") {
            std::fs::write(out.join("oci-layout"), b"{}").unwrap();
        }
        RunEnd::Ended {
            exit_code: Some(0),
            ended_by: EndedBy::Payload,
            reason: None,
        }
    }
    fn isolation(&self, _stack: &Stack) -> Isolation {
        Isolation {
            network: false,
            files: false,
            privilege: false,
        }
    }
    fn probe_stack(&self) -> Option<Stack> {
        Some(Stack {
            environment: Environment::Native(host_target()),
            command: vec!["true".into()],
            env: BTreeMap::new(),
            workdir: None,
            mounts: BTreeMap::from([(
                "out".to_string(),
                Mount {
                    dir: MountDir::Out,
                    at: "out".into(),
                    is_file: false,
                },
            )]),
        })
    }
}

/// Holds what it is told; "pulls" a foreign image when told where; "loads" a layout as [`BUILT`].
#[derive(Default)]
struct Fetch {
    held: Mutex<BTreeSet<String>>,
    asked: Mutex<Vec<(String, ImageFrom)>>,
    loaded: Mutex<Vec<Hash>>,
}

#[async_trait::async_trait]
impl Images for Fetch {
    async fn holds(&self, digest: &str) -> Result<bool, String> {
        Ok(self.held.lock().unwrap().contains(digest))
    }
    async fn ensure(
        &self,
        _ctx: &PeerContext,
        digest: &str,
        from: &ImageFrom,
    ) -> Result<Obtained, String> {
        self.asked
            .lock()
            .unwrap()
            .push((digest.to_string(), from.clone()));
        if self.held.lock().unwrap().contains(digest) {
            return Ok(Obtained::Held);
        }
        let repo = from.pull.clone().ok_or("nowhere to get it")?;
        self.held.lock().unwrap().insert(digest.into());
        Ok(Obtained::Pulled(format!("{repo}@{digest}")))
    }
    async fn load_layout(&self, _ctx: &PeerContext, layout: &Hash) -> Result<Loaded, String> {
        self.loaded.lock().unwrap().push(*layout);
        self.held.lock().unwrap().insert(BUILT.into());
        Ok(Loaded {
            digest: BUILT.into(),
            was_held: false,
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

/// `apply` of a `container-stack` and a `native-stack` over every instance, with the network when `reach`.
fn apply(host: &str, reach: bool) -> GrantEntry {
    let mut e = entry(
        "host/workload",
        &["apply", "stop"],
        vec![format!("/{host}/host/workload/*")],
    );
    let mut a = BTreeMap::from([(
        "payload_kinds".to_string(),
        Value::Array(vec![
            Value::Text(KIND_CONTAINER_STACK.into()),
            Value::Text(KIND_NATIVE_STACK.into()),
        ]),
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

/// The host's own word on a build: its record, read from its store.
async fn on_host(host: &Arc<PeerContext>, at: &str) -> Option<Started> {
    host.store()
        .load(at)
        .await
        .unwrap()
        .map(|e| Started::from_entity(&e).unwrap())
}

async fn walked(host: &Arc<PeerContext>, at: &str) -> Started {
    for _ in 0..600 {
        let r = on_host(host, at)
            .await
            .expect("the record is written first");
        if r.state != State::Walking {
            return r;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the host never ended the walk");
}

/// One host, its build handler on `fetch`, and two callers: with and without the network.
struct Host {
    host: Arc<PeerContext>,
    host_pid: String,
    to_host: Arc<MemoryTransportRegistry>,
    ran_on: Arc<Mutex<Vec<String>>>,
    handed: Arc<Mutex<Vec<Vec<String>>>>,
    fetch: Arc<Fetch>,
    /// The installed handlers: dropped, each uninstalls.
    _installed: Vec<Box<dyn std::any::Any>>,
}

const FULL: u8 = 0x82;
const NO_REACH: u8 = 0x83;

async fn host(row: &str, fetch: Arc<Fetch>) -> Host {
    let (to_host, back) = (
        MemoryTransportRegistry::new(),
        MemoryTransportRegistry::new(),
    );
    let host_seed = 0x81;
    let host_pid = pid(host_seed);
    let reads = serve::read_grants(&host_pid, &demo());
    let records_read = entry(
        "system/tree",
        &["get"],
        vec![format!("/{host_pid}/host/workload/*")],
    );
    let with = |reach: bool| -> Vec<GrantEntry> {
        let mut g = build_grants(&host_pid, None);
        g.push(records_read.clone());
        g.extend(reads.clone());
        g.push(apply(&host_pid, reach));
        g
    };
    let host = peer(
        host_seed,
        &back,
        vec![(pid(FULL), with(true)), (pid(NO_REACH), with(false))],
    );
    let _repos = serve::install_on(&host, &host_pid)
        .await
        .expect("app/repos");
    let dir = scratch(&format!("image-{row}"));
    let ran_on = Arc::new(Mutex::new(Vec::new()));
    let handed = Arc::new(Mutex::new(Vec::new()));
    let sup = Supervisor::with_drivers(
        &host,
        vec![
            Arc::new(Scripted {
                ran_on: ran_on.clone(),
            }),
            Arc::new(ScriptedNative {
                handed: handed.clone(),
            }),
        ],
        dir.join("runs"),
    );
    sup.probe(Resources::default(), None).await.expect("probe");
    let _workload = entity_sdk_workload::install_on(&host, sup).await.unwrap();
    let _builds = install_with_images(&host, &host_pid, fetch.clone())
        .await
        .expect("app/builds");
    let listener = MemoryListener::bind(host_pid.clone(), to_host.clone()).unwrap();
    let serving = host.serve(listener);
    tokio::spawn(async move {
        let _ = serving.await;
    });
    Host {
        host,
        host_pid,
        to_host,
        ran_on,
        handed,
        fetch,
        _installed: vec![Box::new(_repos), Box::new(_workload), Box::new(_builds)],
    }
}

impl Host {
    /// A version of `demo` holding `files`, and held as a bundle as the host holds its own.
    /// The first (`at` 1) creates `demo`; a later one commits to it.
    async fn version(&self, row: &str, files: &[(&str, String)], parents: u64) -> Hash {
        let src = scratch(&format!("image-{row}-src"));
        for (rel, text) in files {
            let at = src.join(rel);
            std::fs::create_dir_all(at.parent().unwrap()).unwrap();
            std::fs::write(at, text).unwrap();
        }
        let committed = if parents == 1 {
            create_from_dir(&self.host, &demo(), &src, Some(row), parents).await
        } else {
            commit_dir(&self.host, &demo().id, &src, Some(row), parents).await
        };
        let v = committed.expect("committed").committed.version;
        let hd = DispatchHandle::Direct(self.host.clone());
        let files = entity_sdk_repos::bundle::version_files(&hd, &v)
            .await
            .unwrap();
        entity_sdk_workload::bundle::hold(
            &self.host,
            &entity_sdk_workload::bundle::Bundle {
                name: files.bundle,
                entries: files.entries,
                report: Vec::new(),
            },
        )
        .await
        .unwrap();
        v
    }

    /// A build refused at the door: its message.
    async fn refused(&self, seed: u8, v: &Hash, key: &str) -> String {
        let p = peer(seed, &self.to_host, vec![]);
        p.connect_to(&format!("memory://{}", self.host_pid))
            .await
            .expect("reaches the host");
        let d = DispatchHandle::Direct(p);
        match build(&d, &self.host_pid, &self.host_pid, &demo(), v, key).await {
            Ok(s) => panic!("started: {s:?}"),
            Err(e) => format!("{e:?}"),
        }
    }

    async fn build(&self, seed: u8, v: &Hash, key: &str) -> Started {
        let p = peer(seed, &self.to_host, vec![]);
        p.connect_to(&format!("memory://{}", self.host_pid))
            .await
            .expect("reaches the host");
        let d = DispatchHandle::Direct(p);
        let started = build(&d, &self.host_pid, &self.host_pid, &demo(), v, key)
            .await
            .expect("202");
        walked(&self.host, &started.path(&self.host_pid)).await
    }
}

/// The foreign road. Falsify: `fetch_image`'s reach check dropped ⇒ `no_reach`'s build ends and `asked`
/// is not empty, RED; `holds` not asked first ⇒ the held row calls `ensure`, RED; `install_with_images`
/// dropping the hook ⇒ nothing is asked, RED.
#[tokio::test(flavor = "multi_thread")]
async fn the_host_pulls_a_foreign_image_before_the_step() {
    for held in [false, true] {
        let row = if held { "held" } else { "pulled" };
        let fetch = Arc::new(Fetch::default());
        if held {
            fetch.held.lock().unwrap().insert(DIGEST.into());
        }
        let h = host(row, fetch).await;
        let file = format!(
            "command = [\"sh\", \"x\"]\n\
             [environment.container]\noci = \"{DIGEST}\"\n\
             [image]\npull = \"registry.example/demo\"\n\
             [mounts.src]\ndir = \"in\"\nat = \"/in/src\"\n\
             [mounts.out]\ndir = \"out\"\nat = \"/out\"\n"
        );
        let v = h.version(row, &[(BUILD_FILE, file)], 1).await;

        // ── a caller who may not give a build the network ──
        let r = h.build(NO_REACH, &v, "n").await;
        if held {
            assert_eq!(r.state, State::Ended, "a held image needs no fetch: {r:?}");
        } else {
            assert_eq!(r.state, State::Failed, "{r:?}");
            let why = r.steps[0].why.clone().unwrap_or_default();
            assert!(
                why.starts_with("capability_denied") && why.contains("image fetched"),
                "{why}"
            );
            assert!(h.fetch.asked.lock().unwrap().is_empty(), "nothing fetched");
            assert!(h.ran_on.lock().unwrap().is_empty(), "nothing ran");
        }

        // ── a caller who may ──
        let r = h.build(FULL, &v, "f").await;
        assert_eq!(r.state, State::Ended, "{r:?}");
        let asked = h.fetch.asked.lock().unwrap().clone();
        if held {
            assert!(asked.is_empty(), "held: nothing fetched, {asked:?}");
        } else {
            assert_eq!(asked.len(), 1, "{asked:?}");
            assert_eq!(asked[0].0, DIGEST);
            assert_eq!(asked[0].1.pull.as_deref(), Some("registry.example/demo"));
        }
        assert_eq!(
            h.ran_on.lock().unwrap().last().map(String::as_str),
            Some(DIGEST)
        );
    }
}

/// ⭐⭐ The image step (the module doc). Falsify: walk the steps without the environment as a dependency
/// ⇒ `app` runs before `image` and has no layout, RED; hand `ctx` the whole version ⇒ `handed` lists the
/// build file, RED, and the version that moves only `notes` runs the image step again, RED; compare the
/// loaded digest with anything written ⇒ `app` never runs on [`BUILT`], RED; write the digest into the
/// plan ⇒ the plan's environment is not `{output, step}`, RED.
#[tokio::test(flavor = "multi_thread")]
async fn an_image_steps_layout_is_the_image_the_steps_above_it_run_on() {
    let h = host("step", Arc::new(Fetch::default())).await;
    let file = format!(
        "[steps.image]\ncommand = [\"sh\", \"ctx/Recipe\"]\nnetwork = true\n\
         [steps.image.environment]\nnative = \"{}\"\n\
         [steps.image.mounts.ctx]\ndir = \"in\"\nat = \"ctx\"\n\
         [steps.image.mounts.out]\ndir = \"out\"\nat = \"out\"\n\
         [steps.image.inputs.ctx]\npaths = [\"Recipe\"]\n\
         [steps.app]\ncommand = [\"sh\", \"/in/src/build\"]\n\
         [steps.app.environment.container]\nstep = \"image\"\noutput = \"out\"\n\
         [steps.app.mounts.src]\ndir = \"in\"\nat = \"/in/src\"\n\
         [steps.app.mounts.out]\ndir = \"out\"\nat = \"/out\"\n\
         [deliver.app]\nstep = \"app\"\n",
        host_target()
    );
    let files = |notes: &str| {
        vec![
            (BUILD_FILE, file.clone()),
            ("Recipe", "FROM scratch\n".to_string()),
            ("notes", notes.to_string()),
        ]
    };
    let v1 = h.version("step-1", &files("one"), 1).await;

    // A caller who may not give a build the network: the image step asks for it, refused at the door.
    let why = h.refused(NO_REACH, &v1, "n").await;
    assert!(why.contains("step `image` asks for the network"), "{why}");
    assert!(
        h.handed.lock().unwrap().is_empty(),
        "the image step never ran"
    );
    assert!(h.ran_on.lock().unwrap().is_empty(), "nothing ran");

    let r = h.build(FULL, &v1, "f").await;
    assert_eq!(r.state, State::Ended, "{r:?}");
    assert_eq!(
        r.steps.iter().map(|s| s.step.as_str()).collect::<Vec<_>>(),
        vec!["image", "app"]
    );
    assert_eq!(
        h.handed.lock().unwrap().clone(),
        vec![vec!["Recipe".to_string()]],
        "the image step is handed its recipe, and nothing else of the version"
    );
    assert_eq!(
        h.fetch.loaded.lock().unwrap().len(),
        1,
        "its layout loaded once"
    );
    assert_eq!(
        h.ran_on.lock().unwrap().clone(),
        vec![BUILT.to_string()],
        "the step runs on the digest this host's image step made"
    );

    // The plan holds `{container: {output, step}}`, never a digest.
    let plan = h
        .host
        .store()
        .get_by_hash(&r.plans["app"])
        .expect("the plan is kept");
    let plan: Value = ciborium::from_reader(plan.data.as_slice()).unwrap();
    let at = |v: &Value, k: &str| -> Value {
        v.as_map()
            .and_then(|m| m.iter().find(|(key, _)| key.as_text() == Some(k)))
            .map(|(_, v)| v.clone())
            .unwrap_or_else(|| panic!("no `{k}` in {v:?}"))
    };
    let env = at(
        &at(&at(&at(&at(&plan, "steps"), "app"), "plain"), "stack"),
        "environment",
    );
    let container = at(&env, "container");
    assert_eq!(at(&container, "step").as_text(), Some("image"));
    assert_eq!(at(&container, "output").as_text(), Some("out"));
    assert_eq!(
        container.as_map().unwrap().len(),
        2,
        "no `oci`: {container:?}"
    );

    // Built again: the image step stands; a version that moves only `notes` does not run it either.
    let r = h.build(FULL, &v1, "g").await;
    assert_eq!(r.state, State::Ended, "{r:?}");
    let v2 = h.version("step-2", &files("two"), 2).await;
    let r = h.build(FULL, &v2, "h").await;
    assert_eq!(r.state, State::Ended, "{r:?}");
    assert_eq!(
        h.handed.lock().unwrap().len(),
        1,
        "the image is built again only when its recipe moves"
    );
    assert_eq!(
        h.ran_on.lock().unwrap().len(),
        2,
        "`app` ran for v1, and again for v2"
    );
}
