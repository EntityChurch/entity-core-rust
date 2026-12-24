//! ⭐ **Before a step, the host makes its image held** (RUNNER §2: the host fetches; the runner never
//! pulls). The build file's `[image]` says where from; `install_with_images` hands the walk the host's
//! fetch, here a scripted one that "builds" the recipe into another digest.
//!
//! Rows: a caller whose grant does not give a build the network is refused at the step when the image
//! must be fetched, and nothing is fetched or run; a caller whose grant does gets the image built from
//! the version's recipe, and the step runs on the digest the build made, not the one written; with the
//! written image held, nothing is fetched and the step runs on it.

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
use entity_sdk_repos::dir::create_from_dir;
use entity_sdk_repos::records::{BranchName, Repo, RepoId};
use entity_sdk_repos::serve;
use entity_sdk_workload::images::{Images, Obtained};
use entity_sdk_workload::manifest::ImageFrom;
use entity_sdk_workload::records::{
    Environment, Isolation, Mount, MountDir, Resources, RunnerRecord, Stack, KIND_CONTAINER_STACK,
};
use entity_sdk_workload::{Cancel, Described, Driver, EndedBy, RunEnd, RunSpec, Supervisor};

const DIGEST: &str = "sha256:3333333333333333333333333333333333333333333333333333333333333333";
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

/// Holds what it is told; "builds" a recipe into [`BUILT`]; remembers each `ensure`.
#[derive(Default)]
struct Fetch {
    held: Mutex<BTreeSet<String>>,
    asked: Mutex<Vec<(String, ImageFrom, Hash)>>,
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
        version: &Hash,
    ) -> Result<Obtained, String> {
        self.asked
            .lock()
            .unwrap()
            .push((digest.to_string(), from.clone(), *version));
        if self.held.lock().unwrap().contains(digest) {
            return Ok(Obtained::Held);
        }
        let containerfile = from.containerfile.clone().ok_or("no recipe")?;
        self.held.lock().unwrap().insert(BUILT.into());
        Ok(Obtained::Built {
            containerfile,
            digest: BUILT.into(),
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

/// The host's own word on a build: its record, read from its store.
async fn on_host(host: &Arc<PeerContext>, at: &str) -> Option<Started> {
    host.store()
        .load(at)
        .await
        .unwrap()
        .map(|e| Started::from_entity(&e).unwrap())
}

fn build_file() -> String {
    format!(
        "command = [\"sh\", \"x\"]\n\
         [environment.container]\noci = \"{DIGEST}\"\n\
         [image]\ncontainerfile = \"Recipe\"\n\
         [mounts.src]\ndir = \"in\"\nat = \"/in/src\"\n\
         [mounts.out]\ndir = \"out\"\nat = \"/out\"\n"
    )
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

/// ⭐ See the module doc.
///
/// Falsify: `fetch_image`'s reach check dropped ⇒ `no_reach`'s build ends and `asked` is not empty,
/// RED; `run_on` skipped ⇒ the run is handed [`DIGEST`], RED; `holds` not asked first ⇒ the held row
/// calls `ensure`, RED; `install_with_images` dropping the hook ⇒ nothing is asked and the step runs
/// on [`DIGEST`], RED.
#[tokio::test(flavor = "multi_thread")]
async fn the_host_makes_a_steps_image_held_before_the_step() {
    for held in [false, true] {
        let (to_host, back) = (
            MemoryTransportRegistry::new(),
            MemoryTransportRegistry::new(),
        );
        let (host_seed, full, no_reach) = (0x81, 0x82, 0x83);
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
            vec![(pid(full), with(true)), (pid(no_reach), with(false))],
        );
        let _repos = serve::install_on(&host, &host_pid)
            .await
            .expect("app/repos");
        let dir = scratch(if held { "image-held" } else { "image-fetched" });
        let ran_on = Arc::new(Mutex::new(Vec::new()));
        let sup = Supervisor::new(
            &host,
            Arc::new(Scripted {
                ran_on: ran_on.clone(),
            }),
            dir.join("runs"),
        );
        sup.probe(Resources::default(), None).await.expect("probe");
        let _workload = entity_sdk_workload::install_on(&host, sup).await.unwrap();
        let fetch = Arc::new(Fetch::default());
        if held {
            fetch.held.lock().unwrap().insert(DIGEST.into());
        }
        let _builds = install_with_images(&host, &host_pid, fetch.clone())
            .await
            .expect("app/builds");
        let listener = MemoryListener::bind(host_pid.clone(), to_host.clone()).unwrap();
        let serving = host.serve(listener);
        tokio::spawn(async move {
            let _ = serving.await;
        });

        let src = scratch(if held { "image-held-src" } else { "image-src" });
        std::fs::write(src.join("Recipe"), b"FROM scratch\n").unwrap();
        std::fs::create_dir_all(src.join(".entity")).unwrap();
        std::fs::write(src.join(BUILD_FILE), build_file()).unwrap();
        let v = create_from_dir(&host, &demo(), &src, Some("one step"), 1)
            .await
            .expect("created")
            .committed
            .version;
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

        // ── a caller who may not give a build the network ──
        let (_n, d) = caller(no_reach).await;
        let started = build(&d, &host_pid, &host_pid, &demo(), &v, "n")
            .await
            .expect("202");
        let r = walked(&host, &started.path(&host_pid)).await;
        if held {
            assert_eq!(r.state, State::Ended, "a held image needs no fetch: {r:?}");
        } else {
            assert_eq!(r.state, State::Failed, "{r:?}");
            let why = r.steps[0].why.clone().unwrap_or_default();
            assert!(
                why.starts_with("capability_denied") && why.contains("image fetched"),
                "{why}"
            );
            assert!(fetch.asked.lock().unwrap().is_empty(), "nothing fetched");
            assert!(ran_on.lock().unwrap().is_empty(), "nothing ran");
        }

        // ── a caller who may ──
        let (_f, d) = caller(full).await;
        let started = build(&d, &host_pid, &host_pid, &demo(), &v, "f")
            .await
            .expect("202");
        let r = walked(&host, &started.path(&host_pid)).await;
        assert_eq!(r.state, State::Ended, "{r:?}");
        let asked = fetch.asked.lock().unwrap().clone();
        if held {
            assert!(asked.is_empty(), "held: nothing fetched, {asked:?}");
            assert_eq!(
                ran_on.lock().unwrap().first().map(String::as_str),
                Some(DIGEST)
            );
        } else {
            assert_eq!(asked.len(), 1, "{asked:?}");
            let (digest, from, version) = &asked[0];
            assert_eq!(digest, DIGEST);
            assert_eq!(from.containerfile.as_deref(), Some("Recipe"));
            assert_eq!(
                *version, files.bundle,
                "the recipe is read from the version built"
            );
            assert_eq!(
                ran_on.lock().unwrap().clone(),
                vec![BUILT.to_string()],
                "the step runs on the image the build made"
            );
        }
    }
}
