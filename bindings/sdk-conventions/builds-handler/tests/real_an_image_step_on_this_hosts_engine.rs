//! ⭐⭐ **The image step on THIS host's real engine** (BUILD-FILE D3e, §5; `B-480`): a repository whose
//! `image` step runs `podman build` natively ([`NativeDriver`]) and saves an uncompressed OCI layout,
//! and whose `app` step runs in a container on the image that layout holds ([`PodmanDriver`], loaded by
//! [`PodmanImages::load_layout`]). No image is named anywhere: the digest is whatever this host built.
//!
//! `#[ignore]`d: it needs rootless podman on the host and a base image it holds, named by digest:
//!
//! ```sh
//! BASE=docker.io/library/alpine@sha256:… cargo test -p entity-sdk-builds-handler \
//!     --test real_an_image_step_on_this_hosts_engine -- --ignored --nocapture
//! ```
//!
//! Falsify: save the layout compressed ⇒ the load moves the digest and `app` is refused, RED; dispatch
//! `app` with `{step, output}` ⇒ the podman driver refuses it, RED.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use ciborium::Value;
use entity_capability::{GrantEntry, IdScope, PathScope};
use entity_peer::transport::{Connector, MemoryConnector, MemoryListener, MemoryTransportRegistry};
use entity_peer::PeerConfig;
use entity_sdk::{PeerContext, PeerContextBuilder};
use entity_sdk_builds_handler::{build, build_grants, install_with_images, Started, State};
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_repos::build::BUILD_FILE;
use entity_sdk_repos::dir::create_from_dir;
use entity_sdk_repos::records::{BranchName, Repo, RepoId};
use entity_sdk_repos::serve;
use entity_sdk_workload::native::NativeDriver;
use entity_sdk_workload::podman::{PodmanDriver, PodmanImages, LOADED_REPOSITORY};
use entity_sdk_workload::records::{host_target, KIND_CONTAINER_STACK, KIND_NATIVE_STACK};
use entity_sdk_workload::Supervisor;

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
    let home = std::path::PathBuf::from(std::env::var("HOME").expect("HOME"));
    let dir = home
        .join(".cache/scratch")
        .join(format!("real-image-step-{name}"));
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

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs rootless podman: BASE=<repo>@sha256:<digest> cargo test -p entity-sdk-builds-handler --test real_an_image_step_on_this_hosts_engine -- --ignored"]
async fn real_an_image_step_builds_the_image_the_next_step_runs_on() {
    let base =
        std::env::var("BASE").expect("BASE=<repo>@sha256:<digest>, a base image podman holds");
    let (to_host, back) = (
        MemoryTransportRegistry::new(),
        MemoryTransportRegistry::new(),
    );
    let (host_seed, caller_seed) = (0x91, 0x92);
    let host_pid = pid(host_seed);
    let mut grants = build_grants(&host_pid, None);
    grants.push(entry(
        "system/tree",
        &["get"],
        vec![format!("/{host_pid}/host/workload/*")],
    ));
    grants.extend(serve::read_grants(&host_pid, &demo()));
    grants.push(apply(&host_pid, true));
    let host = peer(host_seed, &back, vec![(pid(caller_seed), grants)]);
    let _repos = serve::install_on(&host, &host_pid)
        .await
        .expect("app/repos");
    let dir = scratch("host");
    let podman = PodmanDriver::on_host();
    let (ceilings, time_ms) = (podman.ceilings().clone(), podman.time_ms());
    let sup = Supervisor::with_drivers(
        &host,
        vec![Arc::new(podman), Arc::new(NativeDriver::new())],
        dir.join("runs"),
    );
    sup.probe_on_first_apply(ceilings, time_ms);
    let _workload = entity_sdk_workload::install_on(&host, sup).await.unwrap();
    let _builds = install_with_images(
        &host,
        &host_pid,
        Arc::new(PodmanImages::new(dir.join("images"))),
    )
    .await
    .expect("app/builds");
    let listener = MemoryListener::bind(host_pid.clone(), to_host.clone()).unwrap();
    let serving = host.serve(listener);
    tokio::spawn(async move {
        let _ = serving.await;
    });

    // What this row loads is tagged under `LOADED_REPOSITORY`; it removes what was not there before.
    let loaded_tags = || {
        let out = std::process::Command::new("podman")
            .args(["images", "--format", "{{.Repository}}:{{.Tag}}", "--filter"])
            .arg(format!("reference={LOADED_REPOSITORY}"))
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::to_string)
            .collect::<std::collections::BTreeSet<_>>()
    };
    let before = loaded_tags();
    let marker = format!("{}-{}", std::process::id(), line!());
    let tag = format!("localhost/real-image-step:{marker}");
    let file = format!(
        "[steps.image]\ncommand = [\"sh\", \"ctx/build-image.sh\"]\nnetwork = true\n\
         [steps.image.environment]\nnative = \"{}\"\n\
         [steps.image.mounts.ctx]\ndir = \"in\"\nat = \"ctx\"\n\
         [steps.image.mounts.out]\ndir = \"out\"\nat = \"out\"\n\
         [steps.image.inputs.ctx]\npaths = [\"Dockerfile\", \"build-image.sh\"]\n\
         [steps.app]\ncommand = [\"sh\", \"-c\", \"cat /built > /out/made\"]\n\
         [steps.app.environment.container]\nstep = \"image\"\noutput = \"out\"\n\
         [steps.app.mounts.src]\ndir = \"in\"\nat = \"/in/src\"\n\
         [steps.app.mounts.out]\ndir = \"out\"\nat = \"/out\"\n\
         [deliver.made]\nstep = \"app\"\n",
        host_target()
    );
    let script = format!(
        "set -eu\npodman build -q --pull=never -t {tag} -f ctx/Dockerfile ctx\n\
         podman save --format oci-dir --uncompressed -o out {tag}\npodman rmi -f {tag}\n"
    );
    let src = scratch("src");
    std::fs::create_dir_all(src.join(".entity")).unwrap();
    std::fs::write(src.join(BUILD_FILE), file).unwrap();
    std::fs::write(
        src.join("Dockerfile"),
        format!("FROM {base}\nRUN echo {marker} > /built\n"),
    )
    .unwrap();
    std::fs::write(src.join("build-image.sh"), script).unwrap();
    let v = create_from_dir(&host, &demo(), &src, Some("image step"), 1)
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

    let p = peer(caller_seed, &to_host, vec![]);
    p.connect_to(&format!("memory://{host_pid}"))
        .await
        .expect("reaches the host");
    let d = DispatchHandle::Direct(p);
    let started = build(&d, &host_pid, &host_pid, &demo(), &v, "real")
        .await
        .expect("202");
    let mut r = on_host(&host, &started.path(&host_pid))
        .await
        .expect("the record");
    for _ in 0..3000 {
        if r.state != State::Walking {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        r = on_host(&host, &started.path(&host_pid))
            .await
            .expect("the record");
    }
    assert_eq!(r.state, State::Ended, "{r:?}");

    // `app`'s run names the image it ran on, and its output is what that image held.
    let app = r
        .steps
        .iter()
        .find(|s| s.step == "app")
        .and_then(|s| s.run.clone())
        .expect("app ran");
    let run = entity_sdk_workload::client::read_run(&hd, &host_pid, &app)
        .await
        .unwrap();
    let made = run.outputs["out"];
    let held = entity_sdk_workload::client::held_files(&hd, &host_pid, &made)
        .await
        .unwrap()
        .expect("held");
    let entity_local_files::BundleEntry::File { content, .. } = &held["made"] else {
        panic!("{held:?}")
    };
    let bytes = entity_sdk_builds_handler::run_bytes(&hd, &host_pid, &app, &run, content)
        .await
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&bytes).trim(),
        marker,
        "built by the image step, run on by `app`"
    );
    eprintln!("app ran on {:?}", run.runner);

    for tag in loaded_tags().difference(&before) {
        let _ = std::process::Command::new("podman")
            .args(["rmi", tag])
            .output();
    }
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&src);
    let _ = (_repos, _workload, _builds);
}
