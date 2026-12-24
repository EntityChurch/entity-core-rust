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
    ENV_CONTAINER, KIND_CONTAINER_STACK,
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

/// [`builder_grants`] over one group (WORKLOAD Am. 15 23.1, BUILD-FILE 13.3's *build R*): `apply`
/// and `get` in `host/workload/{group}/*` and `app/builds/{group}/*`, and the held prefix its
/// inputs are still read at until 23.2.
fn group_grants(host: &str, group: &str) -> Vec<GrantEntry> {
    let mut apply = entry(
        "host/workload",
        &["apply", "stop"],
        vec![format!("/{host}/host/workload/{group}/*")],
    );
    apply.allowances = Some(BTreeMap::from([(
        "payload_kinds".to_string(),
        Value::Array(vec![Value::Text(KIND_CONTAINER_STACK.into())]),
    )]));
    let reads = entry(
        "system/tree",
        &["get"],
        vec![
            format!("/{host}/host/workload/{group}/*"),
            format!("/{host}/app/builds/{group}/*"),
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
    rig_granting(name, seeds, |host| {
        vec![(pid(seeds.1), builder_grants(host))]
    })
    .await
}

/// [`rig`], the host's policy written by `policy` from its peer id.
async fn rig_granting(
    name: &str,
    seeds: (u8, u8, u8),
    policy: impl FnOnce(&str) -> Vec<(String, Vec<GrantEntry>)>,
) -> Rig {
    let (to_host, back) = (
        MemoryTransportRegistry::new(),
        MemoryTransportRegistry::new(),
    );
    let host_pid = pid(seeds.0);
    let host = peer(seeds.0, &back, policy(&host_pid));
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

/// A description of `s` and the entities a caller supplies with it (WORKLOAD Am. 9 17.1), made on
/// the caller's side: the host holds neither until an apply supplies them.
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
    let (description, supplied) = described(&stack(true));
    assert!(
        r.host.store().get_by_hash(&description).is_none(),
        "WL-31: the host holds none of it"
    );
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
        supplied,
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
    // What a review screen reads of it: the settings the run had, copied verbatim (A6-3), and one
    // output under its key (A4-2).
    let p = entity_sdk_workload::review::read(&records[0]).expect("the record decodes");
    assert_eq!(
        (
            p.settings.instance.as_deref(),
            p.settings.isolation.as_ref()
        ),
        (Some(run.instance.as_str()), Some(&run.isolation))
    );
    assert_eq!((p.source, p.output.as_str()), (src, "out"));
    let keys = entity_sdk_workload::review::by_key(vec![p]);
    assert_eq!(
        keys[0].reading(),
        entity_sdk_workload::review::Reading::OneOutput
    );

    // The host's instances, the probe's among them, and the runner it offers (RUNNER 15.2).
    let mut names = client::instances(&r.builder, &r.host_pid).await.unwrap();
    names.sort();
    assert_eq!(
        names,
        vec!["build".to_string(), format!("probe-{ENV_CONTAINER}")]
    );
    // Every run the host keeps, the probe's with the build's, newest first: what a Builds window
    // lists. Falsify: per instance in name order ⇒ the build's later run is not first.
    let all = client::host_runs(&r.builder, &r.host_pid).await.unwrap();
    assert!(all
        .iter()
        .any(|h| h.instance == "build" && h.run.id == run.id));
    assert!(all
        .iter()
        .any(|h| h.instance == format!("probe-{ENV_CONTAINER}")));
    assert!(
        all.windows(2)
            .all(|w| w[0].run.started_at >= w[1].run.started_at),
        "newest first"
    );
    assert_eq!(all[0].instance, "build", "the build ran after the probe");
    let offered = client::offered(&r.builder, &r.host_pid, ENV_CONTAINER)
        .await
        .unwrap()
        .expect("the probe passed, so the runner is offered");
    assert!(
        offered.shown_by.is_some(),
        "named by the run that showed it"
    );
    assert!(client::offered(&r.builder, &r.host_pid, "vm")
        .await
        .unwrap()
        .is_none());

    let mut from = Vec::new();
    for _ in 0..300 {
        from = client::runs_from(&r.builder, &r.host_pid, None, &src)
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

/// ⭐ **A stack the caller binds in its own tree is what it supplies** (WORKLOAD Am. 9 17.1, core-rust
/// `-16-c` R-16c-2): `supply_stack` reads it at a path, describes it, and the apply it makes is
/// admitted on a host that held neither. The description is the one a caller makes by hand, an
/// unbound path is `404` and a bound entity that is not a stack is refused before anything is sent.
///
/// Falsify: `describe_stack` supplying the description alone ⇒ the apply is `404` (17.1).
#[tokio::test(flavor = "multi_thread")]
async fn a_stack_bound_in_the_callers_tree_is_described_supplied_and_applied() {
    let r = rig("supply", (0x77, 0x78, 0x79)).await;
    let src = r.held_source().await;
    let me = pid(0x78);
    let at = format!("/{me}/app/builds/stacks/c");
    r.builder
        .put(at.clone(), stack(true).to_entity().unwrap())
        .await
        .expect("the caller binds its stack");

    let s = client::supply_stack(&r.builder, &me, &at)
        .await
        .expect("read and described");
    let (by_hand, _) = described(&stack(true));
    assert_eq!(
        s.description, by_hand,
        "the description a caller makes by hand"
    );
    assert!(
        r.host.store().get_by_hash(&s.description).is_none(),
        "the host holds none of it"
    );
    let ask = JobAsk {
        description: s.description,
        inputs: BTreeMap::from([("src".to_string(), src)]),
        idempotency_key: "supplied".into(),
        timeout_ms: None,
        build: Some(BuildStep {
            request: None,
            source: "src".into(),
            format: KIND_CONTAINER_STACK.into(),
            target: None,
        }),
        supplied: s.entities,
    };
    let a = client::apply_job(&r.builder, &r.host_pid, "supplied", &ask)
        .await
        .expect("WL-31: what the stack path supplied is applied");
    let (_, run) = r.ended("supplied", &a.run).await;
    assert_eq!(run.exit_code, Some(0));

    let e = client::supply_stack(&r.builder, &me, &format!("/{me}/app/builds/stacks/none"))
        .await
        .expect_err("nothing bound there");
    assert_eq!(e.status(), Some(404), "{e}");
    let not_a_stack = format!("/{me}/app/builds/stacks/d");
    r.builder
        .put(not_a_stack.clone(), by_hand_description())
        .await
        .unwrap();
    let e = client::supply_stack(&r.builder, &me, &not_a_stack)
        .await
        .expect_err("a description is not a stack");
    assert!(matches!(e, OpError::Invalid(_)), "{e}");
}

fn by_hand_description() -> entity_entity::Entity {
    let (_, supplied) = described(&stack(false));
    supplied.into_iter().next().unwrap()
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
    let (description, supplied) = described(&stack(true));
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
        supplied,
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
    let e = client::host_runs(&r.stranger, &r.host_pid)
        .await
        .expect_err("nor told the host has no runs");
    assert_eq!(e.status(), Some(403), "{e}");

    r.driver.hang.store(true, Ordering::SeqCst);
    let (description, supplied) = described(&stack(false));
    let plain = JobAsk {
        description,
        inputs: BTreeMap::new(),
        idempotency_key: "svc".into(),
        timeout_ms: None,
        build: None,
        supplied,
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

/// ⭐ **A held bundle's files, read by a caller as a Builds window reads an output** (FILE-BUNDLE
/// §2.3: *reading a held bundle is a read of that prefix*): nested directories walked, a link and an
/// empty directory kept, the executable flag carried; a one-file bundle under `""`; a name nobody
/// holds is `None`; a stranger is refused, never told *nothing there*; and a held prefix carrying an
/// entry its name does not is refused, never shown as the bundle.
///
/// Falsify: walking only the listing's first level ⇒ `bin/tool` and `share/doc/README` missing, RED;
/// skipping the recomputed name ⇒ the tampered prefix reads as the bundle, RED.
#[tokio::test(flavor = "multi_thread")]
async fn a_held_bundles_files_are_read_through_its_prefix_and_checked_against_its_name() {
    use entity_local_files::BundleEntry;
    use std::os::unix::fs::PermissionsExt;
    let r = rig("held", (0x81, 0x82, 0x83)).await;
    let out = r.dir.join("out");
    std::fs::create_dir_all(out.join("bin")).unwrap();
    std::fs::create_dir_all(out.join("share/doc")).unwrap();
    std::fs::create_dir_all(out.join("empty")).unwrap();
    std::fs::write(out.join("bin/tool"), b"#!/bin/sh\necho hi\n").unwrap();
    std::fs::set_permissions(out.join("bin/tool"), std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(out.join("share/doc/README"), b"read me").unwrap();
    std::os::unix::fs::symlink("bin/tool", out.join("tool")).unwrap();
    let b = bundle::lift_dir(&r.host, &out).await.unwrap();
    bundle::hold(&r.host, &b).await.unwrap();

    let read = client::held_files(&r.builder, &r.host_pid, &b.name)
        .await
        .expect("the builder reads the held prefix")
        .expect("held");
    assert_eq!(read, b.entries, "every entry, at every depth, as lifted");
    assert!(matches!(
        read.get("bin/tool"),
        Some(BundleEntry::File {
            executable: true,
            ..
        })
    ));
    assert!(
        matches!(read.get("tool"), Some(BundleEntry::Link { target }) if target == b"bin/tool")
    );
    assert_eq!(read.get("empty"), Some(&BundleEntry::Directory));

    let one = r.dir.join("one.txt");
    std::fs::write(&one, b"one file").unwrap();
    let single = bundle::lift_file(&r.host, &one).await.unwrap();
    bundle::hold(&r.host, &single).await.unwrap();
    let read = client::held_files(&r.builder, &r.host_pid, &single.name)
        .await
        .unwrap()
        .expect("held at the entry path");
    assert_eq!(
        read.keys().collect::<Vec<_>>(),
        vec![""],
        "a one-file bundle is its root"
    );

    let nobody = Hash::compute("test", b"held by nobody");
    assert!(client::held_files(&r.builder, &r.host_pid, &nobody)
        .await
        .unwrap()
        .is_none());

    let refused = client::held_files(&r.stranger, &r.host_pid, &b.name)
        .await
        .expect_err("a stranger is not granted the held prefix");
    assert_eq!(refused.status(), Some(403), "{refused}");

    // An entry bound under the prefix that the name does not name: the prefix is refused whole.
    let extra = BundleEntry::Directory.to_entity().unwrap();
    r.host
        .store()
        .put_async(
            &format!("{}stray", bundle::held_tree_prefix(&r.host_pid, &b.name)),
            extra,
        )
        .await
        .unwrap();
    let wrong = client::held_files(&r.builder, &r.host_pid, &b.name)
        .await
        .expect_err("what is held no longer computes the name");
    assert!(matches!(wrong, OpError::Malformed(_)), "{wrong}");
}

/// A build step's ask over the held `src`, under `key`.
fn build_ask(src: Hash, key: &str) -> JobAsk {
    let (description, supplied) = described(&stack(true));
    JobAsk {
        description,
        inputs: BTreeMap::from([("src".to_string(), src)]),
        idempotency_key: key.into(),
        timeout_ms: None,
        build: Some(BuildStep {
            request: None,
            source: "src".into(),
            format: KIND_CONTAINER_STACK.into(),
            target: None,
        }),
        supplied,
    }
}

/// Polls [`client::runs_from`] until it lists `want` runs, or answers what it last read.
async fn runs_found(
    caller: &DispatchHandle,
    host: &str,
    group: Option<&str>,
    input: &Hash,
    want: usize,
) -> Result<Vec<String>, OpError> {
    let mut ids = Vec::new();
    for _ in 0..300 {
        ids = client::runs_from(caller, host, group, input)
            .await?
            .into_iter()
            .map(|(_, r)| r.id)
            .collect();
        if ids.len() >= want {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    Ok(ids)
}

/// ⭐ **WL-37's index half: a group's runs are filed in the group and found only there**
/// (WORKLOAD Am. 15 23.1, 23.4). Two callers, each granted `apply` and `get` in its own group,
/// apply one description over one input. Each finds only its own run from the input, a read of
/// the other group's index is refused (never *nothing there*), an apply into the other group is
/// refused, and nothing is filed in the flat index. A grouped run is kept at
/// `app/builds/{group}/runs/{run_hex}`, and its instance is listed as `{group}/{name}`.
///
/// Mutations (2026-12-19): the supervisor's kept paths given `None` for the group → RED (each
/// group's index is empty; both runs are in the flat one); `instances` not descending into a
/// group → RED.
#[tokio::test(flavor = "multi_thread")]
async fn a_grouped_run_is_filed_in_its_group_and_found_from_its_input_only_there() {
    let r = rig_granting("groups", (0x81, 0x82, 0x83), |host| {
        vec![
            (pid(0x82), group_grants(host, "ga")),
            (pid(0x83), group_grants(host, "gb")),
        ]
    })
    .await;
    let src = r.held_source().await;
    let a = client::apply_job(&r.builder, &r.host_pid, "ga/build", &build_ask(src, "ka"))
        .await
        .expect("ga's caller applies in ga");
    let b = client::apply_job(&r.stranger, &r.host_pid, "gb/build", &build_ask(src, "kb"))
        .await
        .expect("gb's caller applies in gb");
    let (_, run_a) = r.ended("ga/build", &a.run).await;

    assert_eq!(
        runs_found(&r.builder, &r.host_pid, Some("ga"), &src, 1)
            .await
            .unwrap(),
        vec![a.run.clone()],
        "23.4: ga's caller finds ga's run from the input, and only it"
    );
    assert_eq!(
        runs_found(&r.stranger, &r.host_pid, Some("gb"), &src, 1)
            .await
            .unwrap(),
        vec![b.run.clone()],
        "23.4: gb's caller finds gb's run, and only it"
    );
    for (caller, other) in [(&r.builder, "gb"), (&r.stranger, "ga")] {
        let e = client::runs_from(caller, &r.host_pid, Some(other), &src)
            .await
            .expect_err("another group's index is not shared");
        assert_eq!(e.status(), Some(403), "refused, never read as nothing: {e}");
    }
    let e = client::apply_job(&r.builder, &r.host_pid, "gb/build", &build_ask(src, "kx"))
        .await
        .expect_err("ga's caller holds no apply in gb");
    assert_eq!(answered(&e), (Some(403), Some("capability_denied")), "{e}");

    // On the host: kept in the group, and nothing in the flat index.
    let kept = r
        .host
        .store()
        .list_entities(&format!("/{}/app/builds/ga/runs/", r.host_pid));
    assert!(
        kept.iter()
            .any(|(_, e)| entity_sdk_workload::records::Run::from_entity(e)
                .is_ok_and(|k| k.id == run_a.id)),
        "the ended run is kept at app/builds/ga/runs/"
    );
    assert!(
        r.host
            .store()
            .list_entities(&format!("/{}/app/builds/inputs/", r.host_pid))
            .is_empty(),
        "no grouped run is in the flat index"
    );
    assert!(r
        .host
        .store()
        .list_entities(&format!("/{}/{}", r.host_pid, client::KEPT_RUNS))
        .iter()
        .all(|(_, e)| entity_sdk_workload::records::Run::from_entity(e)
            .is_ok_and(|k| k.id != run_a.id && k.id != b.run)));

    // What a Builds window lists, read by a caller who reads the whole namespace.
    let wide = rig("groups-wide", (0x84, 0x85, 0x86)).await;
    let src = wide.held_source().await;
    let g = client::apply_job(
        &wide.builder,
        &wide.host_pid,
        "ga/build",
        &build_ask(src, "kg"),
    )
    .await
    .expect("applied in ga");
    wide.ended("ga/build", &g.run).await;
    let mut names = client::instances(&wide.builder, &wide.host_pid)
        .await
        .unwrap();
    names.sort();
    assert_eq!(
        names,
        vec!["ga/build".to_string(), format!("probe-{ENV_CONTAINER}")],
        "23.1: a grouped instance is listed as {{group}}/{{name}}, the group itself is not one"
    );
    assert!(client::host_runs(&wide.builder, &wide.host_pid)
        .await
        .unwrap()
        .iter()
        .any(|h| h.instance == "ga/build" && h.run.id == g.run));
}

/// ⭐ **WORKLOAD Am. 15 23.1's names, refused `400 invalid_params` with nothing written.** An
/// instance's own segment is never `runs`, `ports` or `offered`; a group is never `offered` (and
/// here, interim, never `runs`, `inputs` or `provenance`: `app/builds/` has those flat); one
/// level only; and **a group is never also an ungrouped instance's name, in either order**.
///
/// Mutation (2026-12-19): `name_is_free` answering `Ok(())` → RED at both collision arms.
#[tokio::test(flavor = "multi_thread")]
async fn a_name_23_1_reserves_and_a_group_that_is_an_instance_are_refused() {
    let r = rig("names", (0x87, 0x88, 0x89)).await;
    let src = r.held_source().await;
    for name in [
        "ga/runs",
        "ga/ports",
        "ga/offered",
        "runs",
        "ports",
        "offered",
        "offered/x",
        "runs/x",
        "inputs/x",
        "provenance/x",
        "a/b/c",
        "Ga/x",
    ] {
        let e = client::apply_job(&r.builder, &r.host_pid, name, &build_ask(src, name))
            .await
            .expect_err(name);
        assert_eq!(
            answered(&e),
            (Some(400), Some("invalid_params")),
            "`{name}`: {e}"
        );
    }

    let solo = client::apply_job(&r.builder, &r.host_pid, "solo", &build_ask(src, "s"))
        .await
        .expect("an ungrouped instance");
    r.ended("solo", &solo.run).await;
    let grouped = client::apply_job(&r.builder, &r.host_pid, "grp/one", &build_ask(src, "g"))
        .await
        .expect("a grouped instance");
    r.ended("grp/one", &grouped.run).await;
    for (name, why) in [
        (
            "solo/x",
            "`solo` is an ungrouped instance, so never a group",
        ),
        ("grp", "`grp` is a group, so never an ungrouped instance"),
    ] {
        let e = client::apply_job(&r.builder, &r.host_pid, name, &build_ask(src, name))
            .await
            .expect_err(why);
        assert_eq!(
            answered(&e),
            (Some(400), Some("invalid_params")),
            "{why}: {e}"
        );
        assert!(
            r.host
                .store()
                .get(&client::instance_path(&r.host_pid, name))
                .is_none(),
            "{why}: no instance written"
        );
    }
    // Control: the same two names, applied again where they are, still apply.
    client::apply_job(&r.builder, &r.host_pid, "solo", &build_ask(src, "s2"))
        .await
        .expect("an instance applied again");
    client::apply_job(&r.builder, &r.host_pid, "grp/two", &build_ask(src, "g2"))
        .await
        .expect("a second instance in the group");
}
