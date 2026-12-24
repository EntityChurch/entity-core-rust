//! ⭐ **A builder's builds, planned for a static publication** (browser-rust BLD-2's `builds` axis,
//! `B-407` BR-18d-2): `publish::plan` over a host that walked a three-step build carries every kept run,
//! the records about each output with their signatures, each run's log by hash and **only the delivered
//! output's closure** — what `published` reads back — and not the build's own record, which names who
//! asked, nor its plan runs.
//!
//! The host fixture is `build_on_the_host.rs`'s: `app/repos`, `host/workload` on a scripted driver,
//! `app/builds`, and one caller granted everything a build needs.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use ciborium::Value;
use entity_capability::{GrantEntry, IdScope, PathScope};
use entity_entity::Entity;
use entity_hash::Hash;
use entity_peer::transport::{Connector, MemoryConnector, MemoryListener, MemoryTransportRegistry};
use entity_peer::PeerConfig;
use entity_sdk::{PeerContext, PeerContextBuilder};
use entity_sdk_builds_handler::publish::{plan, PublishError};
use entity_sdk_builds_handler::{build, build_grants, install_on, State, BUILDS};
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_repos::build::BUILD_FILE;
use entity_sdk_repos::bundle::Content;
use entity_sdk_repos::dir::create_from_dir;
use entity_sdk_repos::records::{BranchName, Repo, RepoId};
use entity_sdk_repos::serve;
use entity_sdk_workload::records::{
    Environment, Isolation, Mount, MountDir, Resources, Run, RunnerRecord, Stack,
    KIND_CONTAINER_STACK,
};
use entity_sdk_workload::{Cancel, Described, Driver, EndedBy, RunEnd, RunSpec, Supervisor};

const DIGEST: &str = "sha256:3333333333333333333333333333333333333333333333333333333333333333";

/// Exits 0, prints a line, and writes `out/done`, `out/step` (its command, so no two steps' outputs are one
/// bundle) and a file of more than one chunk; a step given another's output (`app`, with its `deps` mount)
/// writes `out/final` too.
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
        std::fs::write(&spec.log_path, b"step ran\n").unwrap();
        if let Some(out) = spec.mounts.get("out") {
            std::fs::write(out.join("done"), b"ok").unwrap();
            std::fs::write(out.join("step"), spec.stack.command.join(" ")).unwrap();
            let big: Vec<u8> = (0..1_300_000u32).map(|i| (i % 251) as u8).collect();
            std::fs::write(out.join("big.bin"), big).unwrap();
            if spec.mounts.contains_key("deps") {
                std::fs::write(out.join("final"), b"app").unwrap();
            }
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
            "[steps.{name}]\ncommand = [\"sh\", \"{name}\"]\n{extra}\n\
             [steps.{name}.environment.container]\noci = \"{DIGEST}\"\n\
             [steps.{name}.mounts.src]\ndir = \"in\"\nat = \"/in/src\"\n\
             [steps.{name}.mounts.out]\ndir = \"out\"\nat = \"/out\"\n"
        )
    };
    // `report` is taken by no step and delivered by none: an image step's place (meta `-24-a`), read only
    // as another step's environment, which no run's inputs name.
    format!(
        "{}{}{}[steps.app.mounts.deps]\ndir = \"in\"\nat = \"/in/deps\"\n\
         [steps.app.inputs.deps]\nstep = \"fetch\"\n\
         [deliver.app]\nstep = \"app\"\n",
        step("fetch", "network = true"),
        step("app", ""),
        step("report", "")
    )
}

/// What a reader with no peer has: the bodies served by hash.
struct ByHash(HashMap<Hash, Entity>);

impl Content for ByHash {
    async fn load(&self, hash: Hash) -> Result<Option<Entity>, String> {
        Ok(self.0.get(&hash).cloned())
    }
}

/// ⭐ See the module doc.
///
/// Falsify: `output_closure` skipped ⇒ the delivered output's files do not read from the bodies, RED; the
/// provenance pass skipped ⇒ no record, RED; `started/` not skipped ⇒ the asker's record is bound, RED;
/// an undelivered closure published ⇒ `fetch`'s output (meta `-22-u`) or `report`'s, the rule before
/// `-24-a` (*not taken as an input*), reads from the bodies, RED.
#[tokio::test(flavor = "multi_thread")]
async fn a_builders_builds_are_planned_with_every_run_record_and_output_and_not_who_asked() {
    let (to_host, back) = (
        MemoryTransportRegistry::new(),
        MemoryTransportRegistry::new(),
    );
    let (host_seed, full) = (0x81, 0x82);
    let host_pid = pid(host_seed);
    let mut grants = build_grants(&host_pid, None);
    grants.push(entry(
        "system/tree",
        &["get"],
        vec![format!("/{host_pid}/host/workload/*")],
    ));
    grants.extend(serve::read_grants(&host_pid, &demo()));
    grants.push(apply(&host_pid, true));
    let host = peer(host_seed, &back, vec![(pid(full), grants)]);
    let _repos = serve::install_on(&host, &host_pid)
        .await
        .expect("app/repos");
    let dir = scratch("publish");
    let sup = Supervisor::new(&host, Arc::new(Scripted), dir.join("runs"));
    sup.probe(Resources::default(), None).await.expect("probe");
    let _workload = entity_sdk_workload::install_on(&host, sup).await.unwrap();
    let _builds = install_on(&host, &host_pid).await.expect("app/builds");
    let listener = MemoryListener::bind(host_pid.clone(), to_host.clone()).unwrap();
    let serving = host.serve(listener);
    tokio::spawn(async move {
        let _ = serving.await;
    });

    let src = scratch("publish-src");
    std::fs::write(src.join("main.c"), b"int main(){}").unwrap();
    std::fs::create_dir_all(src.join(".entity")).unwrap();
    std::fs::write(src.join(BUILD_FILE), build_file()).unwrap();
    let v = create_from_dir(&host, &demo(), &src, Some("two steps"), 1)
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

    let caller = peer(full, &to_host, vec![]);
    caller
        .connect_to(&format!("memory://{host_pid}"))
        .await
        .expect("reaches the host");
    let d = DispatchHandle::Direct(caller.clone());
    let started = build(&d, &host_pid, &host_pid, &demo(), &v, "k1")
        .await
        .expect("202");
    let at = started.path(&host_pid);
    let mut ended = None;
    for _ in 0..600 {
        let e = host.store().load(&at).await.unwrap().expect("the record");
        let r = entity_sdk_builds_handler::Started::from_entity(&e).unwrap();
        if r.state != State::Walking {
            ended = Some(r);
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(ended.expect("walked").state, State::Ended);

    let h = entity_sdk_repos::kept::subject_of(&host_pid, &demo());
    let p = plan(&hd, std::slice::from_ref(&h)).await.expect("planned");
    assert_eq!(p.groups.len(), 1);
    let g = &p.groups[0];
    assert_eq!(
        g.runs,
        3,
        "every step's kept run: {:?}",
        p.keyed.keys().collect::<Vec<_>>()
    );
    assert!(g.outputs >= 3 && g.records >= 1, "{g:?}");
    assert_eq!(
        g.digest_only, 2,
        "`fetch`'s output, which `app` takes, and `report`'s, which nothing delivers, are their digests only: {g:?}"
    );

    // Not who asked: the build's own record is not bound.
    assert!(
        !p.keyed.keys().any(|k| k.contains("/started/")),
        "the asker's record is published"
    );
    // Nor its plan runs, which name that record.
    assert!(
        !p.keyed.keys().any(|k| k.contains("/plan-runs/")),
        "a plan run is published"
    );
    // Every key is under the builder's builds, or a record's signature.
    for k in p.keyed.keys() {
        assert!(
            k.starts_with(&format!("{BUILDS}{h}/"))
                || k.starts_with(&format!("{BUILDS}provenance/"))
                || k.starts_with("system/signature/"),
            "{k}"
        );
    }

    let bodies = ByHash(
        p.by_hash
            .iter()
            .map(|e| (e.content_hash, e.clone()))
            .collect(),
    );
    // `[deliver.app]`: `app`'s output, the one run given `fetch`'s on its `deps` mount.
    let delivered: Vec<Hash> = p
        .keyed
        .iter()
        .filter(|(k, _)| entity_sdk_builds_handler::published::kept_run_key(k).is_some())
        .map(|(_, e)| Run::from_entity(e).unwrap())
        .filter(|run| run.inputs.contains_key("deps"))
        .flat_map(|run| run.outputs.into_values())
        .collect();
    assert_eq!(delivered.len(), 1, "one delivered output");
    let (mut outputs, mut digest_only) = (0, 0);
    for (k, e) in &p.keyed {
        let Some((_, kept)) = entity_sdk_builds_handler::published::kept_run_key(k) else {
            continue;
        };
        assert_eq!(e.content_hash, kept);
        let run = Run::from_entity(e).unwrap();
        let log = bodies.load(run.log.expect("a log")).await.unwrap();
        assert!(log.is_some(), "{k}: its log is served");
        for made in run.outputs.values() {
            let held = entity_sdk_workload::client::held_files(&hd, &host_pid, made)
                .await
                .unwrap()
                .expect("held on the host");
            let read = entity_sdk_repos::bundle::bundle_files_in(&bodies, made)
                .await
                .unwrap();
            if !delivered.contains(made) {
                assert!(
                    read.is_none(),
                    "{k}: an undelivered output's bodies are not published"
                );
                digest_only += 1;
            } else {
                assert_eq!(
                    read.expect("the final output reads from the bodies by its name"),
                    held,
                    "{k}: the output's files"
                );
                outputs += 1;
            }
            let records: Vec<&String> = p
                .keyed
                .keys()
                .filter(|r| r.starts_with(&format!("{BUILDS}provenance/{}/", made.to_hex())))
                .collect();
            assert!(!records.is_empty(), "{k}: a record about its output");
            for r in records {
                let att = r.rsplit('/').next().unwrap();
                assert!(
                    p.keyed
                        .keys()
                        .any(|s| s.starts_with("system/signature/") && s.contains(att)),
                    "{r}: its signature is bound beside it"
                );
            }
        }
    }
    assert!(
        outputs == 1 && digest_only == 2,
        "the delivered output read back, the other two not ({outputs}, {digest_only})"
    );

    // Only what is named: nothing for no group, and a path is not a group.
    let none = plan(&hd, &[]).await.unwrap();
    assert!(none.keyed.is_empty() && none.by_hash.is_empty());
    assert!(matches!(
        plan(&hd, &["a/b".to_string()]).await,
        Err(PublishError::Group(_))
    ));
}
