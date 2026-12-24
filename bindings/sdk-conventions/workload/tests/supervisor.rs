//! The supervisor against a scripted driver: admission order and refusals (WL-1/2/3/4/7/20), the
//! run record before the attempt (WL-8), the ended run kept at `app/builds/runs/` and a signed
//! `build-provenance` per output (R-11e-3), and the `host/workload` handler's own road.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use ciborium::Value;
use entity_capability::{GrantEntry, IdScope, PathScope};
use entity_hash::Hash;
use entity_sdk::{PeerContext, PeerContextBuilder};
use entity_sdk_workload::bundle;
use entity_sdk_workload::records::{
    Description, Environment, Isolation, Mount, MountDir, Resources, Run, RunnerRecord, Stack,
    KIND_CONTAINER_STACK,
};
use entity_sdk_workload::supervisor::{Authority, Refusal};
use entity_sdk_workload::{
    ApplyRequest, BuildStep, Cancel, Described, Driver, EndedBy, RunEnd, RunSpec, Supervisor,
};

const DIGEST: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";

#[derive(Clone)]
enum Script {
    /// Copy every `in` mount's files into the `out` mount `out`, write `ok` to `out/done`, exit 0.
    CopyInputs,
    /// Write `out/done` and exit with this code.
    Exit(i64),
    /// Wait for the cancel.
    Hang,
}

struct Fake {
    script: Mutex<Script>,
    runs: AtomicUsize,
    peer: Mutex<Weak<PeerContext>>,
    /// For each run: whether its run record was bound before `run` was called (WL-8).
    record_first: Mutex<Vec<bool>>,
}

impl Fake {
    fn new(script: Script) -> Arc<Self> {
        Arc::new(Self {
            script: Mutex::new(script),
            runs: AtomicUsize::new(0),
            peer: Mutex::new(Weak::new()),
            record_first: Mutex::new(Vec::new()),
        })
    }
}

fn copy_tree(from: &std::path::Path, to: &std::path::Path) {
    // A one-file input is presented AT its mount path.
    if from.is_file() {
        let name = from.file_name().unwrap();
        std::fs::write(to.join(name), std::fs::read(from).unwrap()).unwrap();
        return;
    }
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let ty = e.file_type().unwrap();
        let dst = to.join(e.file_name());
        if ty.is_dir() {
            std::fs::create_dir_all(&dst).unwrap();
            copy_tree(&e.path(), &dst);
        } else if ty.is_file() {
            std::fs::write(&dst, std::fs::read(e.path()).unwrap()).unwrap();
        }
    }
}

#[async_trait::async_trait]
impl Driver for Fake {
    fn environment_kind(&self) -> &'static str {
        "container"
    }

    async fn describe(&self) -> Result<Described, String> {
        Ok(Described {
            record: RunnerRecord {
                name: "fake".into(),
                version: "1".into(),
                host_platform: "x86_64-linux".into(),
            },
            arch: vec!["amd64".into()],
            system: "x86_64-linux".into(),
        })
    }

    fn admit(&self, stack: &Stack) -> Result<(), String> {
        match stack.environment {
            Environment::ContainerOci(_) => Ok(()),
            _ => Err("not a container".into()),
        }
    }

    async fn run(&self, spec: RunSpec, cancel: Arc<Cancel>) -> RunEnd {
        self.runs.fetch_add(1, Ordering::SeqCst);
        if let Some(peer) = self.peer.lock().unwrap().upgrade() {
            let bound = peer
                .store()
                .list_entities(&format!("/{}/host/workload/", peer.peer_id()))
                .into_iter()
                .filter_map(|(_, e)| Run::from_entity(&e).ok())
                .any(|r| r.id == spec.run_id);
            self.record_first.lock().unwrap().push(bound);
        }
        std::fs::write(&spec.log_path, b"fake console\n").unwrap();
        let script = self.script.lock().unwrap().clone();
        let out = spec.mounts.get("out").cloned();
        match script {
            Script::Hang => {
                cancel.notify.notified().await;
                RunEnd::Ended {
                    exit_code: None,
                    ended_by: cancel.reason().unwrap_or(EndedBy::Supervisor),
                    reason: None,
                }
            }
            Script::CopyInputs | Script::Exit(_) => {
                if let Some(out) = &out {
                    if matches!(script, Script::CopyInputs) {
                        for (name, m) in &spec.stack.mounts {
                            if m.dir == MountDir::In {
                                copy_tree(&spec.mounts[name], out);
                            }
                        }
                    }
                    std::fs::write(out.join("done"), b"ok").unwrap();
                }
                RunEnd::Ended {
                    exit_code: Some(match script {
                        Script::Exit(c) => c,
                        _ => 0,
                    }),
                    ended_by: EndedBy::Payload,
                    reason: None,
                }
            }
        }
    }

    fn isolation(&self, _stack: &Stack) -> Isolation {
        // Mixed, so a record that writes a constant cannot match it by luck (P33).
        Isolation {
            network: true,
            files: false,
            privilege: true,
        }
    }

    fn probe_stack(&self) -> Option<Stack> {
        Some(stack(&[]))
    }
}

fn stack(inputs: &[&str]) -> Stack {
    let mut mounts = BTreeMap::new();
    for i in inputs {
        mounts.insert(
            i.to_string(),
            Mount {
                dir: MountDir::In,
                at: format!("/in/{i}"),
                is_file: false,
            },
        );
    }
    mounts.insert(
        "out".into(),
        Mount {
            dir: MountDir::Out,
            at: "/out".into(),
            is_file: false,
        },
    );
    Stack {
        environment: Environment::ContainerOci(DIGEST.into()),
        command: vec!["/bin/build".into()],
        env: BTreeMap::new(),
        workdir: None,
        mounts,
    }
}

fn scratch(name: &str) -> PathBuf {
    let p = PathBuf::from(std::env::var("HOME").unwrap())
        .join(".cache/scratch/wl-supervisor-test")
        .join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

struct Rig {
    ctx: Arc<PeerContext>,
    sup: Arc<Supervisor>,
    fake: Arc<Fake>,
    dir: PathBuf,
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn rig(
    name: &str,
    script: Script,
    ceilings: Resources,
    time_ms: Option<u64>,
    probe: bool,
) -> Rig {
    let ctx = Arc::new(
        PeerContextBuilder::new()
            .generate_keypair()
            .build()
            .expect("peer"),
    );
    let fake = Fake::new(Script::Exit(0));
    *fake.peer.lock().unwrap() = Arc::downgrade(&ctx);
    let dir = scratch(name);
    let sup = Supervisor::new(&ctx, fake.clone(), dir.join("runs"));
    if probe {
        sup.probe(ceilings, time_ms)
            .await
            .expect("the no-op run passes");
    }
    *fake.script.lock().unwrap() = script;
    Rig {
        ctx,
        sup,
        fake,
        dir,
    }
}

async fn put(ctx: &PeerContext, e: entity_entity::Entity) -> Hash {
    ctx.store().put_content_async(e).await.expect("put")
}

async fn describe(ctx: &PeerContext, s: &Stack, reserve: Resources) -> Hash {
    let payload = put(ctx, s.to_entity().unwrap()).await;
    put(
        ctx,
        Description {
            payload_kind: KIND_CONTAINER_STACK.into(),
            payload,
            reserve,
            has_requests: false,
        }
        .to_entity()
        .unwrap(),
    )
    .await
}

/// A held directory bundle of `files`, by name.
async fn held_input(ctx: &PeerContext, dir: &std::path::Path, files: &[(&str, &[u8])]) -> Hash {
    let src = dir.join(format!("src-{}", files.len()));
    let _ = std::fs::remove_dir_all(&src);
    std::fs::create_dir_all(&src).unwrap();
    for (p, bytes) in files {
        std::fs::write(src.join(p), bytes).unwrap();
    }
    let b = bundle::lift_dir(ctx, &src).await.expect("lift");
    bundle::hold(ctx, &b).await.expect("hold");
    b.name
}

async fn held_file(ctx: &PeerContext, dir: &std::path::Path, bytes: &[u8]) -> Hash {
    let f = dir.join("request.file");
    std::fs::write(&f, bytes).unwrap();
    let b = bundle::lift_file(ctx, &f).await.expect("lift");
    bundle::hold(ctx, &b).await.expect("hold");
    b.name
}

fn request(
    name: &str,
    description: Hash,
    key: &str,
    inputs: BTreeMap<String, Hash>,
) -> ApplyRequest {
    ApplyRequest {
        name: name.into(),
        description,
        lifecycle: "job".into(),
        inputs,
        timeout_ms: None,
        runner: None,
        idempotency_key: key.into(),
        build: None,
    }
}

/// A caller holding one passing entry whose `payload_kinds` are `kinds`.
fn caller(kinds: &[&str], readable: BTreeMap<Hash, bool>) -> Authority {
    let mut allowances = BTreeMap::new();
    allowances.insert(
        "payload_kinds".to_string(),
        Value::Array(kinds.iter().map(|k| Value::Text(k.to_string())).collect()),
    );
    Authority::Caller {
        peer_id: "remote".into(),
        capability: None,
        passing: vec![GrantEntry {
            readable: true,
            handlers: PathScope::new(vec!["host/workload".into()]),
            resources: PathScope::new(vec!["/*/*".into()]),
            operations: IdScope::new(vec!["apply".into()]),
            peers: None,
            constraints: None,
            allowances: Some(allowances),
        }],
        readable,
    }
}

fn runs(ctx: &PeerContext, name: &str) -> Vec<Run> {
    let prefix = format!("/{}/host/workload/{name}/runs/", ctx.peer_id());
    ctx.store()
        .list_entities(&prefix)
        .into_iter()
        .filter_map(|(_, e)| Run::from_entity(&e).ok())
        .collect()
}

async fn ended(ctx: &PeerContext, name: &str, id: &str) -> Run {
    for _ in 0..400 {
        if let Some(r) = runs(ctx, name).into_iter().find(|r| r.id == id) {
            if r.state == "ended" || r.state == "failed-to-start" {
                return r;
            }
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("run {id} never ended");
}

fn assert_refused(
    r: Result<entity_sdk_workload::supervisor::Applied, Refusal>,
    status: u32,
    code: &str,
) {
    match r {
        Err(Refusal {
            status: s, code: c, ..
        }) => assert_eq!((s, c), (status, code)),
        Ok(a) => panic!("expected {status} {code}, applied {a:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_offered_until_the_no_op_run_passed_and_the_entry_names_that_run() {
    let r = rig("probe", Script::Exit(0), Resources::default(), None, false).await;
    let d = describe(&r.ctx, &stack(&[]), Resources::default()).await;
    assert_refused(
        r.sup
            .apply(
                request("job", d, "k", BTreeMap::new()),
                Authority::PeerOwnAct,
            )
            .await,
        503,
        "no_runner_offered",
    );
    assert!(
        runs(&r.ctx, "job").is_empty(),
        "WL-27: a refused apply writes no run"
    );

    let offered = r
        .sup
        .probe(Resources::default(), None)
        .await
        .expect("probe passes");
    let shown_by = offered
        .shown_by
        .expect("the entry names the run that showed it");
    let at = format!("/{}/app/builds/runs/{}", r.ctx.peer_id(), shown_by.to_hex());
    let kept = Run::from_entity(&r.ctx.store().get(&at).expect("the probe run is kept")).unwrap();
    assert_eq!(
        (kept.exit_code, kept.ended_by.as_deref()),
        (Some(0), Some("payload"))
    );
    assert!(r
        .ctx
        .store()
        .get(&r.sup.offered_path("container"))
        .is_some());

    // A probe that fails withdraws the entry: presence is not validity.
    *r.fake.script.lock().unwrap() = Script::Exit(3);
    assert!(r.sup.probe(Resources::default(), None).await.is_err());
    assert!(r
        .ctx
        .store()
        .get(&r.sup.offered_path("container"))
        .is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_job_writes_its_run_record_before_the_attempt_and_keeps_the_ended_run() {
    let r = rig("job", Script::CopyInputs, Resources::default(), None, true).await;
    let src = held_input(&r.ctx, &r.dir, &[("a.txt", b"alpha"), ("b.txt", b"beta")]).await;
    let d = describe(&r.ctx, &stack(&["src"]), Resources::default()).await;
    let inputs = BTreeMap::from([("src".to_string(), src)]);
    let applied = r
        .sup
        .apply(
            request("job", d, "k1", inputs.clone()),
            Authority::PeerOwnAct,
        )
        .await
        .expect("applied");
    let run = ended(&r.ctx, "job", &applied.run).await;
    assert_eq!(
        r.fake.record_first.lock().unwrap().last(),
        Some(&true),
        "WL-8: the run record exists before the attempt starts"
    );
    assert_eq!(run.state, "ended");
    assert_eq!(
        (run.exit_code, run.ended_by.as_deref()),
        (Some(0), Some("payload"))
    );
    assert_eq!(run.inputs, inputs);
    assert!(
        !run.hermetic,
        "12.6/18.4: an image by OCI digest is not in the input set"
    );
    assert!(!run.sandbox);
    assert_eq!(run.presented, 1);
    assert_eq!(run.lifecycle, "job");
    assert!(run.log.is_some(), "the log is named once at the end");
    for k in ["container", "container_stack", "container_runner"] {
        assert!(run.runner.contains_key(k), "RUNNER §4's key {k}");
    }
    let out = run.outputs.get("out").expect("the output is named");
    let held = bundle::read_held(&r.ctx, out)
        .await
        .unwrap()
        .expect("held by its name");
    assert!(held.entries.contains_key("a.txt") && held.entries.contains_key("done"));

    let kept = format!("/{}/app/builds/runs/", r.ctx.peer_id());
    let kept: Vec<_> = r
        .ctx
        .store()
        .list_entities(&kept)
        .into_iter()
        .filter_map(|(p, e)| {
            Run::from_entity(&e)
                .ok()
                .map(|run| (p, run, e.content_hash))
        })
        .filter(|(_, k, _)| k.id == run.id)
        .collect();
    assert_eq!(kept.len(), 1);
    assert!(
        kept[0].0.ends_with(&kept[0].2.to_hex()),
        "named by the hash of its bytes"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_repeated_key_starts_nothing_and_a_new_key_is_a_new_run() {
    let r = rig("keys", Script::Exit(0), Resources::default(), None, true).await;
    let d = describe(&r.ctx, &stack(&[]), Resources::default()).await;
    let before = r.fake.runs.load(Ordering::SeqCst);
    let a = r
        .sup
        .apply(
            request("job", d, "k1", BTreeMap::new()),
            Authority::PeerOwnAct,
        )
        .await
        .unwrap();
    ended(&r.ctx, "job", &a.run).await;
    let again = r
        .sup
        .apply(
            request("job", d, "k1", BTreeMap::new()),
            Authority::PeerOwnAct,
        )
        .await
        .unwrap();
    assert!(again.repeated);
    assert_eq!(again.run, a.run, "WL-3: answers what it caused");
    let b = r
        .sup
        .apply(
            request("job", d, "k2", BTreeMap::new()),
            Authority::PeerOwnAct,
        )
        .await
        .unwrap();
    ended(&r.ctx, "job", &b.run).await;
    assert_ne!(
        b.run, a.run,
        "WL-4: a new key is a new run, never a cache hit"
    );
    assert_eq!(r.fake.runs.load(Ordering::SeqCst) - before, 2);
    assert_eq!(runs(&r.ctx, "job").len(), 2);

    // A repeat with different parameters is refused.
    let other = describe(&r.ctx, &stack(&["x"]), Resources::default()).await;
    assert_refused(
        r.sup
            .apply(
                request("job", other, "k1", BTreeMap::new()),
                Authority::PeerOwnAct,
            )
            .await,
        400,
        "invalid_params",
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_grant_admits_the_payload_kinds_it_names_or_every_kind_under_the_star() {
    let r = rig("kinds", Script::Exit(0), Resources::default(), None, true).await;
    let d = describe(&r.ctx, &stack(&[]), Resources::default()).await;
    // WL-1, WL-24: absent, or another kind.
    for kinds in [&[][..], &["native-stack"][..]] {
        assert_refused(
            r.sup
                .apply(
                    request("job", d, "k", BTreeMap::new()),
                    caller(kinds, BTreeMap::new()),
                )
                .await,
            403,
            "capability_denied",
        );
    }
    assert!(
        runs(&r.ctx, "job").is_empty(),
        "WL-1: refused before any run record"
    );
    let ok = r
        .sup
        .apply(
            request("job", d, "k", BTreeMap::new()),
            caller(&[KIND_CONTAINER_STACK], BTreeMap::new()),
        )
        .await
        .expect("a grant naming the kind admits it");
    let run = ended(&r.ctx, "job", &ok.run).await;
    let instance = r.ctx.store().get(&r.sup.instance_path("job")).unwrap();
    let instance = entity_sdk_workload::records::Instance::from_entity(&instance).unwrap();
    assert_eq!(
        (instance.author.as_str(), instance.status.as_str()),
        ("remote", "succeeded")
    );
    assert_eq!(run.state, "ended");
    // WL-24 (Am. 6 14.1): `"*"` admits every kind.
    let star = r
        .sup
        .apply(
            request("job2", d, "k2", BTreeMap::new()),
            caller(&["*"], BTreeMap::new()),
        )
        .await
        .expect("WL-24: `*` admits the kind");
    assert_eq!(ended(&r.ctx, "job2", &star.run).await.state, "ended");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_input_the_caller_cannot_read_or_the_host_does_not_hold_is_refused() {
    let r = rig("inputs", Script::Exit(0), Resources::default(), None, true).await;
    let src = held_input(&r.ctx, &r.dir, &[("a", b"a")]).await;
    let d = describe(&r.ctx, &stack(&["src"]), Resources::default()).await;
    let inputs = BTreeMap::from([("src".to_string(), src)]);
    // WL-7: the host holds it, the caller cannot read it.
    assert_refused(
        r.sup
            .apply(
                request("job", d, "k", inputs.clone()),
                caller(&[KIND_CONTAINER_STACK], BTreeMap::from([(src, false)])),
            )
            .await,
        403,
        "capability_denied",
    );
    // Not held here at all.
    let unheld = Hash::compute_format(
        "test/nothing",
        b"nothing",
        entity_hash::HASH_ALGORITHM_SHA256,
    )
    .unwrap();
    assert_refused(
        r.sup
            .apply(
                request("job", d, "k", BTreeMap::from([("src".to_string(), unheld)])),
                Authority::PeerOwnAct,
            )
            .await,
        404,
        "content_not_found",
    );
    // Unbound.
    assert_refused(
        r.sup
            .apply(
                request("job", d, "k", BTreeMap::new()),
                Authority::PeerOwnAct,
            )
            .await,
        400,
        "invalid_params",
    );
    assert!(runs(&r.ctx, "job").is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reserve_or_a_limit_above_a_stated_ceiling_is_refused_before_any_run() {
    let ceilings = Resources {
        memory_bytes: Some(1 << 20),
        scratch_bytes: None,
        cpus: Some(2),
        processes: None,
    };
    let r = rig("ceiling", Script::Exit(0), ceilings, Some(60_000), true).await;
    let big = describe(
        &r.ctx,
        &stack(&[]),
        Resources {
            memory_bytes: Some(2 << 20),
            ..Default::default()
        },
    )
    .await;
    assert_refused(
        r.sup
            .apply(
                request("job", big, "k", BTreeMap::new()),
                Authority::PeerOwnAct,
            )
            .await,
        503,
        "insufficient_capacity",
    );
    let fits = describe(&r.ctx, &stack(&[]), Resources::default()).await;
    let mut long = request("job", fits, "k2", BTreeMap::new());
    long.timeout_ms = Some(120_000);
    assert_refused(
        r.sup.apply(long, Authority::PeerOwnAct).await,
        503,
        "insufficient_capacity",
    );
    assert!(runs(&r.ctx, "job").is_empty(), "WL-20: no run record");

    // No limit asked: the run runs under the ceiling, and says so.
    let a = r
        .sup
        .apply(
            request("job", fits, "k3", BTreeMap::new()),
            Authority::PeerOwnAct,
        )
        .await
        .unwrap();
    assert_eq!(ended(&r.ctx, "job", &a.run).await.limit_ms, Some(60_000));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_build_step_mints_one_signed_build_provenance_per_output_where_its_output_finds_it() {
    let r = rig(
        "build",
        Script::CopyInputs,
        Resources::default(),
        None,
        true,
    )
    .await;
    let src = held_input(&r.ctx, &r.dir, &[("main.c", b"int main(){}")]).await;
    let req = held_file(&r.ctx, &r.dir, b"{\"recipe\":1}").await;
    let d = describe(&r.ctx, &stack(&["src", "request"]), Resources::default()).await;
    let mut apply = request(
        "build",
        d,
        "k",
        BTreeMap::from([("src".to_string(), src), ("request".to_string(), req)]),
    );
    apply.build = Some(BuildStep {
        request: Some("request".into()),
        source: "src".into(),
        format: "test-recipe".into(),
        target: Some("x86_64-linux".into()),
    });
    let a = r.sup.apply(apply, Authority::PeerOwnAct).await.unwrap();
    let run = ended(&r.ctx, "build", &a.run).await;
    let out = run.outputs["out"];
    // The record is found from the output alone (PACKAGE §2's path).
    let prefix = format!(
        "/{}/app/builds/provenance/{}/",
        r.ctx.peer_id(),
        out.to_hex()
    );
    let mut found = Vec::new();
    for _ in 0..200 {
        found = r.ctx.store().list_entities(&prefix);
        if !found.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(found.len(), 1, "one record per output");
    let (path, entity) = &found[0];
    assert!(path.ends_with(&entity.content_hash.to_hex()));
    let att = entity_attestation::AttestationData::from_entity(entity).unwrap();
    assert_eq!(att.attested, out);
    assert_eq!(att.attesting, r.ctx.identity_hash());
    assert_eq!(att.kind(), Some("build-provenance"));
    let prop = |k: &str| {
        att.properties
            .iter()
            .find(|(key, _)| key.as_text() == Some(k))
            .map(|(_, v)| v.clone())
    };
    assert_eq!(
        prop("output")
            .and_then(|v| v.as_text().map(str::to_string))
            .as_deref(),
        Some("out")
    );
    let request_hash = prop("request")
        .and_then(|v| v.as_map().cloned())
        .and_then(|m| {
            m.into_iter()
                .find(|(k, _)| k.as_text() == Some("hash"))
                .map(|(_, v)| v)
        })
        .and_then(|v| v.as_bytes().cloned())
        .map(|b| Hash::from_bytes(&b).unwrap());
    let held = bundle::read_held(&r.ctx, &req).await.unwrap().unwrap();
    match held.entries.get("") {
        Some(entity_local_files::BundleEntry::File { content, .. }) => {
            assert_eq!(
                request_hash,
                Some(*content),
                "request.hash is over the request's bytes as one blob"
            )
        }
        other => panic!("the request is a one-file bundle: {other:?}"),
    }
    // Signed by this peer: the attestation verifies.
    let verified = r
        .ctx
        .attestation()
        .verify(entity.content_hash, None)
        .await
        .expect("verify");
    assert!(verified.valid, "{:?}", verified.reason);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_run_is_kept_and_attests_nothing() {
    let r = rig("failed", Script::Exit(2), Resources::default(), None, true).await;
    let src = held_input(&r.ctx, &r.dir, &[("a", b"a")]).await;
    let req = held_file(&r.ctx, &r.dir, b"req").await;
    let d = describe(&r.ctx, &stack(&["src", "request"]), Resources::default()).await;
    let mut apply = request(
        "f",
        d,
        "k",
        BTreeMap::from([("src".to_string(), src), ("request".to_string(), req)]),
    );
    apply.build = Some(BuildStep {
        request: Some("request".into()),
        source: "src".into(),
        format: "test-recipe".into(),
        target: Some("t".into()),
    });
    let a = r.sup.apply(apply, Authority::PeerOwnAct).await.unwrap();
    let run = ended(&r.ctx, "f", &a.run).await;
    assert_eq!(run.exit_code, Some(2));
    let instance = r.ctx.store().get(&r.sup.instance_path("f")).unwrap();
    assert_eq!(
        entity_sdk_workload::records::Instance::from_entity(&instance)
            .unwrap()
            .status,
        "failed"
    );
    let kept = r
        .ctx
        .store()
        .list_entities(&format!("/{}/app/builds/runs/", r.ctx.peer_id()));
    assert!(kept
        .iter()
        .any(|(_, e)| Run::from_entity(e).map(|k| k.id == run.id).unwrap_or(false)));
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(r
        .ctx
        .store()
        .list_entities(&format!("/{}/app/builds/provenance/", r.ctx.peer_id()))
        .is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn stop_ends_the_run_by_the_caller() {
    let r = rig("stop", Script::Hang, Resources::default(), None, true).await;
    let d = describe(&r.ctx, &stack(&[]), Resources::default()).await;
    let a = r
        .sup
        .apply(
            request("svc", d, "k", BTreeMap::new()),
            Authority::PeerOwnAct,
        )
        .await
        .unwrap();
    for _ in 0..200 {
        if r.sup.stop("svc") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let run = ended(&r.ctx, "svc", &a.run).await;
    assert_eq!(run.ended_by.as_deref(), Some("caller"));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_handler_answers_202_on_the_peers_own_apply_and_refuses_a_resource_that_is_no_instance()
{
    let r = rig("handler", Script::Exit(0), Resources::default(), None, true).await;
    let _h = entity_sdk_workload::install_on(&r.ctx, r.sup.clone())
        .await
        .expect("installed");
    let d = describe(&r.ctx, &stack(&[]), Resources::default()).await;
    let params =
        entity_sdk_workload::apply_params(&d, "job", &BTreeMap::new(), "k", None, None).unwrap();
    let at = |p: &str| entity_handler::ExecuteOptions {
        resource: Some(entity_capability::ResourceTarget {
            targets: vec![p.to_string()],
            exclude: vec![],
        }),
        ..Default::default()
    };
    let res = r
        .ctx
        .execute(
            "host/workload",
            "apply",
            params.clone(),
            at(&r.sup.instance_path("via-handler")),
        )
        .await
        .unwrap();
    assert_eq!(
        res.status,
        202,
        "{:?}",
        String::from_utf8_lossy(&res.result.data)
    );
    assert_eq!(res.result.entity_type, entity_sdk_workload::TYPE_APPLIED);
    let bad = r
        .ctx
        .execute(
            "host/workload",
            "apply",
            params,
            at(&format!("/{}/host/workload/a/b", r.ctx.peer_id())),
        )
        .await
        .unwrap();
    assert_eq!(bad.status, 400);
    let code = entity_handler::decode_error_entity(&bad.result).and_then(|(c, _)| c);
    assert_eq!(code.as_deref(), Some("invalid_params"));
}

/// WL-8, discriminating: on a single-thread runtime the attempt is spawned and not yet polled when
/// `apply` answers, so a run record bound by the attempt itself would not be there yet. (The
/// driver-side check above cannot tell: the attempt rewrites the record as `running` first.)
#[tokio::test(flavor = "current_thread")]
async fn the_run_record_is_bound_when_apply_answers_before_the_attempt_runs() {
    let r = rig("before", Script::Exit(0), Resources::default(), None, true).await;
    let d = describe(&r.ctx, &stack(&[]), Resources::default()).await;
    let before = r.fake.runs.load(Ordering::SeqCst);
    let a = r
        .sup
        .apply(
            request("job", d, "k", BTreeMap::new()),
            Authority::PeerOwnAct,
        )
        .await
        .unwrap();
    let bound: Vec<Run> = runs(&r.ctx, "job");
    assert_eq!(
        r.fake.runs.load(Ordering::SeqCst),
        before,
        "the attempt has not started"
    );
    assert_eq!(
        bound.len(),
        1,
        "the run record is written before the attempt (WL-8)"
    );
    assert_eq!(
        (bound[0].id.as_str(), bound[0].state.as_str()),
        (a.run.as_str(), "starting")
    );
    ended(&r.ctx, "job", &a.run).await;
}

/// `stack`'s entity with `add` spliced in: at the top level (`at` empty), into the
/// container environment's map, or into one mount's map.
fn stack_with(at: &[&str], add: (&str, ciborium::Value)) -> entity_entity::Entity {
    let e = stack(&[]).to_entity().unwrap();
    let mut v: ciborium::Value = ciborium::from_reader(e.data.as_slice()).unwrap();
    let mut m = &mut v;
    for key in at {
        let ciborium::Value::Map(entries) = m else {
            panic!("not a map at {key}")
        };
        m = &mut entries
            .iter_mut()
            .find(|(k, _)| k.as_text() == Some(*key))
            .expect("the member")
            .1;
    }
    let ciborium::Value::Map(entries) = m else {
        panic!("not a map")
    };
    entries.push((ciborium::Value::Text(add.0.into()), add.1));
    entity_entity::Entity::new(e.entity_type.as_str(), entity_ecf::to_ecf(&v)).unwrap()
}

/// ⛔ **RUNNER 20.3: a stack is closed.** A member this runner does not implement — at the top
/// (`devices`), in the environment (`environment.container.platform`), or in a mount (14.2's
/// `under`) — is refused `400 unsupported_mode`, naming it, before any run. Control: the same
/// stack without it runs.
///
/// Mutation (executed 2026-12-13): the top-level `closed(..)` call removed → RED (`devices` is
/// ignored and the run starts); the mount's removed → RED (`under` admitted).
#[tokio::test(flavor = "multi_thread")]
async fn a_stack_member_this_runner_does_not_implement_is_refused_by_name_before_any_run() {
    let r = rig("closed", Script::Exit(0), Resources::default(), None, true).await;
    for (at, add, named) in [
        (&[][..], "devices", "devices"),
        (
            &["environment", "container"][..],
            "platform",
            "environment.container.platform",
        ),
        (&["mounts", "out"][..], "under", "mounts.out.under"),
    ] {
        let payload = put(
            &r.ctx,
            stack_with(at, (add, ciborium::Value::Text("x".into()))),
        )
        .await;
        let d = put(
            &r.ctx,
            Description {
                payload_kind: KIND_CONTAINER_STACK.into(),
                payload,
                reserve: Resources::default(),
                has_requests: false,
            }
            .to_entity()
            .unwrap(),
        )
        .await;
        match r
            .sup
            .apply(
                request("job", d, add, BTreeMap::new()),
                Authority::PeerOwnAct,
            )
            .await
        {
            Err(Refusal {
                status,
                code,
                message,
            }) => {
                assert_eq!((status, code), (400, "unsupported_mode"), "{named}");
                assert!(message.contains(named), "names `{named}`: {message}");
            }
            Ok(a) => panic!("`{named}` was ignored and the stack applied: {a:?}"),
        }
    }
    assert!(
        runs(&r.ctx, "job").is_empty(),
        "20.3: before any run record"
    );
    let d = describe(&r.ctx, &stack(&[]), Resources::default()).await;
    r.sup
        .apply(
            request("job", d, "control", BTreeMap::new()),
            Authority::PeerOwnAct,
        )
        .await
        .expect("control: the closed stack without the member applies");
}

/// RUNNER 20.4: `processes` is a ceiling like the rest — a reserve above it is `503
/// insufficient_capacity` (13.4), before any run.
#[tokio::test(flavor = "multi_thread")]
async fn a_processes_reserve_above_the_ceiling_is_insufficient_capacity() {
    let ceilings = Resources {
        processes: Some(64),
        ..Default::default()
    };
    let r = rig("procs", Script::Exit(0), ceilings, None, true).await;
    let big = describe(
        &r.ctx,
        &stack(&[]),
        Resources {
            processes: Some(65),
            ..Default::default()
        },
    )
    .await;
    assert_refused(
        r.sup
            .apply(
                request("job", big, "k", BTreeMap::new()),
                Authority::PeerOwnAct,
            )
            .await,
        503,
        "insufficient_capacity",
    );
    assert!(runs(&r.ctx, "job").is_empty());
    let fits = describe(
        &r.ctx,
        &stack(&[]),
        Resources {
            processes: Some(64),
            ..Default::default()
        },
    )
    .await;
    r.sup
        .apply(
            request("job", fits, "k2", BTreeMap::new()),
            Authority::PeerOwnAct,
        )
        .await
        .expect("control: at the ceiling it applies");
}

/// Every `build-provenance` record under the provenance prefix of `out`, once one appears.
async fn provenance_of(ctx: &PeerContext, out: &Hash) -> Vec<String> {
    let prefix = format!("/{}/app/builds/provenance/{}/", ctx.peer_id(), out.to_hex());
    for _ in 0..200 {
        let found: Vec<String> = ctx
            .store()
            .list_entities(&prefix)
            .into_iter()
            .map(|(p, _)| p)
            .collect();
        if !found.is_empty() {
            return found;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    Vec::new()
}

/// **WL-25 and WL-26** (WORKLOAD 13.3, 13.6). One build step run twice under two keys, on one
/// builder: two run records, and ONE attestation entity (it carries no run id; one builder is one
/// witness). The same job without `build`: its run is kept and nothing is minted.
#[tokio::test(flavor = "multi_thread")]
async fn one_builder_running_one_step_twice_binds_one_attestation_and_keeps_two_runs() {
    let r = rig(
        "witness",
        Script::CopyInputs,
        Resources::default(),
        None,
        true,
    )
    .await;
    let src = held_input(&r.ctx, &r.dir, &[("main.c", b"int main(){}")]).await;
    let req = held_file(&r.ctx, &r.dir, b"{\"recipe\":1}").await;
    let d = describe(&r.ctx, &stack(&["src", "request"]), Resources::default()).await;
    let inputs = BTreeMap::from([("src".to_string(), src), ("request".to_string(), req)]);
    let step = || BuildStep {
        request: Some("request".into()),
        source: "src".into(),
        format: "test-recipe".into(),
        target: Some("x86_64-linux".into()),
    };
    let mut outs = Vec::new();
    let mut found = Vec::new();
    for key in ["k1", "k2"] {
        let mut apply = request("build", d, key, inputs.clone());
        apply.build = Some(step());
        let a = r.sup.apply(apply, Authority::PeerOwnAct).await.unwrap();
        let run = ended(&r.ctx, "build", &a.run).await;
        outs.push(run.outputs["out"]);
        found = provenance_of(&r.ctx, &run.outputs["out"]).await;
    }
    assert_eq!(outs[0], outs[1], "control: the step is repeatable here");
    assert_eq!(
        runs(&r.ctx, "build").len(),
        2,
        "WL-26: each run keeps its record"
    );
    assert_eq!(
        found.len(),
        1,
        "WL-26: one builder, one attestation entity: {found:?}"
    );

    // WL-25: without `build`, the run is kept and nothing is minted for its output.
    let src2 = held_input(&r.ctx, &r.dir, &[("a", b"a"), ("b", b"b")]).await;
    let d2 = describe(&r.ctx, &stack(&["src"]), Resources::default()).await;
    let a = r
        .sup
        .apply(
            request(
                "plain",
                d2,
                "k",
                BTreeMap::from([("src".to_string(), src2)]),
            ),
            Authority::PeerOwnAct,
        )
        .await
        .unwrap();
    let run = ended(&r.ctx, "plain", &a.run).await;
    assert_eq!(run.state, "ended");
    tokio::time::sleep(Duration::from_millis(200)).await;
    let prefix = format!(
        "/{}/app/builds/provenance/{}/",
        r.ctx.peer_id(),
        run.outputs["out"].to_hex()
    );
    assert!(
        r.ctx.store().list_entities(&prefix).is_empty(),
        "WL-25: a job with no `build` minted a build-provenance"
    );
}

/// **WORKLOAD 13.3's `? target`, through the handler.** `build` with no `target` decodes (the
/// member is optional on the wire), and admission refuses it `400 invalid_params` naming
/// `build.target`, before any run: no request format here states the spelling, and PACKAGE §2's
/// record cannot be written without one. Control: the same step with a `target` applies.
#[tokio::test(flavor = "multi_thread")]
async fn a_build_with_no_target_decodes_and_is_refused_where_no_format_states_one() {
    let r = rig(
        "target",
        Script::CopyInputs,
        Resources::default(),
        None,
        true,
    )
    .await;
    let _h = entity_sdk_workload::install_on(&r.ctx, r.sup.clone())
        .await
        .expect("installed");
    let src = held_input(&r.ctx, &r.dir, &[("main.c", b"int main(){}")]).await;
    let req = held_file(&r.ctx, &r.dir, b"{\"recipe\":1}").await;
    let d = describe(&r.ctx, &stack(&["src", "request"]), Resources::default()).await;
    let inputs = BTreeMap::from([("src".to_string(), src), ("request".to_string(), req)]);
    let apply = |key: &str, target: Option<&str>| {
        let step = BuildStep {
            request: Some("request".into()),
            source: "src".into(),
            format: "test-recipe".into(),
            target: target.map(str::to_string),
        };
        entity_sdk_workload::apply_params(&d, "job", &inputs, key, None, Some(&step)).unwrap()
    };
    let at = entity_handler::ExecuteOptions {
        resource: Some(entity_capability::ResourceTarget {
            targets: vec![r.sup.instance_path("build")],
            exclude: vec![],
        }),
        ..Default::default()
    };
    let res = r
        .ctx
        .execute("host/workload", "apply", apply("k1", None), at.clone())
        .await
        .unwrap();
    let (code, message) = entity_handler::decode_error_entity(&res.result).unwrap_or_default();
    assert_eq!((res.status, code.as_deref()), (400, Some("invalid_params")));
    assert!(
        message
            .as_deref()
            .unwrap_or_default()
            .contains("build.target"),
        "admission names the member, not the decoder: {message:?}"
    );
    assert!(runs(&r.ctx, "build").is_empty(), "before any run");
    let ok = r
        .ctx
        .execute(
            "host/workload",
            "apply",
            apply("k2", Some("x86_64-linux")),
            at,
        )
        .await
        .unwrap();
    assert_eq!(ok.status, 202, "control: with a target it applies");
}

/// One property of an attestation's `properties`, or of a map value inside it.
fn member(m: &[(Value, Value)], k: &str) -> Option<Value> {
    m.iter()
        .find(|(key, _)| key.as_text() == Some(k))
        .map(|(_, v)| v.clone())
}

/// Every `build-provenance` record about `out`, decoded, once `want` of them are bound.
async fn records_about(ctx: &PeerContext, out: &Hash, want: usize) -> Vec<Vec<(Value, Value)>> {
    let prefix = format!("/{}/app/builds/provenance/{}/", ctx.peer_id(), out.to_hex());
    let mut found = Vec::new();
    for _ in 0..300 {
        found = ctx.store().list_entities(&prefix);
        if found.len() >= want {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    found
        .iter()
        .map(|(_, e)| {
            entity_attestation::AttestationData::from_entity(e)
                .unwrap()
                .properties
        })
        .collect()
}

/// A record's `request.hash`.
fn request_hash_of(props: &[(Value, Value)]) -> Option<Hash> {
    member(props, "request")
        .and_then(|v| v.as_map().cloned())
        .and_then(|req| member(&req, "hash"))
        .and_then(|v| v.as_bytes().cloned())
        .map(|b| Hash::from_bytes(&b).unwrap())
}

/// **WL-28, RN-35, P33** (WORKLOAD Am. 8 16.1, 16.2; RUNNER 22.1, 22.4; PACKAGE A6-3). A step under
/// `container-stack` names no request: its record's `request` is `{format: "container-stack",
/// hash: <the run's container_stack>}`, `target` is `""`, the source is not among `build_inputs`,
/// and `environment` carries the run's `isolation` and `instance` verbatim. Two stacks differing
/// only in `command`, on one input set, are two requests.
///
/// Mutations (each through `scripts/mutate.sh`, 2026-12-15): the stack-format arm's `request.hash`
/// read from the run's `container` key (the image) → RED; `isolation` dropped from `environment` →
/// RED; `instance` dropped → RED. (The description's `payload` is the same hash as the run's
/// `container_stack`, so reading it there is not a mutation this row can see, nor a defect.)
#[tokio::test(flavor = "multi_thread")]
async fn a_container_stack_step_is_recorded_with_the_stack_as_its_request_and_the_runs_settings() {
    let r = rig(
        "stackfmt",
        Script::CopyInputs,
        Resources::default(),
        None,
        true,
    )
    .await;
    let src = held_input(&r.ctx, &r.dir, &[("main.c", b"int main(){}")]).await;
    let mut other = stack(&["src"]);
    other.command = vec!["/bin/build".into(), "--other".into()];
    let mut asked = Vec::new();
    for (key, s) in [("k1", stack(&["src"])), ("k2", other)] {
        let d = describe(&r.ctx, &s, Resources::default()).await;
        let mut apply = request(
            &format!("b-{key}"),
            d,
            key,
            BTreeMap::from([("src".to_string(), src)]),
        );
        apply.build = Some(BuildStep {
            request: None,
            source: "src".into(),
            format: KIND_CONTAINER_STACK.into(),
            target: None,
        });
        let a = r.sup.apply(apply, Authority::PeerOwnAct).await.unwrap();
        let run = ended(&r.ctx, &format!("b-{key}"), &a.run).await;
        // Both stacks copy one input, so the second run's output is the first's: one more record
        // under it each time, told apart by the request.
        let stack_hash = run.runner.get("container_stack").copied();
        let all = records_about(&r.ctx, &run.outputs["out"], asked.len() + 1).await;
        assert_eq!(
            all.len(),
            asked.len() + 1,
            "one record per request under the output"
        );
        let mine: Vec<_> = all
            .into_iter()
            .filter(|p| request_hash_of(p) == stack_hash)
            .collect();
        assert_eq!(
            mine.len(),
            1,
            "WL-28: exactly one record's request.hash is this run's container_stack"
        );
        let props = &mine[0];
        let req = member(props, "request")
            .and_then(|v| v.as_map().cloned())
            .expect("request");
        assert_eq!(
            member(&req, "format").and_then(|v| v.as_text().map(str::to_string)),
            Some(KIND_CONTAINER_STACK.to_string())
        );
        let hash = request_hash_of(props);
        assert_eq!(
            member(props, "target").and_then(|v| v.as_text().map(str::to_string)),
            Some(String::new()),
            "WL-28: target is \"\""
        );
        assert_eq!(
            member(props, "build_inputs").and_then(|v| v.as_array().map(Vec::len)),
            Some(0),
            "the source is source_ref, not a build input"
        );
        let env = member(props, "environment")
            .and_then(|v| v.as_map().cloned())
            .expect("environment");
        let iso = member(&env, "isolation")
            .and_then(|v| v.as_map().cloned())
            .expect("P33: environment.isolation");
        let flag = |k: &str| member(&iso, k).and_then(|v| v.as_bool());
        assert_eq!(
            (flag("network"), flag("files"), flag("privilege")),
            (
                Some(run.isolation.network),
                Some(run.isolation.files),
                Some(run.isolation.privilege)
            ),
            "P33: the run's isolation, verbatim"
        );
        assert_eq!(
            member(&env, "instance").and_then(|v| v.as_text().map(str::to_string)),
            Some(run.instance.clone()),
            "P33: the run's instance, verbatim"
        );
        asked.push(hash);
    }
    assert_ne!(asked[0], asked[1], "RN-35: two commands, two requests");
}

/// **WL-29, RN-36** (WORKLOAD Am. 8 16.1), through the handler: each refusal is `400
/// invalid_params` naming its member, before any run record. A `container-stack` format with a
/// `request`; one naming a stack kind other than the payload's; another format with no `request`;
/// a `target` other than `""` under `container-stack`. Control: `container-stack` with `target: ""`
/// applies.
///
/// Mutations (`scripts/mutate.sh`, 2026-12-15): each of the four checks removed → RED on its arm.
#[tokio::test(flavor = "multi_thread")]
async fn each_refusal_of_a_stack_format_step_is_invalid_params_before_any_run() {
    let r = rig("wl29", Script::CopyInputs, Resources::default(), None, true).await;
    let _h = entity_sdk_workload::install_on(&r.ctx, r.sup.clone())
        .await
        .expect("installed");
    let src = held_input(&r.ctx, &r.dir, &[("main.c", b"int main(){}")]).await;
    let req = held_file(&r.ctx, &r.dir, b"{\"recipe\":1}").await;
    let d = describe(&r.ctx, &stack(&["src", "request"]), Resources::default()).await;
    let inputs = BTreeMap::from([("src".to_string(), src), ("request".to_string(), req)]);
    let at = entity_handler::ExecuteOptions {
        resource: Some(entity_capability::ResourceTarget {
            targets: vec![r.sup.instance_path("wl29")],
            exclude: vec![],
        }),
        ..Default::default()
    };
    let step = |request: Option<&str>, format: &str, target: Option<&str>| BuildStep {
        request: request.map(str::to_string),
        source: "src".into(),
        format: format.into(),
        target: target.map(str::to_string),
    };
    for (i, (s, names)) in [
        (
            step(Some("request"), KIND_CONTAINER_STACK, None),
            "build.request",
        ),
        (step(None, "virtual-machine-stack", None), "build.format"),
        (
            step(None, "test-recipe", Some("x86_64-linux")),
            "build.request",
        ),
        (
            step(None, KIND_CONTAINER_STACK, Some("x86_64-linux")),
            "build.target",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let params =
            entity_sdk_workload::apply_params(&d, "job", &inputs, &format!("k{i}"), None, Some(&s))
                .unwrap();
        let res = r
            .ctx
            .execute("host/workload", "apply", params, at.clone())
            .await
            .unwrap();
        let (code, message) = entity_handler::decode_error_entity(&res.result).unwrap_or_default();
        assert_eq!(
            (res.status, code.as_deref()),
            (400, Some("invalid_params")),
            "arm {i}: {s:?}"
        );
        assert!(
            message.as_deref().unwrap_or_default().contains(names),
            "arm {i} names `{names}`: {message:?}"
        );
    }
    assert!(
        runs(&r.ctx, "wl29").is_empty(),
        "16.1: before any run record"
    );
    let ok = entity_sdk_workload::apply_params(
        &d,
        "job",
        &inputs,
        "control",
        None,
        Some(&step(None, KIND_CONTAINER_STACK, Some(""))),
    )
    .unwrap();
    let res = r
        .ctx
        .execute("host/workload", "apply", ok, at)
        .await
        .unwrap();
    assert_eq!(
        res.status, 202,
        "control: target \"\" under container-stack applies"
    );
}

/// Every run bound under `app/builds/inputs/{input}/`, once `want` of them are.
async fn runs_from_input(ctx: &PeerContext, input: &Hash, want: usize) -> Vec<(String, Run, Hash)> {
    let prefix = format!("/{}/app/builds/inputs/{}/", ctx.peer_id(), input.to_hex());
    let mut found = Vec::new();
    for _ in 0..300 {
        found = ctx
            .store()
            .list_entities(&prefix)
            .into_iter()
            .filter_map(|(p, e)| Run::from_entity(&e).ok().map(|r| (p, r, e.content_hash)))
            .collect();
        if found.len() >= want {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    found
}

/// **WL-30, P31, P32** (WORKLOAD Am. 8 16.2, PACKAGE A6-2). A run handed `src` = `T` is found from
/// `T` alone at `app/builds/inputs/{T}/{run_hex}`, `{run_hex}` the hash it is kept under at
/// `app/builds/runs/`; a failed run is found the same way; each input of a run indexes it, so a
/// second input `U` finds the same run.
///
/// Mutation (`scripts/mutate.sh`, 2026-12-15): the index loop removed → RED.
#[tokio::test(flavor = "multi_thread")]
async fn a_run_succeeded_or_failed_is_found_from_every_input_it_was_handed() {
    let r = rig("wl30", Script::CopyInputs, Resources::default(), None, true).await;
    let t = held_input(&r.ctx, &r.dir, &[("main.c", b"int main(){}")]).await;
    let u = held_input(&r.ctx, &r.dir, &[("x", b"x"), ("y", b"y")]).await;
    let d = describe(&r.ctx, &stack(&["src", "dep"]), Resources::default()).await;
    let handed = BTreeMap::from([("src".to_string(), t), ("dep".to_string(), u)]);
    let mut apply = request("ok", d, "k", handed.clone());
    apply.build = Some(BuildStep {
        request: None,
        source: "src".into(),
        format: KIND_CONTAINER_STACK.into(),
        target: None,
    });
    let a = r.sup.apply(apply, Authority::PeerOwnAct).await.unwrap();
    let run = ended(&r.ctx, "ok", &a.run).await;

    *r.fake.script.lock().unwrap() = Script::Exit(2);
    let a2 = r
        .sup
        .apply(request("bad", d, "k", handed), Authority::PeerOwnAct)
        .await
        .unwrap();
    let failed = ended(&r.ctx, "bad", &a2.run).await;
    assert_eq!(failed.exit_code, Some(2), "control: the second run failed");

    for input in [t, u] {
        let found = runs_from_input(&r.ctx, &input, 2).await;
        let ids: Vec<&str> = found.iter().map(|(_, k, _)| k.id.as_str()).collect();
        assert!(
            ids.contains(&run.id.as_str()),
            "P31: the run from {input:?}: {ids:?}"
        );
        assert!(
            ids.contains(&failed.id.as_str()),
            "P32: the failed run too: {ids:?}"
        );
        for (path, _, kept_hash) in &found {
            assert!(
                path.ends_with(&kept_hash.to_hex()),
                "named by the kept run's hash: {path}"
            );
            assert!(
                r.ctx
                    .store()
                    .get(&format!(
                        "/{}/app/builds/runs/{}",
                        r.ctx.peer_id(),
                        kept_hash.to_hex()
                    ))
                    .is_some(),
                "the same entity is kept at app/builds/runs/"
            );
        }
    }
}
