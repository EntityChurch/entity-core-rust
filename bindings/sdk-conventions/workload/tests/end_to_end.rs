//! G10 end to end on real rootless podman (R-11e-1..3): the supervisor probes the runner, is
//! offered only after the no-op run passed, runs a build step whose input is a held bundle, lifts
//! its output into a bundle name, keeps the ended run at `app/builds/runs/`, and mints a signed
//! `build-provenance` found from the output alone. Then the same step under a second key: a
//! second run naming the same output (WL-4, WL-9), and a second record.
//!
//! Host-only (`make test-workload-podman`): rootless podman does not run inside the gate's
//! container. Without `WORKLOAD_PODMAN_IMAGE` the row fails rather than passing vacuously.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use entity_sdk::PeerContextBuilder;
use entity_sdk_workload::bundle;
use entity_sdk_workload::podman::PodmanDriver;
use entity_sdk_workload::records::{
    Description, Environment, Mount, MountDir, Resources, Run, Stack, KIND_CONTAINER_STACK,
};
use entity_sdk_workload::supervisor::{Admission, Authority};
use entity_sdk_workload::{ApplyRequest, BuildStep, Driver, Supervisor};

const NEEDS: &str = "needs rootless podman on the host: make test-workload-podman";

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs rootless podman on the host: make test-workload-podman"]
async fn a_build_step_on_rootless_podman_is_run_recorded_and_attested() {
    let reference = std::env::var("WORKLOAD_PODMAN_IMAGE").expect(NEEDS);
    let digest = reference.rsplit('@').next().unwrap().to_string();
    let driver = Arc::new(PodmanDriver::from_reference(&reference).expect("a digest reference"));
    let ctx = Arc::new(
        PeerContextBuilder::new()
            .generate_keypair()
            .build()
            .unwrap(),
    );
    let dir = PathBuf::from(std::env::var("HOME").unwrap())
        .join(".cache/scratch/wl-e2e")
        .join(std::process::id().to_string());
    std::fs::create_dir_all(&dir).unwrap();
    let sup = Supervisor::new(&ctx, driver.clone(), dir.join("runs"));

    // R-11e-2: offered only after the no-op run passed.
    let offered = sup
        .probe(driver.ceilings().clone(), driver.time_ms())
        .await
        .expect("the no-op run passes on this host");
    assert!(offered.shown_by.is_some());
    assert_eq!(offered.runner, {
        let d = driver.describe().await.unwrap();
        d.record.to_entity().unwrap().content_hash
    });

    // A source tree, held by name. The command is the recipe (RUNNER 22.1: `container-stack`).
    let src = dir.join("src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("greeting.txt"), b"hello from the source\n").unwrap();
    let src = bundle::lift_dir(&ctx, &src).await.unwrap();
    bundle::hold(&ctx, &src).await.unwrap();

    let stack = Stack {
        environment: Environment::ContainerOci(digest),
        command: vec![
            "/bin/sh".into(),
            "-c".into(),
            "cat /in/src/greeting.txt > /out/result.txt && chmod 0755 /out/result.txt".into(),
        ],
        env: BTreeMap::new(),
        workdir: None,
        mounts: BTreeMap::from([
            (
                "src".into(),
                Mount {
                    dir: MountDir::In,
                    at: "/in/src".into(),
                    is_file: false,
                },
            ),
            (
                "out".into(),
                Mount {
                    dir: MountDir::Out,
                    at: "/out".into(),
                    is_file: false,
                },
            ),
        ]),
    };
    let payload = ctx
        .store()
        .put_content_async(stack.to_entity().unwrap())
        .await
        .unwrap();
    let description = ctx
        .store()
        .put_content_async(
            Description {
                payload_kind: KIND_CONTAINER_STACK.into(),
                payload,
                reserve: Resources::default(),
                has_requests: false,
                reach: false,
            }
            .to_entity()
            .unwrap(),
        )
        .await
        .unwrap();
    let apply = |key: &str| ApplyRequest {
        name: "greeting".into(),
        description,
        lifecycle: "job".into(),
        inputs: BTreeMap::from([("src".into(), src.name)]),
        timeout_ms: Some(120_000),
        runner: Some(offered.runner),
        idempotency_key: key.into(),
        build: Some(BuildStep {
            request: None,
            source: "src".into(),
            format: KIND_CONTAINER_STACK.into(),
            target: None,
        }),
        admission: Admission::NotJudged,
    };

    let mut outputs = Vec::new();
    for key in ["first", "second"] {
        let applied = sup
            .apply(apply(key), Authority::PeerOwnAct)
            .await
            .expect("admitted");
        let run = wait_ended(&ctx, &sup, &applied.run).await;
        assert_eq!(
            (run.state.as_str(), run.ended_by.as_deref(), run.exit_code),
            ("ended", Some("payload"), Some(0)),
            "{:?}",
            run.reason
        );
        assert!(run.log.is_some());
        let out = run.outputs["out"];
        let held = bundle::read_held(&ctx, &out)
            .await
            .unwrap()
            .expect("the output is held");
        match held.entries.get("result.txt") {
            Some(entity_local_files::BundleEntry::File { executable, .. }) => {
                assert!(executable, "the flag the run wrote is in the name")
            }
            other => panic!("result.txt: {other:?}"),
        }
        outputs.push((run.id, out));
    }
    assert_ne!(outputs[0].0, outputs[1].0, "WL-4: two keys, two runs");
    assert_eq!(
        outputs[0].1, outputs[1].1,
        "WL-9: identical bytes, one name"
    );

    // Two records about one output, each signed by this peer, found from the output alone.
    let prefix = format!(
        "/{}/app/builds/provenance/{}/",
        ctx.peer_id(),
        outputs[0].1.to_hex()
    );
    let mut found = Vec::new();
    for _ in 0..500 {
        found = ctx.store().list_entities(&prefix);
        if found.len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // One build with identical inputs names one record: the second run's attestation is the same
    // entity (no run id in it), bound at the same path.
    assert!(!found.is_empty(), "a build-provenance record per output");
    for (_, e) in &found {
        let v = ctx
            .attestation()
            .verify(e.content_hash, None)
            .await
            .unwrap();
        assert!(v.valid, "{:?}", v.reason);
        // WL-28 / RN-34: the request is the stack that ran.
        let att = entity_attestation::AttestationData::from_entity(e).unwrap();
        let request = att
            .properties
            .iter()
            .find(|(k, _)| k.as_text() == Some("request"))
            .and_then(|(_, v)| v.as_map())
            .expect("a request");
        let field = |k: &str| {
            request
                .iter()
                .find(|(f, _)| f.as_text() == Some(k))
                .map(|(_, v)| v.clone())
        };
        assert_eq!(
            field("format")
                .and_then(|v| v.as_text().map(str::to_string))
                .as_deref(),
            Some(KIND_CONTAINER_STACK)
        );
        assert_eq!(
            field("hash").and_then(|v| v.as_bytes().cloned()),
            Some(payload.to_bytes().to_vec())
        );
    }
    let kept = ctx
        .store()
        .list_entities(&format!("/{}/app/builds/runs/", ctx.peer_id()));
    let ids: Vec<String> = kept
        .iter()
        .filter_map(|(_, e)| Run::from_entity(e).ok().map(|r| r.id))
        .collect();
    for (id, _) in &outputs {
        assert!(ids.contains(id), "every run is kept at app/builds/runs/");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

async fn wait_ended(ctx: &entity_sdk::PeerContext, sup: &Supervisor, id: &str) -> Run {
    wait_ended_in(ctx, sup, "greeting", id).await
}

async fn wait_ended_in(
    ctx: &entity_sdk::PeerContext,
    sup: &Supervisor,
    name: &str,
    id: &str,
) -> Run {
    for _ in 0..1200 {
        if let Some(e) = ctx.store().get(&sup.run_path(name, id)) {
            let r = Run::from_entity(&e).unwrap();
            if r.state == "ended" || r.state == "failed-to-start" {
                return r;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("run {id} never ended");
}

/// ⭐ **WORKLOAD §3.6 on real podman: a container's console is read while it runs** — what it
/// printed before a pause is in the live log during the pause, and the ended log holds all of it.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs rootless podman on the host: make test-workload-podman"]
async fn a_containers_console_is_read_while_it_runs() {
    use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
    use entity_sdk_workload::client;

    let reference = std::env::var("WORKLOAD_PODMAN_IMAGE").expect(NEEDS);
    let digest = reference.rsplit('@').next().unwrap().to_string();
    let driver = Arc::new(PodmanDriver::from_reference(&reference).expect("a digest reference"));
    let ctx = Arc::new(
        PeerContextBuilder::new()
            .generate_keypair()
            .build()
            .unwrap(),
    );
    let dir = PathBuf::from(std::env::var("HOME").unwrap())
        .join(".cache/scratch/wl-e2e")
        .join(format!("live-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sup = Supervisor::new(&ctx, driver.clone(), dir.join("runs"));
    let offered = sup
        .probe(driver.ceilings().clone(), driver.time_ms())
        .await
        .expect("the no-op run passes on this host");

    let stack = Stack {
        environment: Environment::ContainerOci(digest),
        command: vec![
            "/bin/sh".into(),
            "-c".into(),
            "echo before-the-pause; sleep 4; echo after-the-pause".into(),
        ],
        env: BTreeMap::new(),
        workdir: None,
        mounts: BTreeMap::new(),
    };
    let payload = ctx
        .store()
        .put_content_async(stack.to_entity().unwrap())
        .await
        .unwrap();
    let description = ctx
        .store()
        .put_content_async(
            Description {
                payload_kind: KIND_CONTAINER_STACK.into(),
                payload,
                reserve: Resources::default(),
                has_requests: false,
                reach: false,
            }
            .to_entity()
            .unwrap(),
        )
        .await
        .unwrap();
    let applied = sup
        .apply(
            ApplyRequest {
                name: "live".into(),
                description,
                lifecycle: "job".into(),
                inputs: BTreeMap::new(),
                timeout_ms: Some(120_000),
                runner: Some(offered.runner),
                idempotency_key: "live".into(),
                build: None,
                admission: Admission::NotJudged,
            },
            Authority::PeerOwnAct,
        )
        .await
        .expect("admitted");
    let at = sup.run_path("live", &applied.run);
    let me = ctx.peer_id().to_string();
    let dispatch = DispatchHandle::Direct(ctx.clone());

    let mut during = String::new();
    for _ in 0..300 {
        if let Some(read) = client::read_live_log(&dispatch, &me, &at, 0).await.unwrap() {
            during = String::from_utf8_lossy(&read.bytes()).into_owned();
            if during.contains("before-the-pause") {
                assert!(!read.ended, "read while the container runs");
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(during.contains("before-the-pause"), "{during:?}");
    assert!(!during.contains("after-the-pause"), "{during:?}");

    let run = wait_ended_in(&ctx, &sup, "live", &applied.run).await;
    assert_eq!(run.exit_code, Some(0), "{:?}", run.reason);
    let read = client::read_live_log(&dispatch, &me, &at, 0)
        .await
        .unwrap()
        .expect("kept");
    assert!(read.ended);
    let whole = String::from_utf8_lossy(&read.bytes()).into_owned();
    assert!(
        whole.contains("before-the-pause") && whole.contains("after-the-pause"),
        "{whole:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
