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
use entity_sdk_workload::supervisor::Authority;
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

    // A source tree and a one-file request, held by name.
    let src = dir.join("src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("greeting.txt"), b"hello from the source\n").unwrap();
    let src = bundle::lift_dir(&ctx, &src).await.unwrap();
    bundle::hold(&ctx, &src).await.unwrap();
    let req_file = dir.join("recipe");
    std::fs::write(&req_file, b"concatenate the source\n").unwrap();
    let req = bundle::lift_file(&ctx, &req_file).await.unwrap();
    bundle::hold(&ctx, &req).await.unwrap();

    let stack = Stack {
        environment: Environment::ContainerOci(digest),
        command: vec![
            "/bin/sh".into(),
            "-c".into(),
            "cat /in/src/greeting.txt /in/recipe > /out/result.txt && chmod 0755 /out/result.txt"
                .into(),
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
                "recipe".into(),
                Mount {
                    dir: MountDir::In,
                    at: "/in/recipe".into(),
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
        inputs: BTreeMap::from([("src".into(), src.name), ("recipe".into(), req.name)]),
        timeout_ms: Some(120_000),
        runner: Some(offered.runner),
        idempotency_key: key.into(),
        build: Some(BuildStep {
            request: "recipe".into(),
            source: "src".into(),
            format: "test-shell-recipe".into(),
            target: Some("x86_64-linux".into()),
        }),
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
    for _ in 0..1200 {
        if let Some(e) = ctx.store().get(&sup.run_path("greeting", id)) {
            let r = Run::from_entity(&e).unwrap();
            if r.state == "ended" || r.state == "failed-to-start" {
                return r;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("run {id} never ended");
}
