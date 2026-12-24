//! ⭐ **RUNNER §3's native runner** ([`NativeDriver`]): what it admits, a run that reads an `in` and
//! writes an `out` at relative places in its directory, and a limit that ends the whole process group.
//! Runs the host's own `sh`, so it is not `#[ignore]`d.
//!
//! Falsify: link a mount at its name instead of its `at` ⇒ `cat src/a` finds nothing, RED; end only the
//! child at the limit ⇒ the backgrounded `sleep` outlives the run and `still` is written, RED.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use entity_sdk_workload::driver::{Cancel, Driver, EndedBy, RunEnd, RunSpec};
use entity_sdk_workload::native::NativeDriver;
use entity_sdk_workload::records::{host_target, Environment, Mount, MountDir, Resources, Stack};

fn scratch() -> PathBuf {
    let home = PathBuf::from(std::env::var("HOME").expect("HOME"));
    let d = home.join(".cache/scratch/wl-native").join(format!(
        "{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn stack(command: &[&str], mounts: &[(&str, MountDir, &str)]) -> Stack {
    Stack {
        environment: Environment::Native(host_target()),
        command: command.iter().map(|s| s.to_string()).collect(),
        env: BTreeMap::from([("GREETING".to_string(), "hello".to_string())]),
        workdir: None,
        mounts: mounts
            .iter()
            .map(|(n, d, at)| {
                (
                    n.to_string(),
                    Mount {
                        dir: d.clone(),
                        at: at.to_string(),
                        is_file: false,
                    },
                )
            })
            .collect(),
    }
}

#[test]
fn it_admits_this_hosts_platform_and_places_of_their_own() {
    let d = NativeDriver::new();
    let ok = stack(
        &["true"],
        &[("src", MountDir::In, "src"), ("out", MountDir::Out, "out")],
    );
    d.admit(&ok).unwrap();
    let mut other = ok.clone();
    other.environment = Environment::Native("riscv64-plan9".into());
    assert!(d.admit(&other).unwrap_err().contains("this host is"));
    let mut container = ok.clone();
    container.environment = Environment::ContainerOci(
        "sha256:3333333333333333333333333333333333333333333333333333333333333333".into(),
    );
    assert!(d
        .admit(&container)
        .unwrap_err()
        .contains("`native` environment"));
    let nested = stack(
        &["true"],
        &[("a", MountDir::In, "in"), ("b", MountDir::In, "in/b")],
    );
    assert!(d.admit(&nested).unwrap_err().contains("a place of its own"));
}

#[tokio::test]
async fn a_run_reads_its_in_and_writes_its_out_as_the_host() {
    let dir = scratch();
    let src = dir.join("in-src");
    let out = dir.join("out-out");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::create_dir_all(&out).unwrap();
    std::fs::write(src.join("a"), "from the version").unwrap();
    let spec = RunSpec {
        run_id: "r1".into(),
        stack: stack(
            &[
                "sh",
                "-c",
                "cat src/a > out/b && echo \"$GREETING\" >> out/b",
            ],
            &[("src", MountDir::In, "src"), ("out", MountDir::Out, "out")],
        ),
        mounts: BTreeMap::from([("src".into(), src), ("out".into(), out.clone())]),
        limit_ms: 30_000,
        given: Resources::default(),
        log_path: dir.join("log"),
        reach: true,
    };
    let end = NativeDriver::new()
        .run(spec, Arc::new(Cancel::default()))
        .await;
    assert_eq!(
        end,
        RunEnd::Ended {
            exit_code: Some(0),
            ended_by: EndedBy::Payload,
            reason: None
        }
    );
    assert_eq!(
        std::fs::read_to_string(out.join("b")).unwrap(),
        "from the versionhello\n"
    );
    assert!(std::fs::read_to_string(dir.join("log"))
        .unwrap()
        .contains("[native driver] running"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn the_limit_ends_the_whole_process_group() {
    let dir = scratch();
    let out = dir.join("out-out");
    std::fs::create_dir_all(&out).unwrap();
    let spec = RunSpec {
        run_id: "r2".into(),
        stack: stack(
            &["sh", "-c", "(sleep 2; echo late > out/still) & sleep 30"],
            &[("out", MountDir::Out, "out")],
        ),
        mounts: BTreeMap::from([("out".into(), out.clone())]),
        limit_ms: 300,
        given: Resources::default(),
        log_path: dir.join("log"),
        reach: false,
    };
    let started = Instant::now();
    let end = NativeDriver::new()
        .run(spec, Arc::new(Cancel::default()))
        .await;
    assert!(matches!(
        end,
        RunEnd::Ended {
            ended_by: EndedBy::Timeout,
            ..
        }
    ));
    assert!(started.elapsed() < Duration::from_secs(5));
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(
        !out.join("still").exists(),
        "nothing the command started outlives it"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
