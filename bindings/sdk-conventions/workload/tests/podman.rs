//! The rootless podman driver (RUNNER §2, 12.1–12.6, 14.1, 15.1–15.5, 17.4).
//!
//! The pure rows (admission, the `podman create` argv, the constructor) run everywhere. The rows
//! that run containers need rootless podman on the host, which the `make test` container does not
//! have, so they are `#[ignore]`d with the command that runs them; run with `--ignored` and no
//! `WORKLOAD_PODMAN_IMAGE` they fail rather than pass vacuously.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use entity_sdk_workload::podman::{
    container_name, parse_pids_max, podman_args, PodmanDriver, PIDS_LIMIT,
};
use entity_sdk_workload::records::{Environment, Mount, MountDir, Resources, Stack};
use entity_sdk_workload::{Cancel, Driver, EndedBy, RunEnd, RunSpec};

const DIGEST: &str = "sha256:7eedcf5c11875b311dc4c6fd9b390d7ac964083943aee114dd048a2475743574";
const IMAGE: &str =
    "localhost/x@sha256:7eedcf5c11875b311dc4c6fd9b390d7ac964083943aee114dd048a2475743574";

fn mount(dir: MountDir, at: &str) -> Mount {
    Mount {
        dir,
        at: at.into(),
        is_file: false,
    }
}

fn stack(command: &[&str], mounts: &[(&str, Mount)]) -> Stack {
    Stack {
        environment: Environment::ContainerOci(DIGEST.into()),
        command: command.iter().map(|s| s.to_string()).collect(),
        env: BTreeMap::new(),
        workdir: None,
        mounts: mounts
            .iter()
            .map(|(n, m)| (n.to_string(), m.clone()))
            .collect(),
    }
}

fn driver() -> PodmanDriver {
    PodmanDriver::new("localhost/x", DIGEST).unwrap()
}

fn spec(stack: Stack, hosts: &[(&str, &str)]) -> RunSpec {
    RunSpec {
        run_id: "r1".into(),
        stack,
        mounts: hosts
            .iter()
            .map(|(n, p)| (n.to_string(), PathBuf::from(p)))
            .collect(),
        limit_ms: 1000,
        given: Resources::default(),
        log_path: PathBuf::from("/nonexistent/log"),
        reach: false,
    }
}

fn refused(stack: &Stack) -> String {
    driver()
        .admit(stack)
        .expect_err("the stack must be refused")
}

// ── admit (RUNNER §2, §3, 12.6, 17.4) ────────────────────────────────────────────────────────────

#[test]
fn admit_takes_an_oci_stack_and_its_probe() {
    let d = driver();
    let s = stack(
        &["/bin/true"],
        &[
            ("src", mount(MountDir::In, "/m/src")),
            ("dep", mount(MountDir::In, "/m/src/vendor/dep")),
            ("out", mount(MountDir::Out, "/m/out")),
        ],
    );
    d.admit(&s).unwrap();
    let probe = d.probe_stack().expect("a probe stack");
    assert_eq!(probe.environment, Environment::ContainerOci(DIGEST.into()));
    d.admit(&probe).unwrap();
    assert!(probe.mounts.values().any(|m| m.dir == MountDir::Out));
    assert_eq!(d.environment_kind(), "container");
}

#[test]
fn admit_refuses_another_environment_naming_it() {
    let mut s = stack(&["/bin/true"], &[]);
    s.environment = Environment::Other("virtual_machine".into());
    let e = refused(&s);
    assert!(e.contains("virtual_machine") && e.contains("OCI"), "{e}");
    s.environment = Environment::Other("container (by bundle name)".into());
    assert!(refused(&s).contains("by bundle name"));
    s.environment = Environment::ContainerOci("sha256:abc".into());
    assert!(refused(&s).contains("sha256:abc"));
}

#[test]
fn admit_refuses_an_empty_command() {
    assert!(refused(&stack(&[], &[])).contains("command"));
    assert!(refused(&stack(&[""], &[])).contains("command[0]"));
    assert!(refused(&stack(&["/bin/echo", "a\0b"], &[])).contains("NUL"));
}

#[test]
fn admit_refuses_two_mounts_at_one_at_naming_both() {
    let s = stack(
        &["/bin/true"],
        &[
            ("a", mount(MountDir::In, "/m/x")),
            ("b", mount(MountDir::In, "/m/x/")),
        ],
    );
    let e = refused(&s);
    assert!(
        e.contains("`a`") && e.contains("`b`") && e.contains("17.4"),
        "{e}"
    );
}

#[test]
fn admit_refuses_a_mount_inside_an_out_and_an_out_inside_a_mount() {
    let inside_out = stack(
        &["/bin/true"],
        &[
            ("out", mount(MountDir::Out, "/m/out")),
            ("src", mount(MountDir::In, "/m/out/src")),
        ],
    );
    let e = refused(&inside_out);
    assert!(e.contains("`src`") && e.contains("`out`"), "{e}");
    let out_inside_in = stack(
        &["/bin/true"],
        &[
            ("src", mount(MountDir::In, "/m")),
            ("out", mount(MountDir::Out, "/m/out")),
        ],
    );
    let e = refused(&out_inside_in);
    assert!(e.contains("`out`") && e.contains("`src`"), "{e}");
    // A sibling whose name merely starts the same is not inside.
    let siblings = stack(
        &["/bin/true"],
        &[
            ("a", mount(MountDir::Out, "/m/out")),
            ("b", mount(MountDir::In, "/m/outer")),
        ],
    );
    driver().admit(&siblings).unwrap();
}

#[test]
fn admit_refuses_a_placement_it_cannot_make() {
    assert!(refused(&stack(&["/bin/true"], &[("a", mount(MountDir::In, "/"))])).contains("root"));
    assert!(refused(&stack(
        &["/bin/true"],
        &[("a", mount(MountDir::In, "/m/../etc"))]
    ))
    .contains(".."));
    assert!(refused(&stack(
        &["/bin/true"],
        &[("a", mount(MountDir::In, "/a:b"))]
    ))
    .contains(':'));
    let mut s = stack(&["/bin/true"], &[]);
    s.workdir = Some("rel".into());
    assert!(refused(&s).contains("workdir"));
    let mut s = stack(&["/bin/true"], &[]);
    s.env.insert("A=B".into(), "c".into());
    assert!(refused(&s).contains("A=B"));
}

// ── the `podman create` argv ──────────────────────────────────────────────────────────────────────

#[test]
fn the_create_argv_confines_the_run_and_executes_the_argv_directly() {
    let mut s = stack(
        &["/bin/sh", "-c", "echo \"hi\" \\ there"],
        &[
            ("deep", mount(MountDir::In, "/m/src/deep")),
            ("src", mount(MountDir::In, "/m/src")),
            (
                "result",
                Mount {
                    dir: MountDir::Out,
                    at: "/result".into(),
                    is_file: true,
                },
            ),
        ],
    );
    s.env.insert("LANG".into(), "C".into());
    s.workdir = Some("/m/src".into());
    let sp = spec(
        s,
        &[
            ("deep", "/h/deep"),
            ("src", "/h/src"),
            ("result", "/h/result"),
        ],
    );
    let a = podman_args(&sp, IMAGE, &Resources::default()).unwrap();
    assert_eq!(a[0], "create");
    for flag in [
        "--name=wl-r1",
        "--pull=never",
        "--network=none",
        "--no-hosts",
        "--cap-drop=all",
        "--security-opt=no-new-privileges",
        "--log-driver=none",
        "--env=LANG=C",
        "--workdir=/m/src",
        "--volume=/h/result:/result:z",
    ] {
        assert!(a.iter().any(|x| x == flag), "missing {flag} in {a:?}");
    }
    assert!(a.contains(&format!("--pids-limit={PIDS_LIMIT}")));
    assert!(!a
        .iter()
        .any(|x| x == "--rm" || x.starts_with("--memory") || x.starts_with("--cpus")));
    // Shallower first, so the deeper `in` is presented over it (17.4); `in` read-only.
    let src = a
        .iter()
        .position(|x| x == "--volume=/h/src:/m/src:ro,z")
        .unwrap();
    let deep = a
        .iter()
        .position(|x| x == "--volume=/h/deep:/m/src/deep:ro,z")
        .unwrap();
    assert!(src < deep, "{a:?}");
    // The whole argv in the exec form, escaped; the image last, nothing after it.
    assert_eq!(
        a[a.len() - 2],
        r#"--entrypoint=["/bin/sh","-c","echo \"hi\" \\ there"]"#
    );
    assert_eq!(a.last().unwrap(), IMAGE);
}

/// ⛔ **A served reach gives the run podman's own network, and only then** (WORKLOAD §3
/// `requests.reach`; RUNNER 12.3, 12.4): with `reach` the argv names no `--network`; without it,
/// `--network=none`, in its place after `--pull=never`. Everything else is the same argv.
#[test]
fn the_create_argv_names_no_network_only_for_a_served_reach() {
    let mut sp = spec(stack(&["/bin/true"], &[]), &[]);
    let none = podman_args(&sp, IMAGE, &Resources::default()).unwrap();
    assert_eq!(none[3], "--network=none", "{none:?}");
    sp.reach = true;
    let reach = podman_args(&sp, IMAGE, &Resources::default()).unwrap();
    assert!(
        !reach.iter().any(|x| x.starts_with("--network")),
        "{reach:?}"
    );
    let mut without = none.clone();
    without.remove(3);
    assert_eq!(reach, without, "reach changes the network and nothing else");
}

#[test]
fn the_create_argv_gives_the_lower_of_given_and_ceiling() {
    let mut sp = spec(stack(&["/bin/true"], &[]), &[]);
    sp.given = Resources {
        memory_bytes: Some(64 << 20),
        scratch_bytes: None,
        cpus: Some(4),
        processes: Some(100),
    };
    let ceil = Resources {
        memory_bytes: Some(32 << 20),
        scratch_bytes: None,
        cpus: None,
        processes: Some(50),
    };
    let a = podman_args(&sp, IMAGE, &ceil).unwrap();
    assert!(
        a.contains(&"--pids-limit=50".to_string()),
        "20.4: the lower of given and ceiling"
    );
    assert!(
        podman_args(&sp, IMAGE, &Resources::default())
            .unwrap()
            .contains(&"--pids-limit=100".to_string()),
        "20.4: given alone"
    );
    let m = (32u64 << 20).to_string();
    assert!(a.contains(&format!("--memory={m}")) && a.contains(&format!("--memory-swap={m}")));
    assert!(a.contains(&"--cpus=4".to_string()));
    sp.given = Resources::default();
    let a = podman_args(&sp, IMAGE, &ceil).unwrap();
    assert!(
        a.contains(&format!("--memory={m}")),
        "the ceiling bounds a run given nothing"
    );
}

#[test]
fn the_create_argv_refuses_what_it_cannot_hand_podman() {
    let s = stack(&["/bin/true"], &[("src", mount(MountDir::In, "/m/src"))]);
    let e = podman_args(&spec(s.clone(), &[]), IMAGE, &Resources::default()).unwrap_err();
    assert!(e.contains("`src`") && e.contains("no host side"), "{e}");
    // A relative host side is a named volume to podman.
    let e = podman_args(
        &spec(s.clone(), &[("src", "vol")]),
        IMAGE,
        &Resources::default(),
    )
    .unwrap_err();
    assert!(e.contains("absolute"), "{e}");
    let e = podman_args(
        &spec(s.clone(), &[("src", "/h/a:b")]),
        IMAGE,
        &Resources::default(),
    )
    .unwrap_err();
    assert!(e.contains("absolute path free of `:`"), "{e}");
    let mut sp = spec(s, &[("src", "/h/src")]);
    sp.given.scratch_bytes = Some(1 << 30);
    assert!(podman_args(&sp, IMAGE, &Resources::default())
        .unwrap_err()
        .contains("scratch_bytes"));
    let mut sp = spec(stack(&[], &[]), &[]);
    sp.stack.command.clear();
    assert!(podman_args(&sp, IMAGE, &Resources::default()).is_err());
}

#[test]
fn a_container_name_is_the_run_id_in_podmans_alphabet() {
    assert_eq!(container_name("AbC-12_x.y"), "wl-AbC-12_x.y");
    assert_eq!(container_name("a/b c:d"), "wl-a_b_c_d");
}

// ── the constructor, describe without podman, isolation before describe ──────────────────────────

/// ⭐ A host told nothing has no probe image of its own and is not offered until a first apply's
/// image runs the no-op (R-11e-2). Falsify: `on_host` with a default probe image ⇒ `probe_stack` is
/// `Some`, RED; `probe_stack_on` ignoring the image ⇒ the no-op names another digest, RED.
#[test]
fn a_host_told_nothing_probes_on_the_image_a_first_apply_names() {
    let d = PodmanDriver::on_host();
    assert!(d.probe_reference().is_none());
    assert!(d.probe_stack().is_none(), "no image of its own to probe on");
    let noop = d
        .probe_stack_on(&Environment::ContainerOci(DIGEST.into()))
        .expect("a no-op on the apply's image");
    assert_eq!(noop.environment, Environment::ContainerOci(DIGEST.into()));
    assert_eq!(noop.command, driver().probe_stack().unwrap().command);
    assert!(d.probe_stack_on(&Environment::Other("vm".into())).is_none());
}

#[test]
fn the_constructor_takes_a_repository_and_a_manifest_digest() {
    let d = PodmanDriver::from_reference(IMAGE).unwrap();
    assert_eq!(d.probe_reference().as_deref(), Some(IMAGE));
    assert!(PodmanDriver::new("localhost/x", "sha256:ABC").is_err());
    assert!(PodmanDriver::new("", DIGEST).is_err());
    assert!(PodmanDriver::from_reference("localhost/x:latest").is_err());
    let e = driver()
        .with_ceilings(
            Resources {
                scratch_bytes: Some(1),
                ..Default::default()
            },
            None,
        )
        .unwrap_err();
    assert!(e.contains("scratch_bytes"));
    let d = driver()
        .with_ceilings(
            Resources {
                memory_bytes: Some(1 << 30),
                ..Default::default()
            },
            Some(60_000),
        )
        .unwrap();
    assert_eq!(d.ceilings().memory_bytes, Some(1 << 30));
    assert_eq!(d.time_ms(), Some(60_000));
    // RUNNER 20.4: this driver always bounds processes, so it always states the ceiling.
    assert_eq!(d.ceilings().processes, Some(PIDS_LIMIT));
    assert_eq!(driver().ceilings().processes, Some(PIDS_LIMIT));
    let d = driver()
        .with_ceilings(
            Resources {
                processes: Some(8),
                ..Default::default()
            },
            None,
        )
        .unwrap();
    assert_eq!(d.ceilings().processes, Some(8));
    assert!(driver()
        .with_ceilings(
            Resources {
                processes: Some(0),
                ..Default::default()
            },
            None
        )
        .is_err());
}

#[test]
fn pids_events_max_is_the_count_of_refused_forks() {
    assert_eq!(parse_pids_max("max 5\n"), Some(5));
    assert_eq!(parse_pids_max("max 0\n"), Some(0));
    assert_eq!(parse_pids_max(""), None);
    assert_eq!(parse_pids_max("max-ish 3\n"), None);
}

#[tokio::test]
async fn presence_is_not_validity_an_absent_podman_is_refused_and_isolates_nothing() {
    let d = driver().with_program("/nonexistent/podman");
    let e = d.describe().await.unwrap_err();
    assert!(e.contains("/nonexistent/podman"), "{e}");
    let iso = d.isolation(&d.probe_stack().unwrap());
    assert!(!iso.network && !iso.files && !iso.privilege);
}

// ── real rootless podman ─────────────────────────────────────────────────────────────────────────

const NEEDS: &str = "needs rootless podman on the host: WORKLOAD_PODMAN_IMAGE=<repo>@sha256:<digest> cargo test -p entity-sdk-workload --test podman -- --ignored";

fn real_driver() -> PodmanDriver {
    let r = std::env::var("WORKLOAD_PODMAN_IMAGE").expect(
        "WORKLOAD_PODMAN_IMAGE=<repo>@sha256:<digest> must name a local image with /bin/sh",
    );
    PodmanDriver::from_reference(&r).unwrap()
}

fn digest_of(d: &PodmanDriver) -> String {
    d.probe_reference()
        .expect("a probe image")
        .rsplit_once('@')
        .unwrap()
        .1
        .to_string()
}

/// A scratch directory under `$HOME/.cache/scratch/wl-podman-test/`, removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> (Self, String) {
        static N: AtomicU64 = AtomicU64::new(0);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let id = format!(
            "t{:x}{:x}{}",
            std::process::id(),
            nanos,
            N.fetch_add(1, Ordering::Relaxed)
        );
        let home = std::env::var("HOME").expect("HOME");
        let dir = Path::new(&home)
            .join(".cache/scratch/wl-podman-test")
            .join(&id);
        std::fs::create_dir_all(&dir).unwrap();
        (Self(dir), id)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
        if let Some(parent) = self.0.parent() {
            let _ = std::fs::remove_dir(parent);
        }
    }
}

fn real_spec(
    d: &PodmanDriver,
    dir: &Path,
    id: &str,
    command: &[&str],
    mounts: &[(&str, Mount, PathBuf)],
) -> RunSpec {
    RunSpec {
        run_id: id.into(),
        stack: Stack {
            environment: Environment::ContainerOci(digest_of(d)),
            command: command.iter().map(|s| s.to_string()).collect(),
            env: BTreeMap::new(),
            workdir: None,
            mounts: mounts
                .iter()
                .map(|(n, m, _)| (n.to_string(), m.clone()))
                .collect(),
        },
        mounts: mounts
            .iter()
            .map(|(n, _, p)| (n.to_string(), p.clone()))
            .collect(),
        limit_ms: 120_000,
        given: Resources::default(),
        log_path: dir.join("log"),
        reach: false,
    }
}

fn no_container_left(id: &str) {
    let out = std::process::Command::new("podman")
        .args([
            "ps",
            "-a",
            "--filter",
            &format!("name=^{}$", container_name(id)),
            "--format",
            "{{.Names}}",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "",
        "a container was left behind"
    );
}

fn payload(end: &RunEnd) -> Option<i64> {
    match end {
        RunEnd::Ended {
            exit_code,
            ended_by: EndedBy::Payload,
            ..
        } => *exit_code,
        other => panic!("expected the payload's own end, got {other:?}"),
    }
}

#[tokio::test]
#[ignore = "needs rootless podman on the host: WORKLOAD_PODMAN_IMAGE=<repo>@sha256:<digest> cargo test -p entity-sdk-workload --test podman -- --ignored"]
async fn real_describe_reports_podman_and_then_claims_isolation() {
    let d = real_driver();
    let probe = d.probe_stack().unwrap();
    assert!(
        !d.isolation(&probe).privilege,
        "nothing claimed before describe"
    );
    let desc = d.describe().await.expect(NEEDS);
    assert_eq!(desc.record.name, "podman");
    assert!(!desc.record.version.is_empty());
    assert_eq!(
        desc.record.host_platform,
        format!("{}-linux", std::env::consts::ARCH)
    );
    assert_eq!(desc.arch, vec![std::env::consts::ARCH.to_string()]);
    assert_eq!(desc.system, desc.record.host_platform);
    let iso = d.isolation(&probe);
    assert!(iso.network && iso.files && iso.privilege);
}

#[tokio::test]
#[ignore = "needs rootless podman on the host: WORKLOAD_PODMAN_IMAGE=<repo>@sha256:<digest> cargo test -p entity-sdk-workload --test podman -- --ignored"]
async fn real_the_probe_stack_runs_and_writes_its_out() {
    let d = real_driver();
    let (s, id) = Scratch::new();
    let out = s.0.join("out");
    std::fs::create_dir(&out).unwrap();
    let probe = d.probe_stack().unwrap();
    let mut sp = real_spec(&d, &s.0, &id, &[], &[]);
    sp.stack = probe;
    sp.mounts.insert("probe".into(), out.clone());
    let end = d.run(sp, Arc::new(Cancel::default())).await;
    assert_eq!(payload(&end), Some(0), "{end:?}");
    assert_eq!(std::fs::read_to_string(out.join("probe")).unwrap(), "ok\n");
    no_container_left(&id);
}

#[tokio::test]
#[ignore = "needs rootless podman on the host: WORKLOAD_PODMAN_IMAGE=<repo>@sha256:<digest> cargo test -p entity-sdk-workload --test podman -- --ignored"]
async fn real_an_in_is_read_only_and_an_out_gets_the_bytes() {
    let d = real_driver();
    let (s, id) = Scratch::new();
    let input = s.0.join("in");
    let out = s.0.join("out");
    let file = s.0.join("result");
    std::fs::create_dir(&input).unwrap();
    std::fs::create_dir(&out).unwrap();
    std::fs::write(input.join("data"), b"the input bytes\n").unwrap();
    std::fs::write(&file, b"").unwrap();
    let sp = real_spec(
        &d,
        &s.0,
        &id,
        &[
            "/bin/sh",
            "-c",
            "cat /in/data > /out/copy && cat /in/data > /result && echo to-stdout && echo to-stderr >&2; \
             if echo x > /in/new; then exit 3; fi; if rm /in/data; then exit 4; fi; \
             test \"$(stat -c %u:%g /in/data)\" = 0:0 || exit 5; exit 0",
        ],
        &[
            ("src", mount(MountDir::In, "/in"), input.clone()),
            ("out", mount(MountDir::Out, "/out"), out.clone()),
            (
                "result",
                Mount {
                    dir: MountDir::Out,
                    at: "/result".into(),
                    is_file: true,
                },
                file.clone(),
            ),
        ],
    );
    let end = d.run(sp, Arc::new(Cancel::default())).await;
    let log = std::fs::read_to_string(s.0.join("log")).unwrap();
    assert_eq!(payload(&end), Some(0), "{end:?}\n{log}");
    assert_eq!(
        std::fs::read(out.join("copy")).unwrap(),
        b"the input bytes\n"
    );
    assert_eq!(std::fs::read(&file).unwrap(), b"the input bytes\n");
    assert!(input.join("data").exists() && !input.join("new").exists());
    assert!(
        log.contains("to-stdout") && log.contains("to-stderr"),
        "{log}"
    );
    no_container_left(&id);
}

#[tokio::test]
#[ignore = "needs rootless podman on the host: WORKLOAD_PODMAN_IMAGE=<repo>@sha256:<digest> cargo test -p entity-sdk-workload --test podman -- --ignored"]
async fn real_the_limit_ends_the_run_as_a_timeout_and_leaves_no_container() {
    let d = real_driver();
    let (s, id) = Scratch::new();
    let mut sp = real_spec(&d, &s.0, &id, &["/bin/sleep", "60"], &[]);
    sp.limit_ms = 2_000;
    let t = std::time::Instant::now();
    let end = d.run(sp, Arc::new(Cancel::default())).await;
    assert!(
        matches!(
            &end,
            RunEnd::Ended {
                exit_code: None,
                ended_by: EndedBy::Timeout,
                ..
            }
        ),
        "{end:?}"
    );
    assert!(t.elapsed() < Duration::from_secs(40), "{:?}", t.elapsed());
    no_container_left(&id);
}

#[tokio::test]
#[ignore = "needs rootless podman on the host: WORKLOAD_PODMAN_IMAGE=<repo>@sha256:<digest> cargo test -p entity-sdk-workload --test podman -- --ignored"]
async fn real_the_runners_time_ceiling_bounds_a_longer_limit() {
    let d = real_driver()
        .with_ceilings(Resources::default(), Some(1_500))
        .unwrap();
    let (s, id) = Scratch::new();
    let sp = real_spec(&d, &s.0, &id, &["/bin/sleep", "60"], &[]);
    let end = d.run(sp, Arc::new(Cancel::default())).await;
    assert!(
        matches!(
            &end,
            RunEnd::Ended {
                ended_by: EndedBy::Timeout,
                ..
            }
        ),
        "{end:?}"
    );
    no_container_left(&id);
}

#[tokio::test]
#[ignore = "needs rootless podman on the host: WORKLOAD_PODMAN_IMAGE=<repo>@sha256:<digest> cargo test -p entity-sdk-workload --test podman -- --ignored"]
async fn real_a_cancel_ends_the_run_by_its_reason() {
    let d = Arc::new(real_driver());
    let (s, id) = Scratch::new();
    let sp = real_spec(&d, &s.0, &id, &["/bin/sleep", "60"], &[]);
    let cancel = Arc::new(Cancel::default());
    let run = {
        let (d, cancel) = (d.clone(), cancel.clone());
        tokio::spawn(async move { d.run(sp, cancel).await })
    };
    tokio::time::sleep(Duration::from_secs(2)).await;
    cancel.fire(EndedBy::Caller);
    let end = tokio::time::timeout(Duration::from_secs(60), run)
        .await
        .expect("the cancel ends the run")
        .unwrap();
    assert!(
        matches!(
            &end,
            RunEnd::Ended {
                exit_code: None,
                ended_by: EndedBy::Caller,
                ..
            }
        ),
        "{end:?}"
    );
    no_container_left(&id);
}

#[tokio::test]
#[ignore = "needs rootless podman on the host: WORKLOAD_PODMAN_IMAGE=<repo>@sha256:<digest> cargo test -p entity-sdk-workload --test podman -- --ignored"]
async fn real_a_non_zero_exit_is_the_payloads_even_podmans_own_numbers() {
    let d = real_driver();
    for code in [7, 125, 127] {
        let (s, id) = Scratch::new();
        let script = format!("exit {code}");
        let sp = real_spec(&d, &s.0, &id, &["/bin/sh", "-c", &script], &[]);
        let end = d.run(sp, Arc::new(Cancel::default())).await;
        assert_eq!(payload(&end), Some(code), "{end:?}");
        no_container_left(&id);
    }
}

#[tokio::test]
#[ignore = "needs rootless podman on the host: WORKLOAD_PODMAN_IMAGE=<repo>@sha256:<digest> cargo test -p entity-sdk-workload --test podman -- --ignored"]
async fn real_what_never_started_is_a_failure_to_start() {
    let d = real_driver();
    // An image held under no local reference.
    let (s, id) = Scratch::new();
    let mut sp = real_spec(&d, &s.0, &id, &["/bin/true"], &[]);
    sp.stack.environment = Environment::ContainerOci(format!("sha256:{}", "0".repeat(64)));
    let end = d.run(sp, Arc::new(Cancel::default())).await;
    assert!(
        matches!(&end, RunEnd::FailedToStart(r) if r.contains("no local reference")),
        "{end:?}"
    );
    no_container_left(&id);
    // A program the image does not hold: crun cannot exec it, and the container never started.
    let (s, id) = Scratch::new();
    let sp = real_spec(&d, &s.0, &id, &["/no/such/program"], &[]);
    let end = d.run(sp, Arc::new(Cancel::default())).await;
    assert!(
        matches!(&end, RunEnd::FailedToStart(r) if r.contains("/no/such/program")),
        "{end:?}"
    );
    no_container_left(&id);
    // A mount whose host side does not exist: podman refuses to create.
    let (s, id) = Scratch::new();
    let sp = real_spec(
        &d,
        &s.0,
        &id,
        &["/bin/true"],
        &[("src", mount(MountDir::In, "/in"), s.0.join("absent"))],
    );
    let end = d.run(sp, Arc::new(Cancel::default())).await;
    assert!(
        matches!(&end, RunEnd::FailedToStart(r) if r.contains("create")),
        "{end:?}"
    );
    no_container_left(&id);
}

#[tokio::test]
#[ignore = "needs rootless podman on the host: WORKLOAD_PODMAN_IMAGE=<repo>@sha256:<digest> cargo test -p entity-sdk-workload --test podman -- --ignored"]
async fn real_an_oom_kill_at_the_memory_given_names_the_limit() {
    let d = real_driver();
    let (s, id) = Scratch::new();
    let mut sp = real_spec(
        &d,
        &s.0,
        &id,
        &[
            "/bin/sh",
            "-c",
            "x=$(head -c 300000000 /dev/zero | tr '\\0' a); echo survived",
        ],
        &[],
    );
    sp.given.memory_bytes = Some(32 << 20);
    let end = d.run(sp, Arc::new(Cancel::default())).await;
    assert!(
        matches!(
            &end,
            RunEnd::Ended { exit_code: None, ended_by: EndedBy::Limit(l), .. } if l == "memory_bytes"
        ),
        "{end:?}"
    );
    no_container_left(&id);
}

/// ⛔ **`RUN-CEILING-REFUSES`: RUNNER 20.4 and Am. 10 §21, on real podman.** A ceiling that refuses
/// does not by itself end a run. A payload that reaches its `processes` ceiling (the kernel
/// refuses its forks), survives, and then exits non-zero ended at the limit:
/// `limit: "processes"`, its exit code kept. Control: the same payload exiting `0` keeps the
/// payload's end, and the log says what it reached. Each waits a second either side of the forks,
/// well beyond the sample interval, so the count is read while the container is live.
///
/// Mutation (executed 2026-12-13): `attribute`'s `code != 0` arm made to return `end` unchanged →
/// RED (`ended_by: payload`).
#[tokio::test]
#[ignore = "needs rootless podman on the host: WORKLOAD_PODMAN_IMAGE=<repo>@sha256:<digest> cargo test -p entity-sdk-workload --test podman -- --ignored"]
async fn real_a_payload_that_reached_its_processes_ceiling_and_failed_ended_at_the_limit() {
    let d = real_driver();
    for (code, want_limit) in [(3, true), (0, false)] {
        let (s, id) = Scratch::new();
        let script = format!(
            "sleep 1; for i in 1 2 3 4 5 6 7 8 9 10; do (sleep 2 &) 2>/dev/null; done; sleep 1; exit {code}"
        );
        let mut sp = real_spec(&d, &s.0, &id, &["/bin/sh", "-c", &script], &[]);
        sp.given.processes = Some(4);
        sp.limit_ms = 30_000;
        let log = sp.log_path.clone();
        let end = d.run(sp, Arc::new(Cancel::default())).await;
        if want_limit {
            assert!(
                matches!(
                    &end,
                    RunEnd::Ended { exit_code: Some(3), ended_by: EndedBy::Limit(l), .. } if l == "processes"
                ),
                "{end:?}"
            );
        } else {
            assert_eq!(payload(&end), Some(0), "control: {end:?}");
            let text = std::fs::read_to_string(&log).unwrap_or_default();
            assert!(
                text.contains("reached its processes ceiling of 4"),
                "{text}"
            );
        }
        no_container_left(&id);
    }
}
