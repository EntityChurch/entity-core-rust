//! ⭐ **An input is pinned by its contents** (BUILD-FILE §3; `B-480` P1; rows `BF-3`, `BF-4`, `BF-5`,
//! `BF-22`): `tree` names the files a step is handed, over `paths` when stated, and any version that
//! holds them answers it, on any host. A stated version that hands another tree is refused naming
//! both, and a tree no version here holds is refused naming the tree.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use entity_hash::Hash;
use entity_sdk::{PeerContext, PeerContextBuilder};
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_repos::build::{self, BuildError, BUILD_FILE};
use entity_sdk_repos::dir::{create_from_dir, sync_dir, Synced};
use entity_sdk_repos::records::*;
use entity_sdk_workload::records::{
    Environment, Isolation, Mount, MountDir, Resources, RunnerRecord, Stack,
};
use entity_sdk_workload::{Cancel, Described, Driver, EndedBy, RunEnd, RunSpec, Supervisor};

const DIGEST: &str = "sha256:3333333333333333333333333333333333333333333333333333333333333333";

/// Exits 0 and writes `out/done`.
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

fn peer(seed: u8) -> Arc<PeerContext> {
    let ctx = Arc::new(
        PeerContextBuilder::new()
            .keypair(entity_crypto::Keypair::from_seed([seed; 32]))
            .build()
            .expect("the peer builds"),
    );
    ctx.start_engines();
    ctx
}

fn repo(id: &str) -> Repo {
    Repo {
        id: RepoId::new(id).unwrap(),
        name: id.into(),
        description: None,
        prefix: format!("src/{id}/"),
        default_branch: BranchName::parse("main").unwrap(),
        readme: None,
        license: None,
        upstream: None,
    }
}

fn scratch(name: &str) -> std::path::PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("repos-pins-{name}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Writes `files` into `dir` (and nothing else is left there) and versions it as `r` on `host`.
async fn version(
    host: &Arc<PeerContext>,
    r: &Repo,
    dir: &Path,
    files: &[(&str, &str)],
    n: u64,
) -> Hash {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            std::fs::remove_dir_all(p).unwrap();
        } else {
            std::fs::remove_file(p).unwrap();
        }
    }
    for (at, body) in files {
        let p = dir.join(at);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
    }
    if n == 1 {
        return create_from_dir(host, r, dir, Some("v"), 1)
            .await
            .expect("created")
            .committed
            .version;
    }
    match sync_dir(host, r, dir, Some("v"), n).await.expect("synced") {
        Synced::Committed(c) => c.committed.version,
        other => panic!("a new version, not {other:?}"),
    }
}

/// A one-step build file whose `lib` mount is `lib` pinned by `pin`.
fn file_with(pin: &str) -> String {
    format!(
        "command = [\"make\"]\n[environment.container]\noci = \"{DIGEST}\"\n\
         [mounts.src]\ndir = \"in\"\nat = \"/in/src\"\n\
         [mounts.lib]\ndir = \"in\"\nat = \"/in/lib\"\n\
         [mounts.out]\ndir = \"out\"\nat = \"/out\"\n\
         [inputs.lib]\nrepository = \"lib\"\n{pin}\n"
    )
}

/// The tree `paths` of `v` hands.
async fn tree(host: &Arc<PeerContext>, v: &Hash, paths: Option<&[String]>) -> Hash {
    let d = DispatchHandle::Direct(host.clone());
    let files = entity_sdk_repos::bundle::version_files(&d, v)
        .await
        .unwrap();
    let narrowed = build::narrow(&files.entries, paths).unwrap();
    entity_sdk_file_bundle::name_of(&narrowed).unwrap().0
}

/// What `pin` resolves to on `host`: its one further input, or the refusal.
async fn resolve(
    host: &Arc<PeerContext>,
    n: &mut u64,
    src: &Path,
    pin: &str,
) -> Result<build::Source, String> {
    *n += 1;
    let v = version(
        host,
        &repo("demo"),
        src,
        &[("main.c", "int main(){}"), (BUILD_FILE, &file_with(pin))],
        *n,
    )
    .await;
    let d = DispatchHandle::Direct(host.clone());
    let me = host.peer_id().to_string();
    match build::prepare(&d, &me, &repo("demo"), &v).await {
        Ok(p) => Ok(p.others()["lib"].clone()),
        Err(BuildError::Input(mount, why)) => {
            assert_eq!(mount, "lib");
            Err(why)
        }
        Err(other) => panic!("resolved or refused at the input, not {other}"),
    }
}

/// ⭐ **`BF-3`, `BF-4`, `BF-22`.** Two hosts, each holding another history of `lib` with the same
/// files under `a/` and different files elsewhere, resolve one `tree` over `paths = ["a"]` to one
/// name, each naming the version it took. A whole-version tree that only an older version holds is
/// answered by that version; one no version holds is refused naming it; a version and a tree that
/// disagree are refused naming both.
///
/// Falsify (each measured RED): `tree_of` ignoring `paths` (the tree compared over the whole version)
/// ⇒ the second host refuses; the version as the pin (no log search) ⇒ the older version is not
/// found; dropping the agreement check ⇒ the disagreeing pin resolves.
#[tokio::test(flavor = "multi_thread")]
async fn a_tree_over_paths_is_one_pin_on_two_hosts_that_hold_other_versions() {
    let paths = vec!["a".to_string()];
    let (one, two) = (peer(0x71), peer(0x72));

    let lib_one = scratch("lib-one");
    let v1 = version(
        &one,
        &repo("lib"),
        &lib_one,
        &[("a/x.rs", "f"), ("README", "one")],
        1,
    )
    .await;
    let v2 = version(
        &one,
        &repo("lib"),
        &lib_one,
        &[("a/x.rs", "f"), ("README", "two")],
        2,
    )
    .await;
    let lib_two = scratch("lib-two");
    let w1 = version(
        &two,
        &repo("lib"),
        &lib_two,
        &[("a/x.rs", "f"), ("docs/y.md", "z")],
        1,
    )
    .await;

    let t = tree(&one, &v2, Some(&paths)).await;
    assert_eq!(
        t,
        tree(&one, &v1, Some(&paths)).await,
        "the same files under a/"
    );
    assert_eq!(
        t,
        tree(&two, &w1, Some(&paths)).await,
        "on the second host too"
    );
    assert_ne!(
        tree(&one, &v1, None).await,
        tree(&one, &v2, None).await,
        "and other files elsewhere"
    );

    let pin = format!("tree = \"{}\"\npaths = [\"a\"]", t.to_hex());
    let (src_one, src_two) = (scratch("src-one"), scratch("src-two"));
    let (mut n1, mut n2) = (0, 0);
    let on_one = resolve(&one, &mut n1, &src_one, &pin)
        .await
        .expect("the first host presses");
    let on_two = resolve(&two, &mut n2, &src_two, &pin)
        .await
        .expect("BF-22: the second host presses");
    assert_eq!(
        (on_one.bundle, on_two.bundle),
        (t, t),
        "one name handed on both"
    );
    assert_eq!(
        (on_one.version, on_two.version),
        (v2, w1),
        "each names the version it resolved"
    );
    assert_eq!(on_one.paths, Some(paths.clone()));

    // BF-3: a whole-version tree only the older version holds is answered by it.
    let old = tree(&one, &v1, None).await;
    let older = resolve(
        &one,
        &mut n1,
        &src_one,
        &format!("tree = \"{}\"", old.to_hex()),
    )
    .await
    .expect("the older version holds it");
    assert_eq!((older.version, older.bundle), (v1, old));
    // …and on a host that holds neither, refused naming the tree.
    let why = resolve(
        &two,
        &mut n2,
        &src_two,
        &format!("tree = \"{}\"", old.to_hex()),
    )
    .await
    .unwrap_err();
    assert!(
        why.contains(&old.to_hex()) && why.contains("no version"),
        "{why}"
    );

    // BF-4: a version and a tree that disagree, named both.
    let why = resolve(
        &one,
        &mut n1,
        &src_one,
        &format!("version = \"{}\"\ntree = \"{}\"", v2.to_hex(), old.to_hex()),
    )
    .await
    .unwrap_err();
    assert!(
        why.contains(&v2.to_hex()) && why.contains(&old.to_hex()) && why.contains("agree"),
        "{why}"
    );
    let agreeing = resolve(
        &one,
        &mut n1,
        &src_one,
        &format!("version = \"{}\"\ntree = \"{}\"", v1.to_hex(), old.to_hex()),
    )
    .await
    .expect("a version and its own tree");
    assert_eq!(agreeing.version, v1);

    // A path the version does not hold is refused, naming it, never handed as an empty tree.
    let why = resolve(&one, &mut n1, &src_one, "paths = [\"nope\"]")
        .await
        .unwrap_err();
    assert!(why.contains("`nope`"), "{why}");
}

/// ⭐ **`BF-5`.** A step handed `paths` of `lib` is reused when `lib` changes outside them: the
/// tree it is handed is the same, so its run stands. Changed inside them, it runs again.
///
/// Falsify (measured RED): the whole version handed (`narrow` ignoring `paths`) ⇒ the second press
/// runs the step again.
#[tokio::test(flavor = "multi_thread")]
async fn a_change_outside_the_paths_reuses_the_step() {
    let host = peer(0x73);
    let me = host.peer_id().to_string();
    let _served = entity_sdk_repos::serve::install_on(&host, &me)
        .await
        .expect("app/repos");
    let dir = scratch("reuse");
    let sup = Supervisor::new(&host, Arc::new(Scripted), dir.join("runs"));
    sup.probe(Resources::default(), None).await.expect("probe");
    let _installed = entity_sdk_workload::install_on(&host, sup).await.unwrap();
    let d = DispatchHandle::Direct(host.clone());

    let lib_dir = scratch("reuse-lib");
    version(
        &host,
        &repo("lib"),
        &lib_dir,
        &[("a/x.rs", "f"), ("README", "one")],
        1,
    )
    .await;
    let src = scratch("reuse-src");
    let v = version(
        &host,
        &repo("demo"),
        &src,
        &[
            ("main.c", "int main(){}"),
            (BUILD_FILE, &file_with("paths = [\"a\"]")),
        ],
        1,
    )
    .await;

    // What B does for each build: the version, and every input as the tree it hands.
    let press = |key: &'static str| {
        let (host, d, me) = (host.clone(), d.clone(), me.clone());
        async move {
            let p = build::prepare(&d, &me, &repo("demo"), &v)
                .await
                .expect("prepared");
            for bundle in [&p.bundle()]
                .into_iter()
                .map(|b| (*b, None))
                .chain(p.others().values().map(|s| (s.bundle, Some(s.clone()))))
            {
                let entries = match &bundle.1 {
                    Some(s) => build::source_files(&d, s).await.expect("its files"),
                    None => {
                        entity_sdk_repos::bundle::version_files(&d, &v)
                            .await
                            .unwrap()
                            .entries
                    }
                };
                entity_sdk_workload::bundle::hold(
                    &host,
                    &entity_sdk_workload::bundle::Bundle {
                        name: bundle.0,
                        entries,
                        report: Vec::new(),
                    },
                )
                .await
                .expect("held");
            }
            let s = build::start(&d, &me, &repo("demo"), &v, key)
                .await
                .expect("started");
            for _ in 0..400 {
                let r = entity_sdk_workload::client::read_run(&d, &me, &s.run_path)
                    .await
                    .unwrap();
                if r.ended_at.is_some() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            s
        }
    };
    let first = press("k1").await;
    assert!(!first.steps[0].reused, "the first press runs");
    version(
        &host,
        &repo("lib"),
        &lib_dir,
        &[("a/x.rs", "f"), ("README", "two")],
        2,
    )
    .await;
    let second = press("k2").await;
    assert_eq!(
        second.others["lib"].bundle, first.others["lib"].bundle,
        "the same tree handed"
    );
    assert!(
        second.steps[0].reused,
        "BF-5: a change outside the paths reuses the step"
    );
    version(
        &host,
        &repo("lib"),
        &lib_dir,
        &[("a/x.rs", "g"), ("README", "two")],
        3,
    )
    .await;
    let third = press("k3").await;
    assert!(!third.steps[0].reused, "a change inside them runs it again");
}
