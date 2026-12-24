//! ⭐ **The plan** (BUILD-FILE DRAFT 3 D4, D4a, D4b; browser-rust `B-480` step 3; rows `BF-10`, `BF-26`'s
//! plan half): one per target, computed with no step run, its hash the same on two hosts that read one
//! file at one set of pins whatever history each holds, and each step's entry the same in every plan.
use std::path::Path;
use std::sync::Arc;

use entity_hash::Hash;
use entity_sdk::{PeerContext, PeerContextBuilder};
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_repos::build::{self, BUILD_FILE};
use entity_sdk_repos::dir::{create_from_dir, sync_dir, Synced};
use entity_sdk_repos::records::*;

const DIGEST: &str = "sha256:3333333333333333333333333333333333333333333333333333333333333333";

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
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("repos-plans-{name}"));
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

fn two_chains_delivered(pin: &str) -> String {
    let step = |name: &str, extra: &str| {
        format!(
            "[steps.{name}]\ncommand = [\"sh\", \"{name}\"]\n{extra}\n\
             [steps.{name}.environment.container]\noci = \"{DIGEST}\"\n\
             [steps.{name}.mounts.src]\ndir = \"in\"\nat = \"/in/src\"\n\
             [steps.{name}.mounts.lib]\ndir = \"in\"\nat = \"/in/lib\"\n\
             [steps.{name}.mounts.out]\ndir = \"out\"\nat = \"/out\"\n\
             [steps.{name}.inputs.lib]\nrepository = \"lib\"\n{pin}\n"
        )
    };
    let reads = |name: &str, from: &str| {
        format!(
            "[steps.{name}.mounts.deps]\ndir = \"in\"\nat = \"/in/deps\"\n\
             [steps.{name}.inputs.deps]\nstep = \"{from}\"\n"
        )
    };
    format!(
        "{}{}{}{}{}{}[deliver.appimage]\nstep = \"app\"\nfile = \"x.AppImage\"\n\
         [deliver.installer]\nstep = \"windows\"\n",
        step("deps", "network = true"),
        step("app", ""),
        reads("app", "deps"),
        step("deps-windows", "network = true"),
        step("windows", ""),
        reads("windows", "deps-windows"),
    )
}

async fn prepared(host: &Arc<PeerContext>, v: &Hash, asked: Option<&[String]>) -> build::Prepared {
    let d = DispatchHandle::Direct(host.clone());
    let me = host.peer_id().to_string();
    build::prepare_steps_of(&d, &me, &me, &repo("demo"), v, asked)
        .await
        .expect("prepared")
}

/// ⭐ **`BF-10`.** One build file at one set of pins on two hosts, each holding another history of `lib`
/// with the same files under `a/`: one plan per deliverable, and the same hash on both. A step asked by
/// name is a target of its own, holding exactly it and what it reads, each entry the deliverable plan's.
///
/// Falsify (measured RED): a run setting in the plan (the version a pin resolved to, in its input) ⇒
/// two hashes; a plan over every step whatever the target ⇒ the `windows` plan holds four steps.
#[tokio::test(flavor = "multi_thread")]
async fn one_file_at_one_set_of_pins_is_one_plan_hash_on_two_hosts() {
    let (one, two) = (peer(0x81), peer(0x82));
    let lib_one = scratch("lib-one");
    version(
        &one,
        &repo("lib"),
        &lib_one,
        &[("a/x.rs", "f"), ("README", "one")],
        1,
    )
    .await;
    version(
        &one,
        &repo("lib"),
        &lib_one,
        &[("a/x.rs", "f"), ("README", "two")],
        2,
    )
    .await;
    let lib_two = scratch("lib-two");
    version(
        &two,
        &repo("lib"),
        &lib_two,
        &[("a/x.rs", "f"), ("docs/y.md", "z")],
        1,
    )
    .await;

    // The pin both write: the tree of `a/`, computed on the first host.
    let d1 = DispatchHandle::Direct(one.clone());
    let head = entity_sdk_repos::read::head(
        &entity_sdk_repos::live::source(&d1, one.peer_id()),
        one.peer_id(),
        &repo("lib"),
    )
    .await
    .unwrap()
    .unwrap();
    let files = entity_sdk_repos::bundle::version_files(&d1, &head)
        .await
        .unwrap();
    let a = ["a".to_string()];
    let t = build::tree_name(&files.entries, Some(&a)).unwrap();
    let file = two_chains_delivered(&format!("tree = \"{}\"\npaths = [\"a\"]", t.to_hex()));
    let files = [("main.c", "int main(){}"), (BUILD_FILE, file.as_str())];
    let v1 = version(&one, &repo("demo"), &scratch("src-one"), &files, 1).await;
    let v2 = version(&two, &repo("demo"), &scratch("src-two"), &files, 1).await;

    let (p1, p2) = (
        prepared(&one, &v1, None).await,
        prepared(&two, &v2, None).await,
    );
    let (plans1, plans2) = (p1.plans().unwrap(), p2.plans().unwrap());
    assert_eq!(
        plans1.keys().collect::<Vec<_>>(),
        vec!["appimage", "installer"],
        "one plan per deliverable"
    );
    for target in ["appimage", "installer"] {
        assert_eq!(
            plans1[target].hash().unwrap(),
            plans2[target].hash().unwrap(),
            "BF-10: `{target}` is one plan hash on both hosts"
        );
    }
    assert_ne!(
        plans1["appimage"].hash().unwrap(),
        plans1["installer"].hash().unwrap()
    );
    assert_ne!(
        p1.resolved_for("app")[0].version,
        p2.resolved_for("app")[0].version,
        "…from two different versions, each named in its plan run"
    );
    let installer = &plans1["installer"];
    let ids: Vec<&str> = installer.steps.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(ids, vec!["deps-windows", "windows"]);
    assert_eq!(installer.deliver.as_ref().unwrap().step, "windows");

    // A step asked by name: exactly it and what it reads, each entry the deliverable plan's.
    let windows = ["windows".to_string()];
    let asked = prepared(&one, &v1, Some(&windows)).await.plans().unwrap();
    assert_eq!(asked.keys().collect::<Vec<_>>(), vec!["windows"]);
    let w = &asked["windows"];
    assert_eq!(w.steps.len(), 2, "{w:?}");
    for s in &w.steps {
        assert_eq!(
            Some(s),
            installer.step(&s.id),
            "step `{}` is one entry in every plan",
            s.id
        );
    }
    assert!(w.deliver.is_none(), "a step asked is no deliverable");
}

/// ⭐ **`SOURCE_DATE_EPOCH` is the lowering's, and its one home is the plan's stack** (D5a, D4c; `B-480` step
/// 5): the step's `source_date_epoch`, else the root's, else 1980-01-02 (`315619200`), as a decimal string in
/// the lowered stack's `env`; the plan step's request hash is that stack's.
///
/// Falsify (measured RED): `lowered` returning the stack unchanged ⇒ no `SOURCE_DATE_EPOCH`; the default `0`
/// ⇒ `"0"`.
#[test]
fn the_lowering_sets_the_epoch_and_the_plan_holds_it_in_the_stack() {
    use entity_sdk_workload::manifest::build_file_from_toml;
    let file = |root: &str, step: &str| {
        build_file_from_toml(&format!(
            "{root}[steps.app]\ncommand = [\"make\"]\n{step}\n\
             [steps.app.environment.container]\noci = \"{DIGEST}\"\n\
             [steps.app.mounts.src]\ndir = \"in\"\nat = \"/in/src\"\n\
             [steps.app.mounts.out]\ndir = \"out\"\nat = \"/out\"\n"
        ))
        .unwrap()
    };
    let epoch = |f: &entity_sdk_workload::manifest::BuildFile| {
        let s = &f.steps["app"];
        let e = s
            .source_date_epoch
            .or(f.source_date_epoch)
            .unwrap_or(build::SOURCE_DATE_EPOCH);
        build::lowered(&s.stack, e).env["SOURCE_DATE_EPOCH"].clone()
    };
    assert_eq!(
        build::SOURCE_DATE_EPOCH,
        315_619_200,
        "1980-01-02T00:00:00Z, never 0"
    );
    assert_eq!(epoch(&file("", "")), "315619200");
    assert_eq!(
        epoch(&file("source_date_epoch = 1734912000\n", "")),
        "1734912000"
    );
    assert_eq!(
        epoch(&file(
            "source_date_epoch = 1734912000\n",
            "source_date_epoch = 1700000000"
        )),
        "1700000000"
    );
}

/// ⭐ **D4c's bytes**: a plan holds `format_version`, `steps` and, for a deliverable, `deliver` naming it
/// alone; a step holds `substrate`, `plain.stack` inline (lowered), `inputs` and `reach` only when given the
/// network; the source is `{tree}` with no labels, a pin `{tree, repository, paths}` as written. Falsify
/// (measured RED): the source labelled with the repository's name ⇒ `src` carries `repository`.
#[tokio::test(flavor = "multi_thread")]
async fn a_plan_is_d4cs_bytes() {
    use ciborium::Value;
    let one = peer(0x83);
    let lib = scratch("bytes-lib");
    let lv = version(
        &one,
        &repo("lib"),
        &lib,
        &[("a/x.rs", "f"), ("README", "r")],
        1,
    )
    .await;
    let d = DispatchHandle::Direct(one.clone());
    let files = entity_sdk_repos::bundle::version_files(&d, &lv)
        .await
        .unwrap();
    let t = build::tree_name(&files.entries, Some(&["a".to_string()])).unwrap();
    let file = two_chains_delivered(&format!("tree = \"{}\"\npaths = [\"a\"]", t.to_hex()));
    let v = version(
        &one,
        &repo("demo"),
        &scratch("bytes-src"),
        &[(BUILD_FILE, file.as_str())],
        1,
    )
    .await;
    let plans = prepared(&one, &v, None).await.plans().unwrap();
    let plan = &plans["installer"];
    let e = plan.to_entity().unwrap();
    assert_eq!(e.entity_type, "app/builds/plan");
    let Value::Map(m) = ciborium::from_reader::<Value, _>(e.data.as_slice()).unwrap() else {
        panic!()
    };
    let key = |m: &[(Value, Value)], k: &str| {
        m.iter()
            .find(|(x, _)| x.as_text() == Some(k))
            .map(|(_, v)| v.clone())
    };
    let keys = |m: &[(Value, Value)]| {
        m.iter()
            .map(|(k, _)| k.as_text().unwrap().to_string())
            .collect::<Vec<_>>()
    };
    let mut top = keys(&m);
    top.sort();
    assert_eq!(top, vec!["deliver", "format_version", "steps"]);
    let Some(Value::Map(deliver)) = key(&m, "deliver") else {
        panic!()
    };
    assert_eq!(keys(&deliver), vec!["installer"], "the target alone");
    let Some(Value::Map(steps)) = key(&m, "steps") else {
        panic!()
    };
    let Some(Value::Map(w)) = key(&steps, "deps-windows") else {
        panic!()
    };
    let mut wk = keys(&w);
    wk.sort();
    assert_eq!(wk, vec!["inputs", "plain", "reach", "substrate"]);
    let Some(Value::Map(windows)) = key(&steps, "windows") else {
        panic!()
    };
    assert!(
        key(&windows, "reach").is_none(),
        "absent when it carries nothing"
    );
    let Some(Value::Map(inputs)) = key(&windows, "inputs") else {
        panic!()
    };
    let Some(Value::Map(src)) = key(&inputs, "src") else {
        panic!()
    };
    assert_eq!(keys(&src), vec!["tree"], "the source carries no labels");
    let Some(Value::Map(lib_in)) = key(&inputs, "lib") else {
        panic!()
    };
    let mut lk = keys(&lib_in);
    lk.sort();
    assert_eq!(
        lk,
        vec!["paths", "repository", "tree"],
        "the labels as written"
    );
    let s = plan.step("windows").unwrap();
    assert_eq!(s.stack.env["SOURCE_DATE_EPOCH"], "315619200");
    assert_eq!(
        s.request().unwrap(),
        s.stack.to_entity().unwrap().content_hash
    );
}
