//! ⭐ **The host's fetch for podman** ([`PodmanImages`], RUNNER §2; BUILD-FILE §5, D3e).
//!
//! - **The layout check** ([`check_layout`], §5 items 1–3), on layouts written here by hand: one manifest,
//!   every blob present and hashing to its digest, each failure naming what failed. No podman.
//! - **A real image step's layout loaded** (`#[ignore]`d, needs rootless podman like `tests/podman.rs`'
//!   real rows): an image built by the host's podman from a recipe `FROM` the held
//!   `WORKLOAD_PODMAN_IMAGE` (nothing fetched), saved as an uncompressed OCI layout as an image step's
//!   script saves it, lifted as a bundle, **removed from podman**, then loaded by
//!   [`Images::load_layout`]: held again under the **same** digest the build made.
//!
//! Falsify: `podman save` without `--uncompressed` ⇒ the layers recompress and the loaded digest moves,
//! RED (`-23-g` §2); `load` not tagging ⇒ no `RepoDigests`, `holds` false, RED; skip a layer in
//! `check_layout` ⇒ the corrupted-layer row reads `Ok`, RED.

use std::path::{Path, PathBuf};

use entity_sdk::PeerContextBuilder;
use entity_sdk_workload::images::{Images, Obtained};
use entity_sdk_workload::manifest::ImageFrom;
use entity_sdk_workload::podman::{check_layout, PodmanImages, LOADED_REPOSITORY};
use sha2::{Digest, Sha256};

const NOT_HELD: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000001";

fn scratch(name: &str) -> PathBuf {
    let home = PathBuf::from(std::env::var("HOME").expect("HOME"));
    let d = home
        .join(".cache/scratch")
        .join(name)
        .join(std::process::id().to_string());
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Write `bytes` as a blob of the layout at `dir`, and answer its digest.
fn blob(dir: &Path, bytes: &[u8]) -> String {
    let hex = format!("{:x}", Sha256::digest(bytes));
    let at = dir.join("blobs/sha256");
    std::fs::create_dir_all(&at).unwrap();
    std::fs::write(at.join(&hex), bytes).unwrap();
    format!("sha256:{hex}")
}

/// A layout of one image: a config, `layers` layers, a manifest naming them, an index naming it.
fn layout(dir: &Path, layers: &[&[u8]]) -> String {
    std::fs::write(dir.join("oci-layout"), br#"{"imageLayoutVersion":"1.0.0"}"#).unwrap();
    let config = blob(dir, br#"{"architecture":"amd64","os":"linux"}"#);
    let ls: Vec<String> = layers
        .iter()
        .map(|l| {
            format!(
                r#"{{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"{}","size":{}}}"#,
                blob(dir, l),
                l.len()
            )
        })
        .collect();
    let manifest = format!(
        r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"{config}","size":1}},"layers":[{}]}}"#,
        ls.join(",")
    );
    let m = blob(dir, manifest.as_bytes());
    std::fs::write(
        dir.join("index.json"),
        format!(
            r#"{{"schemaVersion":2,"manifests":[{{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"{m}","size":{}}}]}}"#,
            manifest.len()
        ),
    )
    .unwrap();
    m
}

#[test]
fn the_layout_check_reads_one_manifest_and_every_blob_by_its_digest() {
    let root = scratch("wl-layout-check");
    let good = root.join("good");
    std::fs::create_dir_all(&good).unwrap();
    let m = layout(&good, &[b"layer one", b"layer two"]);
    assert_eq!(check_layout(&good).unwrap(), m, "the manifest digest");

    // A layer whose bytes are not its digest's: refused, naming the layer and the blob.
    let bad = root.join("bad");
    std::fs::create_dir_all(&bad).unwrap();
    layout(&bad, &[b"layer one", b"layer two"]);
    let two = format!("{:x}", Sha256::digest(b"layer two"));
    std::fs::write(bad.join("blobs/sha256").join(&two), b"tampered").unwrap();
    let e = check_layout(&bad).unwrap_err();
    assert!(
        e.contains("layer 1") && e.contains(&two) && e.contains("§5 item 3"),
        "{e}"
    );

    // A layer missing: refused, naming it.
    std::fs::remove_file(bad.join("blobs/sha256").join(&two)).unwrap();
    let e = check_layout(&bad).unwrap_err();
    assert!(e.contains("not in the layout"), "{e}");

    // Not a layout; an index of two manifests (an image step's holds one, §5 item 2).
    let none = root.join("none");
    std::fs::create_dir_all(&none).unwrap();
    assert!(check_layout(&none).unwrap_err().contains("oci-layout"));
    let index = std::fs::read_to_string(good.join("index.json")).unwrap();
    let two_manifests = index.replace("}]}", "},{\"digest\":\"sha256:00\"}]}");
    std::fs::write(good.join("index.json"), two_manifests).unwrap();
    assert!(check_layout(&good)
        .unwrap_err()
        .contains("lists 2 manifests"));
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
#[ignore = "needs rootless podman on the host: WORKLOAD_PODMAN_IMAGE=<repo>@sha256:<digest> cargo test -p entity-sdk-workload --test podman_images -- --ignored"]
async fn real_an_image_steps_layout_is_loaded_under_the_digest_its_build_made() {
    let image = std::env::var("WORKLOAD_PODMAN_IMAGE").expect(
        "WORKLOAD_PODMAN_IMAGE=<repo>@sha256:<digest> must name a local image with /bin/sh",
    );
    let root = scratch("wl-podman-images");
    let podman = |args: &[&str]| {
        let out = std::process::Command::new("podman")
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "podman {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    let images = PodmanImages::new(root.join("host"));
    let held = image.rsplit_once('@').unwrap().1;
    let ctx = PeerContextBuilder::new()
        .generate_keypair()
        .build()
        .expect("the peer builds");
    assert_eq!(
        images
            .ensure(&ctx, held, &ImageFrom::default())
            .await
            .unwrap(),
        Obtained::Held,
        "held: nothing is fetched"
    );
    assert!(images
        .ensure(&ctx, NOT_HELD, &ImageFrom::default())
        .await
        .unwrap_err()
        .contains("names nowhere to get it"));

    // What an image step does: the host's engine builds the recipe, and saves it uncompressed.
    let ctx_dir = root.join("ctx");
    std::fs::create_dir_all(&ctx_dir).unwrap();
    let marker = format!("{}-{}", std::process::id(), line!());
    std::fs::write(
        ctx_dir.join("Dockerfile"),
        format!("FROM {image}\nRUN echo {marker} > /built\n"),
    )
    .unwrap();
    let tag = format!("localhost/wl-image-step:{marker}");
    podman(&[
        "build",
        "-q",
        "--pull=never",
        "-t",
        &tag,
        ctx_dir.to_str().unwrap(),
    ]);
    let built = podman(&["image", "inspect", "--format", "{{.Digest}}", &tag]);
    let out = root.join("out");
    podman(&[
        "save",
        "--format",
        "oci-dir",
        "--uncompressed",
        "-o",
        out.to_str().unwrap(),
        &tag,
    ]);
    assert_eq!(
        check_layout(&out).unwrap(),
        built,
        "the layout names the image built"
    );
    podman(&["rmi", "-f", &tag]);
    assert!(
        !images.holds(&built).await.unwrap(),
        "removed: this host must load it"
    );

    let bundle = entity_sdk_workload::bundle::lift_dir(&ctx, &out)
        .await
        .unwrap();
    entity_sdk_workload::bundle::hold(&ctx, &bundle)
        .await
        .unwrap();
    let loaded = images
        .load_layout(&ctx, &bundle.name)
        .await
        .expect("loaded");
    assert_eq!(loaded.digest, built, "the digest the build made, unmoved");
    assert!(!loaded.was_held);
    assert!(images.holds(&built).await.unwrap(), "held under it");
    let again = images.load_layout(&ctx, &bundle.name).await.unwrap();
    assert!(again.was_held, "a second step on it finds it held");
    assert!(
        !root.join("host/images").read_dir().unwrap().any(|e| e
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("layout-")),
        "the laid-out layout is removed"
    );

    // What this row made, removed: the loaded image and the scratch.
    let tags = podman(&[
        "images",
        "--format",
        "{{.Repository}}:{{.Tag}}",
        "--filter",
        &format!("reference={LOADED_REPOSITORY}"),
    ]);
    for t in tags.lines() {
        if podman(&["image", "inspect", "--format", "{{.Digest}}", t]) == built {
            podman(&["rmi", "-f", t]);
        }
    }
    let _ = std::fs::remove_dir_all(&root);
}
