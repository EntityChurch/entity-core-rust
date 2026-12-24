//! ⭐ **The host's fetch on real podman** ([`PodmanImages`], RUNNER §2): a held digest is held,
//! and an image the host does not hold is built from the recipe in a held version, its digest read
//! back and held under it. Needs rootless podman, so `#[ignore]`d like `tests/podman.rs`' real rows;
//! the recipe is `FROM` the held `WORKLOAD_PODMAN_IMAGE`, so nothing is fetched from a network.
//!
//! Falsify: `build` not tagging (an untagged image has no `RepoDigests`) ⇒ `holds(built)` is false,
//! RED; the context laid out from somewhere other than the version ⇒ `podman build` finds no
//! `Containerfile`, RED.

use std::path::PathBuf;

use entity_sdk::PeerContextBuilder;
use entity_sdk_workload::images::{Images, Obtained};
use entity_sdk_workload::manifest::ImageFrom;
use entity_sdk_workload::podman::{PodmanImages, BUILT_REPOSITORY};

const NOT_HELD: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000001";

#[tokio::test]
#[ignore = "needs rootless podman on the host: WORKLOAD_PODMAN_IMAGE=<repo>@sha256:<digest> cargo test -p entity-sdk-workload --test podman_images -- --ignored"]
async fn real_a_held_reference_is_held_and_a_recipe_in_the_version_is_built() {
    let image = std::env::var("WORKLOAD_PODMAN_IMAGE").expect(
        "WORKLOAD_PODMAN_IMAGE=<repo>@sha256:<digest> must name a local image with /bin/sh",
    );
    let home = PathBuf::from(std::env::var("HOME").expect("HOME"));
    let scratch = home
        .join(".cache/scratch/wl-podman-images")
        .join(std::process::id().to_string());
    let _ = std::fs::remove_dir_all(&scratch);
    let src = scratch.join("src");
    std::fs::create_dir_all(&src).unwrap();
    // A marker unique to this run, so the build is never one podman's cache already holds.
    let marker = format!("{}-{}", std::process::id(), line!());
    std::fs::write(
        src.join("Containerfile"),
        format!("FROM {image}\nRUN echo {marker} > /built\n"),
    )
    .unwrap();

    let images = PodmanImages::new(scratch.join("host"));
    let held = image.rsplit_once('@').unwrap().1;
    assert!(images.holds(held).await.unwrap());
    assert_eq!(
        images
            .ensure(
                &PeerContextBuilder::new()
                    .generate_keypair()
                    .build()
                    .unwrap(),
                held,
                &ImageFrom::default(),
                &entity_hash::Hash::compute("test", b"unread"),
            )
            .await
            .unwrap(),
        Obtained::Held,
        "held: nothing is read or fetched"
    );

    let ctx = PeerContextBuilder::new()
        .generate_keypair()
        .build()
        .expect("the peer builds");
    let bundle = entity_sdk_workload::bundle::lift_dir(&ctx, &src)
        .await
        .unwrap();
    entity_sdk_workload::bundle::hold(&ctx, &bundle)
        .await
        .unwrap();
    assert!(!images.holds(NOT_HELD).await.unwrap());

    let from = ImageFrom {
        pull: None,
        containerfile: Some("Containerfile".into()),
    };
    let got = images
        .ensure(&ctx, NOT_HELD, &from, &bundle.name)
        .await
        .expect("built from the version's recipe");
    let Obtained::Built {
        containerfile,
        digest,
    } = &got
    else {
        panic!("expected a build, got {got:?}");
    };
    assert_eq!(containerfile, "Containerfile");
    assert_ne!(digest, NOT_HELD);
    assert!(images.holds(digest).await.unwrap(), "held under its digest");
    assert!(
        !scratch.join("host/images").read_dir().unwrap().any(|e| e
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("context-")),
        "the laid-out context is removed"
    );

    // What this row made, removed: the tagged image and the scratch.
    let tags = std::process::Command::new("podman")
        .args(["images", "--format", "{{.Repository}}:{{.Tag}}", "--filter"])
        .arg(format!("reference={BUILT_REPOSITORY}"))
        .output()
        .unwrap();
    let listed = String::from_utf8_lossy(&tags.stdout).to_string();
    for tag in listed.lines() {
        let id = std::process::Command::new("podman")
            .args(["image", "inspect", "--format", "{{.Digest}}", tag])
            .output()
            .unwrap();
        if String::from_utf8_lossy(&id.stdout).trim() == digest {
            let _ = std::process::Command::new("podman")
                .args(["rmi", tag])
                .output();
        }
    }
    let _ = std::fs::remove_dir_all(&scratch);
}
