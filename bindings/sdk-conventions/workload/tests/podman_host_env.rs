//! ⛔ **A podman this driver starts gets the host's environment, never an AppImage bundle's**
//! (browser-rust `CR-17b-1`; `entity_sdk::host_env`).
//!
//! Its own test binary, because the row sets `APPDIR` in this process's environment, which the
//! driver reads, and no other row may run beside it.
//!
//! - The row drives the REAL call site: `describe()` starts the configured program, here a script
//!   that writes the environment it was given and fails. Under a fake bundle, the bundle's
//!   `LD_LIBRARY_PATH` and `APPDIR` are gone and the host's `XDG_RUNTIME_DIR` stays.
//!   Falsify: `Command::new(&self.program)` restored at `podman()` ⇒ the bundle's
//!   `LD_LIBRARY_PATH` reaches the script, RED.
//! - The source check: `podman.rs` has one `Command::new`, inside `host_command`, so the attach and
//!   the `rm` on drop, which no row here can start without a container, cannot go back to
//!   inheriting either.

use std::path::PathBuf;

use entity_sdk_workload::podman::PodmanDriver;
use entity_sdk_workload::Driver;

const DIGEST: &str = "sha256:7eedcf5c11875b311dc4c6fd9b390d7ac964083943aee114dd048a2475743574";

#[tokio::test]
async fn a_podman_started_under_an_appimage_gets_the_hosts_environment() {
    use std::os::unix::fs::PermissionsExt;
    let dir = PathBuf::from(std::env::var("HOME").unwrap())
        .join(".cache/scratch/wl-host-env")
        .join(std::process::id().to_string());
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let seen = dir.join("env");
    let fake = dir.join("podman");
    std::fs::write(
        &fake,
        format!("#!/bin/sh\nenv > '{}'\nexit 3\n", seen.display()),
    )
    .unwrap();
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();

    let appdir = "/tmp/.mount_EntityBfake";
    std::env::set_var("APPDIR", appdir);
    std::env::set_var("LD_LIBRARY_PATH", format!("{appdir}/usr/lib"));
    std::env::set_var("XDG_RUNTIME_DIR", "/run/user/4242");
    let path = std::env::var("PATH").unwrap_or_default();
    std::env::set_var("PATH", format!("{appdir}/usr/bin:{path}"));

    let d = PodmanDriver::new("localhost/x", DIGEST)
        .unwrap()
        .with_program(&fake);
    assert!(d.describe().await.is_err(), "control: the fake fails");
    let env = std::fs::read_to_string(&seen).expect("the fake podman ran and wrote its env");
    let _ = std::fs::remove_dir_all(&dir);

    let lines: Vec<&str> = env.lines().collect();
    assert!(
        !lines.iter().any(|l| l.starts_with("LD_LIBRARY_PATH=")),
        "the bundle's LD_LIBRARY_PATH reached podman:\n{env}"
    );
    assert!(!lines.iter().any(|l| l.starts_with("APPDIR=")), "{env}");
    assert!(lines.contains(&"XDG_RUNTIME_DIR=/run/user/4242"), "{env}");
    let got_path = lines
        .iter()
        .find_map(|l| l.strip_prefix("PATH="))
        .expect("PATH kept");
    assert!(
        !got_path.contains(appdir),
        "PATH kept the bundle: {got_path}"
    );
}

#[test]
fn podman_is_started_only_through_host_command() {
    let src =
        std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/podman.rs"))
            .unwrap();
    let news: Vec<usize> = src
        .lines()
        .enumerate()
        .filter(|(_, l)| l.contains("Command::new(") && !l.trim_start().starts_with("//"))
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(
        news.len(),
        1,
        "one Command::new in podman.rs, in host_command: lines {news:?}"
    );
    let at = news[0];
    let before: Vec<&str> = src.lines().take(at).collect();
    let owner = before
        .iter()
        .rev()
        .find(|l| l.contains("fn "))
        .expect("inside a fn");
    assert!(
        owner.contains("fn host_command("),
        "the one Command::new is in {owner}"
    );
}
