//! Rootless podman, the first driver (R-11e-2): a `container-stack` on an image named by OCI
//! manifest digest (RUNNER 12.6).
//!
//! **What it runs.** `podman create` then `podman start --attach`, never `podman run --rm`: the two
//! steps tell a container that never started (`State.Status` stays `created` and `State.Error`
//! says why → [`RunEnd::FailedToStart`]) from a payload that exited 125, 126 or 127 itself, which
//! `podman run`'s own exit codes conflate (`podman-run(1)`, *Exit Status*). And without `--rm` the
//! container is still there to `podman inspect` after it ends, so an OOM kill is read from
//! `State.OOMKilled`, never guessed from a 137 (RUNNER 15.4). Every container this driver
//! created is removed before [`Driver::run`] returns, and by a guard if the run is abandoned.
//!
//! **The flags, and the rule each rests on** ([`podman_args`] builds them, without podman):
//!
//! - `--pull=never`: the host fetches every byte (RUNNER §2's first MUST); a runner reads nothing
//!   the run does not hand it. An image not held locally is a start failure, never a pull. ⭐ **The
//!   host's fetch is [`PodmanImages`]** (`crate::images`): held, else pulled by digest, else built
//!   from the version's recipe, before the run; a host that does not call it runs only what it holds.
//! - The image by `<repository>@sha256:<digest>`: podman resolves a manifest digest only through
//!   a repository holding it (a bare digest is "image not known"), so the reference is found among
//!   the local images' `RepoDigests` — the digest is the name (12.6), the repository only the
//!   handle podman needs.
//! - `--entrypoint=<JSON argv>` and nothing after the image: §3's *"argv, executed directly; never
//!   through a shell it does not name"*. podman clears the image's `CMD` when `--entrypoint` is
//!   set, and the image's own `ENTRYPOINT` would otherwise run first, so the whole argv goes in the
//!   JSON form.
//! - `--network=none`, `--no-hosts`: a run reaches nothing (12.3's `network`) unless its description's
//!   `requests.reach` was served (`connect: "any"`, the only form this runner can enforce), when it
//!   gets podman's own rootless network and records `hermetic: false` as every run here does (12.4).
//! - `--cap-drop=all`, `--security-opt=no-new-privileges`, rootless (checked by `describe`), and
//!   the default user namespace: the container's root is the invoking user, so 12.1's *owner and
//!   group `0`, as the command sees them* holds for every `in` mount without `--userns=keep-id`.
//! - `--pids-limit`: RUNNER 20.4's `processes`, the lower of `given` and the ceiling, which this
//!   driver always states ([`PIDS_LIMIT`] unless the owner sets one). ⚠ **Reaching it does not end
//!   a run**: the kernel refuses the fork and the payload decides (measured 2026-12-13: five forks
//!   refused, then `exit 0`). The refusals are counted from the container's `pids.events` while it
//!   is live, sampled every [`PIDS_SAMPLE`] — rootless podman's systemd scope is removed when the
//!   container exits, so nothing is left to read after. A payload that reached it and then ended
//!   non-zero ended at the limit (`limit: "processes"`); one that ended `0` is the payload's, and
//!   the log says it reached it. A refusal in the last sample window before exit is not seen.
//! - `--log-driver=none`: the console goes to the run's log only (§3.6), never to a journal.
//! - `--memory` = `--memory-swap` (no swap beyond it) and `--cpus` from `given`, else the
//!   ceiling; the lower of the two when both are set (15.2/15.3).
//! - Each mount `-v <host>:<at>:ro,z` for an `in` and `-v <host>:<at>:z` for an `out` (a file
//!   for `is: "file"`), shallower `at` first so a deeper `in` is presented over a shallower one
//!   (17.4's third row: *the order is the paths', never the keys'*).
//! - **Not `--read-only`.** The image's writable layer belongs to this one container and is
//!   removed with it: it is no host path (`isolation.files` holds) and no later run sees it
//!   (12.5's `fresh`). It is also unbounded here, which is why `scratch_bytes` is refused below.
//!
//! **What it does not do.** It cannot bound a run's scratch: rootless podman's writable layer has
//! no size limit on this storage, so [`PodmanDriver::with_ceilings`] refuses a `scratch_bytes`
//! ceiling and [`Driver::run`] refuses a `given.scratch_bytes` as a start failure — a run record
//! must not carry a `given` the runner did not give (15.3).

use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::process::Command;
use tokio::time::Instant;

use entity_hash::Hash;
use entity_sdk::PeerContext;

use crate::driver::{Cancel, Described, Driver, EndedBy, RunEnd, RunSpec};
use crate::images::{Images, Loaded, Obtained};
use crate::manifest::ImageFrom;
use crate::records::{
    is_oci_digest, Environment, Isolation, Mount, MountDir, Resources, RunnerRecord, Stack,
    ENV_CONTAINER,
};

/// The `processes` ceiling (RUNNER 20.4) this driver states when the owner sets none: `--pids-limit`
/// on every container is a bound against a payload that forks without end, so it is always stated.
pub const PIDS_LIMIT: u64 = 4096;
/// How often a live container's `pids.events` is read (RUNNER 20.4).
pub const PIDS_SAMPLE: Duration = Duration::from_millis(100);
/// The probe stack's one `out` mount, and where it appears.
pub const PROBE_MOUNT: &str = "probe";
pub const PROBE_AT: &str = "/out";
/// What the default probe command writes into [`PROBE_AT`]: the file `probe`, holding `ok\n`.
pub const PROBE_FILE: &str = "probe";

/// The longest a podman control command (`images`, `create`, `inspect`, `kill`, `rm`) may take.
const CONTROL_BOUND: Duration = Duration::from_secs(120);
/// After `podman kill`, how long the attached `podman start` has to end before it is killed.
const ATTACH_GRACE: Duration = Duration::from_secs(30);

/// Rootless podman as a RUNNER §2 driver for `container-stack`.
#[derive(Debug)]
pub struct PodmanDriver {
    program: PathBuf,
    /// The probe image, `(repository, digest)`, when the host names one; otherwise the probe runs on
    /// the image a first apply names ([`Driver::probe_stack_on`]).
    probe: Option<(String, String)>,
    probe_command: Vec<String>,
    ceilings: Resources,
    time_ms: Option<u64>,
    /// Set by a `describe` that found podman rootless (14.1's *holds*). Until then no property is
    /// claimed isolated: a level that has not been shown to hold bounds nothing.
    holds: AtomicBool,
}

impl PodmanDriver {
    /// `repository` is a name podman holds the probe image under (`localhost/entity-core-rust`);
    /// `digest` its OCI manifest digest, `sha256:<64 hex>` — what `podman images --digests`
    /// reports in `DIGEST`.
    pub fn new(repository: &str, digest: &str) -> Result<Self, String> {
        if repository.is_empty()
            || repository.contains('@')
            || repository.contains(char::is_whitespace)
        {
            return Err(format!("`{repository}` is not an image repository"));
        }
        if !is_oci_digest(digest) {
            return Err(format!(
                "`{digest}` is not an OCI manifest digest (`sha256:` and 64 lowercase hex digits)"
            ));
        }
        let mut d = Self::on_host();
        d.probe = Some((repository.to_string(), digest.to_string()));
        Ok(d)
    }

    /// ⭐ **Rootless podman with no probe image of its own**: what a host serves when it was told
    /// nothing. Its no-op runs on the image the first apply names, once a caller whose grant admits
    /// a `container-stack` asks ([`crate::Supervisor::probe_on_first_apply`]); until then it is not
    /// offered. Which images a build runs on is the build file's to say, never the host's.
    pub fn on_host() -> Self {
        Self {
            program: PathBuf::from("podman"),
            probe: None,
            probe_command: vec![
                "/bin/sh".into(),
                "-c".into(),
                format!("echo ok > {PROBE_AT}/{PROBE_FILE}"),
            ],
            ceilings: Resources {
                processes: Some(PIDS_LIMIT),
                ..Resources::default()
            },
            time_ms: None,
            holds: AtomicBool::new(false),
        }
    }

    /// `<repository>@sha256:<64 hex>`, as `podman run` takes it.
    pub fn from_reference(reference: &str) -> Result<Self, String> {
        let (repository, digest) = reference
            .rsplit_once('@')
            .ok_or_else(|| format!("`{reference}` is not `<repository>@sha256:<digest>`"))?;
        Self::new(repository, digest)
    }

    /// The ceilings the owner states for this runner (RUNNER 15.1/15.2): what one run may hold,
    /// and `time_ms`, the longest limit a run runs under. Refused: a `scratch_bytes` ceiling,
    /// which this driver cannot hold a run to.
    pub fn with_ceilings(
        mut self,
        ceilings: Resources,
        time_ms: Option<u64>,
    ) -> Result<Self, String> {
        if ceilings.scratch_bytes.is_some() {
            return Err(scratch_refusal());
        }
        if ceilings.processes == Some(0) {
            return Err("a `processes` ceiling of 0 admits no run".into());
        }
        self.ceilings = Resources {
            // 20.4: this driver always bounds processes, so it always states the bound.
            processes: ceilings.processes.or(Some(PIDS_LIMIT)),
            ..ceilings
        };
        self.time_ms = time_ms;
        Ok(self)
    }

    /// The probe's argv, for a probe image with no `/bin/sh`. It must write into [`PROBE_AT`].
    pub fn with_probe_command(mut self, argv: Vec<String>) -> Self {
        self.probe_command = argv;
        self
    }

    /// The podman binary to run (default `podman`, found on `PATH`).
    pub fn with_program(mut self, program: impl Into<PathBuf>) -> Self {
        self.program = program.into();
        self
    }

    /// What the `offered` entry's `capacity` states (15.2), without `time_ms`.
    pub fn ceilings(&self) -> &Resources {
        &self.ceilings
    }

    /// 15.1's ceiling, `capacity.time_ms`.
    pub fn time_ms(&self) -> Option<u64> {
        self.time_ms
    }

    /// The probe image as `<repository>@<digest>`, when the host named one.
    pub fn probe_reference(&self) -> Option<String> {
        self.probe.as_ref().map(|(r, d)| format!("{r}@{d}"))
    }

    async fn podman<S: AsRef<std::ffi::OsStr>>(
        &self,
        args: &[S],
    ) -> Result<std::process::Output, String> {
        podman_bounded(&self.program, args, CONTROL_BOUND).await
    }

    /// `podman <args>`, its stdout trimmed, or why not.
    async fn podman_text(&self, args: &[&str]) -> Result<String, String> {
        podman_text(&self.program, args).await
    }

    /// The local reference podman runs `digest` by: a `RepoDigests` entry naming it, the probe's
    /// repository preferred. Never a pull.
    async fn resolve(&self, digest: &str) -> Result<String, String> {
        let preferred = self.probe.as_ref().map(|(r, _)| r.as_str());
        held_reference(&self.program, digest, preferred)
            .await?
            .ok_or_else(|| {
                format!(
                    "the image {digest} is held under no local reference (`podman images --digests`); \
                     this runner never pulls — the host fetches (RUNNER §2), and nothing fetched it"
                )
            })
    }

    async fn remove(&self, guard: &mut Remove<'_>, log: &mut File) {
        match self
            .podman(&["rm", "-f", "-t", "0", "--ignore", &guard.name])
            .await
        {
            Ok(out) if out.status.success() => guard.armed = false,
            Ok(out) => note(
                log,
                &format!(
                    "removing container {} failed: {}",
                    guard.name,
                    String::from_utf8_lossy(&out.stderr).trim()
                ),
            ),
            Err(e) => note(log, &format!("removing container {}: {e}", guard.name)),
        }
    }

    /// Stop a started container and reap the attached `podman start`.
    async fn stop(&self, name: &str, attach: &mut tokio::process::Child, log: &mut File) {
        if let Err(e) = self.podman(&["kill", name]).await {
            note(log, &format!("podman kill {name}: {e}"));
        }
        if tokio::time::timeout(ATTACH_GRACE, attach.wait())
            .await
            .is_err()
        {
            let _ = attach.kill().await;
        }
    }
}

/// Removes the named container when dropped armed: the run future was abandoned mid-run.
struct Remove<'a> {
    program: &'a Path,
    name: String,
    armed: bool,
}

/// `podman <args>` with the host's environment, ended if it outlives `bound`.
async fn podman_bounded<S: AsRef<std::ffi::OsStr>>(
    program: &Path,
    args: &[S],
    bound: Duration,
) -> Result<std::process::Output, String> {
    let verb = args
        .first()
        .map(|a| a.as_ref().to_string_lossy().into_owned())
        .unwrap_or_default();
    let child = Command::from(host_command(program))
        .args(args)
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .output();
    match tokio::time::timeout(bound, child).await {
        Ok(Ok(out)) => Ok(out),
        Ok(Err(e)) => Err(format!("`{}` cannot be started: {e}", program.display())),
        Err(_) => Err(format!(
            "`podman {verb}` did not finish within {} s",
            bound.as_secs()
        )),
    }
}

/// `podman <args>` under [`CONTROL_BOUND`], its stdout trimmed, or why not.
async fn podman_text(program: &Path, args: &[&str]) -> Result<String, String> {
    let out = podman_bounded(program, args, CONTROL_BOUND).await?;
    if !out.status.success() {
        return Err(format!(
            "`podman {}` failed ({}): {}",
            args.first().copied().unwrap_or_default(),
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// A local reference podman holds `digest` under — a `RepoDigests` entry naming it, `preferred`'s
/// repository first — or `None`. Never a pull.
async fn held_reference(
    program: &Path,
    digest: &str,
    preferred: Option<&str>,
) -> Result<Option<String>, String> {
    let listed = podman_text(
        program,
        &[
            "images",
            "--no-trunc",
            "--format",
            "{{range .RepoDigests}}{{.}}\n{{end}}",
        ],
    )
    .await?;
    let held: BTreeSet<&str> = listed
        .lines()
        .map(str::trim)
        .filter(|l| l.rsplit_once('@').is_some_and(|(_, d)| d == digest))
        .collect();
    if let Some(p) = preferred.map(|r| format!("{r}@{digest}")) {
        if held.contains(p.as_str()) {
            return Ok(Some(p));
        }
    }
    let first = held.into_iter().next().map(str::to_string);
    Ok(first)
}

/// The longest a `podman pull` may take.
const PULL_BOUND: Duration = Duration::from_secs(60 * 60);
/// ⭐ The repository an image loaded from a step's layout is tagged under, by the layout's name, so a
/// held image is never untagged by another load (an untagged image has no `RepoDigests`, and so no
/// digest a run can name it by).
pub const LOADED_REPOSITORY: &str = "localhost/entity-build-step";

/// ⭐ **The host's fetch for podman** ([`Images`], RUNNER §2): held, else pulled by digest; or a step's
/// layout checked and loaded (§5). The driver it serves still never pulls. One fetch at a time: a
/// second step on the same image waits and finds it held.
#[derive(Debug)]
pub struct PodmanImages {
    program: PathBuf,
    /// Where a step's layout is laid out to be checked and loaded.
    scratch: PathBuf,
    one: tokio::sync::Mutex<()>,
    /// ⭐ Each layout checked here, by its bundle name, and the manifest digest it holds: a layout is its
    /// bytes, so one checked once and still held by podman is not checked again for the next step on it.
    checked: std::sync::Mutex<std::collections::BTreeMap<Hash, String>>,
}

impl PodmanImages {
    pub fn new(scratch: impl Into<PathBuf>) -> Self {
        Self {
            program: PathBuf::from("podman"),
            scratch: scratch.into(),
            one: tokio::sync::Mutex::new(()),
            checked: Default::default(),
        }
    }

    /// The podman binary to run (default `podman`, found on `PATH`).
    pub fn with_program(mut self, program: impl Into<PathBuf>) -> Self {
        self.program = program.into();
        self
    }

    async fn pull(&self, repository: &str, digest: &str) -> Result<Obtained, String> {
        let reference = format!("{repository}@{digest}");
        tracing::info!("images: pulling {reference}");
        let out =
            podman_bounded(&self.program, &["pull", "--quiet", &reference], PULL_BOUND).await?;
        if !out.status.success() {
            return Err(format!(
                "`podman pull {reference}` failed ({}): {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        match held_reference(&self.program, digest, Some(repository)).await? {
            Some(_) => Ok(Obtained::Pulled(reference)),
            None => Err(format!(
                "`podman pull {reference}` succeeded and the digest is still not held"
            )),
        }
    }

    /// `podman pull oci:<dir>` (uncompressed, so the manifest digest is the layout's: go measured it,
    /// `-23-g` §2), tagged by the layout's name so it has a `RepoDigests` entry a run can name.
    async fn load(&self, dir: &Path, layout: &Hash, digest: &str) -> Result<(), String> {
        let hex = layout.to_hex();
        let tag = format!(
            "{LOADED_REPOSITORY}:{}",
            &hex[hex.len().saturating_sub(16)..]
        );
        let source = format!("oci:{}", dir.display());
        tracing::info!("images: loading {digest} from the layout {hex} as {tag}");
        let out = podman_bounded(&self.program, &["pull", "--quiet", &source], PULL_BOUND).await?;
        if !out.status.success() {
            return Err(format!(
                "`podman pull {source}` failed ({}): {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        let id = String::from_utf8_lossy(&out.stdout).trim().to_string();
        podman_text(&self.program, &["tag", &id, &tag]).await?;
        match held_reference(&self.program, digest, Some(LOADED_REPOSITORY)).await? {
            Some(_) => Ok(()),
            None => Err(format!(
                "the layout was loaded as {id}, and podman does not hold it as {digest}, the digest the \
                 layout names: the load moved it (BUILD-FILE D3e, *a runner that cannot load it without \
                 the digest moving refuses the step*)"
            )),
        }
    }
}

/// ⭐ **BUILD-FILE §5 items 1–3, on a layout laid out at `dir`**: `oci-layout` and `index.json`; the index
/// lists one manifest, an image manifest; its blob and every blob it names (config and layers) present
/// under `blobs/sha256/` and hashing to its digest. Answers the manifest digest.
pub fn check_layout(dir: &Path) -> Result<String, String> {
    use sha2::{Digest, Sha256};
    let read_json = |p: &Path| -> Result<serde_json::Value, String> {
        let bytes = std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))?;
        serde_json::from_slice(&bytes).map_err(|e| format!("{}: not JSON: {e}", p.display()))
    };
    if !dir.join("oci-layout").is_file() {
        return Err(
            "the output is not an OCI image layout: it has no `oci-layout` (BUILD-FILE §5 item 1)"
                .into(),
        );
    }
    let index = read_json(&dir.join("index.json"))?;
    let manifests = index
        .get("manifests")
        .and_then(|m| m.as_array())
        .ok_or("`index.json` lists no `manifests`")?;
    let [one] = manifests.as_slice() else {
        return Err(format!(
            "`index.json` lists {} manifests, and an image step's layout holds one (BUILD-FILE §5 item 2)",
            manifests.len()
        ));
    };
    let digest_of = |d: &serde_json::Value, what: &str| -> Result<String, String> {
        d.get("digest")
            .and_then(|v| v.as_str())
            .filter(|s| is_oci_digest(s))
            .map(str::to_string)
            .ok_or_else(|| format!("{what} has no `sha256:` digest"))
    };
    let check = |digest: &str, what: &str| -> Result<std::path::PathBuf, String> {
        let hex = digest.strip_prefix("sha256:").expect("checked");
        let path = dir.join("blobs").join("sha256").join(hex);
        let mut f = File::open(&path)
            .map_err(|e| format!("{what} {digest}: the blob is not in the layout: {e}"))?;
        let mut h = Sha256::new();
        std::io::copy(&mut f, &mut h).map_err(|e| format!("{what} {digest}: {e}"))?;
        let got = format!("{:x}", h.finalize());
        if got != hex {
            return Err(format!(
                "{what} {digest}: the blob hashes to sha256:{got} (BUILD-FILE §5 item 3)"
            ));
        }
        Ok(path)
    };
    let manifest_digest = digest_of(one, "the index's manifest")?;
    let media = one.get("mediaType").and_then(|v| v.as_str()).unwrap_or("");
    if media.contains("index") || media.contains("manifest.list") {
        return Err(format!(
            "the index's one entry is `{media}`, not an image manifest"
        ));
    }
    let manifest = read_json(&check(&manifest_digest, "the manifest")?)?;
    let config = manifest
        .get("config")
        .ok_or("the manifest names no `config`")?;
    check(&digest_of(config, "the config")?, "the config")?;
    let layers = manifest
        .get("layers")
        .and_then(|l| l.as_array())
        .ok_or("the manifest names no `layers`")?;
    for (i, layer) in layers.iter().enumerate() {
        let what = format!("layer {i}");
        check(&digest_of(layer, &what)?, &what)?;
    }
    Ok(manifest_digest)
}

/// Remove a context [`crate::bundle::materialize`] laid out, whose directories it left read-only.
async fn remove_laid_out(dir: &Path) -> Result<(), String> {
    if tokio::fs::symlink_metadata(dir).await.is_err() {
        return Ok(());
    }
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let _ = crate::host_fs::set_mode_async(&d, 0o755).await;
        let mut read = tokio::fs::read_dir(&d)
            .await
            .map_err(|e| format!("{}: {e}", d.display()))?;
        while let Ok(Some(entry)) = read.next_entry().await {
            if entry.file_type().await.is_ok_and(|t| t.is_dir()) {
                stack.push(entry.path());
            } else if cfg!(not(unix)) {
                // Windows: a presented file is read-only, which a removal there may stop at.
                let _ = crate::host_fs::set_mode_async(&entry.path(), 0o644).await;
            }
        }
    }
    tokio::fs::remove_dir_all(dir)
        .await
        .map_err(|e| format!("{}: {e}", dir.display()))
}

#[async_trait::async_trait]
impl Images for PodmanImages {
    async fn holds(&self, digest: &str) -> Result<bool, String> {
        Ok(held_reference(&self.program, digest, None).await?.is_some())
    }

    async fn ensure(
        &self,
        _ctx: &PeerContext,
        digest: &str,
        from: &ImageFrom,
    ) -> Result<Obtained, String> {
        let _one = self.one.lock().await;
        if held_reference(&self.program, digest, None).await?.is_some() {
            return Ok(Obtained::Held);
        }
        let Some(repository) = &from.pull else {
            return Err(format!(
                "the image {digest} is not held here, and the build file names nowhere to get it \
                 (`[image]` with `pull = \"<repository>\"`; an image the build makes is a step, \
                 BUILD-FILE §5)"
            ));
        };
        self.pull(repository, digest).await.map_err(|why| {
            format!("the image {digest} is not held here, and could not be got: {why}")
        })
    }

    async fn load_layout(&self, ctx: &PeerContext, layout: &Hash) -> Result<Loaded, String> {
        let _one = self.one.lock().await;
        let known = self
            .checked
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(layout)
            .cloned();
        if let Some(digest) = known {
            if held_reference(&self.program, &digest, None)
                .await?
                .is_some()
            {
                return Ok(Loaded {
                    digest,
                    was_held: true,
                });
            }
        }
        let bundle = crate::bundle::read_held(ctx, layout)
            .await?
            .ok_or_else(|| format!("the layout {} is not held here", layout.to_hex()))?;
        let hex = layout.to_hex();
        let dir = self
            .scratch
            .join("images")
            .join(format!("layout-{}", &hex[hex.len().saturating_sub(16)..]));
        remove_laid_out(&dir).await?;
        let not_presented = crate::bundle::materialize(ctx, &bundle, &dir).await?;
        let loaded = async {
            if !not_presented.is_empty() {
                return Err(format!(
                    "the layout could not be laid out whole: {}",
                    not_presented.join("; ")
                ));
            }
            let at = dir.clone();
            let digest = tokio::task::spawn_blocking(move || check_layout(&at))
                .await
                .map_err(|e| format!("the layout check failed: {e}"))??;
            if held_reference(&self.program, &digest, None)
                .await?
                .is_some()
            {
                return Ok(Loaded {
                    digest,
                    was_held: true,
                });
            }
            self.load(&dir, layout, &digest).await?;
            Ok(Loaded {
                digest,
                was_held: false,
            })
        }
        .await;
        let _ = remove_laid_out(&dir).await;
        if let Ok(l) = &loaded {
            self.checked
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert(*layout, l.digest.clone());
        }
        loaded
    }
}

/// ⛔ **Every `podman` this driver starts starts here, with the host's environment**
/// ([`entity_sdk::host_env::host_environment`]): this process's own, less what an AppImage bundle
/// put in it. Inherited as it was, the bundle's `LD_LIBRARY_PATH` led podman to an older
/// `libseccomp`, and podman died at `undefined symbol: seccomp_export_bpf_mem` (browser-rust
/// `CR-17b-1`). Outside an AppImage it is the environment unchanged. Gate:
/// `tests/podman_host_env.rs`, which also fails on a `Command::new` anywhere else in this file.
fn host_command(program: &Path) -> std::process::Command {
    let mut cmd = std::process::Command::new(program);
    cmd.env_clear()
        .envs(entity_sdk::host_env::host_environment());
    cmd
}

impl Drop for Remove<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = host_command(self.program)
                .args(["rm", "-f", "-t", "0", "--ignore", &self.name])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

fn scratch_refusal() -> String {
    "this runner cannot hold a run to `scratch_bytes`: rootless podman's writable layer has no \
     size bound on this storage (RUNNER 15.2/15.3)"
        .to_string()
}

/// The container a run is created as: `wl-` and the run id, any character podman does not take
/// in a name replaced by `_`.
pub fn container_name(run_id: &str) -> String {
    let id: String = run_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!("wl-{id}")
}

/// A JSON array of strings, as `--entrypoint` takes an exec-form argv.
fn json_argv(argv: &[String]) -> String {
    let mut s = String::from("[");
    for (i, a) in argv.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        s.push('"');
        for c in a.chars() {
            match c {
                '"' => s.push_str("\\\""),
                '\\' => s.push_str("\\\\"),
                c if (c as u32) < 0x20 => s.push_str(&format!("\\u{:04x}", c as u32)),
                c => s.push(c),
            }
        }
        s.push('"');
    }
    s.push(']');
    s
}

/// The lower of two optional bounds; either alone where only one is set.
/// RUNNER 20.4: the processes a run may hold, the lower of `given` and the ceiling.
fn processes(given: &Resources, ceilings: &Resources) -> u64 {
    lower(given.processes, ceilings.processes).unwrap_or(PIDS_LIMIT)
}

/// `pids.events`' `max` count: the forks the kernel refused at `pids.max`.
pub fn parse_pids_max(events: &str) -> Option<u64> {
    events
        .lines()
        .find_map(|l| l.strip_prefix("max "))
        .and_then(|n| n.trim().parse().ok())
}

/// RUNNER 20.4's evidence, gathered while the container is live.
#[derive(Default)]
struct PidsWatch {
    events: Option<PathBuf>,
    refused: u64,
}

impl PidsWatch {
    /// Find the container's cgroup once it has a process, then read its `pids.events`. A read
    /// that fails leaves the count as it was: it can only under-count.
    async fn sample(&mut self, driver: &PodmanDriver, name: &str) {
        if self.events.is_none() {
            self.events = driver.pids_events(name).await;
        }
        if let Some(p) = &self.events {
            if let Some(n) = tokio::fs::read_to_string(p)
                .await
                .ok()
                .and_then(|t| parse_pids_max(&t))
            {
                self.refused = self.refused.max(n);
            }
        }
    }

    /// The end, attributed: a payload that reached its ceiling and then ended non-zero ended at
    /// the limit; one that ended `0` keeps its end, and the log says what it reached.
    fn attribute(&self, end: RunEnd, ceiling: u64, log: &mut File) -> RunEnd {
        if self.refused == 0 {
            return end;
        }
        let reached = format!(
            "the payload reached its processes ceiling of {ceiling}: the kernel refused {} fork(s)",
            self.refused
        );
        match end {
            RunEnd::Ended {
                exit_code: Some(code),
                ended_by: EndedBy::Payload,
                ..
            } if code != 0 => {
                let reason = format!("{reached}, and it exited {code}");
                note(log, &format!("ended at a limit: {reason}"));
                RunEnd::Ended {
                    exit_code: Some(code),
                    ended_by: EndedBy::Limit("processes".into()),
                    reason: Some(reason),
                }
            }
            other => {
                note(log, &format!("{reached}; the run's end is its own"));
                other
            }
        }
    }
}

fn lower(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (x, y) => x.or(y),
    }
}

/// An absolute `at`'s components: `.` and empty ones dropped, `..` refused.
fn at_components<'a>(name: &str, at: &'a str) -> Result<Vec<&'a str>, String> {
    if !at.starts_with('/') {
        return Err(format!(
            "mount `{name}`: `at` `{at}` is not absolute (RUNNER 12.2)"
        ));
    }
    let parts: Vec<&str> = at
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .collect();
    if parts.contains(&"..") {
        return Err(format!(
            "mount `{name}`: `at` `{at}` holds `..`, so where it appears is not what it says (12.2)"
        ));
    }
    if parts.is_empty() {
        return Err(format!(
            "mount `{name}`: `at` is `/`, which would replace the environment's root (12.2: the \
             environment says what is there)"
        ));
    }
    Ok(parts)
}

fn has_nul(s: &str) -> bool {
    s.contains('\0')
}

/// RUNNER §2's `admit` for this driver: the stack alone, no podman.
fn admit_stack(stack: &Stack) -> Result<(), String> {
    match &stack.environment {
        Environment::ContainerOci(d) if is_oci_digest(d) => {}
        Environment::ContainerOci(d) => {
            return Err(format!(
                "the container environment `{d}` is not an OCI manifest digest (RUNNER 12.6)"
            ))
        }
        Environment::ContainerStep { step, output } => {
            return Err(format!(
                "the container environment names step `{step}`'s output `{output}`, which a press \
                 resolves to its image's digest before it dispatches (BUILD-FILE §5); a runner is \
                 handed the digest"
            ))
        }
        other @ (Environment::Native(_) | Environment::Other(_)) => {
            return Err(format!(
                "this runner runs a `{ENV_CONTAINER}` environment named by OCI manifest digest \
                 (`{{container: {{oci: \"sha256:…\"}}}}`, RUNNER 12.6); the stack's environment \
                 is `{}`",
                other.kind()
            ))
        }
    }
    match stack.command.first() {
        None => {
            return Err("the stack's `command` is empty: there is no program to run (§3)".into())
        }
        Some(p) if p.is_empty() => {
            return Err("the stack's `command[0]` is empty: there is no program to run (§3)".into())
        }
        Some(_) => {}
    }
    if stack.command.iter().any(|a| has_nul(a)) {
        return Err("a `command` member holds a NUL byte, which no argv can carry".into());
    }
    for (k, v) in &stack.env {
        if k.is_empty() || k.contains('=') || has_nul(k) || has_nul(v) {
            return Err(format!(
                "`env` name `{k}` cannot be presented: a name is non-empty and holds neither `=` \
                 nor NUL, a value no NUL"
            ));
        }
    }
    if let Some(w) = &stack.workdir {
        if !w.starts_with('/') || has_nul(w) {
            return Err(format!(
                "`workdir` `{w}` is not an absolute path in the environment"
            ));
        }
    }
    let mut placed: Vec<(&str, &Mount, Vec<&str>)> = Vec::new();
    for (name, m) in &stack.mounts {
        if m.at.contains(':') || has_nul(&m.at) {
            return Err(format!(
                "mount `{name}`: `at` `{}` holds `:` or NUL, which this runner cannot place",
                m.at
            ));
        }
        placed.push((name, m, at_components(name, &m.at)?));
    }
    // 17.4, decided from the stack alone. `mounts` is a map, so the pairs are in key order, but
    // every answer below is the same in either order.
    for (i, (an, am, ap)) in placed.iter().enumerate() {
        for (bn, bm, bp) in &placed[i + 1..] {
            if ap == bp {
                return Err(format!(
                    "mounts `{an}` and `{bn}` are both at `{}`: two mounts at one `at` are \
                     refused unless both are presented `under`, which this runner does not take \
                     (RUNNER 17.4)",
                    am.at
                ));
            }
            let (inner, inner_m, outer, outer_m) = if bp.starts_with(ap) {
                (bn, bm, an, am)
            } else if ap.starts_with(bp) {
                (an, am, bn, bm)
            } else {
                continue;
            };
            if outer_m.dir == MountDir::Out {
                return Err(format!(
                    "mount `{inner}` at `{}` lies inside the `out` mount `{outer}` at `{}`: the \
                     `out`'s bundle would depend on what was placed in it (RUNNER 17.4)",
                    inner_m.at, outer_m.at
                ));
            }
            if inner_m.dir == MountDir::Out {
                return Err(format!(
                    "the `out` mount `{inner}` at `{}` lies inside the mount `{outer}` at `{}` \
                     (RUNNER 17.4)",
                    inner_m.at, outer_m.at
                ));
            }
            // An `in` inside an `in`: the deeper is presented over the shallower (17.4).
        }
    }
    Ok(())
}

/// The arguments of `podman create` for `spec`, `image` the local reference to run
/// (`<repository>@sha256:<digest>`) and `ceilings` the runner's own: everything a run hands
/// podman, built without podman. Refused: a stack [`Driver::admit`] refuses, a mount with no
/// host side or a host side that is not absolute (podman takes a relative one as a named
/// volume) or holds `:`, and a `given.scratch_bytes`.
pub fn podman_args(
    spec: &RunSpec,
    image: &str,
    ceilings: &Resources,
) -> Result<Vec<String>, String> {
    admit_stack(&spec.stack)?;
    if spec.given.scratch_bytes.is_some() {
        return Err(scratch_refusal());
    }
    let mut args: Vec<String> = vec![
        "create".into(),
        format!("--name={}", container_name(&spec.run_id)),
        "--pull=never".into(),
        "--no-hosts".into(),
        "--cap-drop=all".into(),
        "--security-opt=no-new-privileges".into(),
        format!("--pids-limit={}", processes(&spec.given, ceilings)),
        "--log-driver=none".into(),
    ];
    // A served `requests.reach` is `connect: "any"` (the supervisor refuses a list of origins, which
    // this runner cannot enforce): podman's own rootless network, whichever this podman provides.
    if !spec.reach {
        args.insert(3, "--network=none".into());
    }
    if let Some(m) = lower(spec.given.memory_bytes, ceilings.memory_bytes) {
        args.push(format!("--memory={m}"));
        args.push(format!("--memory-swap={m}"));
    }
    if let Some(c) = lower(spec.given.cpus, ceilings.cpus) {
        args.push(format!("--cpus={c}"));
    }
    let mut mounts: Vec<(usize, &str, &str, &Mount)> = Vec::new();
    for (name, m) in &spec.stack.mounts {
        let depth =
            m.at.split('/')
                .filter(|p| !p.is_empty() && *p != ".")
                .count();
        mounts.push((depth, m.at.as_str(), name.as_str(), m));
    }
    mounts.sort_by(|a, b| (a.0, a.1, a.2).cmp(&(b.0, b.1, b.2)));
    for (_, at, name, m) in mounts {
        let host = spec
            .mounts
            .get(name)
            .ok_or_else(|| format!("mount `{name}` was handed no host side"))?;
        let host_s = host
            .to_str()
            .ok_or_else(|| format!("mount `{name}`: its host side is not UTF-8"))?;
        if !host.is_absolute() || host_s.contains(':') || has_nul(host_s) {
            return Err(format!(
                "mount `{name}`: its host side `{host_s}` is not an absolute path free of `:`"
            ));
        }
        let opts = match m.dir {
            MountDir::In => "ro,z",
            MountDir::Out => "z",
        };
        args.push(format!("--volume={host_s}:{at}:{opts}"));
    }
    for (k, v) in &spec.stack.env {
        args.push(format!("--env={k}={v}"));
    }
    if let Some(w) = &spec.stack.workdir {
        args.push(format!("--workdir={w}"));
    }
    args.push(format!("--entrypoint={}", json_argv(&spec.stack.command)));
    args.push(image.to_string());
    Ok(args)
}

fn open_log(path: &Path) -> Result<File, String> {
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("the run's log `{}` cannot be opened: {e}", path.display()))
}

/// The driver's own line in the run's log.
fn note(log: &mut File, line: &str) {
    let _ = writeln!(log, "[podman driver] {line}");
}

fn failed(log: &mut File, reason: String) -> RunEnd {
    note(log, &format!("failed to start: {reason}"));
    RunEnd::FailedToStart(reason)
}

async fn until(deadline: Option<Instant>) {
    match deadline {
        Some(d) => tokio::time::sleep_until(d).await,
        None => std::future::pending().await,
    }
}

/// `podman inspect`'s `State`, as far as an ending reads it.
struct State {
    status: String,
    exit_code: i64,
    oom_killed: bool,
    error: String,
}

fn parse_state(text: &str) -> Option<State> {
    let mut it = text.trim().splitn(4, '|');
    Some(State {
        status: it.next()?.to_string(),
        exit_code: it.next()?.trim().parse().ok()?,
        oom_killed: it.next()? == "true",
        error: it.next().unwrap_or_default().trim().to_string(),
    })
}

enum Waited {
    Exited(std::io::Result<std::process::ExitStatus>),
    Cancelled,
    Timeout,
}

#[async_trait::async_trait]
impl Driver for PodmanDriver {
    fn environment_kind(&self) -> &'static str {
        ENV_CONTAINER
    }

    /// The runner record (`podman`, its client version, `{arch}-{os}`) and the one architecture
    /// it runs, in the Rust/`uname` spelling (`x86_64`, `aarch64`) the VM draft's `arch` and
    /// `host_platform` use. Refused, presence not being validity (15.2): podman absent or failing,
    /// not rootless, no subordinate id range, cgroups v1 (where rootless podman ignores every
    /// resource limit), a controller this driver passes a limit to not delegated, or a host that
    /// is not Linux (its containers would run in a machine VM, a level this record does not name).
    async fn describe(&self) -> Result<Described, String> {
        let os = std::env::consts::OS;
        if os != "linux" {
            return Err(format!(
                "podman on `{os}` runs its containers inside a machine VM, a level this driver \
                 does not record (RUNNER §4's `within`)"
            ));
        }
        let version = self
            .podman_text(&["version", "--format", "{{.Client.Version}}"])
            .await?;
        if version.is_empty() {
            return Err("`podman version` reported no client version".into());
        }
        let info = self
            .podman_text(&[
                "info",
                "--format",
                "{{.Host.Security.Rootless}}|{{.Host.CgroupsVersion}}|\
                 {{range .Host.CgroupControllers}}{{.}},{{end}}|\
                 {{range .Host.IDMappings.UIDMap}}{{.Size}},{{end}}|\
                 {{range .Host.IDMappings.GIDMap}}{{.Size}},{{end}}",
            ])
            .await?;
        let fields: Vec<&str> = info.split('|').collect();
        let [rootless, cgroups, controllers, uids, gids] = fields[..] else {
            return Err(format!(
                "`podman info` answered in an unknown shape: {info}"
            ));
        };
        if rootless != "true" {
            return Err(
                "podman is not rootless: a container's root would be the host's (RUNNER 14.1)"
                    .into(),
            );
        }
        let span = |sizes: &str| -> u64 {
            sizes
                .split(',')
                .filter_map(|s| s.trim().parse::<u64>().ok())
                .sum()
        };
        if span(uids) <= 1 || span(gids) <= 1 {
            return Err(
                "rootless podman has no subordinate uid/gid range (`/etc/subuid`, `/etc/subgid`) \
                 for this user: it looks present and fails at start (RUNNER 15.2)"
                    .into(),
            );
        }
        if cgroups != "v2" {
            return Err(format!(
                "cgroups `{cgroups}`: rootless podman ignores every resource limit there, so no \
                 limit this driver sets would hold"
            ));
        }
        let held: BTreeSet<&str> = controllers.split(',').filter(|c| !c.is_empty()).collect();
        let mut needed = vec!["pids"];
        if self.ceilings.memory_bytes.is_some() {
            needed.push("memory");
        }
        if self.ceilings.cpus.is_some() {
            needed.push("cpu");
        }
        if let Some(missing) = needed.iter().find(|c| !held.contains(**c)) {
            return Err(format!(
                "the `{missing}` cgroup controller is not delegated to this user, so its limit \
                 would not hold"
            ));
        }
        self.holds.store(true, Ordering::Release);
        let host_platform = format!("{}-{os}", std::env::consts::ARCH);
        Ok(Described {
            record: RunnerRecord {
                name: "podman".into(),
                version,
                host_platform: host_platform.clone(),
            },
            arch: vec![std::env::consts::ARCH.to_string()],
            // A container shares the host's kernel: the innermost platform is the host's.
            system: host_platform,
        })
    }

    /// The stack alone: an OCI manifest digest environment, a non-empty argv, and 17.4's mount
    /// placements (this runner takes no `under`, so one `at` twice is refused). Whether the image
    /// is held here, and its architecture, are read at start: a missing image is
    /// [`RunEnd::FailedToStart`].
    fn admit(&self, stack: &Stack) -> Result<(), String> {
        admit_stack(stack)
    }

    async fn run(&self, spec: RunSpec, cancel: Arc<Cancel>) -> RunEnd {
        let mut log = match open_log(&spec.log_path) {
            Ok(f) => f,
            Err(e) => return RunEnd::FailedToStart(e),
        };
        let cancelled = |by: Option<EndedBy>, reason: &str, log: &mut File| {
            let by = by.unwrap_or(EndedBy::Supervisor);
            note(log, &format!("ended by {}: {reason}", by.word()));
            RunEnd::Ended {
                exit_code: None,
                ended_by: by,
                reason: Some(reason.to_string()),
            }
        };
        // 15.1: the run's limit, never above the runner's ceiling.
        let limit_ms = self.time_ms.map_or(spec.limit_ms, |c| c.min(spec.limit_ms));
        let deadline = Instant::now().checked_add(Duration::from_millis(limit_ms));
        let timed_out = |log: &mut File| {
            let reason = format!("the run's limit of {limit_ms} ms passed");
            note(log, &format!("ended by timeout: {reason}"));
            RunEnd::Ended {
                exit_code: None,
                ended_by: EndedBy::Timeout,
                reason: Some(reason),
            }
        };
        let Environment::ContainerOci(digest) = &spec.stack.environment else {
            let e = admit_stack(&spec.stack).err().unwrap_or_default();
            return failed(&mut log, e);
        };
        let image = match self.resolve(digest).await {
            Ok(i) => i,
            Err(e) => return failed(&mut log, e),
        };
        let args = match podman_args(&spec, &image, &self.ceilings) {
            Ok(a) => a,
            Err(e) => return failed(&mut log, e),
        };
        let memory = lower(spec.given.memory_bytes, self.ceilings.memory_bytes);
        let mut guard = Remove {
            program: &self.program,
            name: container_name(&spec.run_id),
            armed: true,
        };
        let name = guard.name.clone();

        // ── create ──
        let created = tokio::select! {
            biased;
            _ = cancel.notify.notified() => None,
            _ = until(deadline) => Some(None),
            r = self.podman(&args) => Some(Some(r)),
        };
        match created {
            None => {
                self.remove(&mut guard, &mut log).await;
                return cancelled(
                    cancel.reason(),
                    "cancelled before the container started",
                    &mut log,
                );
            }
            Some(None) => {
                self.remove(&mut guard, &mut log).await;
                return timed_out(&mut log);
            }
            Some(Some(Err(e))) => {
                // Killed mid-create (the bound): the name is this run's, so whatever exists is ours.
                self.remove(&mut guard, &mut log).await;
                return failed(&mut log, e);
            }
            Some(Some(Ok(out))) if !out.status.success() => {
                // podman removed what it could not create; a name already in use is not ours.
                guard.armed = false;
                return failed(
                    &mut log,
                    format!(
                        "podman refused to create the container: {}",
                        String::from_utf8_lossy(&out.stderr).trim()
                    ),
                );
            }
            Some(Some(Ok(_))) => {}
        }

        // ── start, attached: the console appended to the log ──
        let (out, err) = match (log.try_clone(), log.try_clone()) {
            (Ok(o), Ok(e)) => (o, e),
            (Err(e), _) | (_, Err(e)) => {
                self.remove(&mut guard, &mut log).await;
                return failed(&mut log, format!("the run's log cannot be handed on: {e}"));
            }
        };
        let mut attach = match Command::from(host_command(&self.program))
            .args(["start", "--attach", &name])
            .stdin(Stdio::null())
            .stdout(out)
            .stderr(err)
            .kill_on_drop(true)
            .spawn()
        {
            Ok(c) => c,
            Err(e) => {
                self.remove(&mut guard, &mut log).await;
                return failed(&mut log, format!("`podman start` cannot be started: {e}"));
            }
        };
        let mut pids = PidsWatch::default();
        let cancelled_now = cancel.notify.notified();
        let timed_out_now = until(deadline);
        tokio::pin!(cancelled_now, timed_out_now);
        let waited = loop {
            tokio::select! {
                biased;
                st = attach.wait() => break Waited::Exited(st),
                _ = &mut cancelled_now => break Waited::Cancelled,
                _ = &mut timed_out_now => break Waited::Timeout,
                _ = tokio::time::sleep(PIDS_SAMPLE) => {
                    let _ = tokio::time::timeout(PIDS_SAMPLE * 10, pids.sample(self, &name)).await;
                }
            }
        };
        let end = match waited {
            Waited::Cancelled => {
                self.stop(&name, &mut attach, &mut log).await;
                cancelled(
                    cancel.reason(),
                    "cancelled; the container was killed",
                    &mut log,
                )
            }
            Waited::Timeout => {
                self.stop(&name, &mut attach, &mut log).await;
                timed_out(&mut log)
            }
            Waited::Exited(st) => {
                let attach_status = st.map_or_else(|e| e.to_string(), |s| s.to_string());
                let end = self
                    .ended(&name, &attach_status, memory, &mut attach, &mut log)
                    .await;
                pids.attribute(end, processes(&spec.given, &self.ceilings), &mut log)
            }
        };
        self.remove(&mut guard, &mut log).await;
        end
    }

    /// 14.1, for the one level this runner is: with `--network=none` it passes no reach inward
    /// (bounds `network`), with only the mounts bound in it passes no host path inward (bounds
    /// `files`), and rootless with every capability dropped and `no-new-privileges` nothing in it
    /// acts with more privilege than the invoking user (holds). Each property is claimed only once
    /// `describe` has shown podman rootless: a level not shown to hold bounds nothing.
    fn isolation(&self, _stack: &Stack) -> Isolation {
        let holds = self.holds.load(Ordering::Acquire);
        Isolation {
            network: holds,
            files: holds,
            privilege: holds,
        }
    }

    /// The probe image, its argv (default `/bin/sh -c 'echo ok > /out/probe'`, a shell it names)
    /// and one directory `out` mount, [`PROBE_MOUNT`] at [`PROBE_AT`]. `None` with no probe image.
    fn probe_stack(&self) -> Option<Stack> {
        let (_, digest) = self.probe.as_ref()?;
        Some(self.noop_on(digest))
    }

    /// The same no-op on the image a first apply names.
    fn probe_stack_on(&self, environment: &Environment) -> Option<Stack> {
        match environment {
            Environment::ContainerOci(digest) => Some(self.noop_on(digest)),
            _ => None,
        }
    }
}

impl PodmanDriver {
    fn noop_on(&self, digest: &str) -> Stack {
        let mut mounts = std::collections::BTreeMap::new();
        mounts.insert(
            PROBE_MOUNT.to_string(),
            Mount {
                dir: MountDir::Out,
                at: PROBE_AT.to_string(),
                is_file: false,
            },
        );
        Stack {
            environment: Environment::ContainerOci(digest.to_string()),
            command: self.probe_command.clone(),
            env: Default::default(),
            workdir: None,
            mounts,
        }
    }
}

impl PodmanDriver {
    /// The live container's `pids.events`: its process's cgroup (`0::<path>`, cgroups v2, which
    /// `describe` requires), under `/sys/fs/cgroup`. `None` until it has a process.
    async fn pids_events(&self, name: &str) -> Option<PathBuf> {
        let pid = self
            .podman_text(&[
                "inspect",
                "--type=container",
                "--format",
                "{{.State.Pid}}",
                name,
            ])
            .await
            .ok()?;
        let pid: u32 = pid.trim().parse().ok().filter(|p| *p > 0)?;
        let cgroup = tokio::fs::read_to_string(format!("/proc/{pid}/cgroup"))
            .await
            .ok()?;
        let path = cgroup.lines().find_map(|l| l.strip_prefix("0::"))?.trim();
        Some(PathBuf::from(format!("/sys/fs/cgroup{path}/pids.events")))
    }

    /// The attached `podman start` returned: read the container's own state, never the attach's
    /// exit code (a payload may exit 125–127 itself).
    async fn ended(
        &self,
        name: &str,
        attach_status: &str,
        memory: Option<u64>,
        attach: &mut tokio::process::Child,
        log: &mut File,
    ) -> RunEnd {
        let undeclared = |reason: String, log: &mut File| {
            note(log, &format!("ended on an undeclared wall: {reason}"));
            RunEnd::Ended {
                exit_code: None,
                ended_by: EndedBy::Limit("undeclared".into()),
                reason: Some(reason),
            }
        };
        let text = match self
            .podman_text(&[
                "inspect",
                "--type=container",
                "--format",
                "{{.State.Status}}|{{.State.ExitCode}}|{{.State.OOMKilled}}|{{.State.Error}}",
                name,
            ])
            .await
        {
            Ok(t) => t,
            Err(e) => {
                return undeclared(
                    format!("podman lost the container (`podman start` {attach_status}): {e}"),
                    log,
                )
            }
        };
        let Some(state) = parse_state(&text) else {
            return undeclared(format!("`podman inspect` answered `{text}`"), log);
        };
        match state.status.as_str() {
            // Never started: crun could not exec the argv, or podman failed before it.
            "created" | "configured" | "initialized" => failed(
                log,
                if state.error.is_empty() {
                    format!("the container never started (`podman start` {attach_status})")
                } else {
                    state.error
                },
            ),
            "exited" | "stopped" if state.oom_killed => match memory {
                Some(m) => {
                    let reason = format!(
                        "the kernel's OOM killer ended the payload at its memory_bytes of {m}"
                    );
                    note(log, &format!("ended at a limit: {reason}"));
                    RunEnd::Ended {
                        exit_code: None,
                        ended_by: EndedBy::Limit("memory_bytes".into()),
                        reason: Some(reason),
                    }
                }
                None => undeclared(
                    "the kernel's OOM killer ended the payload, and this runner states no \
                     memory ceiling"
                        .into(),
                    log,
                ),
            },
            "exited" | "stopped" => RunEnd::Ended {
                exit_code: Some(state.exit_code),
                ended_by: EndedBy::Payload,
                reason: None,
            },
            other => {
                self.stop(name, attach, log).await;
                undeclared(
                    format!(
                        "`podman start` ended ({attach_status}) while the container was `{other}`"
                    ),
                    log,
                )
            }
        }
    }
}
