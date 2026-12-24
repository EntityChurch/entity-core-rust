//! The host bridges `peer start` can install: `host/process` (`--host-process`) and `host/workload`
//! (`--workload-runner`). Both are conventions that install on an SDK `PeerContext`, so a peer
//! asked for either is wrapped in one ([`entity_sdk::PeerContext::from_peer`]) after the kernel is
//! built exactly as for any other peer. A peer asked for neither is never wrapped: its posture is
//! the one the conformance gate measures.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use entity_core::capability::{GrantEntry, IdScope, PathScope};
use entity_core::ecf::Value;
use entity_sdk::register_handler::RegisteredHandler;
use entity_sdk::PeerContext;
use entity_sdk_process::handler::{OP_INPUT, OP_RESIZE, OP_RUN, OP_SIGNAL, OP_SPAWN};

/// What the operator asked to install.
#[derive(Debug, Clone, Default)]
pub struct HostBridges {
    /// `--host-process`: EXTENSION-HOST-PROCESS at `host/process`. Off by default; installing is
    /// the owner's act (Am. 1). Matches go peer's `-host-process`.
    pub host_process: bool,
    /// `--host-process-grant`: who may start which programs, as §6.9a seed entries.
    pub process_grants: Vec<ProcessGrant>,
    /// `--workload-runner <repository>@sha256:<hex>`: `host/workload` on rootless podman, its
    /// no-op probe run on that image.
    pub workload_runner: Option<String>,
    /// `--workload-grant <PEER_ID>[=<KIND>[,<KIND>…]]`: who may `apply` and `stop` which payload
    /// kinds here (`container-stack` when none is named).
    pub workload_grants: Vec<WorkloadGrant>,
    /// `--workload-reach <PEER_ID>=any|<ORIGIN>[,<ORIGIN>…]`: `allowances.reach.connect` on that
    /// grantee's `host/workload` entry (WORKLOAD Am. 12 §20, APPLICATION §7).
    pub workload_reaches: Vec<WorkloadReach>,
    /// `--host-filesystem-grant <PEER_ID>=<ROOT>[,<ROOT>…]`: who may reach which roots of
    /// EXTENSION-HOST-FILESYSTEM here. The handler is the kernel's, always served; only a literal
    /// grant reaches it (§7.1). Matches go peer's `-host-filesystem-grant`.
    pub filesystem_grants: Vec<FilesystemGrant>,
    /// `--files-event-drop-modified`: test fault injection, see `ReverseWriteSink::lose_modified`.
    pub files_event_drop_modified: usize,
    /// `--serve-repos`: REPOS' `app/repos` (`entity_sdk_repos::serve`), as the browser's B serves
    /// it, so a repository this peer holds serves a file's bytes to whoever may read the file.
    pub serve_repos: bool,
    /// `--serve-builds`: build-file's `app/builds` over `host/workload` (`--workload-runner`), each
    /// step's image held, pulled or built under the peer's own directory.
    pub serve_builds: bool,
    /// `--repo-dir <REPO_ID>=<DIR>`: keep this peer's repository in step with a directory on its
    /// host at every start (`entity_sdk_repos::dir::sync_dir`): created when absent, a version when
    /// the files moved, nothing when they did not. Each is the host's own commit (REPOS §13c.1), so
    /// its bytes are admitted for `app/repos` (Am. 9 13f.2). No `app/repos` operation commits a
    /// host's directory, and `entity shell` runs on a peer of its own (go `-19-b` G-19b-1).
    pub repo_dirs: Vec<RepoDir>,
}

impl HostBridges {
    pub fn any(&self) -> bool {
        self.host_process
            || self.workload_runner.is_some()
            || self.serve_repos
            || self.serve_builds
            || !self.repo_dirs.is_empty()
    }

    /// A grant over a bridge that is not installed admits nothing anyone can reach: refused rather
    /// than accepted and ignored.
    pub fn check(&self) -> anyhow::Result<()> {
        if !self.process_grants.is_empty() && !self.host_process {
            anyhow::bail!(
                "--host-process-grant requires --host-process (the grant names a handler this \
                 peer would not serve)"
            );
        }
        if !self.workload_grants.is_empty() && self.workload_runner.is_none() {
            anyhow::bail!(
                "--workload-grant requires --workload-runner (the grant names a handler this \
                 peer would not serve)"
            );
        }
        if self.serve_builds && self.workload_runner.is_none() {
            anyhow::bail!(
                "--serve-builds requires --workload-runner (a build runs its steps at host/workload)"
            );
        }
        // A reach rides on a workload entry; one with no entry to ride on reaches nobody.
        for r in &self.workload_reaches {
            if !self.workload_grants.iter().any(|g| g.grantee == r.grantee) {
                anyhow::bail!(
                    "--workload-reach {:?} names no peer a --workload-grant grants (a reach is an \
                     allowance on that grant's entry)",
                    r.grantee
                );
            }
        }
        Ok(())
    }

    /// The §6.9a seed entries `--host-process-grant` declares, one per grantee. Each flag is a
    /// `host/process` entry over `/{peer_id}/host/process/*` — every process there (Am. 5 16.3) —
    /// with 16.4's allowances on that same entry, in the order the flags were given (core §5.2: the
    /// first entry that passes is the one applied); `:terminal` adds the read of the grantee's own
    /// terminals ([`ProcessGrant::entries`]). A seed entry reaches the caller in the connection grant this peer signs and records
    /// at the handshake; the canonical seed-policy FILE cannot carry it, because `allowances` has
    /// no ratified JSON form.
    ///
    /// `--workload-grant` adds one literal `host/workload` entry over `/{peer_id}/host/workload/*`,
    /// `apply` and `stop`, its `allowances.payload_kinds` the kinds named (WORKLOAD §4.2, 13.1;
    /// `container-stack`, the one this runner serves, when none is), and `allowances.reach` from
    /// any `--workload-reach` for the same grantee (Am. 12 §20). A kind this runner does not serve
    /// is granted as asked and refused at `apply`, as the supervisor answers any caller.
    ///
    /// ⛔ **ONE seed entry per grantee, every grant of it inside.** A seed entry is written only where
    /// none is bound, so a second entry under the same key would be dropped with no error and a peer
    /// granted both bridges would hold only the first.
    pub fn seed_entries(&self, peer_id: &str) -> Vec<(String, Vec<GrantEntry>)> {
        let mut by_grantee: BTreeMap<String, Vec<GrantEntry>> = BTreeMap::new();
        for g in &self.process_grants {
            by_grantee
                .entry(g.grantee.clone())
                .or_default()
                .extend(g.entries(peer_id));
        }
        for g in &self.workload_grants {
            let reach = self
                .workload_reaches
                .iter()
                .find(|r| r.grantee == g.grantee)
                .map(WorkloadReach::value);
            by_grantee
                .entry(g.grantee.clone())
                .or_default()
                .push(workload_entry(peer_id, &g.kinds, reach));
        }
        for g in &self.filesystem_grants {
            by_grantee
                .entry(g.grantee.clone())
                .or_default()
                .extend(g.entries());
        }
        by_grantee.into_iter().collect()
    }
}

/// One `--host-process-grant <PEER_ID>=<PROGRAM>[,<PROGRAM>…][:terminal]`; a program is an absolute
/// path, or `*` for any (Am. 5 16.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessGrant {
    pub grantee: String,
    pub programs: Vec<String>,
    pub terminal: bool,
}

impl ProcessGrant {
    pub fn parse(spec: &str) -> anyhow::Result<Self> {
        let usage = "expected <PEER_ID>=<PROGRAM>[,<PROGRAM>…][:terminal], a PROGRAM an absolute \
                     path or `*`";
        let (grantee, rest) = spec
            .split_once('=')
            .ok_or_else(|| anyhow::anyhow!("--host-process-grant {spec:?}: {usage}"))?;
        // The flag grants one peer. `default` would be every peer that connects (a seed-policy file
        // can say that), and the peer's own act holds no entry, so `self` would start nothing.
        if !entity_core::capability::is_canonical_peer_id(grantee) {
            anyhow::bail!(
                "--host-process-grant {spec:?}: {grantee:?} is not a peer-id (a grant to start \
                 programs names one peer; `default` and `self` are refused)"
            );
        }
        let (programs, terminal) = match rest.rsplit_once(':') {
            Some((programs, "terminal")) => (programs, true),
            _ => (rest, false),
        };
        let programs: Vec<String> = programs.split(',').map(str::to_string).collect();
        // §4.3: a program is run directly and matched as the exact string, so a relative or empty
        // name would admit whatever the bridge's `PATH` resolves. `*` is 16.4's any program.
        if let Some(bad) = programs.iter().find(|p| *p != "*" && !p.starts_with('/')) {
            anyhow::bail!(
                "--host-process-grant {spec:?}: {bad:?} is not an absolute path ({usage})"
            );
        }
        Ok(Self {
            grantee: grantee.to_string(),
            programs,
            terminal,
        })
    }

    /// The flag's entries. The first starts and drives: the five operations over every process,
    /// with the programs and the terminal on it, as go's `-host-process-grant` mints it (one flag, two
    /// kernels). ⛔ **`:terminal` adds the read of the grantee's OWN terminals, never everyone's**
    /// (process Am. 8 19.4's first worked grant): `get` and `subscribe` over
    /// `host/process/{grantee}/*` and `host/process-output/{grantee}/*`, so a terminal it starts under
    /// the prefix that is its peer id is one it can watch. A read over `host/process-output/*` would
    /// read every grantee's terminals.
    ///
    /// ⛔ **One entry per handler** (K-24): 19.4 writes the read as one entry naming `system/tree`
    /// and `system/subscription`, and the handshake mint drops an entry no single advertised entry
    /// covers, so that one would reach the grantee as nothing.
    fn entries(&self, peer_id: &str) -> Vec<GrantEntry> {
        let mut entries = vec![self.start_and_drive(peer_id)];
        if self.terminal {
            let own = |pattern: &str| format!("/{peer_id}/{pattern}/{}/*", self.grantee);
            for (handler, operation) in
                [("system/tree", "get"), ("system/subscription", "subscribe")]
            {
                entries.push(GrantEntry {
                    readable: true,
                    handlers: PathScope::new(vec![handler.into()]),
                    resources: PathScope::new(vec![
                        own(entity_sdk_process::PATTERN),
                        own(entity_sdk_process::OUTPUT_PATTERN),
                    ]),
                    operations: IdScope::new(vec![operation.into()]),
                    peers: None,
                    constraints: None,
                    allowances: None,
                });
            }
        }
        entries
    }

    fn start_and_drive(&self, peer_id: &str) -> GrantEntry {
        let mut allowances = BTreeMap::new();
        allowances.insert(
            "programs".to_string(),
            Value::Array(
                self.programs
                    .iter()
                    .map(|p| Value::Text(p.clone()))
                    .collect(),
            ),
        );
        if self.terminal {
            allowances.insert("terminal".to_string(), Value::Bool(true));
        }
        GrantEntry {
            readable: true,
            handlers: PathScope::new(vec![entity_sdk_process::PATTERN.to_string()]),
            resources: PathScope::new(vec![format!(
                "/{peer_id}/{}/*",
                entity_sdk_process::PATTERN
            )]),
            operations: IdScope::new(
                [OP_RUN, OP_SPAWN, OP_INPUT, OP_RESIZE, OP_SIGNAL]
                    .iter()
                    .map(|o| o.to_string())
                    .collect(),
            ),
            peers: None,
            constraints: None,
            allowances: Some(allowances),
        }
    }
}

/// One `--workload-grant <PEER_ID>[=<KIND>[,<KIND>…]]`: a kind is one WORKLOAD payload kind, or
/// `*` for any (13.1). No kind is `container-stack`, the flag's meaning before kinds were named.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkloadGrant {
    pub grantee: String,
    pub kinds: Vec<String>,
}

impl WorkloadGrant {
    pub fn parse(spec: &str) -> anyhow::Result<Self> {
        let usage = "expected <PEER_ID>[=<KIND>[,<KIND>…]], a KIND a payload kind or `*`";
        let (grantee, kinds) = match spec.split_once('=') {
            Some((g, k)) => (g, k.split(',').map(str::to_string).collect::<Vec<_>>()),
            None => (
                spec,
                vec![entity_sdk_workload::records::KIND_CONTAINER_STACK.to_string()],
            ),
        };
        if !entity_core::capability::is_canonical_peer_id(grantee) {
            anyhow::bail!(
                "--workload-grant {spec:?}: {grantee:?} is not a peer-id (a grant to run jobs \
                 names one peer; `default` and `self` are refused)"
            );
        }
        let kind_ok = |k: &str| {
            k == "*"
                || (!k.is_empty()
                    && k.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'))
        };
        if let Some(bad) = kinds.iter().find(|k| !kind_ok(k)) {
            anyhow::bail!("--workload-grant {spec:?}: {bad:?} is not a payload kind ({usage})");
        }
        Ok(Self {
            grantee: grantee.to_string(),
            kinds,
        })
    }
}

/// One `--repo-dir`: a repository id and the host directory it is kept in step with.
#[derive(Debug, Clone)]
pub struct RepoDir {
    pub id: entity_sdk_repos::records::RepoId,
    /// Absolute: resolved against the working directory when the flag is read.
    pub dir: PathBuf,
}

impl RepoDir {
    pub fn parse(spec: &str) -> anyhow::Result<Self> {
        let usage = "expected <REPO_ID>=<DIR>, a REPO_ID of [a-z0-9]+(-[a-z0-9]+)*";
        let (id, dir) = spec
            .split_once('=')
            .filter(|(i, d)| !i.is_empty() && !d.is_empty())
            .ok_or_else(|| anyhow::anyhow!("--repo-dir {spec:?}: {usage}"))?;
        let id = entity_sdk_repos::records::RepoId::parse(id)
            .map_err(|e| anyhow::anyhow!("--repo-dir {spec:?}: {e}"))?;
        let dir = std::fs::canonicalize(dir)
            .map_err(|e| anyhow::anyhow!("--repo-dir {spec:?}: {dir}: {e}"))?;
        if !dir.is_dir() {
            anyhow::bail!("--repo-dir {spec:?}: {} is not a directory", dir.display());
        }
        Ok(Self { id, dir })
    }
}

/// One `--workload-reach <PEER_ID>=any|<ORIGIN>[,<ORIGIN>…]`: APPLICATION §7's `origins`, as the
/// `connect` member of the grantee's `allowances.reach`. An origin is `scheme://host[:port]`, no
/// path and no wildcard inside.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkloadReach {
    pub grantee: String,
    /// `None` is `"any"`.
    pub origins: Option<Vec<String>>,
}

impl WorkloadReach {
    pub fn parse(spec: &str) -> anyhow::Result<Self> {
        let usage = "expected <PEER_ID>=any|<ORIGIN>[,<ORIGIN>…], an ORIGIN scheme://host[:port]";
        let (grantee, rest) = spec
            .split_once('=')
            .filter(|(_, r)| !r.is_empty())
            .ok_or_else(|| anyhow::anyhow!("--workload-reach {spec:?}: {usage}"))?;
        if !entity_core::capability::is_canonical_peer_id(grantee) {
            anyhow::bail!("--workload-reach {spec:?}: {grantee:?} is not a peer-id");
        }
        if rest == "any" {
            return Ok(Self {
                grantee: grantee.to_string(),
                origins: None,
            });
        }
        let origins: Vec<String> = rest.split(',').map(str::to_string).collect();
        let origin_ok = |o: &str| {
            o.split_once("://").is_some_and(|(scheme, host)| {
                !scheme.is_empty()
                    && scheme
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
                    && !host.is_empty()
                    && !host.contains(['/', '*', '?', '#', '@'])
            })
        };
        if let Some(bad) = origins.iter().find(|o| !origin_ok(o)) {
            anyhow::bail!("--workload-reach {spec:?}: {bad:?} is not an origin ({usage})");
        }
        Ok(Self {
            grantee: grantee.to_string(),
            origins: Some(origins),
        })
    }

    /// `{connect: origins}`.
    fn value(&self) -> Value {
        let connect = match &self.origins {
            None => Value::Text("any".to_string()),
            Some(o) => Value::Array(o.iter().cloned().map(Value::Text).collect()),
        };
        Value::Map(vec![(Value::Text("connect".to_string()), connect)])
    }
}

/// One `--host-filesystem-grant <PEER_ID>=<ROOT>[,<ROOT>…]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilesystemGrant {
    pub grantee: String,
    pub roots: Vec<String>,
}

impl FilesystemGrant {
    pub fn parse(spec: &str) -> anyhow::Result<Self> {
        let usage = "expected <PEER_ID>=<ROOT>[,<ROOT>…]";
        let (grantee, rest) = spec
            .split_once('=')
            .filter(|(_, r)| !r.is_empty())
            .ok_or_else(|| anyhow::anyhow!("--host-filesystem-grant {spec:?}: {usage}"))?;
        if !entity_core::capability::is_canonical_peer_id(grantee) {
            anyhow::bail!(
                "--host-filesystem-grant {spec:?}: {grantee:?} is not a peer-id (a grant over a \
                 host's disk names one peer; `default` and `self` are refused)"
            );
        }
        let roots: Vec<String> = rest.split(',').map(str::to_string).collect();
        for r in &roots {
            if let Some(why) = entity_core::peer::local_files::config::root_name_refusal(r) {
                anyhow::bail!("--host-filesystem-grant {spec:?}: {why}");
            }
        }
        Ok(Self {
            grantee: grantee.to_string(),
            roots,
        })
    }

    /// One entry: every operation over each named root and its subtree (core §5.4: `r/*` does not
    /// cover `r`, so both are named). `watch` is in it, because §4.5's resource is the root itself
    /// (0.2; the second, bare-namespace `watch` entry went with `root_name`). Peer-relative, so in
    /// this peer's frame, which signs it.
    fn entries(&self) -> Vec<GrantEntry> {
        let pattern = entity_core::peer::local_files::HANDLER_PATTERN;
        let resources = self
            .roots
            .iter()
            .flat_map(|r| [format!("{pattern}/{r}"), format!("{pattern}/{r}/*")])
            .collect();
        let entry = |resources, operations: Vec<&str>| GrantEntry {
            readable: true,
            handlers: PathScope::new(vec![pattern.to_string()]),
            resources: PathScope::new(resources),
            operations: IdScope::new(operations.into_iter().map(str::to_string).collect()),
            peers: None,
            constraints: None,
            allowances: None,
        };
        vec![entry(
            resources,
            vec!["read", "write", "list", "delete", "watch", "get-request"],
        )]
    }
}

fn workload_entry(peer_id: &str, kinds: &[String], reach: Option<Value>) -> GrantEntry {
    let mut allowances = BTreeMap::new();
    allowances.insert(
        "payload_kinds".to_string(),
        Value::Array(kinds.iter().cloned().map(Value::Text).collect()),
    );
    if let Some(reach) = reach {
        allowances.insert("reach".to_string(), reach);
    }
    GrantEntry {
        readable: true,
        handlers: PathScope::new(vec![entity_sdk_workload::PATTERN.to_string()]),
        resources: PathScope::new(vec![format!(
            "/{peer_id}/{}/*",
            entity_sdk_workload::PATTERN
        )]),
        operations: IdScope::new(vec![
            entity_sdk_workload::OP_APPLY.to_string(),
            entity_sdk_workload::OP_STOP.to_string(),
        ]),
        peers: None,
        constraints: None,
        allowances: Some(allowances),
    }
}

/// What stays installed while the peer serves. **Hold it to the end of `start`**: dropping a
/// registration unregisters its handler.
pub struct Installed {
    process: Option<(Arc<entity_sdk_process::Bridge>, RegisteredHandler)>,
    _workload: Option<RegisteredHandler>,
    _repos: Option<RegisteredHandler>,
    _builds: Option<RegisteredHandler>,
}

impl Installed {
    /// The orderly stop (§5.4): end every process the bridge holds, recorded `ended_by: "bridge"`.
    pub async fn shutdown(self) {
        if let Some((bridge, _registered)) = self.process {
            bridge.shutdown().await;
        }
    }
}

/// Install what `asked` names on `ctx`. `peer_dir` is this peer's own directory: a workload's runs
/// are laid out under it, never under `/tmp`.
pub async fn install(
    ctx: &Arc<PeerContext>,
    asked: &HostBridges,
    peer_dir: &Path,
) -> anyhow::Result<Installed> {
    let process = if asked.host_process {
        let bridge = Arc::new(entity_sdk_process::Bridge::new(
            ctx,
            entity_sdk_process::BridgeConfig::default(),
        ));
        let registered = entity_sdk_process::install_on(ctx, bridge.clone())
            .await
            .map_err(|e| anyhow::anyhow!(e))?;
        println!(
            "  host/process: installed — programs run, as this account, for a caller whose grant \
             covers host/process/ and names the program (or `*`) in allowances.programs"
        );
        Some((bridge, registered))
    } else {
        None
    };

    let workload = match asked.workload_runner.as_deref() {
        Some(reference) => {
            let driver = Arc::new(
                entity_sdk_workload::podman::PodmanDriver::from_reference(reference)
                    .map_err(|e| anyhow::anyhow!("--workload-runner: {e}"))?,
            );
            let scratch = peer_dir.join("workload-runs");
            std::fs::create_dir_all(&scratch)?;
            let supervisor = entity_sdk_workload::Supervisor::new(ctx, driver.clone(), scratch);
            let registered = entity_sdk_workload::install_on(ctx, supervisor.clone())
                .await
                .map_err(|e| anyhow::anyhow!(e))?;
            // R-11e-2: until the no-op run has passed, every `apply` is refused, so a failed probe
            // leaves a peer that serves and refuses — said here, not discovered by the first caller.
            match supervisor
                .probe(driver.ceilings().clone(), driver.time_ms())
                .await
            {
                Ok(offered) => {
                    println!("  host/workload: installed, runner probed on {reference}");
                    // The probe's own job description is held here and takes no inputs, so a
                    // caller can apply it under another name with nothing else in hand.
                    let probed = offered
                        .shown_by
                        .and_then(|h| ctx.store().get_by_hash(&h))
                        .and_then(|e| entity_sdk_workload::records::Run::from_entity(&e).ok());
                    if let Some(run) = probed {
                        println!(
                            "  host/workload: probe description {}",
                            run.description.to_hex()
                        );
                    }
                }
                Err(e) => tracing::warn!(
                    "host/workload: installed, but the probe on {reference} failed and every \
                     apply is refused until it passes: {e}"
                ),
            }
            Some(registered)
        }
        None => None,
    };

    let repos = if asked.serve_repos {
        let registered = entity_sdk_repos::serve::install_on(ctx, ctx.peer_id())
            .await
            .map_err(|e| anyhow::anyhow!("app/repos: {e}"))?;
        println!("  app/repos: installed");
        Some(registered)
    } else {
        None
    };

    // `check` refused `--serve-builds` without a runner, so `host/workload` is installed above.
    let builds = if asked.serve_builds {
        let images = peer_dir.join("workload-images");
        std::fs::create_dir_all(&images)?;
        let registered = entity_sdk_builds_handler::install_with_images(
            ctx,
            ctx.peer_id(),
            Arc::new(entity_sdk_workload::podman::PodmanImages::new(images)),
        )
        .await
        .map_err(|e| anyhow::anyhow!("app/builds: {e}"))?;
        println!("  app/builds: installed, steps at host/workload");
        Some(registered)
    } else {
        None
    };

    // G-19b-1: the host's own commit of each `--repo-dir`, once the peer is up. A directory that
    // cannot be synced stops the start: the flag asked for a repository this peer would not hold.
    for r in &asked.repo_dirs {
        let repo = entity_sdk_repos::records::Repo {
            name: r.id.as_str().to_string(),
            // The shell's `repo create --dir` default, so both roads make one record.
            prefix: format!(
                "{}{}/",
                entity_shell::verbs::repo::DEFAULT_PREFIX,
                r.id.as_str()
            ),
            id: r.id.clone(),
            description: None,
            default_branch: entity_sdk_repos::records::BranchName::parse("main")
                .map_err(|e| anyhow::anyhow!("--repo-dir: {e}"))?,
            readme: None,
            license: None,
            upstream: None,
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let synced = entity_sdk_repos::dir::sync_dir(ctx, &repo, &r.dir, None, now)
            .await
            .map_err(|e| anyhow::anyhow!("--repo-dir {}: {e}", r.id.as_str()))?;
        use entity_sdk_repos::dir::Synced;
        let said = match &synced {
            Synced::Created(d) => format!("created, version {}", d.committed.version.to_hex()),
            Synced::Committed(d) => format!("version {}", d.committed.version.to_hex()),
            Synced::Unchanged { version, .. } => format!("unchanged, version {}", version.to_hex()),
        };
        println!("  repo {} from {}: {said}", r.id.as_str(), r.dir.display());
    }

    Ok(Installed {
        process,
        _workload: workload,
        _repos: repos,
        _builds: builds,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[allow(non_snake_case)]
    fn a_grant_names_one_peer_and_absolute_programs() {
        let peer = entity_core::crypto::Keypair::from_seed([7; 32]).peer_id();
        let PEER = peer.as_str();
        let g = ProcessGrant::parse(&format!("{PEER}=/bin/sh,/usr/bin/env:terminal")).unwrap();
        assert_eq!(g.programs, ["/bin/sh", "/usr/bin/env"]);
        assert!(g.terminal);
        let g = ProcessGrant::parse(&format!("{PEER}=/bin/echo")).unwrap();
        assert!(!g.terminal);
        let g = ProcessGrant::parse(&format!("{PEER}=*")).unwrap();
        assert_eq!(g.programs, ["*"], "Am. 5 16.4: `*` is any program");
        for bad in [
            "default=/bin/sh".to_string(),
            "self=/bin/sh".to_string(),
            format!("{PEER}=sh"),
            format!("{PEER}="),
            format!("{PEER}=/bin/sh,"),
            PEER.to_string(),
        ] {
            assert!(ProcessGrant::parse(&bad).is_err(), "{bad} is refused");
        }
    }

    /// R-18h-1: a workload grant names its kinds (`container-stack` by default, `*` for any),
    /// and a reach is `any` or origins with no path or wildcard (APPLICATION §7).
    #[test]
    #[allow(non_snake_case)]
    fn a_workload_grant_names_its_kinds_and_a_reach_its_origins() {
        let peer = entity_core::crypto::Keypair::from_seed([7; 32]).peer_id();
        let PEER = peer.as_str();
        assert_eq!(
            WorkloadGrant::parse(PEER).unwrap().kinds,
            ["container-stack"]
        );
        assert_eq!(
            WorkloadGrant::parse(&format!("{PEER}=*")).unwrap().kinds,
            ["*"]
        );
        assert_eq!(
            WorkloadGrant::parse(&format!("{PEER}=container-stack,virtual-machine-stack"))
                .unwrap()
                .kinds,
            ["container-stack", "virtual-machine-stack"]
        );
        for bad in [
            "default".to_string(),
            format!("{PEER}="),
            format!("{PEER}=Container"),
            format!("{PEER}=a,,b"),
        ] {
            assert!(WorkloadGrant::parse(&bad).is_err(), "{bad} is refused");
        }
        assert_eq!(
            WorkloadReach::parse(&format!("{PEER}=any"))
                .unwrap()
                .origins,
            None
        );
        assert_eq!(
            WorkloadReach::parse(&format!("{PEER}=https://a.example,http://b.example:8080"))
                .unwrap()
                .origins
                .unwrap(),
            ["https://a.example", "http://b.example:8080"]
        );
        for bad in [
            format!("{PEER}="),
            format!("{PEER}=example.org"),
            format!("{PEER}=https://example.org/path"),
            format!("{PEER}=https://*.example.org"),
            "self=any".to_string(),
        ] {
            assert!(WorkloadReach::parse(&bad).is_err(), "{bad} is refused");
        }
    }

    /// The seed entry carries both allowances, and a reach with no grant to ride on is refused.
    #[test]
    fn a_workload_entry_carries_its_kinds_and_reach() {
        let peer = entity_core::crypto::Keypair::from_seed([7; 32]).peer_id();
        let p = peer.as_str();
        let other = entity_core::crypto::Keypair::from_seed([8; 32]).peer_id();
        let mut asked = HostBridges {
            workload_runner: Some("localhost/x@sha256:00".into()),
            workload_grants: vec![WorkloadGrant::parse(&format!("{p}=*")).unwrap()],
            workload_reaches: vec![WorkloadReach::parse(&format!("{p}=any")).unwrap()],
            ..Default::default()
        };
        asked.check().unwrap();
        let seeded = asked.seed_entries("me");
        let a = seeded[0].1[0].allowances.as_ref().unwrap();
        assert_eq!(
            a["payload_kinds"],
            Value::Array(vec![Value::Text("*".into())])
        );
        assert_eq!(
            a["reach"],
            Value::Map(vec![(
                Value::Text("connect".into()),
                Value::Text("any".into())
            )])
        );
        asked.workload_reaches =
            vec![WorkloadReach::parse(&format!("{}=any", other.as_str())).unwrap()];
        assert!(asked.check().is_err(), "a reach for a peer no grant names");
    }

    #[test]
    fn one_grantee_of_both_bridges_is_one_seed_entry_holding_both() {
        let peer = entity_core::crypto::Keypair::from_seed([7; 32]).peer_id();
        let asked = HostBridges {
            host_process: true,
            process_grants: vec![
                ProcessGrant::parse(&format!("{}=/bin/echo", peer.as_str())).unwrap()
            ],
            workload_runner: Some("localhost/x@sha256:00".into()),
            workload_grants: vec![WorkloadGrant::parse(peer.as_str()).unwrap()],
            workload_reaches: vec![],
            filesystem_grants: vec![FilesystemGrant::parse(&format!(
                "{}=shared,home",
                peer.as_str()
            ))
            .unwrap()],
            serve_repos: false,
            serve_builds: false,
            files_event_drop_modified: 0,
            repo_dirs: vec![],
        };
        let seeded = asked.seed_entries("me");
        assert_eq!(seeded.len(), 1, "one key, or the second is never written");
        let handlers: Vec<&str> = seeded[0]
            .1
            .iter()
            .map(|g| g.handlers.include[0].as_str())
            .collect();
        assert_eq!(
            handlers,
            ["host/process", "host/workload", "host/filesystem"]
        );
    }

    /// ⛔ **Every entry a grant flag mints names ONE handler** (K-24, and this flag's own first `:terminal`
    /// build): the handshake mint keeps an entry only if one advertised entry covers it, and this peer
    /// advertises one per handler, so an entry naming two reaches the grantee as nothing.
    #[test]
    fn every_entry_a_grant_flag_mints_names_one_handler() {
        let peer = entity_core::crypto::Keypair::from_seed([7; 32]).peer_id();
        let p = peer.as_str();
        let asked = HostBridges {
            host_process: true,
            process_grants: vec![
                ProcessGrant::parse(&format!("{p}=/bin/sh:terminal")).unwrap(),
                ProcessGrant::parse(&format!("{p}=/bin/echo")).unwrap(),
            ],
            workload_runner: Some("localhost/x@sha256:00".into()),
            workload_grants: vec![WorkloadGrant::parse(p).unwrap()],
            workload_reaches: vec![],
            filesystem_grants: vec![FilesystemGrant::parse(&format!("{p}=shared")).unwrap()],
            serve_repos: false,
            serve_builds: false,
            files_event_drop_modified: 0,
            repo_dirs: vec![],
        };
        let entries: Vec<GrantEntry> = asked
            .seed_entries("me")
            .into_iter()
            .flat_map(|(_, e)| e)
            .collect();
        assert!(
            entries
                .iter()
                .any(|g| g.handlers.include == ["system/subscription"]),
            "the census includes `:terminal`'s read"
        );
        for g in &entries {
            assert_eq!(g.handlers.include.len(), 1, "{g:#?}");
            assert!(g.handlers.exclude.is_empty(), "{g:#?}");
        }
    }

    /// §7.1: the grant names its roots literally, each root and beneath it, in one entry that
    /// carries `watch` too: §4.5's resource is the root (0.2). §2.5's name rule refuses a root no
    /// `--files` could configure.
    #[test]
    fn a_filesystem_grant_names_each_root_literally() {
        let peer = entity_core::crypto::Keypair::from_seed([7; 32]).peer_id();
        let g = FilesystemGrant::parse(&format!("{}=shared,home", peer.as_str())).unwrap();
        let entries = g.entries();
        assert_eq!(
            entries[0].resources.include,
            [
                "host/filesystem/shared",
                "host/filesystem/shared/*",
                "host/filesystem/home",
                "host/filesystem/home/*"
            ]
        );
        assert_eq!(
            entries.len(),
            1,
            "no bare-namespace `watch` entry since 0.2"
        );
        assert!(entries[0].operations.include.contains(&"watch".to_string()));
        for bad in [
            format!("{}=Shared", peer.as_str()),
            format!("{}=", peer.as_str()),
            format!("{}=a/b", peer.as_str()),
            "default=shared".to_string(),
            format!("{}=shared,{}", peer.as_str(), peer.as_str()),
        ] {
            assert!(FilesystemGrant::parse(&bad).is_err(), "{bad} is refused");
        }
    }
}
