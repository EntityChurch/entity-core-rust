//! Configuration and paths (~/.entity/).

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Get the base entity directory (~/.entity/).
pub fn entity_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("ENTITY_HOME") {
        return PathBuf::from(dir);
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
    PathBuf::from(home).join(".entity")
}

/// Get the identities directory.
pub fn identities_dir() -> PathBuf {
    entity_dir().join(IDENTITIES)
}

/// Where identity keys and peers sit under [`entity_dir`] — one name each,
/// read by the directory functions and by [`own_state`].
const IDENTITIES: &str = "identities";
const PEERS: &str = "peers";

/// Get the peers directory.
pub fn peers_dir() -> PathBuf {
    entity_dir().join(PEERS)
}

/// Get the path for a specific identity keypair.
pub fn identity_key_path(name: &str) -> PathBuf {
    identities_dir().join(name)
}

/// Get the directory for a specific peer.
pub fn peer_dir(name: &str) -> PathBuf {
    peers_dir().join(name)
}

/// ⛔ **Where this host's peer state lives** (DOMAIN-LOCAL-FILES §11c, L-10):
/// every peer's keypair, configuration, grants and store under `peers/`, every
/// identity key under `identities/` — the state of any other peer this host
/// runs is ours to keep out too — and each file a peer was pointed at outside
/// them (`files`: a store or seed policy at an absolute path). Not the whole of
/// [`entity_dir`], so a root beside them (`~/.entity/share`) still serves.
pub fn own_state(
    files: impl IntoIterator<Item = PathBuf>,
) -> entity_core::peer::local_files::OwnState {
    own_state_in(&entity_dir(), files)
}

/// Where a home keeps secrets that are not a peer's but that no `--files` root
/// on this host should serve, kept out by default: a root at `~` must not
/// hand out the owner's SSH or GPG keys.
const DEFAULT_KEEP_OUT: [&str; 2] = ["~/.ssh", "~/.gnupg"];

/// The operator's keep-out list for every local-files root of a peer
/// (`[local_files]` in its `config.toml`), on top of the peer's own state:
/// [`DEFAULT_KEEP_OUT`], then `keep_out` paths (`~/` is the home directory),
/// then `keep_out_names` globs matched against every path component. Local
/// configuration, never on the wire. ⚠ A name that is not a glob stops the
/// peer: a typo must not leave the file it meant to hide served.
pub fn keep_out(
    own: entity_core::peer::local_files::OwnState,
    section: Option<&LocalFilesSection>,
) -> anyhow::Result<entity_core::peer::local_files::OwnState> {
    let home = std::env::var("HOME").ok().map(PathBuf::from);
    let (paths, names) = match section {
        Some(s) => (s.keep_out.as_slice(), s.keep_out_names.as_slice()),
        None => (&[][..], &[][..]),
    };
    let paths = DEFAULT_KEEP_OUT
        .iter()
        .copied()
        .chain(paths.iter().map(String::as_str))
        .filter_map(|p| match p.strip_prefix("~/") {
            Some(rest) => home.as_ref().map(|h| h.join(rest)),
            None => Some(PathBuf::from(p)),
        });
    Ok(own.keep_out(paths).keep_out_named(names)?)
}

/// [`own_state`] under `base` rather than [`entity_dir`].
fn own_state_in(
    base: &std::path::Path,
    files: impl IntoIterator<Item = PathBuf>,
) -> entity_core::peer::local_files::OwnState {
    entity_core::peer::local_files::OwnState::at(
        [base.join(IDENTITIES), base.join(PEERS)]
            .into_iter()
            .chain(files),
    )
}

/// Peer configuration stored as config.toml.
/// Compatible with old Rust implementation's [peer] section format.
#[derive(Debug, Serialize, Deserialize)]
pub struct PeerToml {
    pub peer: PeerSection,
    #[serde(default)]
    pub logging: Option<LoggingSection>,
    #[serde(default)]
    pub storage: Option<StorageSection>,
    /// What no `--files` root serves, beyond the peer's own state ([`keep_out`]).
    #[serde(default)]
    pub local_files: Option<LocalFilesSection>,
    // Ignore other sections from old config
    #[serde(flatten)]
    pub extra: std::collections::HashMap<String, toml::Value>,
}

/// Storage backend configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageSection {
    /// Backend type: "memory" or "sqlite". Default: "memory".
    #[serde(default = "default_storage_backend")]
    pub backend: String,
    /// Path to SQLite database file (relative to peer directory).
    /// Default: "store.db". Only used when backend = "sqlite".
    #[serde(default)]
    pub path: Option<String>,
}

/// `[local_files]`: the operator's keep-out list ([`keep_out`]).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LocalFilesSection {
    /// Paths no root serves, at or beneath them (`~/.aws`, `/srv/secrets`).
    #[serde(default)]
    pub keep_out: Vec<String>,
    /// Names no root serves wherever they sit (`*.pem`, `id_*`, `.env`).
    #[serde(default)]
    pub keep_out_names: Vec<String>,
}

fn default_storage_backend() -> String {
    "memory".to_string()
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PeerSection {
    pub listen_addr: String,
    #[serde(default)]
    pub max_connections: Option<usize>,
    #[serde(default)]
    pub connection_timeout_secs: Option<u64>,
    #[serde(flatten)]
    pub extra: std::collections::HashMap<String, toml::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoggingSection {
    #[serde(default = "default_log_level")]
    pub level: String,
    #[serde(default)]
    pub format: Option<String>,
}

fn default_log_level() -> String {
    "info".to_string()
}

impl Default for PeerToml {
    fn default() -> Self {
        Self {
            peer: PeerSection {
                listen_addr: "127.0.0.1:9000".to_string(),
                max_connections: Some(100),
                connection_timeout_secs: Some(30),
                extra: std::collections::HashMap::new(),
            },
            logging: None,
            storage: None,
            local_files: None,
            extra: std::collections::HashMap::new(),
        }
    }
}

/// Grant configuration stored as grants.toml.
#[derive(Debug, Serialize, Deserialize)]
pub struct GrantsToml {
    pub grants: Vec<GrantEntry>,
}

impl Default for GrantsToml {
    fn default() -> Self {
        Self {
            grants: vec![GrantEntry::default()],
        }
    }
}

/// A single grant entry.
#[derive(Debug, Serialize, Deserialize)]
pub struct GrantEntry {
    pub handlers: Vec<String>,
    pub resources: Vec<String>,
    pub operations: Vec<String>,
}

impl Default for GrantEntry {
    fn default() -> Self {
        Self {
            handlers: vec!["*".to_string()],
            resources: vec!["*".to_string()],
            operations: vec!["*".to_string()],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ⛔ L-10: every peer's directory and every identity key is this host's
    /// peer state, and so is a store named outside them; a share beside them
    /// under the same home is not.
    #[test]
    fn the_declared_state_is_every_peer_and_identity_and_not_a_share_beside_them() {
        let base = std::path::Path::new("/srv/entity-home");
        let own = own_state_in(
            base,
            entity_core::peer::local_files::OwnState::sqlite_files(std::path::Path::new(
                "/data/elsewhere/store.db",
            )),
        );
        for state in [
            "/srv/entity-home/peers/alice/keypair",
            "/srv/entity-home/peers/bob/store.db",
            "/srv/entity-home/peers/alice/grants.toml",
            "/srv/entity-home/identities/carol",
            "/data/elsewhere/store.db",
            "/data/elsewhere/store.db-wal",
            "/data/elsewhere/store.db-shm",
            "/data/elsewhere/store.db-journal",
        ] {
            assert!(
                own.contains(std::path::Path::new(state)),
                "{state} is peer state"
            );
        }
        for not_state in [
            "/srv/entity-home/share/notes.txt",
            "/srv/entity-home/peers-old",
        ] {
            assert!(
                !own.contains(std::path::Path::new(not_state)),
                "{not_state} is not"
            );
        }
    }

    /// The operator's `[local_files]` keep-out list is read from `config.toml`
    /// and judged with the state; a name that is no glob stops the peer.
    #[test]
    fn a_config_keep_out_list_is_kept_out_and_a_bad_name_is_refused() {
        let toml_text = r#"
[peer]
listen_addr = "127.0.0.1:9000"

[local_files]
keep_out = ["/srv/secrets"]
keep_out_names = ["*.pem", ".env"]
"#;
        let cfg: PeerToml = toml::from_str(toml_text).unwrap();
        let own = keep_out(
            own_state_in(std::path::Path::new("/srv/entity-home"), []),
            cfg.local_files.as_ref(),
        )
        .unwrap();
        for out in [
            "/srv/secrets/db.key",
            "/srv/share/deploy/server.pem",
            "/srv/share/app/.env",
            "/srv/entity-home/peers/alice/keypair",
        ] {
            assert!(own.contains(std::path::Path::new(out)), "{out} is kept out");
        }
        assert!(!own.contains(std::path::Path::new("/srv/share/notes.md")));

        let bad = LocalFilesSection {
            keep_out: vec![],
            keep_out_names: vec!["[unclosed".into()],
        };
        assert!(keep_out(own_state_in(std::path::Path::new("/x"), []), Some(&bad)).is_err());
    }
}
