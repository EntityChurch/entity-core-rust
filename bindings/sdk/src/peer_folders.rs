//! ⭐ **The peer folders on disk — one layout for every native host** (`-09-h` step 2, A7).
//!
//! ```text
//! {data root}/peers/{name}/
//!   ├── keypair      ← the peer's identity (PEM, 0600); the peer id is derived from it
//!   ├── config.toml  ← storage_backend, label, and whatever keys a host adds
//!   └── store.db     ← the SQLite tree, when storage_backend = "sqlite"
//! ```
//!
//! `GUIDE-PERSISTENCE` §1–§3 and `SDK-OPERATIONS` §15. Until this module the desktop peer, the page's
//! native arm and the Godot binding each carried a copy, and they had drifted: different config
//! written, and the page's copy deleted any folder with a matching id where the desktop peer deleted
//! only its own.
//!
//! # The store is shared, so ownership is a marker
//!
//! `peers/` is **per user, not per app** (`GUIDE-PERSISTENCE` §1.1): the CLI, a test harness and
//! every app on the machine keep identities there. A host that creates a folder stamps
//! `managed_by = "<its marker>"` ([`MANAGED_BY`]) and asks for [`Owner::Marked`] whenever it lists,
//! adopts, rewrites or deletes. **Absent means not ours**, the fail-closed direction: adopting a
//! foreign identity holds its secret key and starts a store inside another tool's folder.
//! [`Owner::Any`] exists for questions about the whole store (*does this identity exist anywhere*),
//! never for a mutation.
//!
//! # `config.toml` is read and written as a TOML table
//!
//! A host's keys sit beside the layout's, and a write keeps every key it does not set
//! ([`update_config`]). The file is serialized by the TOML library, never formatted by hand: a label
//! with a backslash in it is a label, not a file that no longer parses.

use std::path::{Path, PathBuf};

use entity_crypto::Keypair;
/// The TOML types [`read_config`] and [`update_config`] hand out, so a host needs no TOML dependency
/// of its own.
pub use toml::{Table, Value};

/// The environment variable that redirects the data root (`GUIDE-PERSISTENCE` §2; `SDK-OPERATIONS`
/// §15.3 MUSTs an override).
pub const ENV_DATA_DIR: &str = "ENTITY_DATA_DIR";
/// The directory under the root that holds one folder per peer.
pub const PEERS: &str = "peers";
/// The identity file in a peer folder.
pub const KEYPAIR: &str = "keypair";
/// The configuration file in a peer folder.
pub const CONFIG: &str = "config.toml";
/// The SQLite tree in a peer folder.
pub const STORE: &str = "store.db";
/// The `config.toml` key a host stamps on the folders it creates.
pub const MANAGED_BY: &str = "managed_by";
/// The `config.toml` key naming the storage backend (`"memory"` or `"sqlite"`).
pub const STORAGE_BACKEND: &str = "storage_backend";
/// The `config.toml` key holding the person's name for the peer.
pub const LABEL: &str = "label";

/// The data root, first hit wins: `explicit` (a host's own setting, e.g. Godot's `user://entity`) ·
/// `ENTITY_DATA_DIR` · the home directory's `.entity` · `./.entity`. An empty value counts as unset.
pub fn data_root(explicit: Option<&Path>) -> PathBuf {
    if let Some(p) = explicit.filter(|p| !p.as_os_str().is_empty()) {
        return p.to_path_buf();
    }
    if let Some(env) = std::env::var_os(ENV_DATA_DIR).filter(|v| !v.is_empty()) {
        return PathBuf::from(env);
    }
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".entity")
}

/// A name a person typed, as a folder name: ASCII letters, digits, `-` and `_`, lowercased;
/// whitespace becomes `-`; everything else is dropped; `-`/`_` trimmed from both ends; at most 32
/// characters; `"peer"` when nothing is left. The same name gives the same folder in every host.
pub fn sanitize_name(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter_map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                Some(c.to_ascii_lowercase())
            } else if c.is_whitespace() {
                Some('-')
            } else {
                None
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches(|c: char| c == '-' || c == '_');
    if trimmed.is_empty() {
        "peer".to_string()
    } else {
        trimmed.chars().take(32).collect()
    }
}

/// Which folders a question is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Owner<'a> {
    /// Every folder in the store. For *does this identity exist anywhere*, never for a mutation.
    Any,
    /// Only folders whose `config.toml` carries `managed_by = "<marker>"`.
    Marked(&'a str),
}

impl Owner<'_> {
    fn owns(&self, dir: &Path) -> bool {
        match self {
            Owner::Any => true,
            Owner::Marked(marker) => {
                read_config(dir)
                    .as_ref()
                    .and_then(|t| t.get(MANAGED_BY))
                    .and_then(|v| v.as_str())
                    == Some(*marker)
            }
        }
    }
}

/// One folder found in the store. The keypair is parsed only for a folder the question owns.
pub struct PeerFolder {
    /// The folder.
    pub dir: PathBuf,
    /// Its name under `peers/`: what the tool that made it called it.
    pub name: String,
    /// The identity it holds.
    pub keypair: Keypair,
}

impl PeerFolder {
    /// The peer id, derived from the keypair (`GUIDE-PERSISTENCE` §1.2: not the folder's name).
    pub fn peer_id(&self) -> String {
        self.keypair.peer_id().to_string()
    }
}

/// The peer folders under one data root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerFolders {
    root: PathBuf,
}

impl PeerFolders {
    /// The folders under `root`.
    pub fn at(root: impl Into<PathBuf>) -> Self {
        PeerFolders { root: root.into() }
    }

    /// The folders under [`data_root`]`(explicit)`.
    pub fn resolve(explicit: Option<&Path>) -> Self {
        Self::at(data_root(explicit))
    }

    /// The data root.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// `{root}/peers`. Not created.
    pub fn peers_dir(&self) -> PathBuf {
        self.root.join(PEERS)
    }

    /// `{root}/peers/{sanitize_name(name)}`, created: a host that indexes its peer by a name it was
    /// given (Godot's named peer). The same name is the same folder, and so the same identity.
    pub fn named(&self, name: &str) -> std::io::Result<PathBuf> {
        let dir = self.peers_dir().join(sanitize_name(name));
        std::fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    /// A folder name for `peer_id` that is free or already this peer's: the label sanitized (or the
    /// id's first 8 characters), then `-2`, `-3`, … up to `-101`, then `{base}-{peer_id}`.
    pub fn synthesize_name(&self, peer_id: &str, label: Option<&str>) -> String {
        let base = match label {
            Some(s) if !s.is_empty() => sanitize_name(s),
            _ => sanitize_name(&peer_id[..peer_id.len().min(8)]),
        };
        let peers = self.peers_dir();
        let free_or_ours = |name: &str| {
            let dir = peers.join(name);
            !dir.exists()
                || Keypair::load_from_file(&dir.join(KEYPAIR))
                    .map(|kp| kp.peer_id().to_string() == peer_id)
                    .unwrap_or(false)
        };
        if free_or_ours(&base) {
            return base;
        }
        (2..=101)
            .map(|i| format!("{base}-{i}"))
            .find(|c| free_or_ours(c))
            .unwrap_or_else(|| format!("{base}-{peer_id}"))
    }

    /// ⭐ **Create a peer's folder**: a name from [`synthesize_name`](Self::synthesize_name), the
    /// keypair, and a `config.toml` with `storage_backend = "sqlite"`, the label, and `managed_by =
    /// marker` when the host gives one. Returns the folder.
    ///
    /// ⛔ **A folder that is already there is rewritten only if it is this host's own**: marked
    /// `marker` and holding this identity. Any other (another tool's marker, no marker, or `marker` is
    /// `None`) is left byte for byte and the call fails with [`std::io::ErrorKind::AlreadyExists`]:
    /// stamping our marker on it would make it ours to adopt and to [`delete`](Self::delete).
    pub fn create(
        &self,
        keypair: &Keypair,
        label: Option<&str>,
        marker: Option<&str>,
    ) -> std::io::Result<PathBuf> {
        let peer_id = keypair.peer_id().to_string();
        let dir = self.peers_dir().join(self.synthesize_name(&peer_id, label));
        if dir.exists() {
            // Ownership before the keypair is read, as `list` does.
            let ours = marker.is_some_and(|m| Owner::Marked(m).owns(&dir))
                && Keypair::load_from_file(&dir.join(KEYPAIR))
                    .is_ok_and(|kp| kp.peer_id().to_string() == peer_id);
            if !ours {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    format!("{dir:?} exists and is not this host's: left as it is"),
                ));
            }
        }
        std::fs::create_dir_all(&dir)?;
        keypair
            .save_to_file(&dir.join(KEYPAIR))
            .map_err(std::io::Error::other)?;
        update_config(&dir, |t| {
            t.insert(STORAGE_BACKEND.into(), toml::Value::String("sqlite".into()));
            if let Some(m) = marker {
                t.insert(MANAGED_BY.into(), toml::Value::String(m.into()));
            }
            match label.filter(|l| !l.is_empty()) {
                Some(l) => t.insert(LABEL.into(), toml::Value::String(l.into())),
                None => t.remove(LABEL),
            };
        })?;
        Ok(dir)
    }

    /// The folders `owner` covers that hold a readable keypair, sorted by name. Ownership is checked
    /// **before** the keypair is read, so a foreign identity's secret never enters the process.
    pub fn list(&self, owner: Owner<'_>) -> Vec<PeerFolder> {
        let Ok(entries) = std::fs::read_dir(self.peers_dir()) else {
            return Vec::new();
        };
        let mut out: Vec<PeerFolder> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir() && owner.owns(p))
            .filter_map(|dir| {
                let keypair = match Keypair::load_from_file(&dir.join(KEYPAIR)) {
                    Ok(kp) => kp,
                    Err(e) => {
                        tracing::warn!(
                            "{:?}: skipping a peer folder without a valid {KEYPAIR} ({e})",
                            dir
                        );
                        return None;
                    }
                };
                let name = dir.file_name()?.to_string_lossy().into_owned();
                Some(PeerFolder { dir, name, keypair })
            })
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    /// How many folders in the store `owner` does **not** cover, without reading a keypair.
    pub fn count_not(&self, owner: Owner<'_>) -> usize {
        let Ok(entries) = std::fs::read_dir(self.peers_dir()) else {
            return 0;
        };
        entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir() && !owner.owns(p))
            .count()
    }

    /// The folders in the store `owner` does **not** cover that hold a readable keypair, sorted by
    /// name: identities on this machine a host lists and never adopts.
    pub fn list_not(&self, owner: Owner<'_>) -> Vec<PeerFolder> {
        let marked = self.list(Owner::Any);
        marked.into_iter().filter(|f| !owner.owns(&f.dir)).collect()
    }

    /// The folder `owner` covers that holds `peer_id`.
    pub fn find(&self, peer_id: &str, owner: Owner<'_>) -> Option<PathBuf> {
        self.list(owner)
            .into_iter()
            .find(|f| f.peer_id() == peer_id)
            .map(|f| f.dir)
    }

    /// ⭐ **Delete a peer's folder, only if it is the host's own.** `Ok(false)` when no folder marked
    /// `marker` holds `peer_id` (a foreign folder with the same identity is left alone).
    pub fn delete(&self, peer_id: &str, marker: &str) -> std::io::Result<bool> {
        match self.find(peer_id, Owner::Marked(marker)) {
            Some(dir) => std::fs::remove_dir_all(dir).map(|()| true),
            None => Ok(false),
        }
    }
}

/// A folder's `config.toml` as a table. `None` when it is missing or does not parse: *no readable
/// document* is a different fact from *a document without this key*, and a host's defaults may
/// differ between the two.
pub fn read_config(dir: &Path) -> Option<toml::Table> {
    let body = std::fs::read_to_string(dir.join(CONFIG)).ok()?;
    match body.parse::<toml::Table>() {
        Ok(t) => Some(t),
        Err(e) => {
            tracing::warn!("{:?}: {CONFIG} does not parse ({e})", dir);
            None
        }
    }
}

/// Rewrite a folder's `config.toml` through `edit`, keeping every key `edit` does not touch. A file
/// that is missing (or does not parse) starts from an empty table.
pub fn update_config(dir: &Path, edit: impl FnOnce(&mut toml::Table)) -> std::io::Result<()> {
    let mut table = read_config(dir).unwrap_or_default();
    edit(&mut table);
    std::fs::write(dir.join(CONFIG), table.to_string())
}

/// The storage backend a config names; `"sqlite"` when it names none (what every host writes).
pub fn storage_backend(config: Option<&toml::Table>) -> &str {
    config
        .and_then(|t| t.get(STORAGE_BACKEND))
        .and_then(|v| v.as_str())
        .unwrap_or("sqlite")
}

/// The label a config carries, if it is not empty.
pub fn label(config: Option<&toml::Table>) -> Option<String> {
    config
        .and_then(|t| t.get(LABEL))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(String::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folders() -> (tempfile::TempDir, PeerFolders) {
        let tmp = tempfile::tempdir().expect("tempdir");
        let f = PeerFolders::at(tmp.path());
        (tmp, f)
    }

    /// The rule every host had, pinned: the same name gives the same folder everywhere.
    #[test]
    fn a_name_becomes_the_same_folder_name_in_every_host() {
        assert_eq!(sanitize_name("My Peer"), "my-peer");
        assert_eq!(sanitize_name("  --Alice's Laptop!__ "), "alices-laptop");
        assert_eq!(sanitize_name("../../etc"), "etc");
        assert_eq!(sanitize_name("!!!"), "peer");
        assert_eq!(sanitize_name(""), "peer");
        assert_eq!(sanitize_name(&"x".repeat(40)).len(), 32);
        assert_eq!(sanitize_name("Ünïcode"), "ncode");
    }

    /// An explicit root wins; an empty one is unset.
    #[test]
    fn an_explicit_root_wins_and_an_empty_one_is_unset() {
        assert_eq!(data_root(Some(Path::new("/x/y"))), PathBuf::from("/x/y"));
        assert_eq!(data_root(Some(Path::new(""))), data_root(None));
    }

    /// Two peers with one label get two folders; the same peer gets its own folder back.
    #[test]
    fn a_taken_name_gets_a_suffix_and_a_peers_own_name_is_kept() {
        let (_t, f) = folders();
        let a = Keypair::generate();
        let b = Keypair::generate();
        let da = f.create(&a, Some("Home"), Some("host")).expect("a");
        let db = f.create(&b, Some("Home"), Some("host")).expect("b");
        assert_eq!(da.file_name().unwrap(), "home");
        assert_eq!(db.file_name().unwrap(), "home-2");
        assert_eq!(
            f.synthesize_name(&a.peer_id().to_string(), Some("Home")),
            "home"
        );
    }

    /// ⭐ **A7: delete touches only the host's own.** A folder holding the same identity under
    /// another tool's marker, or none, survives.
    #[test]
    fn delete_removes_only_a_folder_the_host_marked() {
        let (_t, f) = folders();
        let kp = Keypair::generate();
        let pid = kp.peer_id().to_string();
        let foreign = f.create(&kp, Some("cli"), None).expect("foreign");
        assert!(
            !f.delete(&pid, "host").expect("delete"),
            "nothing of ours to delete"
        );
        assert!(
            foreign.join(KEYPAIR).exists(),
            "a foreign folder must survive"
        );
        let ours = f.create(&kp, Some("ours"), Some("host")).expect("ours");
        assert!(f.delete(&pid, "host").expect("delete"));
        assert!(!ours.exists());
        assert!(foreign.join(KEYPAIR).exists());
    }

    /// Listing by owner never reads a foreign keypair; the store-wide count does not either.
    #[test]
    fn list_by_owner_adopts_only_marked_folders() {
        let (_t, f) = folders();
        f.create(&Keypair::generate(), Some("mine"), Some("host"))
            .unwrap();
        f.create(&Keypair::generate(), Some("theirs"), Some("other"))
            .unwrap();
        f.create(&Keypair::generate(), Some("nobody"), None)
            .unwrap();
        let names = |v: Vec<PeerFolder>| v.into_iter().map(|p| p.name).collect::<Vec<_>>();
        assert_eq!(names(f.list(Owner::Marked("host"))), ["mine"]);
        assert_eq!(
            names(f.list_not(Owner::Marked("host"))),
            ["nobody", "theirs"]
        );
        assert_eq!(f.count_not(Owner::Marked("host")), 2);
        assert_eq!(f.list(Owner::Any).len(), 3);
    }

    /// ⭐ **A label is data, not TOML.** A backslash, a quote and a newline round-trip, and the
    /// folder is still the host's afterwards (a hand-formatted file did not parse, so the peer
    /// stopped being adopted).
    #[test]
    fn a_label_with_a_backslash_or_a_newline_round_trips_and_stays_owned() {
        let (_t, f) = folders();
        let label = "C:\\peers \"home\"\nsecond line";
        let dir = f
            .create(&Keypair::generate(), Some(label), Some("host"))
            .unwrap();
        let cfg = read_config(&dir);
        assert_eq!(super::label(cfg.as_ref()).as_deref(), Some(label));
        assert_eq!(f.list(Owner::Marked("host")).len(), 1);
    }

    /// A write keeps every key it does not set: a host's flag survives the layout's own write.
    #[test]
    fn an_update_keeps_the_keys_it_does_not_set() {
        let (_t, f) = folders();
        let dir = f
            .create(&Keypair::generate(), Some("a"), Some("host"))
            .unwrap();
        update_config(&dir, |t| {
            t.insert("enabled".into(), toml::Value::Boolean(false));
        })
        .unwrap();
        update_config(&dir, |t| {
            t.insert(LABEL.into(), toml::Value::String("b".into()));
        })
        .unwrap();
        let cfg = read_config(&dir).unwrap();
        assert_eq!(cfg.get("enabled").and_then(|v| v.as_bool()), Some(false));
        assert_eq!(cfg.get(MANAGED_BY).and_then(|v| v.as_str()), Some("host"));
        assert_eq!(label(Some(&cfg)).as_deref(), Some("b"));
        assert_eq!(storage_backend(Some(&cfg)), "sqlite");
    }

    /// ⭐ **A7: create never adopts a folder that is not the host's.** A folder holding the same
    /// identity at the name `create` would choose, under another tool's marker or none, survives byte
    /// for byte and the call fails; under the host's own marker it is reused. Before, it was stamped
    /// with the host's marker, after which the host's `delete` removed it.
    #[test]
    fn create_refuses_a_folder_holding_the_identity_that_is_not_the_hosts() {
        let (_t, f) = folders();
        let kp = Keypair::generate();
        let pid = kp.peer_id().to_string();
        let snapshot = |dir: &Path| {
            let mut files: Vec<(String, Vec<u8>)> = std::fs::read_dir(dir)
                .unwrap()
                .flatten()
                .map(|e| {
                    let name = e.file_name().to_string_lossy().into_owned();
                    (name, std::fs::read(e.path()).unwrap())
                })
                .collect();
            files.sort();
            files
        };
        for (label, other) in [("theirs", Some("other")), ("nobodys", None)] {
            let foreign = f.create(&kp, Some(label), other).expect("foreign");
            let before = snapshot(&foreign);
            let err = f
                .create(&kp, Some(label), Some("host"))
                .expect_err("a folder that is not the host's is refused");
            assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
            assert_eq!(snapshot(&foreign), before, "left byte for byte");
            assert!(f.list(Owner::Marked("host")).is_empty());
            assert!(!f.delete(&pid, "host").expect("delete"));
            assert!(foreign.join(KEYPAIR).exists());
        }
        let ours = f.create(&kp, Some("ours"), Some("host")).expect("ours");
        assert_eq!(
            f.create(&kp, Some("ours"), Some("host")).expect("again"),
            ours,
            "the host's own folder is reused"
        );
    }

    /// A named peer is one folder per name; it is created, and the same name finds it again.
    #[test]
    fn a_named_peer_is_one_folder_per_name() {
        let (_t, f) = folders();
        let a = f.named("My Peer").unwrap();
        assert!(a.is_dir());
        assert_eq!(a, f.named("my-peer").unwrap());
        assert_eq!(a, f.peers_dir().join("my-peer"));
    }
}
