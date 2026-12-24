//! ⛔ **L-10: the peer's own state is outside every root** (DOMAIN-LOCAL-FILES
//! v1.6 draft §11c, a security ruling).
//!
//! §8.3 bounds a root from the outside. Nothing bounded it from the inside: a
//! root at `/` or at a home directory contains the peer's key material, its
//! store and its configuration, so `read` on that root is the peer's identity
//! and `write` reaches every tree path with no grant checked. A path that
//! resolves to that state, or beneath it, is refused by every operation exactly
//! as a path outside the root is (`403 path_traversal_rejected`, **naming no
//! reason**, so the refusal does not say where the state lives); a listing omits
//! it and a watch never reports it.
//!
//! ⛔ **Only the deployer knows where the state lives** — the kernel is handed a
//! keypair and stores, never the files they came from. So the handler is
//! constructed with an [`OwnState`], and an [`OwnState::Undetermined`] handler
//! configures no root at all: §11c's *"a peer that cannot determine where its
//! own state lives refuses to configure a root that could contain it"*, and an
//! unknown location could be inside any root.
//!
//! **The operator's keep-out list rides the same check** ([`OwnState::keep_out`],
//! [`OwnState::keep_out_named`]): paths, and file or directory names, that no
//! root serves on this host — a home's `.ssh`, a `*.pem`. L-10 bounds a root by
//! *name*, so a copy or a hard link of a secret under another name inside a root
//! is the owner's to keep out, and a name pattern is how an operator does that.
//! It is local configuration, not a wire setting; the operating system's own
//! account and sandbox limits are the layer beneath it.

use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

/// Where this peer's own state lives on disk: every file and directory it reads
/// or writes as itself — key material, store, configuration — and the same for
/// any other peer the host runs (§11c).
#[derive(Debug, Clone)]
pub enum OwnState {
    /// Nobody said. Every root is refused at configuration, and a mapping
    /// built some other way refuses every path ([`Self::contains`] is `true`).
    Undetermined,
    /// Declared. Nothing in it: this peer keeps nothing on disk
    /// ([`Self::nothing_on_disk`]) and the operator keeps nothing else out.
    At(Arc<Declared>),
}

/// What a declared peer keeps out of every root: its own state, the paths the
/// operator added, and the names the operator added.
#[derive(Debug, Clone, Default)]
pub struct Declared {
    /// The peer's state and the operator's paths, each canonical where it
    /// exists — judged alike, so the refusal never says which it was.
    paths: Vec<PathBuf>,
    /// Matched against every component of a candidate's canonical path.
    names: Vec<glob::Pattern>,
}

/// A keep-out name the operator gave is not a pattern. Refused rather than
/// skipped: a typo must not leave the file it meant to hide served.
#[derive(Debug, thiserror::Error)]
#[error("keep-out name {pattern:?} is not a glob pattern: {reason}")]
pub struct KeepOutPatternError {
    pub pattern: String,
    pub reason: String,
}

impl OwnState {
    /// The paths this peer's state lives at: directories (everything beneath
    /// is the state) or single files (a key, a store). Each is canonicalized
    /// where it exists, so a symlinked home does not let the state be reached
    /// by its other name; a path not yet created is absolutized.
    pub fn at<P: AsRef<Path>>(paths: impl IntoIterator<Item = P>) -> Self {
        OwnState::At(Arc::new(Declared {
            paths: paths.into_iter().map(|p| canonical(p.as_ref())).collect(),
            names: Vec::new(),
        }))
    }

    /// ⛔ **A SQLite store is four files**: the database and, beside it, its `-journal`, `-wal` and
    /// `-shm`, each holding the store's pages (go met it, its `-13-c` §3). Declare a store outside a
    /// declared directory by these, never by the database's path alone.
    pub fn sqlite_files(db: &Path) -> [PathBuf; 4] {
        let with = |suffix: &str| {
            let mut name = db.as_os_str().to_os_string();
            name.push(suffix);
            PathBuf::from(name)
        };
        [
            db.to_path_buf(),
            with("-journal"),
            with("-wal"),
            with("-shm"),
        ]
    }

    /// A peer whose key, store and configuration are all in memory: declared,
    /// with nothing on disk to keep out of a root.
    pub fn nothing_on_disk() -> Self {
        OwnState::At(Arc::new(Declared::default()))
    }

    /// The operator's paths kept out of every root as the state is: a path at
    /// or beneath one is refused, omitted from a listing and never watched.
    /// Canonicalized like the state. An [`Self::Undetermined`] peer already
    /// refuses everything and stays so.
    pub fn keep_out<P: AsRef<Path>>(self, paths: impl IntoIterator<Item = P>) -> Self {
        self.extend(|d| {
            d.paths
                .extend(paths.into_iter().map(|p| canonical(p.as_ref())))
        })
    }

    /// The operator's names kept out of every root: a glob (`*.pem`, `.ssh`)
    /// matched against **every component** of a candidate's canonical path, so
    /// a matching directory keeps out all beneath it, wherever it sits.
    pub fn keep_out_named<S: AsRef<str>>(
        self,
        names: impl IntoIterator<Item = S>,
    ) -> Result<Self, KeepOutPatternError> {
        let names = names
            .into_iter()
            .map(|n| {
                let n = n.as_ref();
                glob::Pattern::new(n).map_err(|e| KeepOutPatternError {
                    pattern: n.to_string(),
                    reason: e.msg.to_string(),
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(self.extend(|d| d.names.extend(names)))
    }

    fn extend(self, add: impl FnOnce(&mut Declared)) -> Self {
        match self {
            OwnState::Undetermined => OwnState::Undetermined,
            OwnState::At(d) => {
                let mut d = Arc::unwrap_or_clone(d);
                add(&mut d);
                OwnState::At(Arc::new(d))
            }
        }
    }

    /// Why no root can be configured, or `None` when roots can be.
    pub fn configuration_refusal(&self) -> Option<&'static str> {
        match self {
            OwnState::Undetermined => Some(
                "this peer has not declared where its own state lives, so it configures no \
                 root: one could contain its key, store or configuration (DOMAIN-LOCAL-FILES \
                 §11c, L-10)",
            ),
            OwnState::At(_) => None,
        }
    }

    /// ⛔ Whether `fs_path` is this peer's own state or beneath it — judged on
    /// the path's canonical form. **The leaf is not followed**: a link is read
    /// as a link (A14-1) on the roads that admit one, and every other road
    /// refuses a link anyway (§8.3), so the leaf's own name is what is judged.
    ///
    /// The operator's keep-out paths and names are judged here too, so every
    /// road that keeps the state out keeps them out (one predicate).
    pub fn contains(&self, fs_path: &Path) -> bool {
        let declared = match self {
            OwnState::Undetermined => return true,
            OwnState::At(declared) => declared,
        };
        if declared.paths.is_empty() && declared.names.is_empty() {
            return false;
        }
        let candidate = canonical_parent(fs_path);
        declared.paths.iter().any(|s| candidate.starts_with(s))
            || candidate.components().any(|c| match c {
                Component::Normal(name) => {
                    let name = name.to_string_lossy();
                    declared.names.iter().any(|p| p.matches(&name))
                }
                _ => false,
            })
    }
}

/// `p` canonicalized where it exists, else absolutized as given.
fn canonical(p: &Path) -> PathBuf {
    if let Ok(c) = p.canonicalize() {
        return c;
    }
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|c| c.join(p))
            .unwrap_or_else(|_| p.to_path_buf())
    }
}

/// `p` with its deepest existing ancestor ABOVE the leaf canonicalized and the
/// rest appended as written: a path not created yet (a `write`'s target) is
/// judged by where it would land, and the leaf itself is never followed.
fn canonical_parent(p: &Path) -> PathBuf {
    let Some(leaf) = p.file_name() else {
        return canonical(p);
    };
    let mut tail = vec![leaf.to_os_string()];
    let mut at = p.parent();
    while let Some(dir) = at {
        if let Ok(mut c) = dir.canonicalize() {
            for part in tail.iter().rev() {
                c.push(part);
            }
            return c;
        }
        match dir.file_name() {
            Some(name) => tail.push(name.to_os_string()),
            None => break,
        }
        at = dir.parent();
    }
    p.to_path_buf()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_beneath_a_declared_directory_is_its_state_and_a_sibling_is_not() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        std::fs::create_dir(&state).unwrap();
        std::fs::write(state.join("keypair"), b"k").unwrap();
        let own = OwnState::at([&state]);
        assert!(own.contains(&state));
        assert!(own.contains(&state.join("keypair")));
        assert!(
            own.contains(&state.join("not-yet").join("store.db")),
            "a path not created yet is judged by where it would land"
        );
        assert!(!own.contains(&dir.path().join("state-backup")));
        assert!(!own.contains(&dir.path().join("sibling.txt")));
    }

    #[cfg(unix)]
    #[test]
    fn the_state_reached_by_another_name_is_still_the_state() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        std::fs::create_dir_all(real.join("state")).unwrap();
        std::os::unix::fs::symlink(&real, dir.path().join("alias")).unwrap();
        // Declared by the alias, asked by the real name, and the reverse.
        let own = OwnState::at([dir.path().join("alias").join("state")]);
        assert!(own.contains(&real.join("state").join("keypair")));
        let own = OwnState::at([real.join("state")]);
        assert!(own.contains(&dir.path().join("alias").join("state").join("keypair")));
    }

    #[test]
    fn an_operator_keep_out_path_or_name_is_refused_as_the_state_is() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        std::fs::create_dir_all(home.join("share/deploy")).unwrap();
        let own = OwnState::nothing_on_disk()
            .keep_out([home.join(".ssh")])
            .keep_out_named(["*.pem", ".gnupg"])
            .unwrap();
        assert!(own.contains(&home.join(".ssh").join("id_ed25519")));
        assert!(
            own.contains(&home.join("share/deploy/server.pem")),
            "a name pattern catches a copy or a hard link wherever it sits"
        );
        assert!(
            own.contains(&home.join("share/.gnupg/pubring.kbx")),
            "a matching directory keeps out everything beneath it"
        );
        assert!(!own.contains(&home.join("share/deploy/server.pem.txt")));
        assert!(!own.contains(&home.join("share/notes.md")));
        assert!(!own.contains(&home.join(".ssh-notes")));
    }

    #[cfg(unix)]
    #[test]
    fn a_keep_out_name_is_judged_on_the_real_name_not_an_alias() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join(".ssh")).unwrap();
        std::fs::create_dir_all(dir.path().join("share")).unwrap();
        std::os::unix::fs::symlink(dir.path().join(".ssh"), dir.path().join("share/keys")).unwrap();
        let own = OwnState::nothing_on_disk()
            .keep_out_named([".ssh"])
            .unwrap();
        assert!(own.contains(&dir.path().join("share/keys/id_ed25519")));
    }

    #[test]
    fn a_keep_out_name_that_is_no_pattern_is_refused_and_undetermined_stays_so() {
        let err = OwnState::nothing_on_disk()
            .keep_out_named(["[unclosed"])
            .unwrap_err();
        assert_eq!(err.pattern, "[unclosed");
        let still = OwnState::Undetermined.keep_out(["/srv/x"]);
        assert!(still.configuration_refusal().is_some());
    }

    #[test]
    fn a_sqlite_store_declared_by_its_files_keeps_out_its_journal_wal_and_shm() {
        let own = OwnState::at(OwnState::sqlite_files(Path::new(
            "/data/elsewhere/store.db",
        )));
        for f in [
            "store.db",
            "store.db-journal",
            "store.db-wal",
            "store.db-shm",
        ] {
            assert!(own.contains(&Path::new("/data/elsewhere").join(f)), "{f}");
        }
        assert!(!own.contains(Path::new("/data/elsewhere/store.db.bak")));
    }

    #[test]
    fn undetermined_contains_everything_and_nothing_on_disk_contains_nothing() {
        assert!(OwnState::Undetermined.contains(Path::new("/srv/x")));
        assert!(OwnState::Undetermined.configuration_refusal().is_some());
        assert!(!OwnState::nothing_on_disk().contains(Path::new("/srv/x")));
        assert!(OwnState::nothing_on_disk()
            .configuration_refusal()
            .is_none());
    }
}
