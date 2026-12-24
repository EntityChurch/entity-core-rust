//! Persistence — on-disk peer storage for the Godot binding (app layer).
//!
//! Spec layout per `GUIDE-PERSISTENCE.md` §1 / `SDK-OPERATIONS.md` §15:
//! ```text
//! {data_root}/peers/{name}/
//!   ├── keypair      ← restored at startup (created on first boot)
//!   ├── config.toml  ← storage_backend, label
//!   └── store.db     ← SQLite tree (when storage_backend = "sqlite")
//! ```
//!
//! ⭐ **The layout is the SDK's** (`entity_sdk::peer_folders`, `-09-h` step 2, A7): the root, the
//! name rule and `config.toml` are the same code the desktop peer runs. What is Godot's here is the
//! single named peer: the peer is indexed by the name GDScript passes, so the same name is the same
//! folder and the same identity across runs (`GUIDE-PERSISTENCE.md` §1.2).
//!
//! `data_root` resolution (first hit wins): the explicit `data_dir` passed by GDScript (the app sets
//! it to `ProjectSettings.globalize_path("user://entity")`, so `user://` resolution stays in
//! GDScript) · `ENTITY_DATA_DIR` · the home directory's `.entity` · `./.entity`.

#![cfg(not(target_arch = "wasm32"))]

use std::path::{Path, PathBuf};

use entity_crypto::Keypair;
use entity_sdk::peer_folders::{self, PeerFolders};

/// Resolve the configuration root. See module docs for precedence.
pub fn resolve_data_root(explicit: Option<&str>) -> PathBuf {
    peer_folders::data_root(explicit.map(Path::new))
}

/// `{data_root}/peers/{sanitized name}`. Creates the directory tree.
pub fn peer_dir(data_root: &Path, name: &str) -> std::io::Result<PathBuf> {
    PeerFolders::at(data_root).named(name)
}

/// What this binding reads from `config.toml`; every other key is kept on write (the label is
/// written, and read back by any host through `peer_folders::label`).
pub struct PeerConfigFile {
    pub storage_backend: String,
}

pub fn read_config(dir: &Path) -> PeerConfigFile {
    let cfg = peer_folders::read_config(dir);
    PeerConfigFile {
        storage_backend: peer_folders::storage_backend(cfg.as_ref()).to_string(),
    }
}

/// Record the label, and `storage_backend = "sqlite"` when the file names no backend. **Every other
/// key is kept**, and a backend the person chose is not overwritten.
pub fn write_config(dir: &Path, label: Option<&str>) -> std::io::Result<()> {
    peer_folders::update_config(dir, |t| {
        t.entry(peer_folders::STORAGE_BACKEND)
            .or_insert_with(|| peer_folders::Value::String("sqlite".into()));
        match label.filter(|l| !l.is_empty()) {
            Some(l) => t.insert(
                peer_folders::LABEL.into(),
                peer_folders::Value::String(l.into()),
            ),
            None => t.remove(peer_folders::LABEL),
        };
    })
}

/// Load the peer's keypair from `{dir}/keypair`, creating + persisting a
/// fresh one on first boot. This is the identity-restore step of the
/// `GUIDE-PERSISTENCE.md` startup contract: same name → same peer_id
/// across runs.
pub fn load_or_create_keypair(dir: &Path) -> Result<Keypair, String> {
    let kp_path = dir.join(peer_folders::KEYPAIR);
    if kp_path.exists() {
        Keypair::load_from_file(&kp_path)
            .map_err(|e| format!("keypair load failed ({:?}): {}", kp_path, e))
    } else {
        let kp = Keypair::generate();
        kp.save_to_file(&kp_path)
            .map_err(|e| format!("keypair save failed ({:?}): {}", kp_path, e))?;
        Ok(kp)
    }
}

/// SQLite tree path for a peer dir, honoring `storage_backend`.
/// `None` when the config selects a non-sqlite backend.
pub fn store_db_path(dir: &Path, storage_backend: &str) -> Option<PathBuf> {
    if storage_backend == "sqlite" {
        Some(dir.join(peer_folders::STORE))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The name rule is the SDK's: the folder Godot opens for a name is the one every host opens.
    #[test]
    fn a_name_opens_the_sdks_folder_for_it() {
        let tmp = std::env::temp_dir().join(format!("ecg-name-{}", std::process::id()));
        let dir = peer_dir(&tmp, "My Peer").unwrap();
        assert_eq!(
            dir,
            tmp.join("peers")
                .join(peer_folders::sanitize_name("My Peer"))
        );
        assert_eq!(dir, tmp.join("peers/my-peer"));
        std::fs::remove_dir_all(&tmp).ok();
    }

    /// ⭐ **A boot keeps what it does not own** (A7): the config written on every boot used to be
    /// formatted whole, erasing any other key and any backend the person had chosen.
    #[test]
    fn a_boot_keeps_other_keys_and_the_chosen_backend() {
        let tmp = std::env::temp_dir().join(format!("ecg-keep-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(
            tmp.join("config.toml"),
            "storage_backend = \"memory\"\nlisten_addr = \"0.0.0.0:9000\"\n",
        )
        .unwrap();
        write_config(&tmp, Some("Net")).unwrap();
        let body = std::fs::read_to_string(tmp.join("config.toml")).unwrap();
        assert!(
            body.contains("listen_addr"),
            "another key must survive a boot: {body}"
        );
        let cfg = read_config(&tmp);
        assert_eq!(cfg.storage_backend, "memory");
        assert_eq!(
            peer_folders::label(peer_folders::read_config(&tmp).as_ref()).as_deref(),
            Some("Net")
        );
        std::fs::remove_dir_all(&tmp).ok();
    }

    #[test]
    fn config_round_trip_and_tolerates_unknown_keys() {
        let tmp = std::env::temp_dir().join(format!("ecg-cfg-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        write_config(&tmp, Some("Net \"Main\"")).unwrap();
        // Inject a future/unknown key — must not break parsing.
        let mut body = std::fs::read_to_string(tmp.join("config.toml")).unwrap();
        body.push_str("future_key = \"ignored\"\n");
        std::fs::write(tmp.join("config.toml"), body).unwrap();

        let cfg = read_config(&tmp);
        assert_eq!(cfg.storage_backend, "sqlite");
        assert_eq!(
            peer_folders::label(peer_folders::read_config(&tmp).as_ref()).as_deref(),
            Some("Net \"Main\"")
        );
        assert_eq!(
            store_db_path(&tmp, &cfg.storage_backend),
            Some(tmp.join("store.db"))
        );
        std::fs::remove_dir_all(&tmp).ok();
    }

    #[test]
    fn keypair_persists_same_id_across_calls() {
        let tmp = std::env::temp_dir().join(format!("ecg-kp-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let a = load_or_create_keypair(&tmp).unwrap();
        let b = load_or_create_keypair(&tmp).unwrap();
        assert_eq!(a.peer_id().to_string(), b.peer_id().to_string());
        std::fs::remove_dir_all(&tmp).ok();
    }

    #[test]
    fn data_root_precedence() {
        assert_eq!(
            resolve_data_root(Some("/explicit/path")),
            PathBuf::from("/explicit/path")
        );
        // Empty explicit falls through.
        assert_ne!(resolve_data_root(Some("")), PathBuf::from(""));
    }
}
