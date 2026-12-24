//! ⭐⭐ **The mark: which declarations `keep` wrote** (keeping §9.4, `KEEP-ONE-7`; browser-rust `B-408`).
//!
//! A reader arms a declaration only when the keeper holds its content hash here. `keep` sets the mark,
//! `drop` releases it, and **no tree `put` reaches it**: it is held outside the tree. A binding in the
//! tree, signed or not, is not a mark, because after `drop` a caller with `put` on the path re-binds the
//! dropped record and whatever stood beside it (a replay, §9.4).
//!
//! **Across a restart** the marks are what the host's [`MarkStore`] kept. With none, they are in memory
//! only, so after a restart **no declaration arms until it is kept again** ([`unarmed`] lists them, so
//! a status can say so). That is fail-closed: a host re-marks from nothing it cannot trust.
//!
//! One set per keeper, by peer id, shared by the handler that sets it and every kind that reads it.
//!
//! [`unarmed`]: crate::unarmed

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, OnceLock};

use entity_hash::Hash;

/// ⭐ **Where a host keeps its marks across a restart**, outside the tree. `load` once at install;
/// `save` the whole set on every change, and the change stands only once it answers `Ok`.
pub trait MarkStore: Send + Sync {
    fn load(&self) -> Result<Vec<Hash>, String>;
    fn save(&self, marks: &[Hash]) -> Result<(), String>;
}

/// One keeper's marks.
#[derive(Clone, Default)]
pub struct Marks {
    inner: Arc<Mutex<Inner>>,
}

#[derive(Default)]
struct Inner {
    held: HashSet<Hash>,
    store: Option<Arc<dyn MarkStore>>,
}

impl Marks {
    /// Does the keeper hold the mark for this declaration?
    pub fn holds(&self, declaration: &Hash) -> bool {
        self.inner.lock().unwrap().held.contains(declaration)
    }

    /// Mark `new`, and release `old` in the same change (a keep that replaced a declaration).
    pub(crate) fn set(&self, new: Hash, old: Option<Hash>) -> Result<(), String> {
        self.change(|held| {
            if let Some(old) = old {
                held.remove(&old);
            }
            held.insert(new);
        })
    }

    /// Release the mark: from here on the declaration arms nothing.
    pub(crate) fn release(&self, declaration: &Hash) -> Result<(), String> {
        self.change(|held| {
            held.remove(declaration);
        })
    }

    fn change(&self, f: impl FnOnce(&mut HashSet<Hash>)) -> Result<(), String> {
        let mut inner = self.inner.lock().unwrap();
        let mut next = inner.held.clone();
        f(&mut next);
        if let Some(store) = &inner.store {
            store.save(&next.iter().copied().collect::<Vec<_>>())?;
        }
        inner.held = next;
        Ok(())
    }

    /// Adopt `store`, and every mark it kept.
    pub(crate) fn attach(&self, store: Arc<dyn MarkStore>) -> Result<(), String> {
        let loaded = store.load()?;
        let mut inner = self.inner.lock().unwrap();
        inner.held.extend(loaded);
        inner.store = Some(store);
        Ok(())
    }
}

/// The marks of the keeper `peer_id`: one set per keeper in this process.
pub fn of(peer_id: &str) -> Marks {
    static ALL: OnceLock<Mutex<HashMap<String, Marks>>> = OnceLock::new();
    ALL.get_or_init(Default::default)
        .lock()
        .unwrap()
        .entry(peer_id.to_string())
        .or_default()
        .clone()
}

/// ⭐ **Marks kept in one file**, a hex hash a line, written whole to a sibling and renamed over it.
/// What a native host gives [`crate::install_on`] so its keeps survive a restart.
#[cfg(not(target_arch = "wasm32"))]
pub struct FileMarks {
    pub path: std::path::PathBuf,
}

#[cfg(not(target_arch = "wasm32"))]
impl MarkStore for FileMarks {
    fn load(&self) -> Result<Vec<Hash>, String> {
        let text = match std::fs::read_to_string(&self.path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(format!("{}: {e}", self.path.display())),
        };
        text.lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(|l| {
                entity_sdk_records::entity_ref::hash_from_hex(l)
                    .ok_or_else(|| format!("{}: `{l}` is not a hash", self.path.display()))
            })
            .collect()
    }

    fn save(&self, marks: &[Hash]) -> Result<(), String> {
        let mut lines: Vec<String> = marks.iter().map(|h| h.to_hex()).collect();
        lines.sort();
        let body: String = lines.into_iter().map(|l| l + "\n").collect();
        let tmp = self.path.with_extension("tmp");
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        std::fs::write(&tmp, body).map_err(|e| format!("{}: {e}", tmp.display()))?;
        std::fs::rename(&tmp, &self.path).map_err(|e| format!("{}: {e}", self.path.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A host's file keeps its marks across a restart, and a change stands only once it is saved.
    #[test]
    fn marks_kept_in_a_file_survive_a_restart() {
        let dir = std::env::temp_dir().join(format!("keep-marks-{}", std::process::id()));
        let path = dir.join("marks");
        let (a, b) = (Hash::compute("t", b"a"), Hash::compute("t", b"b"));
        let first = Marks::default();
        first
            .attach(Arc::new(FileMarks { path: path.clone() }))
            .unwrap();
        first.set(a, None).unwrap();
        first.set(b, None).unwrap();
        first.release(&a).unwrap();

        let restarted = Marks::default();
        assert!(!restarted.holds(&b), "in memory, nothing survives");
        restarted.attach(Arc::new(FileMarks { path })).unwrap();
        assert!(restarted.holds(&b));
        assert!(!restarted.holds(&a), "a released mark stays released");
        let _ = std::fs::remove_dir_all(dir);
    }
}
