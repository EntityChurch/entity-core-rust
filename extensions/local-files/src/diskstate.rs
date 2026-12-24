//! §5.6's disk-state record, one per root, and what an enumeration reads beside it before it
//! unbinds anything (§6.4).
//!
//! **The record** is this peer's own state: local, never on a bound entity, never under a root's
//! prefix or a prefix a sync grant covers. It is bound at
//! `system/config/host/filesystem/watch/{root}/disk-state` through this handler's own grant,
//! beside the watcher state, and holds what §5.6 names: the root's identity (§2.5), each pending
//! reverse write with what the disk held when it became pending, the last refusal, each name
//! collision and each name that is not UTF-8 (§8.5a), and each path surfaced as a conflict.
//! ⛔ **It is bounded and never evicts**: at [`RECORD_BOUND`] entries the root's watcher reports
//! `"error"` and the root stops reconciling — a dropped pending write would read as *no pending
//! write*, which is the deletion the record exists to prevent.
//! ⛔ **An entry a batch adds is its own record** ([`entry_path`]): each pending write and each
//! conflict is bound beneath the head, so a change writes that entry and no other. One entity
//! rewritten whole at every change was quadratic in a pull, and history kept every copy (go
//! `-20-j`: 10.2 MB stored for a 300-file pull whose files were 0.3 MB). *"Where the record is
//! stored is the implementation's"* (§5.6).
//!
//! **Beside it:** which entity this peer saw on its own disk at each path — bound there by the
//! watcher from the disk, or written there by a reverse write that landed. ⛔ An enumeration
//! unbinds a path only if the entity bound there is the one seen on disk: a binding whose write
//! never reached the disk was never seen there, and its absence is no deletion. ⛔ **It survives
//! a start** (A15-1): kept in the root's own state at [`crate::config::SEEN_FILE`]
//! ([`RootDisk::keep_seen`]), so a start reconciles a change it missed while down (A14-2) rather
//! than indexing the old disk bytes over it. And the current hold (§6.4), in memory.
//!
//! **And what each pending write waits for** ([`RootDisk::await_hashes`]): the hashes of its blob
//! and chunks not yet held and admitted for its writer, so an arrival ([`DiskStates::note_arrived`])
//! finds the writes it holds up without reading any other. In memory, like the writer it is
//! judged for: an entry restored after a restart awaits nothing (A10-4 as corrected).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use ciborium::Value;
use entity_ecf::{text, to_ecf, ValueExt};
use entity_entity::Entity;
use entity_hash::Hash;
use entity_store::{ContentStore, LocationIndex};

use crate::types::{decode_hash_record, hash_to_record, value_to_u64};
use crate::writes::TreeWrites;

/// What §5.6's record may hold, per root, before its watcher stops: pending writes, collisions,
/// names that are not UTF-8 and conflicts together.
pub(crate) const RECORD_BOUND: usize = 10_000;

/// A15-1: how soon a change to what this peer saw on a root's disk is kept there. *"How often it
/// is written is the host's"*: a record older than the disk is read as a change (A14-2), so a
/// stop inside this window loses no write, only the evidence for the newest.
pub(crate) const SEEN_WRITE_EVERY: Duration = Duration::from_millis(500);

/// Where a root's record is bound, beneath its watcher state.
pub(crate) fn disk_state_path(peer_id: &str, root: &str) -> String {
    format!(
        "{}/disk-state",
        crate::handler::watcher_config_path(peer_id, root)
    )
}

/// The kinds of entry kept one record each, beneath the head at [`disk_state_path`].
pub(crate) const PENDING_ENTRIES: &str = "pending";
pub(crate) const CONFLICT_ENTRIES: &str = "conflict";

/// Where `bare`'s entry of `kind` is bound: one segment per path, whatever the path holds.
pub(crate) fn entry_path(head: &str, kind: &str, bare: &str) -> String {
    use sha2::Digest;
    let sum = sha2::Sha256::digest(bare.as_bytes());
    let key: String = sum.iter().map(|x| format!("{x:02x}")).collect();
    format!("{head}/{kind}/{key}")
}

fn pending_row(path: &str, p: &PendingWrite) -> Value {
    let mut row = vec![
        (text("path"), text(path.to_string())),
        (text("entity"), hash_to_record(&p.entity)),
    ];
    if let Some(d) = p.disk {
        row.push((text("disk"), hash_to_record(&d)));
    }
    Value::Map(row)
}

fn pending_from_row(row: &Value) -> Option<(String, PendingWrite)> {
    let path = row.get("path")?.as_text()?.to_string();
    let entity = decode_hash_record(row.get("entity")?).ok()?;
    let disk = row.get("disk").and_then(|h| decode_hash_record(h).ok());
    Some((path, PendingWrite { entity, disk }))
}

fn conflict_row(path: &str) -> Value {
    Value::Map(vec![(text("path"), text(path.to_string()))])
}

/// One pending reverse write (§5.3): the entity the tree holds at the path, and what the disk
/// held there when the write became pending — `None` absent, else the blob of its bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PendingWrite {
    pub(crate) entity: Hash,
    pub(crate) disk: Option<Hash>,
}

/// The last refusal by the filesystem (§5.3, §6.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Refusal {
    pub(crate) path: String,
    pub(crate) code: String,
    pub(crate) at_ms: u64,
}

/// §8.5a: one bound name two disk entries hold. `bound` is the disk-relative path the name is
/// bound for — the entry indexed first; `others` are kept on the disk, not bound.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Collision {
    pub(crate) bound: String,
    pub(crate) others: Vec<String>,
}

/// The persisted part (§5.6).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct DiskRecord {
    pub(crate) identity: Option<String>,
    /// By bare tree path.
    pub(crate) pending: BTreeMap<String, PendingWrite>,
    pub(crate) last_refusal: Option<Refusal>,
    /// By bound tree-relative name.
    pub(crate) collisions: BTreeMap<String, Collision>,
    /// Disk-relative names, as bytes.
    pub(crate) not_utf8: BTreeSet<Vec<u8>>,
    /// Bare tree paths surfaced as conflicts (§5.4, §5.6's last bullet).
    pub(crate) conflicts: BTreeSet<String>,
}

impl DiskRecord {
    fn entries(&self) -> usize {
        self.pending.len() + self.collisions.len() + self.not_utf8.len() + self.conflicts.len()
    }

    fn to_value(&self) -> Value {
        let mut m: Vec<(Value, Value)> = Vec::new();
        if let Some(id) = &self.identity {
            m.push((text("identity"), text(id.clone())));
        }
        if !self.pending.is_empty() {
            let rows = self
                .pending
                .iter()
                .map(|(path, p)| pending_row(path, p))
                .collect();
            m.push((text("pending"), Value::Array(rows)));
        }
        if let Some(r) = &self.last_refusal {
            m.push((
                text("last_refusal"),
                Value::Map(vec![
                    (text("path"), text(r.path.clone())),
                    (text("code"), text(r.code.clone())),
                    (text("at_ms"), Value::Integer(r.at_ms.into())),
                ]),
            ));
        }
        if !self.collisions.is_empty() {
            let rows = self
                .collisions
                .iter()
                .map(|(name, c)| {
                    Value::Map(vec![
                        (text("name"), text(name.clone())),
                        (text("bound"), text(c.bound.clone())),
                        (
                            text("others"),
                            Value::Array(c.others.iter().map(|o| text(o.clone())).collect()),
                        ),
                    ])
                })
                .collect();
            m.push((text("collisions"), Value::Array(rows)));
        }
        if !self.not_utf8.is_empty() {
            let rows = self
                .not_utf8
                .iter()
                .map(|b| Value::Bytes(b.clone()))
                .collect();
            m.push((text("not_utf8"), Value::Array(rows)));
        }
        if !self.conflicts.is_empty() {
            let rows = self.conflicts.iter().map(|c| text(c.clone())).collect();
            m.push((text("conflicts"), Value::Array(rows)));
        }
        Value::Map(m)
    }

    /// The head: everything but the entries kept one record each.
    fn head(&self) -> Self {
        DiskRecord {
            identity: self.identity.clone(),
            pending: BTreeMap::new(),
            last_refusal: self.last_refusal.clone(),
            collisions: self.collisions.clone(),
            not_utf8: self.not_utf8.clone(),
            conflicts: BTreeSet::new(),
        }
    }

    /// A record this handler wrote. A member that does not decode is dropped and the rest kept:
    /// the record is local state, and a partial one is better than none.
    fn from_value(v: &Value) -> Self {
        let txt = |v: &Value, k: &str| v.get(k).and_then(|x| x.as_text().map(str::to_string));
        let arr = |k: &str| match v.get(k) {
            Some(Value::Array(a)) => a.clone(),
            _ => Vec::new(),
        };
        let mut out = DiskRecord {
            identity: txt(v, "identity"),
            ..Default::default()
        };
        for row in arr("pending") {
            if let Some((path, p)) = pending_from_row(&row) {
                out.pending.insert(path, p);
            }
        }
        if let Some(r) = v.get("last_refusal") {
            if let (Some(path), Some(code)) = (txt(r, "path"), txt(r, "code")) {
                let at_ms = r.get("at_ms").and_then(value_to_u64).unwrap_or(0);
                out.last_refusal = Some(Refusal { path, code, at_ms });
            }
        }
        for row in arr("collisions") {
            let (Some(name), Some(bound)) = (txt(&row, "name"), txt(&row, "bound")) else {
                continue;
            };
            let others = match row.get("others") {
                Some(Value::Array(a)) => a
                    .iter()
                    .filter_map(|o| o.as_text().map(str::to_string))
                    .collect(),
                _ => Vec::new(),
            };
            out.collisions.insert(name, Collision { bound, others });
        }
        for b in arr("not_utf8") {
            if let Value::Bytes(b) = b {
                out.not_utf8.insert(b);
            }
        }
        for c in arr("conflicts") {
            if let Some(c) = c.as_text() {
                out.conflicts.insert(c.to_string());
            }
        }
        out
    }
}

/// A held enumeration (§6.4): its identifier, the key of the set it holds, and what it holds.
#[derive(Debug, Clone)]
pub(crate) struct Held {
    pub(crate) id: String,
    pub(crate) key: String,
    pub(crate) entries: Vec<(String, Hash)>,
}

/// §6.4: the same paths each bound to the same entity are the same set.
pub(crate) fn held_key(entries: &[(String, Hash)]) -> String {
    let mut lines: Vec<String> = entries
        .iter()
        .map(|(p, h)| format!("{p}\u{0}{}", h.to_hex()))
        .collect();
    lines.sort();
    use sha2::Digest;
    let sum = sha2::Sha256::digest(lines.join("\n").as_bytes());
    sum.iter().map(|x| format!("{x:02x}")).collect()
}

/// An identifier this handler has never written for this watcher: 128 random bits.
pub(crate) fn new_hold_id() -> String {
    let b: [u8; 16] = rand::random();
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[derive(Default)]
struct RootState {
    record: DiskRecord,
    loaded: bool,
    evidence: HashMap<String, Hash>,
    /// A15-1: where the evidence is kept on the disk and the tree prefix its names are relative
    /// to, once [`RootDisk::keep_seen`] has read it; and whether it changed since last kept.
    seen_file: Option<(PathBuf, String)>,
    seen_dirty: bool,
    held: Option<Held>,
    /// §6.4: a root whose identity changed binds and unbinds nothing until its configuration
    /// is written again.
    halted: bool,
    /// The writer of each pending write, so a retry can admit its blob for that writer
    /// (binding-admission §16.1). In memory: after a restart a pending write has no writer,
    /// stays pending, and is visible as such.
    writers: HashMap<String, entity_handler::WriterSnapshot>,
    /// What each pending write waits for, and the reverse: which pending writes a hash holds
    /// up. Kept together, under this lock, so neither outlives the other.
    awaiting: HashMap<String, HashSet<Hash>>,
    awaited_by: HashMap<Hash, HashSet<String>>,
}

impl RootState {
    /// `bare` waits for nothing any more.
    fn unawait(&mut self, bare: &str) {
        for h in self.awaiting.remove(bare).unwrap_or_default() {
            if let Some(paths) = self.awaited_by.get_mut(&h) {
                paths.remove(bare);
                if paths.is_empty() {
                    self.awaited_by.remove(&h);
                }
            }
        }
    }
}

/// Where a root's record is read and written: this handler's own road.
#[derive(Clone)]
pub(crate) struct Persist {
    pub(crate) content_store: Arc<dyn ContentStore>,
    pub(crate) index: Arc<dyn LocationIndex>,
    pub(crate) writes: TreeWrites,
    pub(crate) path: String,
}

/// One root's disk state: the record, the evidence, the hold.
#[derive(Default)]
pub struct RootDisk {
    state: Mutex<RootState>,
    persist: OnceLock<Persist>,
    /// One write of the record at a time, each of what the state holds when it runs: two writes
    /// of one entry never land in the reverse of the order they were read.
    writing: tokio::sync::Mutex<()>,
}

impl std::fmt::Debug for RootDisk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RootDisk").finish_non_exhaustive()
    }
}

/// What the identity check found (§2.5, §6.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Identity {
    /// The directory is the one recorded (or none was recorded, and this one now is).
    Same,
    /// Another directory is at the root's path.
    Changed,
    /// The root could not be read, or the platform gives no identity: left to the walk.
    Unknown,
}

/// Either the record took the entry, or it is full (§5.6: never evict).
pub(crate) type Recorded = Result<(), RecordFull>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RecordFull;

impl RootDisk {
    pub(crate) fn attach(&self, persist: Persist) {
        let _ = self.persist.set(persist);
    }

    /// Read the record from the tree once. A record that cannot be read is an `Err`, and nothing
    /// that reads it proceeds as if it were empty.
    pub(crate) async fn load(&self) -> Result<(), String> {
        if self.state.lock().unwrap().loaded {
            return Ok(());
        }
        let Some(p) = self.persist.get() else {
            self.state.lock().unwrap().loaded = true;
            return Ok(());
        };
        let record = match p
            .index
            .lookup(&p.path)
            .await
            .map_err(|e| format!("disk-state record: {e}"))?
        {
            None => DiskRecord::default(),
            Some(h) => match p
                .content_store
                .load(&h)
                .await
                .map_err(|e| format!("disk-state record: {e}"))?
            {
                Some(ent) => ciborium::from_reader::<Value, _>(ent.data.as_slice())
                    .map(|v| DiskRecord::from_value(&v))
                    .unwrap_or_default(),
                None => DiskRecord::default(),
            },
        };
        let mut record = record;
        // A head written before the split carries its entries inline: they are kept one record
        // each from here, and the head is written without them.
        let inline: Vec<String> = record.pending.keys().cloned().collect();
        let inline_conflicts: Vec<String> = record.conflicts.iter().cloned().collect();
        for (kind, entry) in [(PENDING_ENTRIES, true), (CONFLICT_ENTRIES, false)] {
            let prefix = format!("{}/{kind}/", p.path);
            for e in entity_store::scan_all(p.index.as_ref(), &prefix)
                .await
                .map_err(|e| format!("disk-state record: {e}"))?
            {
                let Some(ent) = p
                    .content_store
                    .load(&e.hash)
                    .await
                    .map_err(|e| format!("disk-state record: {e}"))?
                else {
                    continue;
                };
                let Ok(v) = ciborium::from_reader::<Value, _>(ent.data.as_slice()) else {
                    continue;
                };
                if entry {
                    if let Some((path, w)) = pending_from_row(&v) {
                        record.pending.insert(path, w);
                    }
                } else if let Some(path) = v.get("path").and_then(|x| x.as_text()) {
                    record.conflicts.insert(path.to_string());
                }
            }
        }
        {
            let mut s = self.state.lock().unwrap();
            if s.loaded {
                return Ok(());
            }
            s.record = record;
            s.loaded = true;
        }
        if !inline.is_empty() || !inline_conflicts.is_empty() {
            for bare in &inline {
                self.write_pending(bare).await;
            }
            for bare in &inline_conflicts {
                self.write_conflict(bare).await;
            }
            self.save().await;
        }
        Ok(())
    }

    /// Write the record as it stands. A record not written is logged: the in-memory one still
    /// governs this session, and the next change writes it again.
    pub(crate) async fn save(&self) {
        let Some(p) = self.persist.get() else { return };
        let _one = self.writing.lock().await;
        let value = self.state.lock().unwrap().record.head().to_value();
        let written = async {
            let entity = Entity::new("primitive/any", to_ecf(&value)).map_err(|e| e.to_string())?;
            let h = p
                .content_store
                .put(entity)
                .map_err(|e| format!("store: {e}"))?;
            p.writes
                .bind(&p.path, h)
                .await
                .map_err(|_| "the binding was refused".to_string())
        }
        .await;
        if let Err(e) = written {
            tracing::warn!(path = %p.path, error = %e, "host-filesystem: the disk-state record was not written");
        }
    }

    /// Write `bare`'s pending entry as it stands: bound if pending, unbound if not.
    async fn write_pending(&self, bare: &str) {
        let Some(p) = self.persist.get() else { return };
        let _one = self.writing.lock().await;
        let row = self
            .state
            .lock()
            .unwrap()
            .record
            .pending
            .get(bare)
            .map(|w| pending_row(bare, w));
        self.write_entry(p, &entry_path(&p.path, PENDING_ENTRIES, bare), row)
            .await;
    }

    /// Write `bare`'s conflict entry. A conflict is never cleared here, so it is only bound.
    async fn write_conflict(&self, bare: &str) {
        let Some(p) = self.persist.get() else { return };
        let _one = self.writing.lock().await;
        self.write_entry(
            p,
            &entry_path(&p.path, CONFLICT_ENTRIES, bare),
            Some(conflict_row(bare)),
        )
        .await;
    }

    /// Bind `row` at `path`, or unbind `path` when there is none. Not written is logged, as
    /// [`Self::save`] logs it.
    async fn write_entry(&self, p: &Persist, path: &str, row: Option<Value>) {
        let written = async {
            match row {
                Some(v) => {
                    let entity =
                        Entity::new("primitive/any", to_ecf(&v)).map_err(|e| e.to_string())?;
                    let h = p
                        .content_store
                        .put(entity)
                        .map_err(|e| format!("store: {e}"))?;
                    p.writes.bind(path, h).await
                }
                None => match p.index.lookup(path).await.map_err(|e| e.to_string())? {
                    None => Ok(()),
                    Some(_) => p.writes.unbind(path).await,
                },
            }
            .map_err(|_| "the binding was refused".to_string())
        }
        .await;
        if let Err(e) = written {
            tracing::warn!(path = %path, error = %e, "host-filesystem: a disk-state entry was not written");
        }
    }

    pub(crate) fn full(&self) -> bool {
        self.state.lock().unwrap().record.entries() >= RECORD_BOUND
    }

    // --- identity (§2.5, §6.4) ---

    /// §2.5: the owner writing the root's configuration records its identity anew, and ends a
    /// halt.
    pub(crate) async fn record_identity(&self, fs_root: &Path) {
        let id = root_identity(fs_root).ok();
        {
            let mut s = self.state.lock().unwrap();
            s.record.identity = id;
            s.halted = false;
            s.loaded = true;
        }
        self.save().await;
    }

    /// §6.4: read the identity again and compare it with the one recorded. None recorded yet
    /// records this one. A change halts the root.
    pub(crate) async fn check_identity(&self, fs_root: &Path) -> Identity {
        let Ok(now) = root_identity(fs_root) else {
            return Identity::Unknown;
        };
        let changed = {
            let mut s = self.state.lock().unwrap();
            match &s.record.identity {
                None => {
                    s.record.identity = Some(now);
                    false
                }
                Some(was) if *was == now => {
                    s.halted = false;
                    return Identity::Same;
                }
                Some(_) => {
                    s.halted = true;
                    true
                }
            }
        };
        if changed {
            return Identity::Changed;
        }
        self.save().await;
        Identity::Same
    }

    pub(crate) fn halted(&self) -> bool {
        self.state.lock().unwrap().halted
    }

    // --- evidence (§6.4) ---

    pub(crate) fn saw(&self, bare: &str, h: Hash) {
        let mut s = self.state.lock().unwrap();
        if s.evidence.insert(bare.to_string(), h) != Some(h) {
            s.seen_dirty = true;
        }
    }

    pub(crate) fn forget(&self, bare: &str) {
        let mut s = self.state.lock().unwrap();
        if s.evidence.remove(bare).is_some() {
            s.seen_dirty = true;
        }
    }

    /// ⛔ **A15-1: what this peer last saw on its disk survives a start.** Read what the root kept
    /// at [`crate::config::SEEN_FILE`] once, under what this process saw since (newer), and keep
    /// it from now on: a task writes it within [`SEEN_WRITE_EVERY`] of a change, and ends with this
    /// root's state. `true` when there is evidence a start may reconcile against: a record was
    /// read, or this process already keeps one. Call it only for a writable root whose identity
    /// is the recorded one: a read-only root keeps none, and another directory's record is not
    /// this root's.
    pub(crate) fn keep_seen(self: &Arc<Self>, fs_root: &Path, prefix: &str) -> bool {
        let file = fs_root.join(crate::config::SEEN_FILE);
        if self.state.lock().unwrap().seen_file.is_some() {
            return true;
        }
        let kept: Vec<(String, Hash)> = match std::fs::read(&file) {
            Ok(bytes) => match ciborium::from_reader::<Value, _>(bytes.as_slice()) {
                Ok(Value::Map(rows)) => rows
                    .iter()
                    .filter_map(|(k, v)| {
                        Some((
                            format!("{prefix}{}", k.as_text()?),
                            decode_hash_record(v).ok()?,
                        ))
                    })
                    .collect(),
                _ => {
                    tracing::warn!(file = %file.display(), "host-filesystem: what this peer last saw on the disk did not decode; the start reconciles nothing (A15-1)");
                    Vec::new()
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => {
                tracing::warn!(file = %file.display(), error = %e, "host-filesystem: what this peer last saw on the disk could not be read; the start reconciles nothing (A15-1)");
                Vec::new()
            }
        };
        let read = !kept.is_empty();
        {
            let mut s = self.state.lock().unwrap();
            if s.seen_file.is_some() {
                return true;
            }
            for (bare, h) in kept {
                s.evidence.entry(bare).or_insert(h);
            }
            s.seen_file = Some((file, prefix.to_string()));
            s.seen_dirty = true;
        }
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            let disk = Arc::downgrade(self);
            rt.spawn(async move {
                loop {
                    tokio::time::sleep(SEEN_WRITE_EVERY).await;
                    let Some(disk) = disk.upgrade() else { break };
                    disk.write_seen();
                }
            });
        }
        read
    }

    /// Keep what this peer saw on the root's disk, if it changed since last kept (A15-1). A write
    /// that fails is logged and tried again at the next tick.
    pub(crate) fn write_seen(&self) {
        let (file, bytes) = {
            let mut s = self.state.lock().unwrap();
            let Some((file, prefix)) = s.seen_file.clone() else {
                return;
            };
            if !s.seen_dirty {
                return;
            }
            s.seen_dirty = false;
            let mut rows: Vec<(&String, &Hash)> = s.evidence.iter().collect();
            rows.sort();
            let rows = rows
                .into_iter()
                .filter_map(|(bare, h)| {
                    Some((
                        text(bare.strip_prefix(prefix.as_str())?.to_string()),
                        hash_to_record(h),
                    ))
                })
                .collect();
            (file, to_ecf(&Value::Map(rows)))
        };
        let written = match file.parent() {
            Some(dir) => std::fs::create_dir_all(dir),
            None => Ok(()),
        }
        .and_then(|()| crate::atomic::atomic_write(&file, &bytes));
        if let Err(e) = written {
            self.state.lock().unwrap().seen_dirty = true;
            tracing::warn!(file = %file.display(), error = %e, "host-filesystem: what this peer saw on the disk was not kept; tried again (A15-1)");
        }
    }

    pub(crate) fn seen_as(&self, bare: &str) -> Option<Hash> {
        self.state.lock().unwrap().evidence.get(bare).copied()
    }

    /// Every path under `prefix` this peer saw on its disk, with the entity it saw (A14-2).
    pub(crate) fn seen_under(&self, prefix: &str) -> Vec<(String, Hash)> {
        self.state
            .lock()
            .unwrap()
            .evidence
            .iter()
            .filter(|(bare, _)| bare.starts_with(prefix))
            .map(|(bare, h)| (bare.clone(), *h))
            .collect()
    }

    // --- pending writes (§5.3, §5.6) ---

    pub(crate) fn pending_for(&self, bare: &str) -> Option<PendingWrite> {
        self.state.lock().unwrap().record.pending.get(bare).cloned()
    }

    pub(crate) fn pending(&self) -> Vec<(String, PendingWrite)> {
        let s = self.state.lock().unwrap();
        s.record
            .pending
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    pub(crate) fn writer_for(&self, bare: &str) -> Option<entity_handler::WriterSnapshot> {
        self.state.lock().unwrap().writers.get(bare).cloned()
    }

    /// §5.3: `bare`'s reverse write is pending. The disk's state is kept from the FIRST time it
    /// became pending for this entity — what the disk held before any delivery reached it.
    pub(crate) async fn record_pending(
        &self,
        bare: &str,
        entity: Hash,
        disk: Option<Hash>,
        writer: Option<entity_handler::WriterSnapshot>,
    ) -> Recorded {
        {
            let mut s = self.state.lock().unwrap();
            let same = s
                .record
                .pending
                .get(bare)
                .is_some_and(|p| p.entity == entity);
            if !same {
                if !s.record.pending.contains_key(bare) && s.record.entries() >= RECORD_BOUND {
                    return Err(RecordFull);
                }
                s.record
                    .pending
                    .insert(bare.to_string(), PendingWrite { entity, disk });
                // Another entity: what the old one waited for is not this one's.
                s.unawait(bare);
            }
            match writer {
                Some(w) => {
                    s.writers.insert(bare.to_string(), w);
                }
                None if !same => {
                    s.writers.remove(bare);
                }
                None => {}
            }
            if same {
                return Ok(());
            }
        }
        self.write_pending(bare).await;
        Ok(())
    }

    /// §5.6: a pending entry clears when its write lands, when the path changes again, or when
    /// it is unbound.
    pub(crate) async fn clear_pending(&self, bare: &str) {
        let had = {
            let mut s = self.state.lock().unwrap();
            s.writers.remove(bare);
            s.unawait(bare);
            s.record.pending.remove(bare).is_some()
        };
        if had {
            self.write_pending(bare).await;
        }
    }

    /// §5.3: `bare`'s pending write of `entity` waits for `hashes`, replacing what it waited for.
    /// Nothing is recorded when the path is no longer pending for that entity.
    pub(crate) fn await_hashes(&self, bare: &str, entity: Hash, hashes: &[Hash]) {
        let mut s = self.state.lock().unwrap();
        if s.record.pending.get(bare).map(|p| p.entity) != Some(entity) {
            return;
        }
        s.unawait(bare);
        if hashes.is_empty() {
            return;
        }
        for h in hashes {
            s.awaited_by.entry(*h).or_default().insert(bare.to_string());
        }
        s.awaiting
            .insert(bare.to_string(), hashes.iter().copied().collect());
    }

    /// Whether a pending write here waits for `h`.
    pub(crate) fn awaits(&self, h: &Hash) -> bool {
        self.state.lock().unwrap().awaited_by.contains_key(h)
    }

    /// The paths whose pending write waits for `h`.
    pub(crate) fn awaiting(&self, h: &Hash) -> Vec<String> {
        self.state
            .lock()
            .unwrap()
            .awaited_by
            .get(h)
            .map(|paths| paths.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// `h` is held and admitted for `bare`'s writer: `true` when that was the last thing its
    /// write waited for, and it is ready to run.
    pub(crate) fn arrived(&self, bare: &str, h: &Hash) -> bool {
        let mut s = self.state.lock().unwrap();
        let Some(waits) = s.awaiting.get_mut(bare) else {
            return false;
        };
        if !waits.remove(h) {
            return false;
        }
        let ready = waits.is_empty();
        if ready {
            s.awaiting.remove(bare);
        }
        if let Some(paths) = s.awaited_by.get_mut(h) {
            paths.remove(bare);
            if paths.is_empty() {
                s.awaited_by.remove(h);
            }
        }
        ready
    }

    pub(crate) async fn record_refusal(&self, path: &str, code: &str) {
        self.state.lock().unwrap().record.last_refusal = Some(Refusal {
            path: path.to_string(),
            code: code.to_string(),
            at_ms: now_ms(),
        });
        self.save().await;
    }

    /// §5.4, §5.6: `bare` is surfaced as a conflict.
    pub(crate) async fn record_conflict(&self, bare: &str) -> Recorded {
        {
            let mut s = self.state.lock().unwrap();
            if s.record.conflicts.contains(bare) {
                return Ok(());
            }
            if s.record.entries() >= RECORD_BOUND {
                return Err(RecordFull);
            }
            s.record.conflicts.insert(bare.to_string());
        }
        self.write_conflict(bare).await;
        Ok(())
    }

    // --- names (§8.5a) ---

    pub(crate) fn collision(&self, name: &str) -> Option<Collision> {
        self.state
            .lock()
            .unwrap()
            .record
            .collisions
            .get(name)
            .cloned()
    }

    /// Record that disk entry `other` holds `name`, bound for `bound`. `Ok(true)` when the record
    /// changed.
    pub(crate) async fn collide(
        &self,
        name: &str,
        bound: &str,
        other: &str,
    ) -> Result<bool, RecordFull> {
        {
            let mut s = self.state.lock().unwrap();
            let full = s.record.entries() >= RECORD_BOUND;
            match s.record.collisions.get_mut(name) {
                Some(c) if c.others.iter().any(|o| o == other) || c.bound == other => {
                    return Ok(false)
                }
                Some(c) => c.others.push(other.to_string()),
                None if full => return Err(RecordFull),
                None => {
                    s.record.collisions.insert(
                        name.to_string(),
                        Collision {
                            bound: bound.to_string(),
                            others: vec![other.to_string()],
                        },
                    );
                }
            }
        }
        self.save().await;
        Ok(true)
    }

    /// The entry `bound` holding `name` is gone: the next one takes the name, or the collision
    /// ends. Returns the entry the name is now bound for, if any.
    pub(crate) async fn leave(&self, name: &str, gone: &str) -> Option<String> {
        let next = {
            let mut s = self.state.lock().unwrap();
            let c = s.record.collisions.get_mut(name)?;
            if c.bound == gone {
                if c.others.is_empty() {
                    s.record.collisions.remove(name);
                    None
                } else {
                    let next = c.others.remove(0);
                    c.bound = next.clone();
                    if c.others.is_empty() {
                        s.record.collisions.remove(name);
                    }
                    Some(next)
                }
            } else {
                c.others.retain(|o| o != gone);
                let bound = c.bound.clone();
                if c.others.is_empty() {
                    s.record.collisions.remove(name);
                }
                Some(bound)
            }
        };
        self.save().await;
        next
    }

    /// §8.5a: a disk name that is not UTF-8 is recorded once. `Ok(true)` when it was new.
    pub(crate) async fn refuse_not_utf8(&self, disk_rel: &[u8]) -> Result<bool, RecordFull> {
        {
            let mut s = self.state.lock().unwrap();
            if s.record.not_utf8.contains(disk_rel) {
                return Ok(false);
            }
            if s.record.entries() >= RECORD_BOUND {
                return Err(RecordFull);
            }
            s.record.not_utf8.insert(disk_rel.to_vec());
        }
        self.save().await;
        Ok(true)
    }

    // --- the hold (§6.4) ---

    pub(crate) fn held(&self) -> Option<Held> {
        self.state.lock().unwrap().held.clone()
    }

    pub(crate) fn set_held(&self, held: Option<Held>) {
        self.state.lock().unwrap().held = held;
    }

    /// Take the hold if its identifier is `id` (a confirmation naming it); `None` otherwise.
    pub(crate) fn take_held(&self, id: &str) -> Option<Held> {
        let mut s = self.state.lock().unwrap();
        match &s.held {
            Some(h) if h.id == id => s.held.take(),
            _ => None,
        }
    }
}

/// Every root's disk state, by name, for the handler's life.
#[derive(Default)]
pub(crate) struct DiskStates {
    roots: Mutex<HashMap<String, Arc<RootDisk>>>,
    /// Hashes a pending write waits for that have entered the store or been bound in
    /// `system/content` since the reverse-write loop last looked ([`Self::note_arrived`]).
    arrived: Mutex<HashSet<Hash>>,
    arrival: tokio::sync::Notify,
}

impl DiskStates {
    pub(crate) fn of(&self, root: &str) -> Arc<RootDisk> {
        self.roots
            .lock()
            .unwrap()
            .entry(root.to_string())
            .or_default()
            .clone()
    }

    /// ⛔ **§5.3's signal: `h` was stored, or bound at `system/content/{hex}`.** Cheap and
    /// synchronous, since a store put calls it: a hash no pending write waits for is dropped
    /// here, and one that is waited for wakes the reverse-write loop, which judges it for each
    /// waiting write's writer (R-15f-1: held is not admitted).
    pub(crate) fn note_arrived(&self, h: Hash) {
        let waited = self.roots.lock().unwrap().values().any(|d| d.awaits(&h));
        if waited {
            self.arrived.lock().unwrap().insert(h);
            self.arrival.notify_one();
        }
    }

    /// What arrived since the last call.
    pub(crate) fn take_arrived(&self) -> Vec<Hash> {
        self.arrived.lock().unwrap().drain().collect()
    }

    /// Resolves when something waited for has arrived.
    pub(crate) async fn arrival(&self) {
        self.arrival.notified().await
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// §2.5's identity: the same after the same filesystem is mounted again, different for any
/// other directory at the path. On unix, `statvfs`'s `f_fsid` with the directory's inode — a
/// mount point with nothing mounted on it has its parent's file system, and a directory made at
/// the old name has another inode.
#[cfg(unix)]
pub(crate) fn root_identity(dir: &Path) -> std::io::Result<String> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    let md = std::fs::metadata(dir)?;
    if !md.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotADirectory,
            "the root is not a directory",
        ));
    }
    let c = std::ffi::CString::new(dir.as_os_str().as_bytes())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let mut vfs: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut vfs) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    #[allow(clippy::unnecessary_cast)]
    let fsid = vfs.f_fsid as u64;
    Ok(format!("fsid={fsid:x}:ino={}", md.ino()))
}

/// No stable directory identity here yet (§2.5 allows a marker file; not built): a root records
/// none, and only the hold guards it (go reads its platforms the same).
#[cfg(not(unix))]
pub(crate) fn root_identity(_dir: &Path) -> std::io::Result<String> {
    Err(std::io::Error::other(
        "no directory identity on this platform",
    ))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;

    #[test]
    fn the_record_round_trips_and_absent_members_stay_absent() {
        let h = |b: u8| Hash::compute("t", &[b]);
        let mut r = DiskRecord {
            identity: Some("fsid=1:ino=2".into()),
            ..Default::default()
        };
        r.pending.insert(
            "host/filesystem/r/a".into(),
            PendingWrite {
                entity: h(1),
                disk: None,
            },
        );
        r.pending.insert(
            "host/filesystem/r/b".into(),
            PendingWrite {
                entity: h(2),
                disk: Some(h(3)),
            },
        );
        r.collisions.insert(
            "é".into(),
            Collision {
                bound: "e\u{301}".into(),
                others: vec!["é".into()],
            },
        );
        r.not_utf8.insert(vec![0xff, b'x']);
        r.conflicts.insert("host/filesystem/r/c".into());
        r.last_refusal = Some(Refusal {
            path: "host/filesystem/r/d".into(),
            code: "filesystem_refused".into(),
            at_ms: 9,
        });
        let back = DiskRecord::from_value(&r.to_value());
        assert_eq!(back, r);
        assert_eq!(
            DiskRecord::from_value(&DiskRecord::default().to_value()),
            DiskRecord::default()
        );
        assert_eq!(
            DiskRecord::default().to_value(),
            Value::Map(vec![]),
            "one value, one encoding: nothing empty written"
        );
    }

    fn persisted() -> (
        Arc<entity_store::MemoryContentStore>,
        Arc<entity_store::MemoryLocationIndex>,
        Persist,
    ) {
        let cs = Arc::new(entity_store::MemoryContentStore::new());
        let idx = Arc::new(entity_store::MemoryLocationIndex::new());
        let persist = Persist {
            content_store: cs.clone(),
            index: idx.clone(),
            writes: TreeWrites {
                pipeline: Arc::new(entity_store::Unhooked::new(idx.clone())),
            },
            path: "/p/system/config/host/filesystem/watch/r/disk-state".into(),
        };
        (cs, idx, persist)
    }

    fn disk(persist: &Persist) -> RootDisk {
        let d = RootDisk::default();
        d.attach(persist.clone());
        d
    }

    /// ⛔ **A batch writes each entry once, never the whole record** (go `-20-j`'s finding at
    /// rust; §5.6). 300 pending writes and 300 conflicts land as 600 entries and the head is
    /// never written; what the store holds is linear in the batch. Whole-record: 600 growing
    /// copies, ~10 MB — RED on the byte bound and on the head. Each entry clears alone, and what
    /// is pending is read back by a fresh start.
    #[tokio::test]
    async fn a_batch_writes_each_entry_once_and_a_start_reads_them_back() {
        const N: usize = 300;
        let (cs, idx, persist) = persisted();
        let d = disk(&persist);
        d.load().await.unwrap();
        let h = |i: usize| Hash::compute("t", &i.to_be_bytes());
        for i in 0..N {
            let bare = format!("host/filesystem/r/dir/file-{i:04}.txt");
            d.record_pending(&bare, h(i), Some(h(i + N)), None)
                .await
                .unwrap();
            d.record_conflict(&bare).await.unwrap();
        }
        assert_eq!(idx.get(&persist.path), None, "the head is never written");
        let under = |kind: &str| idx.list(&format!("{}/{kind}/", persist.path)).len();
        assert_eq!((under(PENDING_ENTRIES), under(CONFLICT_ENTRIES)), (N, N));
        let stored: usize = cs.entries().iter().map(|(_, e)| e.data.len()).sum();
        assert!(
            stored < 2 * N * 160,
            "linear in the batch: {stored} bytes for {N} pending writes and {N} conflicts"
        );

        d.clear_pending("host/filesystem/r/dir/file-0007.txt").await;
        assert_eq!(under(PENDING_ENTRIES), N - 1, "one entry clears alone");

        let again = disk(&persist);
        again.load().await.unwrap();
        assert_eq!(
            again.pending().len(),
            N - 1,
            "a start reads every entry back"
        );
        assert_eq!(
            again.pending_for("host/filesystem/r/dir/file-0008.txt"),
            Some(PendingWrite {
                entity: h(8),
                disk: Some(h(8 + N)),
            })
        );
        assert_eq!(
            again.pending_for("host/filesystem/r/dir/file-0007.txt"),
            None
        );
        assert_eq!(again.state.lock().unwrap().record.conflicts.len(), N);
    }

    /// A head written before the split carries its entries inline: a start keeps every one, one
    /// record each, and writes the head without them. Dropping them would read as *no pending
    /// write* (§5.6).
    #[tokio::test]
    async fn a_record_written_whole_is_split_at_its_first_start() {
        let (cs, idx, persist) = persisted();
        let h = |b: u8| Hash::compute("t", &[b]);
        let mut old = DiskRecord {
            identity: Some("fsid=1:ino=2".into()),
            ..Default::default()
        };
        old.pending.insert(
            "host/filesystem/r/a".into(),
            PendingWrite {
                entity: h(1),
                disk: None,
            },
        );
        old.conflicts.insert("host/filesystem/r/c".into());
        let head = cs
            .put(Entity::new("primitive/any", to_ecf(&old.to_value())).unwrap())
            .unwrap();
        idx.set(&persist.path, head);

        let d = disk(&persist);
        d.load().await.unwrap();
        assert_eq!(d.state.lock().unwrap().record, old, "nothing lost");
        let entry = |kind, bare| idx.get(&entry_path(&persist.path, kind, bare));
        assert!(entry(PENDING_ENTRIES, "host/filesystem/r/a").is_some());
        assert!(entry(CONFLICT_ENTRIES, "host/filesystem/r/c").is_some());
        let now = idx.get(&persist.path).unwrap();
        let v: Value = ciborium::from_reader(cs.get_now(&now).unwrap().data.as_slice()).unwrap();
        assert_eq!(
            DiskRecord::from_value(&v),
            old.head(),
            "the head carries no entry"
        );

        let again = disk(&persist);
        again.load().await.unwrap();
        assert_eq!(
            again.state.lock().unwrap().record,
            old,
            "and reads back whole"
        );
    }

    #[test]
    fn a_held_set_is_its_paths_each_with_its_entity_in_any_order() {
        let h = |b: u8| Hash::compute("t", &[b]);
        let a = vec![("p".to_string(), h(1)), ("q".to_string(), h(2))];
        let b = vec![("q".to_string(), h(2)), ("p".to_string(), h(1))];
        let c = vec![("p".to_string(), h(1)), ("q".to_string(), h(3))];
        assert_eq!(held_key(&a), held_key(&b));
        assert_ne!(held_key(&a), held_key(&c), "a path rebound is another set");
        assert_ne!(new_hold_id(), new_hold_id());
    }

    #[cfg(unix)]
    #[test]
    fn another_directory_at_the_same_path_is_another_identity() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("root");
        std::fs::create_dir(&root).unwrap();
        let first = root_identity(&root).unwrap();
        assert_eq!(root_identity(&root).unwrap(), first, "stable");
        std::fs::rename(&root, d.path().join("away")).unwrap();
        std::fs::create_dir(&root).unwrap();
        assert_ne!(
            root_identity(&root).unwrap(),
            first,
            "a new directory at the name"
        );
        std::fs::remove_dir(&root).unwrap();
        std::fs::rename(d.path().join("away"), &root).unwrap();
        assert_eq!(
            root_identity(&root).unwrap(),
            first,
            "the original, renamed back"
        );
    }
}
