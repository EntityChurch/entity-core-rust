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
//!
//! **Beside it, in memory:** which entity this peer saw on its own disk at each path — bound
//! there by the watcher from the disk, or written there by a reverse write that landed. ⛔ An
//! enumeration unbinds a path only if the entity bound there is the one seen on disk: a binding
//! whose write never reached the disk was never seen there, and its absence is no deletion. So
//! an enumeration right after a start unbinds nothing it did not itself find gone since — which
//! §6.4 allows (unbinding nothing is never wrong; arch `-14-m`). And the current hold (§6.4).
//!
//! **And what each pending write waits for** ([`RootDisk::await_hashes`]): the hashes of its blob
//! and chunks not yet held and admitted for its writer, so an arrival ([`DiskStates::note_arrived`])
//! finds the writes it holds up without reading any other. In memory, like the writer it is
//! judged for: an entry restored after a restart awaits nothing (A10-4 as corrected).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};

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

/// Where a root's record is bound, beneath its watcher state.
pub(crate) fn disk_state_path(peer_id: &str, root: &str) -> String {
    format!(
        "{}/disk-state",
        crate::handler::watcher_config_path(peer_id, root)
    )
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
                .map(|(path, p)| {
                    let mut row = vec![
                        (text("path"), text(path.clone())),
                        (text("entity"), hash_to_record(&p.entity)),
                    ];
                    if let Some(d) = p.disk {
                        row.push((text("disk"), hash_to_record(&d)));
                    }
                    Value::Map(row)
                })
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
            let (Some(path), Some(entity)) = (
                txt(&row, "path"),
                row.get("entity").and_then(|h| decode_hash_record(h).ok()),
            ) else {
                continue;
            };
            let disk = row.get("disk").and_then(|h| decode_hash_record(h).ok());
            out.pending.insert(path, PendingWrite { entity, disk });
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
        let mut s = self.state.lock().unwrap();
        if !s.loaded {
            s.record = record;
            s.loaded = true;
        }
        Ok(())
    }

    /// Write the record as it stands. A record not written is logged: the in-memory one still
    /// governs this session, and the next change writes it again.
    pub(crate) async fn save(&self) {
        let Some(p) = self.persist.get() else { return };
        let value = self.state.lock().unwrap().record.to_value();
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
        self.state
            .lock()
            .unwrap()
            .evidence
            .insert(bare.to_string(), h);
    }

    pub(crate) fn forget(&self, bare: &str) {
        self.state.lock().unwrap().evidence.remove(bare);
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
        self.save().await;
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
            self.save().await;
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
        self.save().await;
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
