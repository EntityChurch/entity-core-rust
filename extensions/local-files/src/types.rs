//! DOMAIN-LOCAL-FILES v1.2 §2 — type names, entity construction, and
//! decoding helpers for the local/files domain types.
//!
//! All entities follow the typed-struct field-wire convention: `core/entity`
//! wrapping fields (the `data` carrying the records below) are flat CBOR
//! maps; only `result` / `params` carry the `{type, data, content_hash}`
//! envelope. This matches the Go reference impl and the Rust attestation /
//! identity precedents.

use ciborium::Value;
use entity_ecf::{text, to_ecf, ValueExt};
use entity_entity::Entity;
use entity_hash::Hash;

/// The handler's bare pattern, `local/files` (§3.1). A **name**, not an
/// implementation, so it lives in the vocabulary half and compiles on every
/// target: a wasm32 host addressing `entity://{peer}/local/files` spells it
/// from here rather than as a literal. The handler itself is native-only.
pub const HANDLER_PATTERN: &str = "host/filesystem";

/// v1.5's file record. Since DOMAIN-LOCAL-FILES v1.6 DRAFT 4 §11a L-1 it is
/// the shape of a `read` and `write` **result** only, and this handler never
/// binds it. A replica still reads it, from a peer that has not built L-1.
pub const TYPE_FILE: &str = "host/filesystem/file";
/// The record bound at every path under a mapped prefix (§11a L-1,
/// APP-CONVENTION-FILES F-2). ⛔ Retired by FILES Amendment 14: read, never
/// written. See [`BundleEntry`].
pub const TYPE_APP_FILE: &str = "app/files/file";
pub const TYPE_DIRECTORY: &str = "host/filesystem/directory";
pub const TYPE_DIRECTORY_ENTRY: &str = "host/filesystem/directory/entry";
pub const TYPE_DELETED: &str = "host/filesystem/deleted";
pub const TYPE_ROOT_CONFIG: &str = "host/filesystem/root-config";
pub const TYPE_WATCHER_CONFIG: &str = "host/filesystem/watcher-config";
pub const TYPE_WRITE_REQUEST: &str = "host/filesystem/write-request";
pub const TYPE_WATCH_REQUEST: &str = "host/filesystem/watch-request";
/// §3.4: `list`'s optional params, one page. See [`ListRequestData`].
pub const TYPE_LIST_REQUEST: &str = "host/filesystem/list-request";
/// `get-request`'s input (EXTENSION-CONTENT §4.2's convention; DOMAIN-LOCAL-FILES
/// v1.6 DRAFT 4 §3.2 item 1). See [`GetRequestData`].
pub const TYPE_GET_REQUEST: &str = "host/filesystem/get-request";

/// §2.1 — file entity.
#[derive(Debug, Clone)]
pub struct FileData {
    pub path: String,
    pub size: u64,
    pub modified_at: Option<u64>,
    pub content: Hash,
    pub media_type: Option<String>,
    pub written: bool,
}

impl FileData {
    pub fn to_entity(&self) -> Result<Entity, String> {
        let mut entries: Vec<(Value, Value)> = Vec::with_capacity(6);
        entries.push((text("path"), text(self.path.clone())));
        entries.push((text("size"), Value::Integer(self.size.into())));
        if let Some(m) = self.modified_at {
            entries.push((text("modified_at"), Value::Integer(m.into())));
        }
        entries.push((text("content"), hash_to_record(&self.content)));
        if let Some(ref mt) = self.media_type {
            entries.push((text("media_type"), text(mt.clone())));
        }
        if self.written {
            entries.push((text("written"), Value::Bool(true)));
        }
        let data = to_ecf(&Value::Map(entries));
        Entity::new(TYPE_FILE, data).map_err(|e| e.to_string())
    }

    /// Decode a `local/files/file` entity — another peer's handler wrote it,
    /// so a missing or mistyped **required** member (`path`, `size`,
    /// `content`) is an error, never a default. An absent optional member
    /// decodes as `None` / `false`; an unknown member is ignored.
    pub fn from_entity(e: &Entity) -> Result<Self, String> {
        let v = decode_record(e, TYPE_FILE)?;
        Ok(FileData {
            path: required_text(&v, "path")?,
            size: required_u64(&v, "size")?,
            modified_at: optional_u64(&v, "modified_at")?,
            content: decode_hash_record(required(&v, "content")?)?,
            media_type: optional_text(&v, "media_type")?,
            written: optional_bool(&v, "written")?.unwrap_or(false),
        })
    }
}

/// APP-CONVENTION-FILES F-2 — the file record bound at a path: its bytes, and
/// nothing a disk observed. ⛔ **Retired by FILES Amendment 14** (A14-1): a path
/// binds a [`BundleEntry`], and `media_type`/`modified_at` are a
/// [`DeclarationData`] beside it. Still read, since stored and pulled records
/// remain; this bridge no longer writes it. The name is the last segment of the path, so there
/// is no `path`. `media_type` is present only where a writer declared one,
/// never an extension guess. `modified_at` is the writer's time, which an
/// indexing bridge takes from the disk once, when it indexes new bytes (F-3
/// holds it after that). The disk's own observations stay in the stat cache.
#[deprecated(
    note = "FILES Amendment 14: a path binds a BundleEntry; read-only, kept for stored records"
)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppFileData {
    pub content: Hash,
    pub size: u64,
    pub media_type: Option<String>,
    pub modified_at: Option<u64>,
}

#[allow(deprecated)]
impl AppFileData {
    pub fn to_entity(&self) -> Result<Entity, String> {
        let mut entries: Vec<(Value, Value)> = Vec::with_capacity(4);
        entries.push((text("content"), hash_to_record(&self.content)));
        entries.push((text("size"), Value::Integer(self.size.into())));
        if let Some(ref mt) = self.media_type {
            entries.push((text("media_type"), text(mt.clone())));
        }
        if let Some(m) = self.modified_at {
            entries.push((text("modified_at"), Value::Integer(m.into())));
        }
        let data = to_ecf(&Value::Map(entries));
        Entity::new(TYPE_APP_FILE, data).map_err(|e| e.to_string())
    }

    /// Decode an `app/files/file`. The type is checked first (F-8), and a
    /// missing or mistyped `content` or `size` is an error, never a default.
    pub fn from_entity(e: &Entity) -> Result<Self, String> {
        let v = decode_record(e, TYPE_APP_FILE)?;
        Ok(AppFileData {
            content: decode_hash_record(required(&v, "content")?)?,
            size: required_u64(&v, "size")?,
            media_type: optional_text(&v, "media_type")?,
            modified_at: optional_u64(&v, "modified_at")?,
        })
    }
}

/// The blob a bound **pre-Amendment-14** file record names, and its `size`: an
/// `app/files/file`, or v1.5's `local/files/file`. `None` for any other type
/// (F-8) — a [`BundleEntry`] included, which has no `size` — a record that does
/// not decode, or a zero hash.
#[deprecated(note = "FILES Amendment 14: read a BundleEntry; this reads only the retired records")]
#[allow(deprecated)]
pub fn file_record_content(e: &Entity) -> Option<(Hash, u64)> {
    let (content, size) = match e.entity_type.as_str() {
        TYPE_APP_FILE => AppFileData::from_entity(e)
            .map(|d| (d.content, d.size))
            .ok()?,
        TYPE_FILE => FileData::from_entity(e).map(|d| (d.content, d.size)).ok()?,
        _ => return None,
    };
    (!content.is_zero()).then_some((content, size))
}

/// §2.2 — directory listing.
#[derive(Debug, Clone, Default)]
pub struct DirectoryData {
    pub path: String,
    /// One page (§4.2), ascending by the UTF-8 bytes of the name.
    pub children: Vec<DirectoryEntryData>,
    /// On `list`: the admitted entries when the page was read.
    pub total: Option<u64>,
    /// On `list`: present iff entries remain after this page — the last name returned.
    pub cursor: Option<String>,
    pub modified_at: Option<u64>,
}

/// One `children` row [`DirectoryData::from_entity`] could not decode: its index on the wire and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MalformedEntry {
    pub index: usize,
    pub reason: String,
}

impl DirectoryData {
    pub fn to_entity(&self) -> Result<Entity, String> {
        let mut entries: Vec<(Value, Value)> = Vec::with_capacity(3);
        entries.push((text("path"), text(self.path.clone())));
        if !self.children.is_empty() {
            let arr = Value::Array(self.children.iter().map(directory_entry_to_value).collect());
            entries.push((text("children"), arr));
        }
        if let Some(t) = self.total {
            entries.push((text("total"), Value::Integer(t.into())));
        }
        if let Some(ref c) = self.cursor {
            entries.push((text("cursor"), text(c.clone())));
        }
        if let Some(m) = self.modified_at {
            entries.push((text("modified_at"), Value::Integer(m.into())));
        }
        let data = to_ecf(&Value::Map(entries));
        Entity::new(TYPE_DIRECTORY, data).map_err(|e| e.to_string())
    }

    /// Decode a `host/filesystem/directory` entity, `children` in wire order. Absent `children`
    /// decodes to an empty list, which is the one spelling the encoder writes for none.
    ///
    /// ⛔ **One malformed entry costs that entry** (§2.2 `[MUST]`): every other row is returned,
    /// and each row that does not decode is reported beside them, never dropped silently — a
    /// person cannot tell an empty listing from a failed one. A malformed `path`, `total`,
    /// `cursor` or `children` itself is still an `Err`.
    pub fn from_entity(e: &Entity) -> Result<(Self, Vec<MalformedEntry>), String> {
        let v = decode_record(e, TYPE_DIRECTORY)?;
        let mut malformed = Vec::new();
        let children = match v.get("children") {
            None => Vec::new(),
            Some(Value::Array(items)) => items
                .iter()
                .enumerate()
                .filter_map(|(index, row)| match DirectoryEntryData::from_value(row) {
                    Ok(entry) => Some(entry),
                    Err(reason) => {
                        malformed.push(MalformedEntry { index, reason });
                        None
                    }
                })
                .collect(),
            Some(_) => return Err("children: not an array".into()),
        };
        let directory = DirectoryData {
            path: required_text(&v, "path")?,
            children,
            total: optional_u64(&v, "total")?,
            cursor: optional_text(&v, "cursor")?,
            modified_at: optional_u64(&v, "modified_at")?,
        };
        Ok((directory, malformed))
    }
}

/// §2.3 — directory entry within a listing.
#[derive(Debug, Clone)]
pub struct DirectoryEntryData {
    pub name: String,
    pub entity_path: String,
    pub entry_type: String,
    pub size: Option<u64>,
    pub modified_at: Option<u64>,
}

impl DirectoryEntryData {
    /// Decode one element of a directory's `children` array (§2.3, a bare
    /// map — the entry is a typed-struct field, not an entity).
    pub fn from_value(v: &Value) -> Result<Self, String> {
        if v.as_map().is_none() {
            return Err("directory entry: not a map".into());
        }
        Ok(DirectoryEntryData {
            name: required_text(v, "name")?,
            entity_path: required_text(v, "entity_path")?,
            entry_type: required_text(v, "entry_type")?,
            size: optional_u64(v, "size")?,
            modified_at: optional_u64(v, "modified_at")?,
        })
    }

    /// Encode as one element of a directory's `children` array.
    pub fn to_value(&self) -> Value {
        directory_entry_to_value(self)
    }
}

fn directory_entry_to_value(e: &DirectoryEntryData) -> Value {
    let mut entries: Vec<(Value, Value)> = Vec::with_capacity(5);
    entries.push((text("name"), text(e.name.clone())));
    entries.push((text("entity_path"), text(e.entity_path.clone())));
    entries.push((text("entry_type"), text(e.entry_type.clone())));
    if let Some(s) = e.size {
        entries.push((text("size"), Value::Integer(s.into())));
    }
    if let Some(m) = e.modified_at {
        entries.push((text("modified_at"), Value::Integer(m.into())));
    }
    Value::Map(entries)
}

/// §2.4 — deletion confirmation.
#[derive(Debug, Clone)]
pub struct DeletedData {
    pub path: String,
    pub existed: bool,
}

impl DeletedData {
    pub fn to_entity(&self) -> Result<Entity, String> {
        let data = to_ecf(&Value::Map(vec![
            (text("path"), text(self.path.clone())),
            (text("existed"), Value::Bool(self.existed)),
        ]));
        Entity::new(TYPE_DELETED, data).map_err(|e| e.to_string())
    }

    /// Decode a `local/files/deleted` entity. Both members are required.
    pub fn from_entity(e: &Entity) -> Result<Self, String> {
        let v = decode_record(e, TYPE_DELETED)?;
        Ok(DeletedData {
            path: required_text(&v, "path")?,
            existed: optional_bool(&v, "existed")?
                .ok_or_else(|| "existed: required member absent".to_string())?,
        })
    }
}

/// §2.5 — root mapping configuration, at `system/config/host/filesystem/{root}`. **No `prefix`:** a
/// root's tree prefix is `host/filesystem/{root}/` by construction, so a stored `prefix` (written
/// for `local/files`) is an unknown member and ignored.
#[derive(Debug, Clone, Default)]
pub struct RootConfigData {
    pub filesystem_root: String,
    pub read_only: bool,
    pub exclude: Vec<String>,
    pub include: Vec<String>,
    pub publish_descriptors: bool,
}

impl RootConfigData {
    pub fn to_entity(&self) -> Result<Entity, String> {
        let mut entries: Vec<(Value, Value)> = Vec::with_capacity(5);
        entries.push((text("filesystem_root"), text(self.filesystem_root.clone())));
        if self.read_only {
            entries.push((text("read_only"), Value::Bool(true)));
        }
        if !self.exclude.is_empty() {
            entries.push((
                text("exclude"),
                Value::Array(self.exclude.iter().cloned().map(text).collect()),
            ));
        }
        if !self.include.is_empty() {
            entries.push((
                text("include"),
                Value::Array(self.include.iter().cloned().map(text).collect()),
            ));
        }
        if self.publish_descriptors {
            entries.push((text("publish_descriptors"), Value::Bool(true)));
        }
        let data = to_ecf(&Value::Map(entries));
        Entity::new(TYPE_ROOT_CONFIG, data).map_err(|e| e.to_string())
    }

    #[allow(clippy::field_reassign_with_default)] // decode idiom: default then fill per-key
    pub fn from_entity(e: &Entity) -> Result<Self, String> {
        let v: Value =
            ciborium::from_reader(e.data.as_slice()).map_err(|err| format!("cbor: {err}"))?;
        let mut out = RootConfigData::default();
        out.filesystem_root = v
            .get("filesystem_root")
            .and_then(|x| x.as_text().map(String::from))
            .unwrap_or_default();
        out.read_only = v
            .get("read_only")
            .and_then(|x| x.as_bool())
            .unwrap_or(false);
        out.exclude = string_array(v.get("exclude"));
        out.include = string_array(v.get("include"));
        out.publish_descriptors = v
            .get("publish_descriptors")
            .and_then(|x| x.as_bool())
            .unwrap_or(false);
        Ok(out)
    }
}

/// §2.6 — file watcher configuration.
#[derive(Debug, Clone, Default)]
pub struct WatcherConfigData {
    pub root_name: String,
    /// `"active"`, `"stopped"`, `"error"` or `"held"` (§2.6).
    pub status: String,
    pub debounce_ms: Option<u64>,
    pub error_message: Option<String>,
    /// Written by the handler: the current held enumeration's identifier (§6.4).
    pub hold: Option<String>,
    /// Written by the handler: how many unbinds the hold holds.
    pub held_unbinds: Option<u64>,
    /// Written by the owner: releases the hold it names.
    pub confirm_hold: Option<String>,
    /// Written by the owner: a fraction in (0, 1]; [`DEFAULT_MAX_UNBIND_FRACTION`] otherwise.
    pub max_unbind_fraction: Option<f64>,
}

/// §2.6's default `max_unbind_fraction`.
pub const DEFAULT_MAX_UNBIND_FRACTION: f64 = 0.5;

impl WatcherConfigData {
    pub fn to_entity(&self) -> Result<Entity, String> {
        let mut entries: Vec<(Value, Value)> = Vec::with_capacity(4);
        entries.push((text("root_name"), text(self.root_name.clone())));
        entries.push((text("status"), text(self.status.clone())));
        if let Some(d) = self.debounce_ms {
            entries.push((text("debounce_ms"), Value::Integer(d.into())));
        }
        if let Some(ref msg) = self.error_message {
            entries.push((text("error_message"), text(msg.clone())));
        }
        if let Some(ref h) = self.hold {
            entries.push((text("hold"), text(h.clone())));
        }
        if let Some(n) = self.held_unbinds {
            entries.push((text("held_unbinds"), Value::Integer(n.into())));
        }
        if let Some(ref c) = self.confirm_hold {
            entries.push((text("confirm_hold"), text(c.clone())));
        }
        if let Some(f) = self.max_unbind_fraction {
            entries.push((text("max_unbind_fraction"), Value::Float(f)));
        }
        let data = to_ecf(&Value::Map(entries));
        Entity::new(TYPE_WATCHER_CONFIG, data).map_err(|e| e.to_string())
    }

    /// Decode a watcher configuration — the handler's own, with the fields the owner writes beside
    /// it (§2.6). A missing or mistyped `root_name` or `status` is an error.
    pub fn from_entity(e: &Entity) -> Result<Self, String> {
        let v = decode_record(e, TYPE_WATCHER_CONFIG)?;
        let max_unbind_fraction = match v.get("max_unbind_fraction") {
            None => None,
            Some(Value::Float(f)) => Some(*f),
            Some(Value::Integer(i)) => Some(i128::from(*i) as f64),
            Some(_) => return Err("max_unbind_fraction: not a number".into()),
        };
        Ok(WatcherConfigData {
            root_name: required_text(&v, "root_name")?,
            status: required_text(&v, "status")?,
            debounce_ms: optional_u64(&v, "debounce_ms")?,
            error_message: optional_text(&v, "error_message")?,
            hold: optional_text(&v, "hold")?,
            held_unbinds: optional_u64(&v, "held_unbinds")?,
            confirm_hold: optional_text(&v, "confirm_hold")?,
            max_unbind_fraction,
        })
    }

    /// The owner's fraction when it is in (0, 1], the default otherwise (§2.6).
    pub fn unbind_fraction(&self) -> f64 {
        self.max_unbind_fraction
            .filter(|f| *f > 0.0 && *f <= 1.0)
            .unwrap_or(DEFAULT_MAX_UNBIND_FRACTION)
    }
}

/// §3.2 — write-request params.
#[derive(Debug, Clone, Default)]
pub struct WriteRequestData {
    pub bytes: Option<Vec<u8>>,
    pub content: Option<Hash>,
    pub media_type: Option<String>,
    pub create_dirs: bool,
}

impl WriteRequestData {
    #[allow(clippy::field_reassign_with_default)] // decode idiom: default then fill per-key
    pub fn from_params(e: &Entity) -> Result<Self, String> {
        let v: Value =
            ciborium::from_reader(e.data.as_slice()).map_err(|err| format!("cbor: {err}"))?;
        let mut out = WriteRequestData::default();
        out.bytes = v.get("bytes").and_then(|x| x.as_bytes().cloned());
        out.content = match v.get("content") {
            Some(Value::Null) | None => None,
            Some(h) => Some(decode_hash_record(h)?),
        };
        out.media_type = v
            .get("media_type")
            .and_then(|x| x.as_text().map(String::from));
        out.create_dirs = v
            .get("create_dirs")
            .and_then(|x| x.as_bool())
            .unwrap_or(false);
        Ok(out)
    }
}

/// `get-request` params (EXTENSION-CONTENT §4.2): the blob the caller believes
/// the path holds, and the chunks of it to return.
#[derive(Debug, Clone)]
pub struct GetRequestData {
    pub blob_hash: Hash,
    pub hashes: Vec<Hash>,
}

impl GetRequestData {
    pub fn from_params(e: &Entity) -> Result<Self, String> {
        if e.entity_type != TYPE_GET_REQUEST {
            return Err(format!(
                "params are a {}, not {TYPE_GET_REQUEST}",
                e.entity_type
            ));
        }
        let v: Value =
            ciborium::from_reader(e.data.as_slice()).map_err(|err| format!("cbor: {err}"))?;
        let blob_hash = decode_hash_record(v.get("blob_hash").ok_or("blob_hash required")?)?;
        let hashes = v
            .get("hashes")
            .and_then(|x| x.as_array())
            .ok_or("hashes required")?
            .iter()
            .map(decode_hash_record)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self { blob_hash, hashes })
    }

    pub fn to_entity(&self) -> Result<Entity, String> {
        let data = entity_ecf::to_ecf(&Value::Map(vec![
            (
                entity_ecf::text("blob_hash"),
                hash_to_record(&self.blob_hash),
            ),
            (
                entity_ecf::text("hashes"),
                Value::Array(self.hashes.iter().map(hash_to_record).collect()),
            ),
        ]));
        Entity::new(TYPE_GET_REQUEST, data).map_err(|e| e.to_string())
    }
}

/// §3.3 — watch-request params.
#[derive(Debug, Clone, Default)]
pub struct WatchRequestData {
    pub action: Option<String>,
    pub debounce_ms: Option<u64>,
}

impl WatchRequestData {
    #[allow(clippy::field_reassign_with_default)] // decode idiom: default then fill per-key
    pub fn from_params(e: &Entity) -> Result<Self, String> {
        let v: Value =
            ciborium::from_reader(e.data.as_slice()).map_err(|err| format!("cbor: {err}"))?;
        let mut out = WatchRequestData::default();
        out.action = v.get("action").and_then(|x| x.as_text().map(String::from));
        out.debounce_ms = v.get("debounce_ms").and_then(value_to_u64);
        Ok(out)
    }
}

/// §3.4 — `list`'s params: one page. Absent params are the first page at
/// [`LIST_DEFAULT_LIMIT`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListRequestData {
    /// The name of the last entry of the previous page; absent, the first page.
    pub cursor: Option<String>,
    /// Entries per page; absent, [`LIST_DEFAULT_LIMIT`]; above [`LIST_MAX_LIMIT`], that.
    pub limit: Option<u64>,
}

/// §4.2's `LIST_DEFAULT_LIMIT`.
pub const LIST_DEFAULT_LIMIT: u64 = 256;
/// §4.2's `LIST_MAX_LIMIT`.
pub const LIST_MAX_LIMIT: u64 = 1000;

impl ListRequestData {
    pub fn to_entity(&self) -> Result<Entity, String> {
        let mut entries: Vec<(Value, Value)> = Vec::with_capacity(2);
        if let Some(ref c) = self.cursor {
            entries.push((text("cursor"), text(c.clone())));
        }
        if let Some(l) = self.limit {
            entries.push((text("limit"), Value::Integer(l.into())));
        }
        Entity::new(TYPE_LIST_REQUEST, to_ecf(&Value::Map(entries))).map_err(|e| e.to_string())
    }

    /// Decode `list`'s params (§3.4). A mistyped `cursor` or `limit` is an error. The type is not
    /// checked: `list` takes absent params, and a caller's wrapper type is the caller's.
    pub fn from_params(e: &Entity) -> Result<Self, String> {
        let v: Value =
            ciborium::from_reader(e.data.as_slice()).map_err(|err| format!("cbor: {err}"))?;
        if v.as_map().is_none() {
            return Ok(Self::default());
        }
        Ok(ListRequestData {
            cursor: optional_text(&v, "cursor")?,
            limit: optional_u64(&v, "limit")?,
        })
    }
}

// ---------------------------------------------------------------------------
// FILES Amendment 14: a file is a file-bundle entry, and the writer's
// declarations sit beside it (`APP-CONVENTION-FILE-BUNDLE` §2, FILES A14-1,
// A14-2). Pure vocabulary: one codec for every seat that binds or reads them.
// ---------------------------------------------------------------------------

/// `app/file-bundle/file` — `{content, ? executable: true}` (A14-1).
pub const TYPE_BUNDLE_FILE: &str = "app/file-bundle/file";
/// `app/file-bundle/link` — `{target: bstr}`, stored as written, never followed.
pub const TYPE_BUNDLE_LINK: &str = "app/file-bundle/link";
/// `app/file-bundle/directory` — `{}`, bound only at an empty directory's path.
pub const TYPE_BUNDLE_DIRECTORY: &str = "app/file-bundle/directory";
/// `app/files/declaration` — `{? media_type, ? modified_at}` (A14-2), bound only
/// under a folder's [`DECLARED_DIR`].
pub const TYPE_FILE_DECLARATION: &str = "app/files/declaration";
/// The reserved segment at the top of a person's folder (F-1, widened by A14-2):
/// nothing at or below `files/{id}/.folder` is a file.
pub const FOLDER_RESERVED: &str = ".folder";
/// Where a folder keeps its declarations, relative to the folder's prefix:
/// `.folder/declared/{entry_hex}/{declaration_hex}` (A14-2).
pub const DECLARED_DIR: &str = ".folder/declared/";

/// One binding of a file bundle (`APP-CONVENTION-FILE-BUNDLE` §2): a file, a
/// link, or an empty directory. It carries exactly what a materialized file
/// system must reproduce for the files to behave the same, and nothing else —
/// no time, owner, other mode bit, media type, size or name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BundleEntry {
    /// `content` is the file's canonical `system/content/blob` (W6);
    /// `executable` is the owner-execute bit, written only when true.
    File { content: Hash, executable: bool },
    /// The link's target **as bytes**, exactly as the source holds it. Never
    /// resolved or followed by anyone who produces, binds or materializes it.
    Link { target: Vec<u8> },
    /// An empty directory.
    Directory,
}

impl BundleEntry {
    /// The entry's type tag.
    pub fn entity_type(&self) -> &'static str {
        match self {
            BundleEntry::File { .. } => TYPE_BUNDLE_FILE,
            BundleEntry::Link { .. } => TYPE_BUNDLE_LINK,
            BundleEntry::Directory => TYPE_BUNDLE_DIRECTORY,
        }
    }

    /// The entry's `data`: one encoding per state (`executable` only when true).
    pub fn data(&self) -> Vec<u8> {
        let fields = match self {
            BundleEntry::File {
                content,
                executable,
            } => {
                let mut f = vec![(text("content"), hash_to_record(content))];
                if *executable {
                    f.push((text("executable"), Value::Bool(true)));
                }
                f
            }
            BundleEntry::Link { target } => vec![(text("target"), Value::Bytes(target.clone()))],
            BundleEntry::Directory => vec![],
        };
        to_ecf(&Value::Map(fields))
    }

    /// The entry as this peer stores and binds it: **home** format.
    pub fn to_entity(&self) -> Result<Entity, String> {
        Entity::new(self.entity_type(), self.data()).map_err(|e| e.to_string())
    }

    /// Decode a bound entry, refusing what W2 refuses (`APP-CONVENTION-FILE-BUNDLE`
    /// §2.1): another type (F-8), another key, a `null`, and **`executable:
    /// false`** (absent is the one encoding of false).
    pub fn from_entity(e: &Entity) -> Result<Self, String> {
        let allowed: &[&str] = match e.entity_type.as_str() {
            TYPE_BUNDLE_FILE => &["content", "executable"],
            TYPE_BUNDLE_LINK => &["target"],
            TYPE_BUNDLE_DIRECTORY => &[],
            other => return Err(format!("not a file-bundle entry: {other}")),
        };
        let v = decode_record(e, e.entity_type.as_str())?;
        exact_fields(&v, e.entity_type.as_str(), allowed)?;
        Ok(match e.entity_type.as_str() {
            TYPE_BUNDLE_FILE => BundleEntry::File {
                content: decode_hash_record(required(&v, "content")?)?,
                executable: match v.get("executable") {
                    None => false,
                    Some(Value::Bool(true)) => true,
                    Some(Value::Bool(false)) => {
                        return Err(
                            "W2: executable: false is not an encoding (absent means false)".into(),
                        )
                    }
                    Some(_) => return Err("W2: executable is not a boolean".into()),
                },
            },
            TYPE_BUNDLE_LINK => BundleEntry::Link {
                target: required(&v, "target")?
                    .as_bytes()
                    .cloned()
                    .ok_or("W2: a link's target is not bytes")?,
            },
            _ => BundleEntry::Directory,
        })
    }
}

/// A14-2's declaration: what the writer said about a file that does not change
/// what it does. Keyed beside the entry it describes, never inside it, so the
/// same bytes saved by two writers at two times are still one entry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeclarationData {
    pub media_type: Option<String>,
    /// ms since epoch: when the WRITER changed the content.
    pub modified_at: Option<u64>,
}

impl DeclarationData {
    pub fn to_entity(&self) -> Result<Entity, String> {
        let mut fields = vec![];
        if let Some(mt) = &self.media_type {
            fields.push((text("media_type"), text(mt.clone())));
        }
        if let Some(ms) = self.modified_at {
            fields.push((text("modified_at"), Value::Integer(ms.into())));
        }
        Entity::new(TYPE_FILE_DECLARATION, to_ecf(&Value::Map(fields))).map_err(|e| e.to_string())
    }

    /// Decode, refusing another type, another key and a `null` (W2's rule,
    /// which the declaration's definition shares).
    pub fn from_entity(e: &Entity) -> Result<Self, String> {
        let v = decode_record(e, TYPE_FILE_DECLARATION)?;
        exact_fields(&v, TYPE_FILE_DECLARATION, &["media_type", "modified_at"])?;
        Ok(DeclarationData {
            media_type: optional_text(&v, "media_type")?,
            modified_at: optional_u64(&v, "modified_at")?,
        })
    }
}

/// ⭐ **A14-2's key segment: the hash of `(entity_type, data)` in the FLOOR
/// format**, spelled as every path segment is ([`Hash::to_hex`]: the format
/// byte and the digest, 66 digits for SHA-256). Derive-to-meet
/// (`SPECIFICATION-FORMAT` §8.4.6), so two peers of different home formats find
/// one key: the floor is named here by rule, never taken from the home default.
///
/// ⚠ For a file entry this is the floor key only when `content` is itself the
/// floor hash of the blob — floor all the way down (`APP-CONVENTION-FILE-BUNDLE`
/// §2.2). [`entry_floor_key`] checks that; a writer holding the bytes on a peer
/// of another home derives the floor blob first and keys the entry built over it.
pub fn floor_hex(entity_type: &str, data: &[u8]) -> Result<String, String> {
    Hash::compute_format(entity_type, data, entity_hash::HASH_ALGORITHM_SHA256)
        .map(|h| h.to_hex())
        .map_err(|e| e.to_string())
}

/// The `{entry_hex}` of `entry`, or `None` for a file entry whose `content` is
/// not in the floor format (its blob's closure would have to be re-derived at
/// the floor first, which needs the bytes).
pub fn entry_floor_key(entry: &BundleEntry) -> Option<String> {
    if let BundleEntry::File { content, .. } = entry {
        if content.format_code() != entity_hash::HASH_ALGORITHM_SHA256 {
            return None;
        }
    }
    floor_hex(entry.entity_type(), &entry.data()).ok()
}

/// The person's folder a bare tree path is in, and the path relative to it:
/// `files/{id}/rest` → `Some(("files/{id}/", "rest"))`. `None` outside
/// `files/`, and for `files/{id}` itself (an entity bound there is a folder's
/// record, not a file in one).
pub fn folder_of(bare_path: &str) -> Option<(&str, &str)> {
    let rest = bare_path.strip_prefix("files/")?;
    let slash = rest.find('/')?;
    if slash == 0 {
        return None;
    }
    let cut = "files/".len() + slash + 1;
    Some((&bare_path[..cut], &bare_path[cut..]))
}

/// The folder's rule record, at its top level only (REVISION DRAFT 2 R-4 §4.3
/// item 1: *"a convention that projects the prefix as files lists no binding at
/// that path and refuses a person's file of that name there"*).
pub const MERGE_RULE_RESERVED: &str = ".merge-rule";

/// ⛔ **Nothing at or below `files/{id}/.folder` is a file** (F-1, widened by
/// A14-2), **and neither is `files/{id}/.merge-rule`** (R-4): a disk file of that
/// name, bound, would replace the folder's rule record, and from the next merge
/// whose base held it each peer's local merge config would decide the folder.
/// Only the top level: `notes/.merge-rule` is a file. `rel` is relative to the
/// folder's prefix.
pub fn is_folder_reserved(rel: &str) -> bool {
    rel == FOLDER_RESERVED
        || rel == MERGE_RULE_RESERVED
        || rel
            .strip_prefix(FOLDER_RESERVED)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// The prefix holding one entry's declarations in one folder:
/// `{folder_prefix}.folder/declared/{entry_hex}/` (`folder_prefix` ends in `/`).
pub fn declared_prefix(folder_prefix: &str, entry_hex: &str) -> String {
    format!("{folder_prefix}{DECLARED_DIR}{entry_hex}/")
}

/// Which of one entry's declarations a reader shows: **the lowest
/// `{declaration_hex}`, compared as bytes** (A14-2), so every host shows the same
/// one. A segment that is not a hash's hex is not a declaration and is skipped.
pub fn lowest_declaration<'a>(segments: impl IntoIterator<Item = &'a str>) -> Option<&'a str> {
    segments
        .into_iter()
        .filter_map(|s| {
            let bytes = hex_bytes(s)?;
            Hash::from_bytes(&bytes).ok().map(|h| (h.to_bytes(), s))
        })
        .min_by(|a, b| a.0.cmp(&b.0))
        .map(|(_, s)| s)
}

fn hex_bytes(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// W2: `v` holds only the keys `allowed` names, each text, none `null`.
fn exact_fields(v: &Value, what: &str, allowed: &[&str]) -> Result<(), String> {
    for (k, val) in v.as_map().into_iter().flatten() {
        let key = k
            .as_text()
            .ok_or_else(|| format!("W2: {what} has a key that is not text"))?;
        if !allowed.contains(&key) {
            return Err(format!("W2: {what} has a field it does not define: {key}"));
        }
        if val.is_null() {
            return Err(format!("W2: {what}.{key} is null"));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Encode a `Hash` as the **single-field** wire form: a 33-byte CBOR
/// bstr (algorithm || digest). Used for `system/hash` fields embedded
/// directly in typed structs (e.g., `FileData.content`,
/// `WriteRequestData.content`). Arrays of `system/hash` use the flat
/// record form `{format_code, digest}` per ENTITY-NATIVE-TYPE-SYSTEM
/// §2.8 — that's a separate code path.
pub(crate) fn hash_to_record(h: &Hash) -> Value {
    Value::Bytes(h.to_bytes())
}

/// Decode a `system/hash` field: the 33-byte bstr `hash_to_record` writes.
pub fn decode_hash_record(v: &Value) -> Result<Hash, String> {
    let bytes = v
        .as_bytes()
        .ok_or_else(|| "hash field not a bstr".to_string())?;
    Hash::from_bytes(bytes).map_err(|e| e.to_string())
}

/// A CBOR unsigned integer as `u64`; `None` for any other value.
pub fn value_to_u64(v: &Value) -> Option<u64> {
    match v {
        Value::Integer(i) => (*i).try_into().ok(),
        _ => None,
    }
}

fn string_array(v: Option<&Value>) -> Vec<String> {
    v.and_then(|x| x.as_array().cloned())
        .map(|arr| {
            arr.iter()
                .filter_map(|e| e.as_text().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

/// The record behind a decoder: `e` must carry `expected_type` and its data
/// must be a CBOR map.
fn decode_record(e: &Entity, expected_type: &str) -> Result<Value, String> {
    if e.entity_type != expected_type {
        return Err(format!(
            "expected a {expected_type} entity, got {}",
            e.entity_type
        ));
    }
    let v: Value =
        ciborium::from_reader(e.data.as_slice()).map_err(|err| format!("cbor: {err}"))?;
    if v.as_map().is_none() {
        return Err(format!("{expected_type}: data is not a map"));
    }
    Ok(v)
}

fn required<'v>(v: &'v Value, key: &str) -> Result<&'v Value, String> {
    v.get(key)
        .ok_or_else(|| format!("{key}: required member absent"))
}

fn required_text(v: &Value, key: &str) -> Result<String, String> {
    required(v, key)?
        .as_text()
        .map(String::from)
        .ok_or_else(|| format!("{key}: not a text string"))
}

fn required_u64(v: &Value, key: &str) -> Result<u64, String> {
    value_to_u64(required(v, key)?).ok_or_else(|| format!("{key}: not an unsigned integer"))
}

fn optional_u64(v: &Value, key: &str) -> Result<Option<u64>, String> {
    v.get(key)
        .map(|x| value_to_u64(x).ok_or_else(|| format!("{key}: not an unsigned integer")))
        .transpose()
}

fn optional_text(v: &Value, key: &str) -> Result<Option<String>, String> {
    v.get(key)
        .map(|x| {
            x.as_text()
                .map(String::from)
                .ok_or_else(|| format!("{key}: not a text string"))
        })
        .transpose()
}

fn optional_bool(v: &Value, key: &str) -> Result<Option<bool>, String> {
    v.get(key)
        .map(|x| x.as_bool().ok_or_else(|| format!("{key}: not a bool")))
        .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(b: u8) -> Hash {
        Hash::new(0, [b; 32])
    }

    /// Every decoder reads back what its encoder wrote, including the shapes
    /// a hand decoder gets wrong: optionals the encoder OMITS (`written`
    /// false, no `media_type`, no `modified_at`), `u32::MAX`+1 sizes, an
    /// empty `children`, and the children's order.
    #[test]
    fn every_record_a_replica_reads_round_trips_through_the_encoder() {
        for f in [
            FileData {
                path: "readme.md".into(),
                size: u64::from(u32::MAX) + 1,
                modified_at: Some(1_700_000_000_000),
                content: h(7),
                media_type: Some("text/markdown".into()),
                written: true,
            },
            FileData {
                path: "bare".into(),
                size: 0,
                modified_at: None,
                content: h(1),
                media_type: None,
                written: false,
            },
        ] {
            let back = FileData::from_entity(&f.to_entity().unwrap()).unwrap();
            assert_eq!(back.path, f.path);
            assert_eq!(back.size, f.size);
            assert_eq!(back.modified_at, f.modified_at);
            assert_eq!(back.content, f.content);
            assert_eq!(back.media_type, f.media_type);
            assert_eq!(back.written, f.written);
        }

        let entry = |n: &str, t: &str, size| DirectoryEntryData {
            name: n.into(),
            entity_path: format!("/p/host/filesystem/{n}"),
            entry_type: t.into(),
            size,
            modified_at: None,
        };
        let d = DirectoryData {
            path: "src".into(),
            children: vec![
                entry("b.rs", "file", Some(3)),
                entry("a", "directory", None),
            ],
            total: Some(7),
            cursor: Some("b.rs".into()),
            modified_at: Some(5),
        };
        let (back, malformed) = DirectoryData::from_entity(&d.to_entity().unwrap()).unwrap();
        assert!(malformed.is_empty());
        assert_eq!(back.path, "src");
        assert_eq!(back.modified_at, Some(5));
        assert_eq!(
            (back.total, back.cursor.as_deref()),
            (Some(7), Some("b.rs"))
        );
        let names: Vec<_> = back.children.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["b.rs", "a"], "wire order, not re-sorted");
        assert_eq!(back.children[0].size, Some(3));
        assert_eq!(back.children[1].size, None);
        assert_eq!(back.children[1].entry_type, "directory");
        assert_eq!(back.children[0].entity_path, "/p/host/filesystem/b.rs");

        let empty = DirectoryData::default();
        let (back, _) = DirectoryData::from_entity(&empty.to_entity().unwrap()).unwrap();
        assert!(back.children.is_empty());
        assert_eq!(
            (back.total, back.cursor),
            (None, None),
            "absent, never 0 or \"\""
        );

        for existed in [true, false] {
            let del = DeletedData {
                path: "gone".into(),
                existed,
            };
            let back = DeletedData::from_entity(&del.to_entity().unwrap()).unwrap();
            assert_eq!((back.path.as_str(), back.existed), ("gone", existed));
        }
    }

    /// The bytes came from another peer, so a missing required member is an
    /// error and not a zero — a defaulted `size` or `content` would hand a
    /// browser a file that is silently empty.
    #[test]
    fn a_missing_required_member_is_refused_not_defaulted() {
        let without = |drop: &str| {
            let mut m = vec![
                (text("path"), text("x")),
                (text("size"), Value::Integer(1.into())),
                (text("content"), hash_to_record(&h(2))),
            ];
            m.retain(|(k, _)| k.as_text() != Some(drop));
            Entity::new(TYPE_FILE, to_ecf(&Value::Map(m))).unwrap()
        };
        for member in ["path", "size", "content"] {
            let err = FileData::from_entity(&without(member)).unwrap_err();
            assert!(err.contains(member), "{member}: {err}");
        }
        let no_existed = Entity::new(
            TYPE_DELETED,
            to_ecf(&Value::Map(vec![(text("path"), text("x"))])),
        )
        .unwrap();
        assert!(DeletedData::from_entity(&no_existed).is_err());
    }

    /// ⛔ §2.2 `[MUST]`: **one malformed entry costs that entry** — a row missing a required
    /// member between two good ones: both good rows come back, in wire order, and the bad one is
    /// reported at its index. Re-taken from the all-or-nothing row 0.4 withdrew.
    #[test]
    fn one_malformed_directory_entry_costs_that_entry() {
        let row = |name: &str| {
            Value::Map(vec![
                (text("name"), text(name)),
                (
                    text("entity_path"),
                    text(format!("host/filesystem/r/{name}")),
                ),
                (text("entry_type"), text("file")),
            ])
        };
        let listing = Entity::new(
            TYPE_DIRECTORY,
            to_ecf(&Value::Map(vec![
                (text("path"), text("d")),
                (
                    text("children"),
                    Value::Array(vec![
                        row("a"),
                        Value::Map(vec![(text("name"), text("n"))]),
                        row("c"),
                    ]),
                ),
            ])),
        )
        .unwrap();
        let (dir, malformed) = DirectoryData::from_entity(&listing).unwrap();
        let names: Vec<_> = dir.children.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["a", "c"], "every other entry is returned");
        assert_eq!(malformed.len(), 1, "and the bad one is reported");
        assert_eq!(malformed[0].index, 1);
    }

    /// A decoder asked to read the wrong type says so, rather than reading a
    /// directory's `path` as a file with no content.
    #[test]
    fn a_decoder_refuses_another_records_type() {
        let dir = DirectoryData {
            path: "d".into(),
            ..Default::default()
        }
        .to_entity()
        .unwrap();
        assert!(FileData::from_entity(&dir).unwrap_err().contains(TYPE_FILE));
        assert!(DeletedData::from_entity(&dir).is_err());
    }
}
