//! **The person's files serve their own bytes** — a handler at [`PATTERN`]
//! that answers `get-request` on a file's tree path (`B-189`,
//! `DESIGN-2026-11-22-a-…`).
//!
//! ## What it is
//!
//! `EXTENSION-CONTENT` §4.1: *"A client that has a capability for a handler's
//! path can access the content that handler manages — no additional
//! content-specific capabilities are needed."* §4.2 names the operation,
//! `<handler>:get-request {blob_hash, hashes}` → `system/content/content-response`.
//! LOCAL-FILES v1.6 R2 §3.2 builds the same road for a mounted folder; this is
//! that road for a folder whose home is the tree (`APP-CONVENTION-FILES`).
//!
//! ⇒ **The permission is the tree's.** The request's resource is the file's
//! path, `/{owner}/files/{id}/{rel}`, and the dispatcher checks the caller's
//! grant on that path **before this body runs**. A share of one folder grants
//! this handler's `get-request` on that folder's prefix and nothing in
//! `system/content`, so knowing a hash grants nothing: a path in another folder
//! is refused at dispatch, and another folder's blob asked through a path you
//! hold is `missing`.
//!
//! ## What the body checks, and only this
//!
//! 1. The entity bound at the path is a file of either generation
//!    (`app/files/file`, or A14-1's `app/file-bundle/file`) — else `404`.
//! 2. The record's `content` is the `blob_hash` asked — else every hash asked
//!    is `missing`.
//! 3. Every requested hash is that blob or one of its chunks — else that hash
//!    is `missing`.
//! 4. ⛔ **The blob was delivered into THAT folder** ([`delivered_path`]) — else
//!    every hash asked is `missing`, as not held.
//!
//! Held, admissible entities are `included`; the rest are `missing` (CONTENT
//! §4.2). ⛔ **An inadmissible hash is answered exactly as a hash not held**
//! (core `-L` L2; `APP-CONVENTION-FILES` A5-1, arch's `A-23b-1`): not `409`, not
//! `400`, and a record whose blob is not held here is `missing` too, not `404`,
//! so the answer never tells *not yours* from *not here*. Only *no file at
//! that path* is `404`: the caller can read the path, so it discloses nothing.
//!
//! ⛔⛔ **F-6 — a folder serves only bytes delivered into it, and the record at
//! the path is NOT that proof** (`APP-CONVENTION-FILES` F-6, A5-2: *"a host MAY
//! instead admit by its own record of what it placed"*). Whoever bound the record
//! chose the hash, and since two-way sync (2026-11-11) another party binds
//! records here: a *Can edit* member's pull. Trusting the record served any blob
//! this peer held, from any folder, to anyone the folder is shared with, and
//! answered *does this peer hold that file* to whoever asked (2026-11-29, read
//! from the code: a pulled record naming a hash held elsewhere was walked as
//! *held* locally and served). ⇒ **Step 4 asks the host's own record**,
//! [`delivered_path`], written only where the bytes arrived in that folder:
//! placed by this peer, moved from a folder they were delivered into, or fetched
//! from the member whose version named them. The lasting answer is still writes
//! through this handler (`B-189` S6) or `EXTENSION-REVISION` §8.6a.
//!
//! ⚠ **Registered at boot, asynchronously** on the Direct arm (`shell/app`): a peer that
//! authenticates in the moment before it lands has the byte grant dropped by the
//! kernel's advertisement filter until it re-handshakes.
//!
//! ## Both arms, one body
//!
//! This is its own package so the two arms register the **same** handler: the
//! app installs it on a Direct peer with [`install_on`], and the Worker binary
//! (`worker/`) hands [`install_on`] to `entity-wasm-worker-host` as a
//! `HandlerFactory`, which runs it on the Worker's Init primary before `Ready`
//! when the main thread names [`PATTERN`] in `InitParams.handlers`. Nothing
//! here names the app, so the Worker does not link the app library (P8).

use std::collections::HashMap;
use std::sync::{Arc, Weak};

use entity_capability::{GrantEntry, IdScope, PathScope};
use entity_ecf::{bytes as ecf_bytes, text, to_ecf, Value};
use entity_entity::Entity;
use entity_handler::{
    error_entity, require_single_resource_path, HandlerContext, HandlerResult, STATUS_BAD_REQUEST,
    STATUS_INTERNAL_ERROR, STATUS_NOT_FOUND,
};
use entity_hash::Hash;
use entity_sdk::register_handler::{HandlerBody, HandlerSpec, OperationSpec, RegisteredHandler};

use entity_sdk::PeerContext;

/// Where the handler is bound: `/{owner}/app/files`. ⚠ **A prototype name** —
/// `APP-CONVENTION-FILES` names no handler yet, and a second host reads our
/// folders only if it asks the same one (`-22-c` to arch).
pub const PATTERN: &str = "app/files";

/// The operation — CONTENT §4.2's convention, LOCAL-FILES v1.6's name.
pub const GET_REQUEST: &str = "get-request";

/// The request's type, `{handler}/get-request` as LOCAL-FILES spells it.
pub const GET_REQUEST_TYPE: &str = "app/files/get-request";

/// The answer's type (CONTENT §4.2).
pub const CONTENT_RESPONSE: &str = "system/content/content-response";

/// Payload bytes one answer carries before the rest are `missing` (CONTENT §4.2's
/// frame budget). The follower asks a few chunks at a time
/// (`file_offer::FETCH_BATCH`), so this binds only a caller asking for more.
const FRAME_BUDGET: usize = 8 * 1024 * 1024;

/// `entity://{owner}/app/files` — what a reader dispatches to.
pub fn handler_uri(owner: &str) -> String {
    format!("entity://{owner}/{PATTERN}")
}

/// The grant entry that lets `grantee` read the bytes of every file under
/// `prefix` (a folder's `files/{id}/`) — **the share's byte grant**, beside the
/// `system/tree` `get`/`list` it already grants on the same prefix.
pub fn read_grant(prefix: &str) -> GrantEntry {
    let p = if prefix.ends_with('/') {
        prefix.to_string()
    } else {
        format!("{prefix}/")
    };
    GrantEntry {
        readable: true,
        handlers: PathScope::new(vec![PATTERN.to_string()]),
        resources: PathScope::new(vec![format!("{p}*")]),
        operations: IdScope::new(vec![GET_REQUEST.to_string()]),
        peers: None,
        constraints: None,
        allowances: None,
    }
}

// ---------------------------------------------------------------------------
// F-6 — the host's own record of what was delivered into each folder
// ---------------------------------------------------------------------------

/// `app/entity-browser/files-delivered` — one marker per `(folder, blob)`: this
/// blob's bytes arrived in this folder (F-6, A5-2's *its own record*).
///
/// ⛔ **OUTSIDE `files/`, on purpose.** Inside a folder's prefix it would travel
/// with every pull, and a member could write the proof with the record. No share
/// grants it, so it is also never read by another peer: the list of a folder's
/// blobs is the folder's to give, not this ledger's.
const DELIVERED_TYPE: &str = "app/entity-browser/files-delivered";

/// `/{pid}/app/entity-browser/files-delivered/` — the ledger, at its own type tag's address.
fn delivered_prefix(peer_id: &str) -> String {
    format!("/{peer_id}/{DELIVERED_TYPE}/")
}

/// `…/files-delivered/{folder_id}/{blob}` — *`blob` was delivered into
/// `folder_id` on this peer*.
pub fn delivered_path(peer_id: &str, folder_id: &str, blob: &Hash) -> String {
    format!("{}{folder_id}/{}", delivered_prefix(peer_id), blob.to_hex())
}

/// Marks the ledger as begun on this peer: every record bound before it was
/// admitted once, by [`admit_what_is_bound`].
pub fn ledger_begun_path(peer_id: &str) -> String {
    format!("{}.begun", delivered_prefix(peer_id))
}

/// The marker's entity. Empty: the path is the whole fact.
pub fn delivered_entity() -> Result<Entity, String> {
    Entity::new(DELIVERED_TYPE, to_ecf(&Value::Map(Vec::new()))).map_err(|e| e.to_string())
}

/// The folder id of `/{peer_id}/files/{id}/…`, or `None`.
pub fn folder_of<'a>(peer_id: &str, path: &'a str) -> Option<&'a str> {
    let rest = path
        .strip_prefix('/')?
        .strip_prefix(peer_id)?
        .strip_prefix("/files/")?;
    rest.split_once('/')
        .map(|(id, _)| id)
        .filter(|id| !id.is_empty())
}

/// ⚠ **Once per peer, the records bound before the ledger existed are admitted
/// as delivered** — they were served on the record's word until today, and a
/// ledger begun empty would take every share's bytes away at once. What this
/// admits is exactly what was served before, so it closes nothing that was
/// already bound and opens nothing new; everything bound after it goes through
/// the ledger. Before the handler registers, so no answer reads it half-written.
pub async fn admit_what_is_bound(peer: &PeerContext, peer_id: &str) -> Result<usize, String> {
    let begun = ledger_begun_path(peer_id);
    if peer
        .store()
        .load(&begun)
        .await
        .map_err(|e| e.to_string())?
        .is_some()
    {
        return Ok(0);
    }
    let bound = peer
        .store()
        .list_entities_async(&format!("/{peer_id}/files/"))
        .await
        .map_err(|e| e.to_string())?;
    let mut admitted = 0;
    for (path, entity) in bound {
        let (Some(folder), Ok(record)) =
            (folder_of(peer_id, &path), FileRecord::from_entity(&entity))
        else {
            continue;
        };
        peer.store()
            .put_async(
                &delivered_path(peer_id, folder, &record.content),
                delivered_entity()?,
            )
            .await
            .map_err(|e| e.to_string())?;
        admitted += 1;
    }
    peer.store()
        .put_async(&begun, delivered_entity()?)
        .await
        .map_err(|e| e.to_string())?;
    Ok(admitted)
}

/// `get-request` params: the blob the caller expects at the path, and the
/// hashes it wants (the blob itself, its chunks).
pub fn get_request_params(blob: &Hash, hashes: &[Hash]) -> Result<Entity, String> {
    let data = to_ecf(&Value::Map(vec![
        (text("blob_hash"), ecf_bytes(blob.to_bytes())),
        (
            text("hashes"),
            Value::Array(hashes.iter().map(|h| ecf_bytes(h.to_bytes())).collect()),
        ),
    ]));
    Entity::new(GET_REQUEST_TYPE, data).map_err(|e| format!("get-request params: {e}"))
}

/// Register the handler on a peer's own context, on either arm. **Hold the returned
/// handle for the peer's lifetime** — dropping it unregisters.
pub async fn install_on(
    ctx: &Arc<PeerContext>,
    peer_id: &str,
) -> Result<RegisteredHandler, String> {
    match admit_what_is_bound(ctx, peer_id).await {
        Ok(0) => {}
        Ok(n) => tracing::info!(
            records = n,
            "files: the delivery ledger begins — every record already bound is admitted once"
        ),
        Err(e) => {
            return Err(format!(
                "files handler: the delivery ledger did not begin: {e}"
            ))
        }
    }
    let spec = HandlerSpec::new(
        PATTERN,
        "files",
        vec![OperationSpec::new(GET_REQUEST)
            .with_input(GET_REQUEST_TYPE)
            .with_output(CONTENT_RESPONSE)],
    )
    .with_description("the person's files: a file's bytes, to a caller who may read its path");
    let body = body(Arc::downgrade(ctx), peer_id.to_string());
    ctx.register_handler(spec, body)
        .await
        .map_err(|e| format!("files handler: {e}"))
}

/// The body. **Weak**, because the handler lives in the peer's own registry: a
/// strong reference would keep the peer alive through its own handler.
fn body(peer: Weak<PeerContext>, local_pid: String) -> HandlerBody {
    Arc::new(move |ctx: &HandlerContext| {
        let path = require_single_resource_path(
            ctx.resource_target.as_ref(),
            &local_pid,
            "app/files:get-request (the file's path)",
        );
        let params = decode_params(&ctx.params);
        let peer = peer.upgrade();
        let local_pid = local_pid.clone();
        Box::pin(async move {
            let path = match path {
                Ok(p) => p,
                Err(refused) => return Ok(refused),
            };
            let (blob_hash, hashes) = match params {
                Ok(v) => v,
                Err(why) => {
                    tracing::debug!(%why, "app/files:get-request: refused, invalid params");
                    return Ok(refuse(STATUS_BAD_REQUEST, "invalid_params", &why));
                }
            };
            let Some(peer) = peer else {
                return Ok(refuse(
                    STATUS_INTERNAL_ERROR,
                    "internal_error",
                    "the peer is gone",
                ));
            };
            Ok(serve(&peer, &local_pid, &path, &blob_hash, &hashes).await)
        })
    })
}

/// Steps 1–3 of the module doc, then the answer. The peer's own store: the
/// dispatcher checked the caller's grant on `path` before this body ran.
async fn serve(
    peer: &PeerContext,
    local_pid: &str,
    path: &str,
    blob_hash: &Hash,
    hashes: &[Hash],
) -> HandlerResult {
    // `APP-CONVENTION-FILES` A5-1 `[MUST]`: `404 not_found`, the answer a tree `get` of the path gives.
    // (`file_not_found` is LOCAL-FILES' mounted-folder road, not this one; core-rust's status-code
    // census caught it when this package moved, `B-345`.)
    let not_found = || refuse(STATUS_NOT_FOUND, "not_found", "no file at that path");
    let unreadable = |what: &str, e: &dyn std::fmt::Display| {
        refuse(
            STATUS_INTERNAL_ERROR,
            "storage_error",
            &format!("{what} is held and could not be read: {e}"),
        )
    };

    // 1. The record at the path.
    let record = match peer.store().load(path).await {
        Ok(Some(entity)) => entity,
        Ok(None) => return not_found(),
        Err(e) => return unreadable("the record", &e),
    };
    let Ok(record) = FileRecord::from_entity(&record) else {
        return not_found();
    };

    // 2. The blob is the one the record names — else nothing is admissible.
    // 4. ...and it was delivered into this folder (F-6). Answered exactly as a
    //    blob not held, so the answer is no oracle for what is held elsewhere.
    let delivered = match folder_of(local_pid, path) {
        Some(folder) => peer
            .store()
            .load(&delivered_path(local_pid, folder, blob_hash))
            .await
            .map(|e| e.is_some()),
        None => Ok(false),
    };
    match delivered {
        Ok(true) if record.content == *blob_hash => {}
        Err(e) => return unreadable("the delivery record", &e),
        _ => {
            return answer(
                Vec::new(),
                hashes.iter().map(|h| ecf_bytes(h.to_bytes())).collect(),
                HashMap::new(),
            )
        }
    }
    let blob = match peer.store().load_by_hash(blob_hash).await {
        Ok(Some(b)) => b,
        Ok(None) => {
            return answer(
                Vec::new(),
                hashes.iter().map(|h| ecf_bytes(h.to_bytes())).collect(),
                HashMap::new(),
            )
        }
        Err(e) => return unreadable("the blob", &e),
    };
    let chunks = match entity_content::blob_entity_chunk_hashes(&blob) {
        Ok((_, chunks)) => chunks,
        Err(e) => return unreadable("the blob", &e),
    };

    let mut found = Vec::new();
    let mut missing = Vec::new();
    let mut included: HashMap<Hash, Entity> = HashMap::new();
    let mut used = 0usize;
    for h in hashes {
        // 3. A hash that is neither the blob nor one of its chunks.
        if h != blob_hash && !chunks.contains(h) {
            missing.push(ecf_bytes(h.to_bytes()));
            continue;
        }
        let entity = if h == blob_hash {
            Some(blob.clone())
        } else {
            match peer.store().load_by_hash(h).await {
                Ok(e) => e,
                Err(e) => return unreadable("a chunk", &e),
            }
        };
        match entity {
            Some(e) if used + e.data.len() <= FRAME_BUDGET || included.is_empty() => {
                used += e.data.len();
                found.push(ecf_bytes(h.to_bytes()));
                included.insert(*h, e);
            }
            _ => missing.push(ecf_bytes(h.to_bytes())),
        }
    }
    answer(found, missing, included)
}

/// The `content-response`: `found` / `missing`, the found entities `included`.
fn answer(
    found: Vec<Value>,
    missing: Vec<Value>,
    included: HashMap<Hash, Entity>,
) -> HandlerResult {
    let data = to_ecf(&Value::Map(vec![
        (text("found"), Value::Array(found)),
        (text("missing"), Value::Array(missing)),
    ]));
    match Entity::new(CONTENT_RESPONSE, data) {
        Ok(result) => HandlerResult::ok_with_included(result, included),
        Err(e) => refuse(STATUS_INTERNAL_ERROR, "internal_error", &e.to_string()),
    }
}

fn refuse(status: u32, code: &str, message: &str) -> HandlerResult {
    HandlerResult::error(status, error_entity(code, message))
}

fn decode_params(params: &Entity) -> Result<(Hash, Vec<Hash>), String> {
    if params.entity_type != GET_REQUEST_TYPE {
        return Err(format!(
            "expected {GET_REQUEST_TYPE}, got {}",
            params.entity_type
        ));
    }
    let value: Value =
        ciborium::from_reader(params.data.as_slice()).map_err(|e| format!("params: {e}"))?;
    let field = |key: &str| {
        value.as_map().and_then(|m| {
            m.iter()
                .find(|(k, _)| k.as_text() == Some(key))
                .map(|(_, v)| v)
        })
    };
    let hash = |v: &Value| {
        v.as_bytes()
            .ok_or("a hash is not a bstr")
            .and_then(|b| Hash::from_bytes(b).map_err(|_| "a hash does not decode"))
    };
    let blob = hash(field("blob_hash").ok_or("blob_hash required")?)?;
    let hashes = field("hashes")
        .and_then(Value::as_array)
        .ok_or("hashes required")?
        .iter()
        .map(hash)
        .collect::<Result<Vec<_>, _>>()?;
    Ok((blob, hashes))
}

// ---------------------------------------------------------------------------
// F-2 — the file record (`APP-CONVENTION-FILES`), which the body reads at the
// path. Here, not in the app, so both arms decode it with one decoder; the app's
// `person_files` re-exports it.
// ---------------------------------------------------------------------------

/// `app/files/file` — a file record, bound at the file's path (F-2).
pub const FILE_TYPE: &str = "app/files/file";

/// What a reader gets for a file in a person's folder, **whichever generation
/// is bound there** (FILES Amendment 14, `B-328` step 1).
///
/// Two generations are bound at a file's path, and every reader takes both:
/// - **`app/files/file`** ([`FILE_TYPE`]): F-2's record, `{content, size, ?
///   media_type, ? modified_at}`. Every file written before A14, and every file
///   this host wrote until `B-328` step 3. Read, never written again.
/// - **`app/file-bundle/file`** ([`BUNDLE_FILE_TYPE`]): A14-1's entry, `{content,
///   ? executable: true}` — **what the disk bridge binds from core-rust's L1 on.**
///   No size (the blob's `total_size`), and the writer's time and media type sit
///   beside it as a [`Declaration`], which a listing attaches.
///
/// ⛔ There is no `path`, no `name` and no `written` here, and that is the
/// record's whole content. The file's name is the last segment of the path it is
/// bound at, so a copy is one new binding of the same entity, a rename is a
/// re-bind, and two identical files are one entity. A record carrying a
/// root-relative path, a disk's mtime or a *written* flag would be a different
/// entity on every device holding the same bytes — and then two replicas of one
/// folder disagree about a file neither changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileRecord {
    /// The `system/content/blob` carrying the bytes.
    pub content: Hash,
    /// The blob's `total_size` — **`None` is *not known yet***, never `0`.
    ///
    /// A legacy record carries it, so it is always `Some` there. A bundle entry
    /// does not (A14-1: *"size is read from the blob"*), so it is `Some` only
    /// where a reader with a store held the blob and filled it in; *"a host that
    /// does not hold it yet says the size is not known yet."*
    pub size: Option<u64>,
    /// The writer's statement that the file runs (A14-1). Always `false` for a
    /// legacy record, which cannot carry it.
    pub executable: bool,
    /// **Declared** by whoever wrote the file — absent when nobody declared one.
    ///
    /// ⛔ A host that infers a media type from an extension does so **at display
    /// time** and MUST NOT write the guess here (two hosts' extension tables
    /// differ). ⚠ **This is why a file placed from a browser's file picker
    /// carries `None`:** a `File`'s `type` is the engine's extension lookup, not
    /// a declaration by the writer, and writing it would make the same bytes a
    /// different entity on a device whose engine guesses differently.
    pub media_type: Option<String>,
    /// ms since epoch: when the **writer** changed the content. Carried
    /// unchanged by every replica and every mount; never a replica's own
    /// observation. A picker's `lastModified` is the disk's declaration of the
    /// writer's time and may be used **once, at first index** (F-2).
    pub modified_at: Option<u64>,
}

impl FileRecord {
    /// The entry a writer binds for this file (A14-1): its bytes and its flag,
    /// nothing else. ⛔ **There is no encoder for `app/files/file`** — `B-328`
    /// step 3 retired it, so no road in this host can write one; its
    /// `media_type`/`modified_at` go beside the entry as a [`Declaration`].
    pub fn entry(&self) -> BundleEntry {
        BundleEntry::File {
            content: self.content,
            executable: self.executable,
        }
    }

    /// The writer's declaration for this file (A14-2), or `None` when it
    /// declares nothing — an empty declaration is not written.
    pub fn declaration(&self) -> Option<Declaration> {
        (self.media_type.is_some() || self.modified_at.is_some()).then(|| Declaration {
            media_type: self.media_type.clone(),
            modified_at: self.modified_at,
        })
    }

    /// Read a file of **either generation** (F-8: the type is checked first, and
    /// anything else is an error).
    ///
    /// - Legacy: `content` and `size` are **required**, because a file row with
    ///   no content and `size: 0` is a nameless empty file in a listing, which
    ///   is a worse answer than an error.
    /// - Bundle: [`BundleEntry::from_entity`]'s W2 check; `size`, `media_type` and
    ///   `modified_at` are `None` here, for a listing to fill.
    pub fn from_entity(entity: &Entity) -> Result<Self, String> {
        if entity.entity_type == BUNDLE_FILE_TYPE {
            let BundleEntry::File {
                content,
                executable,
            } = BundleEntry::from_entity(entity)?
            else {
                unreachable!("a file entry decodes as a file")
            };
            return Ok(FileRecord {
                content,
                size: None,
                executable,
                media_type: None,
                modified_at: None,
            });
        }
        let value = body_of(entity, FILE_TYPE)?;
        let content = field(&value, "content")
            .ok_or_else(|| "file record has no content".to_string())
            .and_then(entity_local_files::types::decode_hash_record)?;
        let size = field(&value, "size")
            .and_then(entity_local_files::types::value_to_u64)
            .ok_or_else(|| "file record has no size".to_string())?;
        Ok(FileRecord {
            content,
            size: Some(size),
            executable: false,
            media_type: field(&value, "media_type").and_then(|v| v.as_text().map(str::to_string)),
            modified_at: field(&value, "modified_at")
                .and_then(entity_local_files::types::value_to_u64),
        })
    }

    /// Is this the bundle generation, whose declaration a listing reads beside it?
    /// (A legacy record carries its own `media_type`/`modified_at`.)
    pub fn is_bundle_entry(entity: &Entity) -> bool {
        entity.entity_type == BUNDLE_FILE_TYPE
    }

    /// Take a writer's declaration into the read view (A14-2). Only fields the
    /// declaration states are taken; a legacy record's own stand.
    pub fn declared(mut self, declaration: &Declaration) -> Self {
        if declaration.media_type.is_some() {
            self.media_type = declaration.media_type.clone();
        }
        if declaration.modified_at.is_some() {
            self.modified_at = declaration.modified_at;
        }
        self
    }
}

// ---------------------------------------------------------------------------
// FILES Amendment 14 — the file bundle's three entries and the writer's
// declaration beside them (`APP-CONVENTION-FILE-BUNDLE` §2, §2.1; FILES A14-1,
// A14-2), **through core-rust's one codec** in `entity_local_files::types`
// (`CR-10s-1`): the bridge that binds them from a disk and every reader and
// writer here state each rule once. Ours was deleted in `B-328` step 3 after a
// row showed both gave the same bytes; `a14_tests::the_codec_writes_the_bytes_
// step_1_wrote` keeps those bytes.
// ---------------------------------------------------------------------------

pub use entity_local_files::types::{
    declared_prefix, entry_floor_key, floor_hex, lowest_declaration, BundleEntry,
    DeclarationData as Declaration, DECLARED_DIR, FOLDER_RESERVED,
    TYPE_BUNDLE_DIRECTORY as BUNDLE_DIRECTORY_TYPE, TYPE_BUNDLE_FILE as BUNDLE_FILE_TYPE,
    TYPE_BUNDLE_LINK as BUNDLE_LINK_TYPE, TYPE_FILE_DECLARATION as DECLARATION_TYPE,
};

/// The `{entry_hex}` / `{declaration_hex}` segment of A14-2's key for a bound
/// entity: [`entry_floor_key`] for a bundle entry, [`floor_hex`] for anything
/// else (a declaration keys itself by its own floor hash).
///
/// `None` for a bundle entry that does not decode, or a file entry whose
/// `content` is in another format (its blob's closure would have to be
/// re-derived at the floor first, which this host does not do: its home is the
/// floor, so it writes none).
pub fn floor_key(entity: &Entity) -> Option<String> {
    match entity.entity_type.as_str() {
        BUNDLE_FILE_TYPE | BUNDLE_LINK_TYPE | BUNDLE_DIRECTORY_TYPE => {
            entry_floor_key(&BundleEntry::from_entity(entity).ok()?)
        }
        _ => floor_hex(&entity.entity_type, &entity.data).ok(),
    }
}

/// The CBOR body of an entity whose type must be `expected` (F-8).
pub fn body_of(entity: &Entity, expected: &str) -> Result<Value, String> {
    if entity.entity_type != expected {
        return Err(format!("not a {expected}: {}", entity.entity_type));
    }
    ciborium::from_reader(entity.data.as_slice()).map_err(|e| format!("cbor: {e}"))
}

pub fn field<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    value
        .as_map()?
        .iter()
        .find(|(k, _)| k.as_text() == Some(key))
        .map(|(_, v)| v)
}

#[cfg(test)]
mod a14_tests {
    //! FILES Amendment 14 here: the codec's rows as this package reads and
    //! writes through it (`B-328` steps 1 and 3). W2's own refusals are the
    //! codec's rows, in `entity-local-files`. The listing and writer rows drive a
    //! peer and live in `entity-sdk-files`' and entity-browser-rust's tests.
    use super::*;
    use entity_ecf::integer;

    fn blob() -> Hash {
        Hash::compute_format(
            "system/content/blob",
            b"\xa0",
            entity_hash::HASH_ALGORITHM_SHA256,
        )
        .unwrap()
    }

    fn entity(ty: &str, fields: Vec<(Value, Value)>) -> Entity {
        Entity::new(ty, to_ecf(&Value::Map(fields))).unwrap()
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// A pre-A14 record, spelled by hand: nothing in this host encodes one now.
    fn legacy(size: u64, media_type: Option<&str>, modified_at: Option<u64>) -> Entity {
        let mut fields = vec![
            (text("content"), ecf_bytes(blob().to_bytes())),
            (text("size"), integer(size as i64)),
        ];
        if let Some(mt) = media_type {
            fields.push((text("media_type"), text(mt)));
        }
        if let Some(ms) = modified_at {
            fields.push((text("modified_at"), integer(ms as i64)));
        }
        entity(FILE_TYPE, fields)
    }

    #[test]
    fn both_generations_read_as_one_file_and_only_the_legacy_one_carries_a_size() {
        let read = FileRecord::from_entity(&legacy(5, Some("text/plain"), Some(7))).unwrap();
        assert_eq!(
            read,
            FileRecord {
                content: blob(),
                size: Some(5),
                executable: false,
                media_type: Some("text/plain".into()),
                modified_at: Some(7),
            }
        );

        let entry = BundleEntry::File {
            content: blob(),
            executable: true,
        }
        .to_entity()
        .unwrap();
        let read = FileRecord::from_entity(&entry).unwrap();
        assert_eq!(read.content, blob());
        assert!(read.executable);
        assert_eq!(
            read.size, None,
            "a bundle entry's size is not known until its blob is"
        );
        assert_eq!((read.media_type, read.modified_at), (None, None));
        assert!(FileRecord::is_bundle_entry(&entry));
    }

    /// ⭐ **`B-328` step 3: what a writer binds is the entry, and what it
    /// declares goes beside it.** The record's size, media type and time never
    /// reach the entry, so the same bytes are one entity whoever wrote them and
    /// whenever (`FILES-RECORD-PORTABLE`).
    #[test]
    fn a_writer_binds_the_entry_and_declares_the_rest_beside_it() {
        let at = |media_type: Option<&str>, modified_at: Option<u64>| FileRecord {
            content: blob(),
            size: Some(1),
            executable: false,
            media_type: media_type.map(String::from),
            modified_at,
        };
        let early = at(Some("text/plain"), Some(1));
        let late = at(None, Some(2));
        assert_eq!(
            early.entry().to_entity().unwrap().content_hash,
            late.entry().to_entity().unwrap().content_hash,
            "two writers of the same bytes bound two entities"
        );
        assert_eq!(early.entry().entity_type(), BUNDLE_FILE_TYPE);
        assert_eq!(
            early.declaration(),
            Some(Declaration {
                media_type: Some("text/plain".into()),
                modified_at: Some(1)
            })
        );
        assert_eq!(at(None, None).declaration(), None, "an empty declaration");
        let runs = FileRecord {
            executable: true,
            ..early
        };
        assert_ne!(
            runs.entry().to_entity().unwrap().content_hash,
            late.entry().to_entity().unwrap().content_hash,
            "the flag is in the entry"
        );
    }

    /// ⭐ **`CR-10s-1`: the codec writes exactly the bytes step 1's copy wrote.**
    /// Before the copy was deleted, both encoded every case below and agreed
    /// byte for byte; these are those bytes, so an entry or a declaration a
    /// person already holds keeps its key.
    #[test]
    fn the_codec_writes_the_bytes_step_1_wrote() {
        let entry = |executable| BundleEntry::File {
            content: blob(),
            executable,
        };
        let plain = entry(false).to_entity().unwrap();
        assert_eq!(
            hex(&plain.data),
            "a167636f6e74656e74582100d300cd4b987d6086bb4ed282879224944048a39946cf6d4a31586717aa152d47"
        );
        assert_eq!(
            floor_key(&plain).unwrap(),
            "002bd43eb8a65466f53e12f3a98e68819c89c04ce0f710087e2d70fee6e078b7da"
        );
        let runs = entry(true).to_entity().unwrap();
        assert_eq!(
            hex(&runs.data),
            "a267636f6e74656e74582100d300cd4b987d6086bb4ed282879224944048a39946cf6d4a31586717aa152d476a65786563757461626c65f5"
        );
        assert_eq!(
            floor_key(&runs).unwrap(),
            "001c518deadb8ea0b9a3a0d7d50b99186896ad688583f7f3e87bbf289ce2bc29e8"
        );
        let declared = Declaration {
            media_type: Some("text/x-sh".into()),
            modified_at: Some(1_765_000_000_000),
        }
        .to_entity()
        .unwrap();
        assert_eq!(
            hex(&declared.data),
            "a26a6d656469615f7479706569746578742f782d73686b6d6f6469666965645f61741b0000019af232b200"
        );
        assert_eq!(
            floor_key(&declared).unwrap(),
            "00a92d32ddab4cee5e6051260e0e36f2df311c15260b39b6c44a61089449d859b4"
        );
        let link = BundleEntry::Link {
            target: b"../a".to_vec(),
        };
        assert_eq!(hex(&link.data()), "a166746172676574442e2e2f61");
        assert_eq!(hex(&BundleEntry::Directory.data()), "a0");
    }

    #[test]
    fn an_entry_that_breaks_w2_is_not_a_file() {
        let content = || (text("content"), ecf_bytes(blob().to_bytes()));
        let cases = [
            (
                "executable: false",
                vec![content(), (text("executable"), Value::Bool(false))],
            ),
            ("an extra key", vec![content(), (text("size"), integer(1))]),
            ("no content", vec![]),
        ];
        for (what, fields) in cases {
            assert!(
                FileRecord::from_entity(&entity(BUNDLE_FILE_TYPE, fields)).is_err(),
                "{what} read as a file"
            );
        }
    }

    #[test]
    fn the_declaration_key_is_the_floor_hash_of_the_entry_in_66_digits() {
        let entry = BundleEntry::File {
            content: blob(),
            executable: false,
        }
        .to_entity()
        .unwrap();
        let key = floor_key(&entry).unwrap();
        let by_hand = Hash::compute_format(
            BUNDLE_FILE_TYPE,
            &entry.data,
            entity_hash::HASH_ALGORITHM_SHA256,
        )
        .unwrap();
        assert_eq!(key, by_hand.to_hex());
        assert_eq!(key.len(), 66);
        assert_eq!(
            declared_prefix("/p/files/f/", &key),
            format!("/p/files/f/.folder/declared/{key}/")
        );

        // An entry whose content is not at the floor has no key this host computes.
        let other = Hash::compute_format(
            "system/content/blob",
            b"\xa0",
            entity_hash::HASH_ALGORITHM_SHA384,
        )
        .unwrap();
        let entry = BundleEntry::File {
            content: other,
            executable: false,
        }
        .to_entity()
        .unwrap();
        assert_eq!(floor_key(&entry), None);
    }

    #[test]
    fn a_declaration_takes_only_what_it_states() {
        let read = FileRecord::from_entity(&legacy(1, Some("text/plain"), Some(9))).unwrap();
        let declared = read.declared(&Declaration {
            media_type: None,
            modified_at: Some(3),
        });
        assert_eq!(declared.media_type.as_deref(), Some("text/plain"));
        assert_eq!(declared.modified_at, Some(3));
    }
}
