//! `file_offer` — a browser peer as the **serving** side of a file transfer.
//!
//! Everything else in the transfer path already exists and is transport-
//! agnostic: upload (`dom/file_transfer.rs` → `Action::UploadFile` → op
//! `write`), browse (`list`), download-to-device (`ops::download`). What a
//! browser could not do is *be the counterpart* — all three target
//! `entity://{peer}/local/files`, and `entity-local-files` is
//! `#![cfg(not(target_arch = "wasm32"))]`, mounted by the Tauri backend. Two
//! browsers had nobody to receive.
//!
//! The receiving surface is a different handler, not new code: `system/content`
//! (`ingest` §6.3 / `get` §6.2) is registered on **every** peer — it rides the
//! `content` feature, which we enable for the native peer and the wasm SDK
//! alike. It is chunked, hash-addressed and frame-budgeted. So this module is a
//! swap and a name:
//!
//! - **Offer (sender).** Chunk the bytes locally (`entity_content`, §3.2 fixed),
//!   `ingest` the blob + chunks into our own `system/content` namespace, then
//!   publish a small **manifest** entity in *our* app namespace
//!   (`app/entity-browser/offers/{blob-hex}`) carrying name/size/blob/from.
//!   Content is hash-addressed; the manifest is what gives a hash a filename.
//! - **Pull (receiver).** List the sender's offers over `system/tree`, then walk
//!   the blob's closure with `system/content:get` and `reassemble` the bytes.
//!
//! **Pull, not push** (`PLAN-2026-08-16` §2b decision 1): the sender ingests
//! into its *own* store and advertises; the receiver fetches. It needs only a
//! **read** grant rather than letting a stranger write into your tree, reuses
//! the reassembly `ops::download` already does, and the accept/decline moment
//! comes for free.
//!
//! **Transport-immaterial by construction.** Every call here goes through
//! `Peers::execute`, which dispatches over whatever pooled connection reaches
//! the target — a WebRTC data channel exactly as readily as a WebSocket. There
//! is no branch on transport in this file, and there must never be one.
//!
//! **Arm-agnostic by construction.** Every call goes through
//! [`DispatchHandle`], which branches on the arm exactly once, in one file —
//! there is no `store()`, no `PeerContext`, no `ContentStore` off the peer
//! here, so a Worker-arm peer offers files the same way a Direct-arm one does.
//! The only `ContentStore` in this module is a private in-memory scratch store
//! used to chunk and to reassemble. The handle is also what makes these flows
//! *spawnable*: they are sequential (list → read each, blob → its chunks), so
//! they keep dispatching after their first `.await`, which a borrowed `&Peers`
//! cannot survive.
//!
//! ## The closure walk (why `pull` is two round-trips, not one)
//!
//! `system/content:get` returns exactly the hashes you ask for. The blob
//! manifest names its chunks, so the receiver must fetch the blob first, decode
//! its chunk list, then fetch the chunks — in batches, because the response has
//! a frame budget (16 MiB default) and the handler moves the overflow to
//! `missing` for the requester to re-ask. Upstream has this sequencer
//! (`entity_content::ensure_closure`), but it takes a `&dyn Dispatcher`, which
//! only the Direct arm can produce; [`pull_offer`] is the same walk over
//! `Peers::execute` so both arms are served. `ops::download`'s "chunks may not
//! be inlined — the follow-up is a `system/content:get` round-trip" note names
//! exactly this loop.

use entity_content::{blob_chunk_hashes_async, create_blob};

use crate::blob::Tally;
use entity_ecf::{bytes as ecf_bytes, integer, text, to_ecf, Value};
use entity_entity::Entity;
use entity_hash::Hash;
use entity_sdk_convention::app_paths::{offer_path, offers_prefix, CONVENTION_NS};
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_dispatch::remote_read::{empty_params, remote_execute, resource_opts};
use entity_store::{ContentStore, MemoryContentStore};
use std::sync::Arc;

/// Entity type of an offer manifest — our namespace, our shape
/// (`AGENTS.md`: path namespaces stay app-tier, not SDK).
pub const OFFER_TYPE: &str = "app/entity-browser/file-offer";

/// The `system/content` namespace offered files are ingested into. One
/// namespace for all offers: the manifest, not the namespace, is what
/// distinguishes files.
pub const NAMESPACE: &str = "files";

/// FastCDC target chunk size (CONTENT §3.6) — **the same chunker as sites, app
/// assets and the native `local/files` node** (1 MiB average, 256 KiB min, 2 MiB
/// max), so identical bytes are identical chunks on every road
/// (`DOMAIN-LOCAL-FILES` §6, `B-60`). Until 2026-11-11 this was a *fixed*
/// 256 KiB, chosen for one-shot transfer and inherited by the Files hub through
/// [`ingest_into`]: a person's files shared no chunk with anything else, and an
/// edit in the middle of a file moved every chunk after it.
pub const CHUNK_TARGET: usize = crate::bytes::CANONICAL_CHUNK_SIZE;

/// Chunks asked for per `system/content:get`. Four at the 1 MiB target keeps a
/// reply near ~4 MiB (8 MiB at the 2 MiB max), well inside the 16 MiB frame
/// budget and gentle on wasm memory. Not load-bearing for correctness: the
/// handler packs a reply to its frame budget and [`walk_closure`] re-asks for
/// whatever did not fit.
pub const FETCH_BATCH: usize = 4;

/// In [`crate::base::bytes`], below every module that checks it; re-exported so `file_offer::` callers
/// are unchanged.
pub use crate::bytes::{human_bytes, MAX_OFFER_BYTES};

/// One advertised file. `blob` is the content hash of its `system/content/blob`
/// manifest — the id under which the offer is published, so re-offering the
/// same bytes is an idempotent overwrite rather than a second row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileOffer {
    pub name: String,
    pub size: u64,
    pub blob: Hash,
    /// The peer that offered it — carried in the manifest so a pulled file
    /// remembers where it came from even after the listing is gone.
    pub from: String,
    /// The app that handed this file to the host (`x-file`, `domain::apps::app_files` (the app)),
    /// or `None` for a file a person offered themselves. See [`OfferSource`].
    pub source: Option<OfferSource>,
}

/// Which app produced an offered file.
///
/// **Encoded only when present**, under the manifest key [`SOURCE_KEY`]: a
/// file a person offered carries no such key, so every manifest written before
/// this field existed — and every one written without an app — keeps its exact
/// bytes and content hash. An older decoder ignores the key (unknown keys are
/// skipped), so a peer on an earlier build still lists the file.
///
/// `set` + `app` are the stable identity (the catalog's set and app id, the
/// same pair that keys the app's saves); `name` is the display name **as it
/// was when the file was kept**, carried so a reader on another peer — who may
/// not have that app installed at all — can still say where the file came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfferSource {
    pub set: String,
    pub app: String,
    pub name: String,
}

/// The manifest key an [`OfferSource`] is encoded under.
pub(crate) const SOURCE_KEY: &str = "app";

impl FileOffer {
    /// The path segment this offer is published under (hex of the blob hash,
    /// which is already a safe single segment).
    pub fn id(&self) -> String {
        self.blob.to_hex()
    }
}

/// The inverse of [`FileOffer::id`] — an offer id back to its blob hash.
///
/// `to_hex` encodes the **whole wire form** (`[format varint || digest]`), so
/// this decodes to bytes and hands them to `Hash::from_bytes`, which is what
/// validates the format code. Lives beside `id()` so the pair cannot drift.
pub fn hash_from_id(id: &str) -> Result<Hash, String> {
    if !id.len().is_multiple_of(2) || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("offer id is not hex: {id:?}"));
    }
    let bytes: Vec<u8> = (0..id.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&id[i..i + 2], 16).expect("validated as hex above"))
        .collect();
    Hash::from_bytes(&bytes).map_err(|e| format!("offer id is not a hash: {e}"))
}

// ---------------------------------------------------------------------------
// Manifest codec
// ---------------------------------------------------------------------------
/// Encode an offer as its manifest entity.
pub fn manifest_entity(offer: &FileOffer) -> Result<Entity, String> {
    manifest_entity_as(offer, OFFER_TYPE)
}

/// [`manifest_entity`] under another entity type. The body is shared with a file
/// an app kept privately (`domain::files::kept_files` (the app)); the TYPE is what keeps the two
/// apart, so a private file can never decode as something we offer.
pub fn manifest_entity_as(offer: &FileOffer, entity_type: &str) -> Result<Entity, String> {
    let mut fields = vec![
        (text("name"), text(offer.name.clone())),
        (text("size"), integer(offer.size as i64)),
        (text("blob"), ecf_bytes(offer.blob.to_bytes())),
        (text("from"), text(offer.from.clone())),
    ];
    // Absent, not empty, for a person's own file: see [`OfferSource`].
    if let Some(src) = &offer.source {
        fields.push((
            text(SOURCE_KEY),
            Value::Map(vec![
                (text("set"), text(src.set.clone())),
                (text("id"), text(src.app.clone())),
                (text("name"), text(src.name.clone())),
            ]),
        ));
    }
    let data = to_ecf(&Value::Map(fields));
    Entity::new(entity_type, data).map_err(|e| format!("file manifest: {e}"))
}

/// Decode a manifest entity. `None` for a wrong type or any malformed body —
/// a stranger's tree is untrusted input, so this never panics and never
/// half-fills an offer.
pub fn decode_manifest(entity: &Entity) -> Option<FileOffer> {
    decode_manifest_as(entity, OFFER_TYPE)
}

/// [`decode_manifest`] for another entity type; `None` for any other type.
pub fn decode_manifest_as(entity: &Entity, entity_type: &str) -> Option<FileOffer> {
    if entity.entity_type != entity_type {
        return None;
    }
    let value: Value = ciborium::from_reader(entity.data.as_slice()).ok()?;
    let map = value.as_map()?;
    let (mut name, mut size, mut blob, mut from, mut source) = (None, None, None, None, None);
    for (k, v) in map {
        match k.as_text() {
            Some("name") => name = v.as_text().map(str::to_string),
            Some("size") => {
                size = v
                    .as_integer()
                    .and_then(|i| u64::try_from(i128::from(i)).ok())
            }
            Some("blob") => blob = v.as_bytes().and_then(|b| Hash::from_bytes(b).ok()),
            Some("from") => from = v.as_text().map(str::to_string),
            Some(SOURCE_KEY) => source = decode_source(v),
            _ => {}
        }
    }
    Some(FileOffer {
        name: name?,
        size: size?,
        blob: blob?,
        from: from.unwrap_or_default(),
        source,
    })
}

/// The `app` field of a manifest. **An unreadable one drops to `None` and keeps
/// the offer**: the source is a label about the file, and a stranger's malformed
/// label must not hide a file whose name, size and bytes are all fine. The cost
/// is stated — a malformed source reads as "a person offered this" — and it is
/// the cheaper mistake, since nothing branches on it but the words beside a row.
fn decode_source(v: &Value) -> Option<OfferSource> {
    let (mut set, mut app, mut name) = (None, None, None);
    for (k, v) in v.as_map()? {
        match k.as_text() {
            Some("set") => set = v.as_text().map(str::to_string),
            Some("id") => app = v.as_text().map(str::to_string),
            Some("name") => name = v.as_text().map(str::to_string),
            _ => {}
        }
    }
    let (set, app) = (set?, app?);
    if set.is_empty() || app.is_empty() {
        return None;
    }
    // A missing display name is recoverable: the id is still a name.
    let name = name
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| app.clone());
    Some(OfferSource { set, app, name })
}

// ---------------------------------------------------------------------------
// Wire shapes (`system/content` §6.2 / §6.3)
// ---------------------------------------------------------------------------
/// The namespace path both ops name in their `resource`. Fully qualified,
/// because the handler writes the §6.4.2 presence binding at
/// `{namespace}/{hex(H)}` — a bare `system/content/files` would bind outside
/// any peer's tree.
pub fn namespace_resource(peer_id: &str) -> String {
    namespace_resource_for(peer_id, NAMESPACE)
}

/// [`namespace_resource`] for another `system/content` namespace.
pub fn namespace_resource_for(peer_id: &str, namespace: &str) -> String {
    format!("/{peer_id}/system/content/{namespace}")
}

/// `ingest` params in **envelope** mode: `root` is the blob manifest, `included`
/// carries every chunk keyed by its own content hash (the handler validates
/// `content_hash(entity) == key` and rejects a mismatch).
pub fn ingest_params(blob: &Entity, chunks: &[Entity]) -> Result<Entity, String> {
    ingest_batch_params(Some(blob), chunks)
}

/// [`ingest_params`] for one batch of a file: chunks only, until the last batch
/// carries the manifest as `root`.
///
/// ⭐ **Written as bytes, never as a `Value`** (`B-153` P3): each body is
/// spliced in as the ECF item it already is, so a batch costs its params and
/// nothing more. Decoding every chunk into a `Value` and encoding the envelope
/// back was two more copies of the batch at the upload's peak. The bytes are the
/// ones `to_ecf` would write for the same envelope (map keys in ECF order:
/// length first, then bytewise), which a test holds.
pub fn ingest_batch_params(root: Option<&Entity>, chunks: &[Entity]) -> Result<Entity, String> {
    const MAP: u8 = 5 << 5;
    let mut included: Vec<(Vec<u8>, &Entity)> = chunks
        .iter()
        .map(|c| (c.content_hash.to_bytes(), c))
        .collect();
    included.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then_with(|| a.0.cmp(&b.0)));
    included.dedup_by(|a, b| a.0 == b.0);
    let bodies: usize = root.map_or(0, |r| r.data.len())
        + included.iter().map(|(_, c)| c.data.len()).sum::<usize>();
    let mut out = Vec::with_capacity(bodies + 128 * (included.len() + 2));
    let inline = |out: &mut Vec<u8>, e: &Entity| {
        entity_ecf::encode_head(out, MAP, 2);
        entity_ecf::encode_cbor_text(out, "data");
        out.extend_from_slice(&e.data);
        entity_ecf::encode_cbor_text(out, "type");
        entity_ecf::encode_cbor_text(out, &e.entity_type);
    };
    entity_ecf::encode_head(&mut out, MAP, 1);
    entity_ecf::encode_cbor_text(&mut out, "envelope");
    entity_ecf::encode_head(&mut out, MAP, if root.is_some() { 2 } else { 1 });
    if let Some(blob) = root {
        entity_ecf::encode_cbor_text(&mut out, "root");
        inline(&mut out, blob);
    }
    entity_ecf::encode_cbor_text(&mut out, "included");
    entity_ecf::encode_head(&mut out, MAP, included.len() as u64);
    for (key, chunk) in &included {
        entity_ecf::encode_cbor_bstr(&mut out, key);
        inline(&mut out, chunk);
    }
    Entity::new("system/content/ingest-request", out).map_err(|e| format!("ingest params: {e}"))
}

/// `get` params: the hashes to fetch, each as a bstr hash record.
pub fn get_params(hashes: &[Hash]) -> Result<Entity, String> {
    let data = to_ecf(&Value::Map(vec![(
        text("hashes"),
        Value::Array(hashes.iter().map(|h| ecf_bytes(h.to_bytes())).collect()),
    )]));
    Entity::new("system/content/get-request", data).map_err(|e| format!("get params: {e}"))
}

// ---------------------------------------------------------------------------
// Chunking
// ---------------------------------------------------------------------------
/// Why a file of `size` bytes is too big to offer — **one expression of the
/// refusal**, for the same reason `human_bytes` lives here: the wording a
/// window shows must read identically to the wording the model produces.
///
/// It has two callers on purpose. [`offer_file`] refuses at the point of work,
/// which is the authority; the file picker refuses at the point of *choice*,
/// **before** `array_buffer()` — a 200 MB video should not be pulled into wasm
/// memory (where it costs roughly four copies) just to be turned down, and on a
/// phone that read is exactly where the tab dies. Neither refusal is redundant:
/// the picker's is a courtesy the Shell verb does not get, and the model's is
/// the one that cannot be bypassed.
/// Below this, a file chooser's `cancel` cannot have come from a human hand —
/// nobody opens and dismisses a dialog in a quarter of a second. Above it, a
/// cancel is an ordinary "changed my mind" and deserves no message at all.
pub const PICKER_AUTO_DISMISS_MS: f64 = 300.0;

/// A file chooser that the engine opened **and closed itself**, in `ms`.
///
/// **Why this is a message and a plain cancel is not.** A `cancel` event means
/// "no file was chosen", and it covers two completely different situations: a
/// person backing out of a chooser, and an engine that accepted the request and
/// then dismissed it without ever showing anything. The first needs no comment;
/// the second is a failure, and it is **the exact shape of the Android/Firefox
/// report that this offer button "just doesn't do anything"** — no dialog, no
/// error, nothing in the console, because the app listened only for `change`
/// and `cancel` went nowhere.
///
/// The elapsed time is the only discriminator available: nothing in the event
/// says whether a chooser was ever painted. So the number is quoted rather than
/// hidden — if this message ever appears with a plausible human interval, the
/// threshold is wrong and the reader can see that for themselves.
///
/// **It names no cause, and that is deliberate — it hands over a TEST instead.**
/// The first version said "the browser has no permission to reach files", which
/// is very likely wrong: on Android the chooser is the Storage Access Framework,
/// which requires no permission at all. A confident wrong cause sends someone
/// into the wrong settings screen, which is worse than saying less — the same
/// rule this repo applies to the WebRTC banner and the insecure-origin row.
///
/// What the page genuinely knows is: the request was accepted, no chooser was
/// shown, and nothing here can retry it.
///
/// **Measured 2026-08-24 on one Android device: Firefox auto-dismisses, Chrome
/// opens the chooser normally — same page, same phone, same file.** So the
/// message names the workaround that was actually observed to work rather than
/// a settings screen nobody has confirmed matters. It stays hedged about the
/// cause (one device is not a survey) while being concrete about the remedy,
/// which is the split this repo keeps re-learning: state the consequence you
/// measured, not the explanation you inferred.
pub fn picker_auto_dismissed_message(ms: f64) -> String {
    format!(
        "the browser closed the file chooser itself after {ms:.0}ms, without showing it — \
         so no file could be picked, and this is not something the page can retry. \
         The cause is in the browser, not this app: the same page can open a file \
         chooser in a different browser on the same device. If you are on Firefox for \
         Android, try Chrome."
    )
}

pub fn too_large_message(name: &str, size: u64) -> String {
    format!(
        "{name} is {} — this browser offers files up to {} \
         (it holds the whole file, its chunks and one CBOR envelope in memory \
         at once; larger files need a streaming ingest, not a larger limit)",
        human_bytes(size),
        human_bytes(MAX_OFFER_BYTES),
    )
}

/// Why a file of `size` bytes is **not received** here — pulled from another
/// peer, kept from a shared folder, or read whole out of our own store. The
/// receiving twin of [`too_large_message`], for the same one-home reason, and
/// it names no file because the walk that refuses it has only a hash.
///
/// ⛔ `B-153` H6: the produce side always refused past [`MAX_OFFER_BYTES`], and
/// nothing refused on the way in, so a peer that offered more (native, Go, a
/// modified build) killed this tab on *Pull*. The size is the manifest's
/// declared `total_size`, read **before any chunk is fetched**; a manifest that
/// declares less than its chunks carry is caught by the walk's running total.
pub(crate) fn too_large_to_receive_message(size: u64) -> String {
    format!(
        "this file is {}; files up to {} are supported here \
         (it would be held whole in this tab's memory)",
        human_bytes(size),
        human_bytes(MAX_OFFER_BYTES),
    )
}

/// `Err` with [`too_large_to_receive_message`] when a declared `size` is over
/// [`MAX_OFFER_BYTES`]: the one check every inbound whole-file path makes.
pub fn admit_received(size: u64) -> Result<(), String> {
    if size > MAX_OFFER_BYTES {
        return Err(too_large_to_receive_message(size));
    }
    Ok(())
}

/// Why an offer could not start at all: this device's own peer has no dispatch
/// route, so there is nothing to ingest into.
///
/// Lives beside [`too_large_message`] for the same reason — the refusal wording
/// has one home in the model tier — and because that keeps the whole
/// `OfferOutcome::Failed` channel a single, consistent class of message. (Model
/// English inside a localized frame is a known, recorded shape; a translated
/// "it failed" with the reason dropped would be worse.)
pub fn not_routed_message(local_pid: &str) -> String {
    format!("this device's peer ({local_pid}) is not routed — reload and try again")
}

/// About how many chunks a file of `size` bytes becomes. The window states this
/// *before* the work starts — a count is the only honest progress an ingest can
/// offer, since chunking is one synchronous pass with nothing to report from
/// inside it. ⚠ **An estimate**: content-defined boundaries are only known
/// after the pass, so the window prints it with a `~`.
pub fn chunk_estimate(size: u64) -> u64 {
    size.div_ceil(CHUNK_TARGET as u64).max(1)
}

/// Chunk `raw` with FastCDC (§3.6) into blob + chunk entities. Returns the blob
/// manifest entity plus its chunk entities, in blob-declared order.
///
/// The scratch store is local and private: chunking is a pure function of the
/// bytes, and routing it through the peer would need a `ContentStore` the
/// Worker arm cannot hand out.
pub fn chunk_bytes(raw: &[u8]) -> Result<(Entity, Vec<Entity>), String> {
    let scratch = Arc::new(MemoryContentStore::new());
    let store: Arc<dyn ContentStore> = scratch.clone();
    let blob_hash = create_blob(&store, raw).map_err(|e| format!("chunking failed: {e}"))?;
    // The scratch store is memory: read its entries directly, not through the
    // trait's synchronous `get` (K-57; step 5 deletes it).
    let held: std::collections::HashMap<Hash, Entity> = scratch.entries().into_iter().collect();
    let blob = held
        .get(&blob_hash)
        .cloned()
        .ok_or_else(|| "chunker did not store its own blob".to_string())?;
    let (_total, chunk_hashes) = crate::blob::poll_now(blob_chunk_hashes_async(&store, &blob_hash))
        .ok_or_else(|| "blob decode over a scratch store would wait".to_string())?
        .map_err(|e| format!("blob decode: {e}"))?;
    let chunks = chunk_hashes
        .into_iter()
        .map(|h| {
            held.get(&h)
                .cloned()
                .ok_or_else(|| format!("chunker did not store chunk {}", h.to_hex()))
        })
        .collect::<Result<Vec<_>, String>>()?;
    Ok((blob, chunks))
}

// ---------------------------------------------------------------------------
// Offer (sender side)
// ---------------------------------------------------------------------------
/// Ingest `raw` into our own content namespace and publish its manifest.
///
/// Both halves are dispatched (L1), so this is one code path on both arms. The
/// manifest write is awaited rather than fire-and-forget: an offer whose bytes
/// are ingested but whose manifest never lands is a file nobody can name.
pub async fn offer_file(
    dispatch: &DispatchHandle,
    name: &str,
    raw: &[u8],
) -> Result<FileOffer, String> {
    offer_file_from(dispatch, name, raw, None).await
}

/// [`offer_file`], recording the app the file came from (see [`OfferSource`]).
pub async fn offer_file_from(
    dispatch: &DispatchHandle,
    name: &str,
    raw: &[u8],
    source: Option<OfferSource>,
) -> Result<FileOffer, String> {
    let local_pid = dispatch.local_peer_id();
    // Refuse **before** allocating anything: the whole point of a stated limit
    // is that the user is told, in a sentence, instead of watching the tab die
    // partway through an ingest they cannot see. See [`MAX_OFFER_BYTES`].
    if raw.len() as u64 > MAX_OFFER_BYTES {
        return Err(too_large_message(name, raw.len() as u64));
    }
    let blob = ingest_into(dispatch, NAMESPACE, raw).await?;

    let offer = FileOffer {
        name: name.to_string(),
        size: raw.len() as u64,
        blob: blob.content_hash,
        from: local_pid.clone(),
        source,
    };
    dispatch
        .put(
            offer_path(CONVENTION_NS, &local_pid, &offer.id()),
            manifest_entity(&offer)?,
        )
        .await?;
    Ok(offer)
}

/// Chunk `raw` and ingest it into this peer's own `system/content` `namespace`;
/// returns the blob manifest (its content hash is the file's id). No size check:
/// callers state their own ceiling first. [`ingest_stream`] over bytes already
/// in memory, so it costs a chunk at a time on top of `raw`, not a copy per stage.
pub async fn ingest_into(
    dispatch: &DispatchHandle,
    namespace: &str,
    raw: &[u8],
) -> Result<Entity, String> {
    ingest_stream(dispatch, namespace, raw.len() as u64, |start, end| {
        std::future::ready(Ok(raw[start as usize..end as usize].to_vec()))
    })
    .await
}

/// How much of a file is read at once. With FastCDC's 2 MiB max chunk, the
/// chunker holds at most ~3 MiB of it.
pub const READ_PIECE_BYTES: u64 = 1 << 20;

/// ⭐ **Ingest a file of `size` bytes a chunk at a time**, reading it through
/// `read(start, end)` (`end` exclusive, never past `size`). Returns the blob
/// manifest, as [`ingest_into`] does.
///
/// `B-153` P3: the whole-file path held the file, a scratch store of its chunks,
/// the chunks again, the envelope as a value and as bytes, and the handler's
/// decoded copies, ~10× the file at the peak, kept by wasm for the session.
/// Here the chunks go in batches of at most [`CHUNK_TARGET`] (or one chunk
/// larger than it) and the manifest goes in the last batch, so a small file is still one `ingest` and the
/// file is never named before all its chunks are held. The cut is
/// [`entity_content::FastCdcChunker`]'s, byte-identical to [`chunk_bytes`]'s, so
/// the same file has the same id however it was read. Each batch's `ingest` is
/// committed before it answers, so an upload faster than the disk waits on the
/// disk instead of holding the whole file in memory.
pub async fn ingest_stream<F, R>(
    dispatch: &DispatchHandle,
    namespace: &str,
    size: u64,
    mut read: F,
) -> Result<Entity, String>
where
    F: FnMut(u64, u64) -> R,
    R: std::future::Future<Output = Result<Vec<u8>, String>>,
{
    let resource = namespace_resource_for(&dispatch.local_peer_id(), namespace);
    let mut chunker = entity_content::FastCdcChunker::canonical();
    let mut batch: Vec<Entity> = Vec::new();
    let mut batch_bytes = 0usize;
    let mut at = 0u64;
    loop {
        while at < size && chunker.wants_more() {
            let end = (at + READ_PIECE_BYTES).min(size);
            let piece = read(at, end).await?;
            if piece.len() as u64 != end - at {
                return Err(format!(
                    "the file changed while it was read ({} bytes at {at}, expected {})",
                    piece.len(),
                    end - at
                ));
            }
            chunker.push(&piece);
            at = end;
        }
        let eof = at == size;
        match chunker
            .next_chunk(eof)
            .map_err(|e| format!("chunking failed: {e}"))?
        {
            Some(chunk) => {
                // A batch is at most CHUNK_TARGET, or one larger chunk: a
                // dispatch holds several copies of what it carries. The last
                // batch is held back for the manifest, below.
                if !batch.is_empty() && batch_bytes + chunk.data.len() > CHUNK_TARGET {
                    ingest_batch(dispatch, &resource, None, std::mem::take(&mut batch)).await?;
                    batch_bytes = 0;
                }
                batch_bytes += chunk.data.len();
                batch.push(chunk);
            }
            None if eof => break,
            None => {}
        }
    }
    let blob = chunker
        .blob()
        .map_err(|e| format!("chunking failed: {e}"))?;
    // ⛔ `B-153` H5: a failed commit is this file's `Err`, never an *added*.
    ingest_batch(dispatch, &resource, Some(&blob), batch).await?;
    Ok(blob)
}

/// One `ingest` of `chunks`, and of the manifest `root` when it is the last.
pub async fn ingest_batch(
    dispatch: &DispatchHandle,
    resource: &str,
    root: Option<&Entity>,
    chunks: Vec<Entity>,
) -> Result<(), String> {
    let params = ingest_batch_params(root, &chunks)?;
    // The params carry the bytes now; the chunks are not held through the dispatch.
    drop(chunks);
    let result = dispatch
        .execute(
            "system/content".to_string(),
            "ingest".to_string(),
            params,
            resource_opts(resource),
        )
        .await?;
    if result.status != 200 {
        return Err(format!("ingest refused: status {}", result.status));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Pull (receiver side)
// ---------------------------------------------------------------------------
/// List what `remote_pid` is offering, newest-listing-order irrelevant (the
/// caller sorts). One `system/tree` listing plus one read per manifest — the
/// same cross-peer read shape chat's delivery uses, so it works over any
/// transport and on either arm.
///
/// A manifest that fails to decode is **skipped, not fatal**: one bad row in a
/// stranger's tree must not hide the rest of their offers.
pub async fn list_offers(
    dispatch: &DispatchHandle,
    remote_pid: &str,
) -> Result<Vec<FileOffer>, String> {
    list_offers_classified(dispatch, remote_pid)
        .await
        .map_err(|f| f.to_string())
}

/// [`list_offers`], renewing the connection once on a `not-shared` and asking
/// again — the same shape as `person_files::folders_shared_with_renewing`
/// (`B-104`, `connect:renew`).
///
/// ⛔ **Why the plain listing is not enough:** the offer list's grant is a
/// share written on the FIRST offer (`Share::offer_list`, `B-102`). A peer that
/// connected before that offer holds the handshake's grant, which predates it,
/// so it is refused until its connection is renewed — exactly the order a
/// person does it in (meet, then offer). Found by `make e2e-webrtc-file`, red
/// since `B-102` closed. One renew, never a loop: a second refusal is the
/// answer.
pub async fn list_offers_renewing<R>(
    dispatch: &DispatchHandle,
    remote_pid: &str,
    renew: R,
) -> Result<Vec<FileOffer>, String>
where
    R: std::future::Future<Output = Result<String, String>>,
{
    match list_offers_classified(dispatch, remote_pid).await {
        Err(ListFailure::Refused(
            refused @ entity_sdk_dispatch::remote_read::RemoteReadError::NotShared { .. },
        )) => match renew.await {
            Ok(_) => list_offers(dispatch, remote_pid).await,
            Err(why) => {
                tracing::debug!(remote_pid, %why, "offers: renew did not run; keeping the refusal");
                Err(refused.to_string())
            }
        },
        other => other.map_err(|f| f.to_string()),
    }
}

/// Why a listing failed, kept typed long enough for
/// [`list_offers_renewing`] to tell a refusal from everything else.
enum ListFailure {
    Refused(entity_sdk_dispatch::remote_read::RemoteReadError),
    Other(String),
}

impl std::fmt::Display for ListFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ListFailure::Refused(e) => e.fmt(f),
            ListFailure::Other(e) => f.write_str(e),
        }
    }
}

async fn list_offers_classified(
    dispatch: &DispatchHandle,
    remote_pid: &str,
) -> Result<Vec<FileOffer>, ListFailure> {
    let prefix = offers_prefix(CONVENTION_NS, remote_pid);
    let listing = remote_execute(
        dispatch,
        format!("entity://{remote_pid}/system/tree"),
        "get".to_string(),
        empty_params(),
        resource_opts(&prefix),
    )
    .await
    .map_err(|e| ListFailure::Other(e.to_string()))?;
    // ⭐ **Through the ONE classifier, so a refusal is not reported as a
    // status code.** This read has three outcomes a person acts on differently
    // — *they have nothing offered* (404, an ordinary fact), *they have not
    // granted me* (403, a permission, and under enforcement the common case),
    // *their peer faulted* — and until now the second and third were one
    // string: `offer listing refused: status 403`. `remote_read::classify` is
    // the single expression of that mapping and `RemoteReadError`'s `Display`
    // is the sentence; the unreachable arm is `remote_execute`'s, above.
    match entity_sdk_dispatch::remote_read::classify(listing.status, &prefix) {
        entity_sdk_dispatch::remote_read::ReadOutcome::Served => {}
        // Nothing offered yet — not an error.
        entity_sdk_dispatch::remote_read::ReadOutcome::Absent => return Ok(Vec::new()),
        entity_sdk_dispatch::remote_read::ReadOutcome::Refused(e) => {
            return Err(ListFailure::Refused(e))
        }
    }

    // ⛔ Strict: a listing that does not decode is a refusal to report, never
    // "nothing offered" — the browse cache applies an empty answer as a
    // withdrawal of everything they offered.
    let ids = entity_sdk_dispatch::remote_read::listing_keys(&listing.result, &prefix)
        .map_err(ListFailure::Refused)?;
    let mut out = Vec::new();
    for id in ids {
        let leaf = remote_execute(
            dispatch,
            format!("entity://{remote_pid}/system/tree"),
            "get".to_string(),
            empty_params(),
            resource_opts(&format!("{prefix}{id}")),
        )
        .await
        .map_err(|e| ListFailure::Other(e.to_string()))?;
        if leaf.status == 200 {
            if let Some(offer) = decode_manifest(&leaf.result) {
                out.push(offer);
            }
        }
    }
    Ok(out)
}

/// Pull an offered file's bytes from `remote_pid` — the closure walk.
///
/// Blob first, then its chunks in [`FETCH_BATCH`] batches, each response's
/// `included` map folded into a local scratch store until `reassemble` can
/// resolve the whole blob. A batch that returns **nothing new** is fatal rather
/// than an infinite loop: the two ways that happens (the peer does not hold the
/// chunk, or the frame budget cannot fit even one) are both the caller's
/// problem to see, and a silent spin would present as a hang.
///
/// The bytes are verified by construction — `reassemble` walks content hashes,
/// so a corrupted or substituted chunk cannot reassemble into the named blob.
pub async fn pull_offer(
    dispatch: &DispatchHandle,
    remote_pid: &str,
    blob: &Hash,
) -> Result<Vec<u8>, String> {
    pull_offer_with(dispatch, remote_pid, blob, |_, _| {}).await
}

/// [`pull_offer`] **in a named namespace** — the same closure walk against a
/// peer, for bytes that are not an offer.
///
/// ⛔ **The namespace is the capability RESOURCE**, not a label: it becomes the
/// `resource` on the `system/content:get`, so a caller asking in the wrong one
/// gets a 403 whatever the peer holds. One of the person's folders keeps its
/// bytes in [`crate::person_files::NAMESPACE`], which is why this exists —
/// [`pull_offer`] hardcodes the offers namespace and would refuse every file in
/// a shared folder.
pub async fn pull_in(
    dispatch: &DispatchHandle,
    remote_pid: &str,
    namespace: &str,
    blob: &Hash,
) -> Result<Vec<u8>, String> {
    walk_closure(
        dispatch,
        Holder::Peer(remote_pid),
        namespace,
        blob,
        |_, _| {},
    )
    .await
    .map_err(String::from)
}

/// ⭐ **A file's bytes, read through its folder** at `peer` (`B-189`): the
/// file at `path` must hold `blob`, and the grant on `path` is the whole of
/// the authority. Into a scratch store, kept nowhere — see [`hold_into`] with
/// [`Holder::file`] to keep them.
pub async fn pull_file(
    dispatch: &DispatchHandle,
    peer: &str,
    path: &str,
    blob: &Hash,
) -> Result<Vec<u8>, HoldError> {
    walk_closure(
        dispatch,
        Holder::file(peer, path, *blob),
        "",
        blob,
        |_, _| {},
    )
    .await
}

/// ⭐ **The size a blob declares — its `total_size`, from the blob entity
/// alone, with no chunk** (FILES A14-1: *a file's size is its blob's
/// `total_size`*; F-14's second leg reads it first). Through `holder`'s grant,
/// as a walk would be, so a file shared through its folder is sized through
/// its path. For a listing of a file-bundle entry, which carries no size.
pub async fn declared_size(
    dispatch: &DispatchHandle,
    holder: Holder<'_>,
    namespace: &str,
    blob: &Hash,
) -> Result<u64, HoldError> {
    let head: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let namespace = namespace_resource_for(&holder.pid(dispatch), namespace);
    fetch_into(dispatch, holder, &namespace, &head, &[*blob]).await?;
    if !head.has(blob) {
        return Err(HoldError::Missing {
            text: format!("{NOT_SERVED} ({})", blob.to_hex()),
        });
    }
    Ok(sized_chunks(&load_blob(&head, blob).await?)?.0)
}

/// [`pull_offer`], reporting progress as `(chunks_held, chunks_total)` after
/// every batch.
///
/// The callback exists because a pull is the one part of a transfer with a
/// **genuinely reportable** interior: the closure walk is N round trips, and on
/// a slow link the whole of it happens between "↓ pulling" and "✓ saved" with
/// nothing in between — which is indistinguishable from a hang. It fires per
/// *batch* ([`FETCH_BATCH`] chunks ≈ 4 MiB), not per chunk: a per-chunk callback would write
/// more event-log lines than there are bytes worth reporting.
///
/// The first call is `(held, total)` as soon as the blob is decoded, so a caller
/// can state the size of the job before the first chunk arrives.
///
/// **Generic, not `&dyn Fn`, and that is load-bearing on native.** The future
/// this returns captures the callback, so a trait object would make the future
/// `!Send` for every caller — including the Shell's `spawn_task`, which requires
/// `Send`. Monomorphizing keeps the no-op case exactly as `Send` as it was.
pub async fn pull_offer_with<P: Fn(usize, usize)>(
    dispatch: &DispatchHandle,
    remote_pid: &str,
    blob: &Hash,
    progress: P,
) -> Result<Vec<u8>, String> {
    walk_closure(
        dispatch,
        Holder::Peer(remote_pid),
        NAMESPACE,
        blob,
        progress,
    )
    .await
    .map_err(String::from)
}

/// The bytes of one of **our own** offers, read out of our own `system/content`.
///
/// This is what "save to this device" needs for a file an app handed the host:
/// the bytes are already here, so the walk is local — a bare `system/content`
/// dispatch, not `entity://{self}/…`, for the reason [`read_own_offers`] gives
/// (the remote shape's failure path is ten one-second retries against ourselves).
/// Same walk as [`pull_offer`], so a large file is reassembled from its chunks
/// exactly as a pulled one is, and verified by the same hash walk.
pub async fn read_own_offer(dispatch: &DispatchHandle, blob: &Hash) -> Result<Vec<u8>, String> {
    read_own_in(dispatch, NAMESPACE, blob).await
}

/// [`read_own_offer`] from another of our own `system/content` namespaces.
pub async fn read_own_in(
    dispatch: &DispatchHandle,
    namespace: &str,
    blob: &Hash,
) -> Result<Vec<u8>, String> {
    walk_closure(dispatch, Holder::Local, namespace, blob, |_, _| {})
        .await
        .map_err(String::from)
}

/// ⭐ **Bytes `start..end` of one of our own files, reading only the chunks
/// that cover them** (`B-153` H8). The range is clamped to the file, as a
/// `slice` would be; returns the bytes and the file's size. Never holds more
/// than one batch of chunks plus the range. Which chunks cover it is the
/// manifest's own `sizes` (CONTENT v3.9 §3.8 `chunks_covering`), so no chunk
/// before the range is read, on the first read of a file as on every later one.
pub async fn read_range_in(
    dispatch: &DispatchHandle,
    namespace: &str,
    blob: &Hash,
    start: u64,
    end: u64,
) -> Result<(Vec<u8>, u64), String> {
    let ns = namespace_resource_for(&dispatch.local_peer_id(), namespace);
    let head: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    fetch_into(dispatch, Holder::Local, &ns, &head, &[*blob]).await?;
    if !head.has(blob) {
        return Err(format!(
            "this browser no longer holds the file's contents ({})",
            blob.to_hex()
        ));
    }
    let blob_entity = load_blob(&head, blob).await?;
    let shape = crate::blob::layout(&blob_entity).map_err(|e| format!("blob decode: {e}"))?;
    let (size, sized) = (shape.total_size, shape.sized());
    let end = end.min(size);
    let start = start.min(end);
    if start == end {
        return Ok((Vec::new(), size));
    }
    // Which chunks cover the range, and where each starts: from the sizes the
    // blob hash covers (§3.8), or, for a pre-v3.9 FastCDC blob with none
    // (`B-373`), every chunk from the first, each one's start learned by
    // reading the ones before it.
    let covering: Vec<(usize, Option<u64>)> = match &shape.sizes {
        Some(_) if !shape.legacy => {
            entity_content::chunks_covering(&blob_entity, start, end - start)
                .map_err(|e| format!("blob decode: {e}"))?
                .into_iter()
                .map(|(i, at)| (i, Some(at)))
                .collect()
        }
        Some(sizes) => covering_of(sizes, start, end)
            .into_iter()
            .map(|(i, at)| (i, Some(at)))
            .collect(),
        None => (0..sized.len()).map(|i| (i, None)).collect(),
    };
    let mut out = Vec::with_capacity((end - start) as usize);
    let mut next_at = 0u64;
    'batches: for batch in covering.chunks(FETCH_BATCH) {
        let store: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let mut missing: Vec<Hash> = batch.iter().map(|(i, _)| sized[*i].0).collect();
        missing.dedup();
        while !missing.is_empty() {
            let before = missing.len();
            fetch_into(dispatch, Holder::Local, &ns, &store, &missing).await?;
            missing.retain(|h| !store.has(h));
            if missing.len() == before {
                return Err(format!(
                    "{} chunk(s) of {} are not held here",
                    missing.len(),
                    blob.to_hex()
                ));
            }
        }
        for (i, at) in batch {
            let (h, declared) = &sized[*i];
            let chunk = store
                .load(h)
                .await
                .map_err(|e| format!("chunk {} could not be read: {e}", h.to_hex()))?
                .ok_or_else(|| format!("chunk {} left the scratch store", h.to_hex()))?;
            let payload = crate::blob::chunk_payload(&chunk)?;
            let len = payload.len() as u64;
            let at = at.unwrap_or(next_at);
            // Its declared size where there is one; never empty, never past the total.
            Tally::new(size - at.min(size)).admit(*i, h, *declared, len)?;
            next_at = at + len;
            if at >= end {
                break 'batches;
            }
            if at + len <= start {
                continue;
            }
            let from = start.saturating_sub(at) as usize;
            let to = (end.min(at + len) - at) as usize;
            out.extend_from_slice(&payload[from..to]);
        }
    }
    if out.len() as u64 != end - start {
        return Err(format!(
            "{} of {} bytes of {} could be read",
            out.len(),
            end - start,
            blob.to_hex()
        ));
    }
    Ok((out, size))
}

/// What [`hold_from`] had to move: `fetched` of the blob's `total` chunks came
/// from the other peer; the rest were already here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Held {
    pub fetched: usize,
    pub total: usize,
}

/// ⭐⭐ **Make a blob's bytes HELD here** — into this peer's own `system/content`
/// `namespace`, fetching from `remote_pid` only the chunks this peer does not
/// already hold (`B-122`'s second leg).
///
/// [`pull_in`] reads a blob into a scratch store and keeps nothing, which is
/// right for *save a copy* and wrong for *keep*: a record pulled into our tree
/// names a hash our store must then answer for. This walk asks our own store
/// first, so an edit in the middle of a large file moves only the chunks
/// FastCDC re-cut (`B-60`), and an unchanged file moves nothing.
///
/// ⛔ **The author's entities are ingested as they arrived, never re-chunked.**
/// The record names *their* blob hash; re-chunking the reassembled bytes here
/// would produce our hash for the same bytes the day the two chunkers differ
/// (a 256 KiB blob from before `S-3`), and the record would then name bytes we
/// do not hold. The reassembly is the verification, not the source.
pub async fn hold_from(
    dispatch: &DispatchHandle,
    remote_pid: &str,
    namespace: &str,
    blob: &Hash,
) -> Result<Held, HoldError> {
    hold_into(
        dispatch,
        Holder::Peer(remote_pid),
        namespace,
        namespace,
        blob,
    )
    .await
}

/// ⛔ **The phrase every *the holder did not serve this blob* error carries** —
/// a `content-response` that lists it in `missing`. Since `A-23b-1` that is also
/// how a holder answers a blob it holds and may not give you (another folder's
/// blob through your path, a version it has moved past), so a reader cannot
/// tell the two apart, and must not try. For people: code tests
/// [`HoldError::is_not_served`].
pub(crate) const NOT_SERVED: &str = "does not hold this file's contents";

/// ⭐ **Why a byte walk did not hold or read a blob — typed, so a caller
/// branches on a variant and never on a sentence** (`CR-09g-5`).
///
/// Each variant carries the text the walk has always produced, and
/// [`Display`](std::fmt::Display) prints exactly that: the text is for people,
/// the variant is for code. Before this type, `folder_sync` read `status 403`,
/// `status 404` and the establish ladder's give-up phrase out of the sentence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HoldError {
    /// The holder was never reached: the establish ladder gave up
    /// ([`DispatchError::Unreachable`](entity_sdk_dispatch::error::DispatchError::Unreachable)).
    /// A single failed attempt is not this.
    Unreachable { text: String },
    /// The holder answered `404`: no file at the path asked.
    NotFound { text: String },
    /// The holder answered and left the blob out (`missing`, [`NOT_SERVED`]):
    /// it does not hold it, or may not give it to us there (`A-23b-1`).
    Missing { text: String },
    /// The holder answered `403`: the byte road is not granted to us.
    Refused { text: String },
    /// ⭐ **Nothing was asked** (`B-352`): the walk dispatched through an
    /// [open-only](DispatchHandle::open_only) handle, no connection to the holder
    /// was open, and the kernel opened none (`503 no_open_connection`, detected as
    /// [`remote_read::outcome`](entity_sdk_dispatch::remote_read::outcome) does).
    /// Never *failed* and never *unreachable*: nobody tried to reach the holder.
    NoOpenLink { text: String },
    /// Anything else: a local fault, another status, a body that does not
    /// hash to its address, a stalled closure, a file over the limit.
    Failed { text: String },
}

impl HoldError {
    /// Did the walk give up for want of a path to the holder?
    pub fn is_unreachable(&self) -> bool {
        matches!(self, HoldError::Unreachable { .. })
    }

    /// Did the holder decline this blob at this path — no file there (`404`),
    /// or the blob in `missing`? The one test a caller with another road to try
    /// (a keep-both copy, a renamed file: `folder_sync::hold`) asks.
    pub fn is_not_served(&self) -> bool {
        matches!(self, HoldError::NotFound { .. } | HoldError::Missing { .. })
    }

    /// Did the holder refuse us its byte road (`403`)? Under a grant minted
    /// before the holder served `app/files`, that is the kernel's §3 filter
    /// having dropped the entry, and a renew is what brings it (`folder_sync`).
    pub fn is_refused(&self) -> bool {
        matches!(self, HoldError::Refused { .. })
    }

    /// Was the holder not asked at all — no link open, and the handle opens none?
    /// *Did not look*, which a caller must not report as a failure to get the bytes.
    pub fn is_no_open_link(&self) -> bool {
        matches!(self, HoldError::NoOpenLink { .. })
    }

    /// The sentence, for the person reading it.
    pub fn text(&self) -> &str {
        match self {
            HoldError::Unreachable { text }
            | HoldError::NotFound { text }
            | HoldError::Missing { text }
            | HoldError::Refused { text }
            | HoldError::NoOpenLink { text }
            | HoldError::Failed { text } => text,
        }
    }

    /// The same failure, its sentence reworded: **the variant does not change**,
    /// so wrapping a message for a person never changes which branch code takes.
    pub fn reworded(self, f: impl FnOnce(&str) -> String) -> Self {
        let text = f(self.text());
        match self {
            HoldError::Unreachable { .. } => HoldError::Unreachable { text },
            HoldError::NotFound { .. } => HoldError::NotFound { text },
            HoldError::Missing { .. } => HoldError::Missing { text },
            HoldError::Refused { .. } => HoldError::Refused { text },
            HoldError::NoOpenLink { .. } => HoldError::NoOpenLink { text },
            HoldError::Failed { .. } => HoldError::Failed { text },
        }
    }

    /// The walk's own answer: `status` from a holder that answered, never a 200.
    fn answered(status: u32, text: String) -> Self {
        match status {
            403 => HoldError::Refused { text },
            404 => HoldError::NotFound { text },
            _ => HoldError::Failed { text },
        }
    }

    /// [`Self::answered`], knowing one more thing a status alone cannot say: the
    /// kernel's open-only refusal is [`HoldError::NoOpenLink`], and `nothing` is
    /// the sentence for it.
    fn of_result(result: &entity_handler::HandlerResult, text: String, nothing: String) -> Self {
        if entity_sdk_dispatch::remote_read::is_no_open_connection(result) {
            HoldError::NoOpenLink { text: nothing }
        } else {
            Self::answered(result.status, text)
        }
    }
}

impl std::fmt::Display for HoldError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.text())
    }
}

impl std::error::Error for HoldError {}

/// A step whose own error is still a sentence fails the walk as [`HoldError::Failed`].
impl From<String> for HoldError {
    fn from(text: String) -> Self {
        HoldError::Failed { text }
    }
}

/// A dispatch that did not answer: the ladder's give-up is
/// [`HoldError::Unreachable`], the open-only refusal as an `Err`
/// ([`DispatchError::is_no_open_link`](entity_sdk_dispatch::error::DispatchError::is_no_open_link))
/// [`HoldError::NoOpenLink`], anything else [`HoldError::Failed`]; the text is kept.
impl From<entity_sdk_dispatch::error::DispatchError> for HoldError {
    fn from(e: entity_sdk_dispatch::error::DispatchError) -> Self {
        let text = e.to_string();
        if e.is_unreachable() {
            HoldError::Unreachable { text }
        } else if e.is_no_open_link() {
            HoldError::NoOpenLink { text }
        } else {
            HoldError::Failed { text }
        }
    }
}

/// For a caller whose own error is still a sentence: `?` keeps the text.
impl From<HoldError> for String {
    fn from(e: HoldError) -> String {
        match e {
            HoldError::Unreachable { text }
            | HoldError::NotFound { text }
            | HoldError::Missing { text }
            | HoldError::Refused { text }
            | HoldError::NoOpenLink { text }
            | HoldError::Failed { text } => text,
        }
    }
}

/// [`hold_from`] with the two namespaces named apart: read from `source`'s
/// `source_ns`, bind into OUR `target_ns`. A folder kept from another peer
/// lives under their folder id there and ours here (`B-187`); and
/// `Holder::Local` is a **rebind** — bytes this peer holds in one namespace,
/// bound into another, every batch read here and none fetched.
pub async fn hold_into(
    dispatch: &DispatchHandle,
    source: Holder<'_>,
    source_ns: &str,
    target_ns: &str,
    blob: &Hash,
) -> Result<Held, HoldError> {
    let local_pid = dispatch.local_peer_id();
    let local_ns = namespace_resource_for(&local_pid, target_ns);
    let remote_pid = source.pid(dispatch);
    let remote_ns = namespace_resource_for(&remote_pid, source_ns);

    // The manifest: small, read whole. A local refusal is read as *not held*:
    // the worst it costs is a fetch, never a wrong answer.
    let head: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let _ = fetch_into(dispatch, Holder::Local, &local_ns, &head, &[*blob]).await;
    let blob_was_held = head.has(blob);
    // ⛔ **F-6: through another peer's folder, the manifest comes from THEM,
    // held here or not.** A record they bound names a hash they chose, and ours may be held
    // for another folder: walking it locally answered *held* for bytes they
    // never had (2026-11-29). Their serving the manifest at their path is the
    // delivery — the chunks it lists may then come from here, as before (`B-60`).
    // Only through a RECORD (`Holder::Record`, a folder's file the case that
    // binds): a rebind is this peer's own bytes, and an offer's namespace read
    // binds into no folder.
    if !blob_was_held || matches!(source, Holder::Record { .. }) {
        let into: Arc<dyn ContentStore> = if blob_was_held {
            Arc::new(MemoryContentStore::new())
        } else {
            head.clone()
        };
        fetch_into(dispatch, source, &remote_ns, &into, &[*blob]).await?;
        if !into.has(blob) {
            return Err(HoldError::Missing {
                text: format!("peer {remote_pid} {NOT_SERVED} ({})", blob.to_hex()),
            });
        }
    }
    let blob_entity = load_blob(&head, blob).await?;
    let (size, sized) = sized_chunks(&blob_entity)?;
    let mut tally = Tally::new(size);
    // ⛔ `B-153` H6: **before any chunk is read or fetched.** A kept file over the
    // limit lands in a folder whose whole-file readers die on it later.
    admit_received(size)?;
    let total = sized.len();

    // ⭐ `B-153` P3b: **a batch at a time, never the file.** Each batch is read
    // from here, the rest fetched from the peer, ingested, and dropped; the
    // manifest goes last, so this peer never names a file whose chunks it does
    // not hold. (The whole closure in a scratch store and one envelope was the
    // file, twice over, at the peak.)
    let mut fetched = 0usize;
    for (n, batch) in sized.chunks(FETCH_BATCH).enumerate() {
        let hashes: Vec<Hash> = batch.iter().map(|(h, _)| *h).collect();
        let store: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let _ = fetch_into(dispatch, Holder::Local, &local_ns, &store, &hashes).await;
        let mut missing: Vec<Hash> = hashes.iter().filter(|h| !store.has(h)).copied().collect();
        let from_peer = missing.len();
        while !missing.is_empty() {
            let before = missing.len();
            fetch_into(dispatch, source, &remote_ns, &store, &missing).await?;
            missing.retain(|h| !store.has(h));
            if missing.len() == before {
                return Err(format!(
                    "closure stalled: {} chunk(s) still missing from peer {remote_pid} after a full batch",
                    missing.len()
                ).into());
            }
        }
        let mut chunks = Vec::with_capacity(batch.len());
        for h in &hashes {
            chunks.push(
                store
                    .load(h)
                    .await
                    .map_err(|e| format!("chunk {} could not be read: {e}", h.to_hex()))?
                    .ok_or_else(|| format!("chunk {} left the scratch store", h.to_hex()))?,
            );
        }
        // A chunk of another length than the manifest's `sizes` names is refused
        // before its batch is ingested, never kept on the manifest's word.
        for (i, (chunk, (h, declared))) in chunks.iter().zip(batch).enumerate() {
            tally.admit(n * FETCH_BATCH + i, h, *declared, chunk_payload_len(chunk)?)?;
        }
        // Held here already, and the manifest too: nothing to write. Otherwise the
        // whole batch, held chunks included, so each is bound in this namespace.
        if blob_was_held && from_peer == 0 {
            continue;
        }
        fetched += from_peer;
        ingest_batch(dispatch, &local_ns, None, chunks).await?;
    }
    // What the whole-file reassembly checked, without the whole file: every
    // chunk is a chunk of its declared size, and together they are the size the
    // manifest says (for a pre-v3.9 FastCDC blob, only this sum says so).
    tally.finish()?;
    if !blob_was_held || fetched > 0 {
        ingest_batch(dispatch, &local_ns, Some(&blob_entity), Vec::new()).await?;
    }
    Ok(Held { fetched, total })
}

/// The payload length of a `system/content/chunk`, or why it is not one.
pub fn chunk_payload_len(chunk: &Entity) -> Result<u64, String> {
    use entity_ecf::ValueExt;
    if chunk.entity_type != entity_types::TYPE_CONTENT_CHUNK {
        return Err(format!(
            "{} is a {}, not a chunk",
            chunk.content_hash.to_hex(),
            chunk.entity_type
        ));
    }
    let v: Value =
        ciborium::from_reader(chunk.data.as_slice()).map_err(|e| format!("chunk body: {e}"))?;
    match v.get("payload") {
        Some(Value::Bytes(b)) => Ok(b.len() as u64),
        _ => Err(format!(
            "chunk {} has no payload",
            chunk.content_hash.to_hex()
        )),
    }
}

/// Whose `system/content` a closure walk reads.
#[derive(Clone, Copy)]
pub enum Holder<'a> {
    /// This peer's own store, dispatched locally.
    Local,
    /// A remote peer, dispatched through the connection pool.
    Peer(&'a str),
    /// ⭐ **A record's bytes, read through the record** (CONTENT §4.1, `B-189`,
    /// `B-364`): `get-request` on the record's own `path` at `peer`'s `handler`
    /// (`app/files` for a file in a folder, [`Holder::file`]; `app/feed` for a
    /// post), under the grant on the path. No content namespace is asked or
    /// granted; `blob` is the one the record names.
    ///
    /// ⭐ With `version`, the record at `path` **in that version** (`B-371`, FILES
    /// A18-1): `app/files` `get-version-request`, under the versions grant. A side
    /// a merge displaced is bound at the path in no current tree, so this is the
    /// only road to its bytes.
    Record {
        handler: &'a str,
        peer: &'a str,
        path: &'a str,
        blob: Hash,
        version: Option<Hash>,
    },
}

impl<'a> Holder<'a> {
    /// A file in one of `peer`'s folders, read through the folder's handler.
    pub fn file(peer: &'a str, path: &'a str, blob: Hash) -> Self {
        Holder::Record {
            handler: entity_sdk_files_handler::PATTERN,
            peer,
            path,
            blob,
            version: None,
        }
    }

    /// A file as the record at `path` in `version` of `peer`'s folder names it
    /// (FILES A18-1).
    pub fn file_at(peer: &'a str, path: &'a str, blob: Hash, version: Hash) -> Self {
        Holder::Record {
            handler: entity_sdk_files_handler::PATTERN,
            peer,
            path,
            blob,
            version: Some(version),
        }
    }
}

impl Holder<'_> {
    /// The peer that answers this walk's reads.
    fn pid(&self, dispatch: &DispatchHandle) -> String {
        match self {
            Holder::Local => dispatch.local_peer_id(),
            Holder::Peer(pid) | Holder::Record { peer: pid, .. } => pid.to_string(),
        }
    }
}

/// The whole file as one `Vec`. ⛔ **Refuses a manifest over
/// [`MAX_OFFER_BYTES`] before reading a chunk** (`B-153` H6): this form holds
/// the file, so the size a remote manifest *claims* is the allocation it asks
/// for. Every pull, every read-through and every `read_own_*` comes here.
async fn walk_closure<P: Fn(usize, usize)>(
    dispatch: &DispatchHandle,
    holder: Holder<'_>,
    namespace: &str,
    blob: &Hash,
    progress: P,
) -> Result<Vec<u8>, HoldError> {
    let mut bytes = Vec::new();
    walk_closure_bounded(
        dispatch,
        holder,
        namespace,
        blob,
        Some(MAX_OFFER_BYTES),
        progress,
        |payload| bytes.extend_from_slice(payload),
    )
    .await?;
    Ok(bytes)
}

/// The blob entity a walk fetched into its scratch store.
async fn load_blob(head: &Arc<dyn ContentStore>, blob: &Hash) -> Result<Entity, String> {
    head.load(blob)
        .await
        .map_err(|e| format!("the blob could not be read: {e}"))?
        .ok_or_else(|| "the blob left the scratch store".to_string())
}

/// Each chunk of a blob, with its size where the blob declares or derives one.
type SizedChunks = Vec<(Hash, Option<u64>)>;

/// A blob's `total_size` and its chunks, each with the size its manifest
/// declares (CONTENT v3.9 R1). A v3.9 blob goes through the kernel's one decode,
/// which refuses a malformed blob (not one size per chunk, a zero, a wrong sum),
/// so a walk never trusts a size the blob hash does not cover. A blob stored
/// before v3.9 has no `sizes` (`B-373`): a fixed-size one's are derived, a
/// FastCDC one's are `None` and its walk is bounded by the total ([`Tally`]).
fn sized_chunks(blob_entity: &Entity) -> Result<(u64, SizedChunks), String> {
    let shape = crate::blob::layout(blob_entity).map_err(|e| format!("blob decode: {e}"))?;
    Ok((shape.total_size, shape.sized()))
}

/// §3.8 `chunks_covering` over a size list already in hand — a pre-v3.9
/// fixed-size blob's derived one, which the kernel's form (over the entity)
/// refuses: every chunk overlapping `[start, end)`, as `(index, its start)`.
fn covering_of(sizes: &[u64], start: u64, end: u64) -> Vec<(usize, u64)> {
    let mut out = Vec::new();
    let mut at = 0u64;
    for (i, size) in sizes.iter().enumerate() {
        if at >= end {
            break;
        }
        if at + size > start {
            out.push((i, at));
        }
        at += size;
    }
    out
}

/// ⭐ **A blob's bytes, in order, a batch at a time, into `sink`** (`B-153`
/// P3b-2). Nothing here holds more than one batch ([`FETCH_BATCH`] chunks): a
/// sink that moves each payload out of wasm (a download's `Blob` parts,
/// `adapters::entity::ops::download::Parts` (the app)) makes reading a file cost a batch, not the
/// file. ⛔ **`Err` after the sink has been fed** (a chunk that is not one, a
/// manifest whose size the chunks do not add up to): the caller must throw away
/// what it was given, never save it. Returns the bytes fed.
///
/// The sink is generic, not `&mut dyn FnMut`, for the reason
/// [`pull_offer_with`]'s callback is: a trait object makes the future `!Send`,
/// and the Shell's native `spawn_task` needs `Send`.
///
/// ⭐ **No size limit here, and that is a decision** (`B-153` H6): this form
/// never holds the file in wasm (a batch at a time), so [`MAX_OFFER_BYTES`] —
/// a ceiling on what one tab holds WHOLE — is not its bound. Its one product
/// sink, *Save to this device* ([`save_to_device`]), moves each payload into a
/// download's `Blob` parts. ⚠ Those live in the JS heap, which is not paged in
/// every engine (`M13`/`S4`), so a save is bounded by the browser, not by us.
/// What it does bound: **a lying manifest feeds nothing past its declared
/// size** — the walk stops at the first chunk that would go over, so the
/// declared size the person was shown is the most a sink is ever fed.
pub async fn walk_closure_into<P: Fn(usize, usize), S: FnMut(&[u8])>(
    dispatch: &DispatchHandle,
    holder: Holder<'_>,
    namespace: &str,
    blob: &Hash,
    progress: P,
    sink: S,
) -> Result<u64, String> {
    walk_closure_bounded(dispatch, holder, namespace, blob, None, progress, sink)
        .await
        .map_err(String::from)
}

/// [`walk_closure_into`], refusing a declared size over `limit` before the
/// first chunk is fetched.
#[allow(clippy::too_many_arguments)]
async fn walk_closure_bounded<P: Fn(usize, usize), S: FnMut(&[u8])>(
    dispatch: &DispatchHandle,
    holder: Holder<'_>,
    namespace: &str,
    blob: &Hash,
    limit: Option<u64>,
    progress: P,
    mut sink: S,
) -> Result<u64, HoldError> {
    use entity_ecf::ValueExt;
    let head: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let namespace = namespace_resource_for(&holder.pid(dispatch), namespace);

    fetch_into(dispatch, holder, &namespace, &head, &[*blob]).await?;
    if !head.has(blob) {
        return Err(HoldError::Missing {
            text: match holder {
                Holder::Peer(pid) => format!(
                    "peer {pid} did not return the offered blob {} — the offer is stale",
                    blob.to_hex()
                ),
                Holder::Record { peer, path, .. } => format!(
                    "peer {peer} {NOT_SERVED} at {path} ({}) — it may have changed",
                    blob.to_hex()
                ),
                Holder::Local => format!(
                    "this browser no longer holds the file's contents ({})",
                    blob.to_hex()
                ),
            },
        });
    }
    let (size, sized) = sized_chunks(&load_blob(&head, blob).await?)?;
    if limit.is_some_and(|limit| size > limit) {
        return Err(too_large_to_receive_message(size).into());
    }
    let total = sized.len();
    progress(0, total);
    let mut tally = Tally::new(size);
    let mut fed = 0u64;
    let mut held = 0usize;
    for batch in sized.chunks(FETCH_BATCH) {
        let store: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
        let mut missing: Vec<Hash> = batch.iter().map(|(h, _)| *h).collect();
        missing.dedup();
        while !missing.is_empty() {
            let before = missing.len();
            fetch_into(dispatch, holder, &namespace, &store, &missing).await?;
            missing.retain(|h| !store.has(h));
            if missing.len() == before {
                return Err(format!(
                    "closure stalled: {} chunk(s) still missing after a full batch \
                     (the peer no longer holds them, or one chunk exceeds the frame budget)",
                    missing.len()
                )
                .into());
            }
        }
        for (i, (h, declared)) in batch.iter().enumerate() {
            let chunk = store
                .load(h)
                .await
                .map_err(|e| format!("chunk {} could not be read: {e}", h.to_hex()))?
                .ok_or_else(|| format!("chunk {} left the scratch store", h.to_hex()))?;
            if chunk.entity_type != entity_types::TYPE_CONTENT_CHUNK {
                return Err(
                    format!("{} is a {}, not a chunk", h.to_hex(), chunk.entity_type).into(),
                );
            }
            let v: Value = ciborium::from_reader(chunk.data.as_slice())
                .map_err(|e| format!("chunk body: {e}"))?;
            let Some(Value::Bytes(payload)) = v.get("payload") else {
                return Err(format!("chunk {} has no payload", h.to_hex()).into());
            };
            // ⛔ Never past the declared size: a chunk is fed only when it is
            // the length the manifest's `sizes` names (those add up to it), or,
            // with no sizes (a pre-v3.9 FastCDC blob), only within the total.
            tally.admit(held + i, h, *declared, payload.len() as u64)?;
            sink(payload);
            fed += payload.len() as u64;
        }
        held += batch.len();
        progress(held, total);
    }
    // Every chunk was its declared size and the decode refused sizes that do
    // not add up to the total; with no sizes, this is the comparison.
    tally.finish()?;
    debug_assert_eq!(fed, size);
    Ok(fed)
}

/// ⭐ **Whether one of our own blobs was stored before CONTENT v3.9** (`B-373`):
/// `Some(true)` for a blob with no `sizes`, which the kernel's decode refuses and
/// only [`crate::blob::layout`] reads; `None` when `namespace` does not hold it.
/// A local read of the blob entity alone, never its chunks.
pub async fn own_blob_is_pre_v3_9(
    dispatch: &DispatchHandle,
    namespace: &str,
    blob: &Hash,
) -> Result<Option<bool>, String> {
    let scratch: Arc<dyn ContentStore> = Arc::new(MemoryContentStore::new());
    let namespace = namespace_resource_for(&dispatch.local_peer_id(), namespace);
    fetch_into(dispatch, Holder::Local, &namespace, &scratch, &[*blob])
        .await
        .map_err(String::from)?;
    if !scratch.has(blob) {
        return Ok(None);
    }
    let shape = crate::blob::layout(&load_blob(&scratch, blob).await?)
        .map_err(|e| format!("blob decode: {e}"))?;
    Ok(Some(shape.legacy))
}

/// One `system/content:get` against `remote_pid`, folding every returned entity
/// into `store`. Hash-keyed, so an entity the peer sent that we did not ask for
/// is harmless — and one it withheld shows up as a still-missing hash rather
/// than as a partial file.
async fn fetch_into(
    dispatch: &DispatchHandle,
    holder: Holder<'_>,
    namespace: &str,
    store: &Arc<dyn ContentStore>,
    hashes: &[Hash],
) -> Result<(), HoldError> {
    #[cfg(any(test, feature = "test-rig"))]
    FETCHED.with(|f| f.set(f.get() + hashes.len()));
    let result = match holder {
        Holder::Record {
            handler,
            peer,
            path,
            blob,
            version: None,
        } => {
            remote_execute(
                dispatch,
                entity_sdk_content_handler::handler_uri(peer, handler),
                entity_sdk_content_handler::GET_REQUEST.to_string(),
                entity_sdk_content_handler::get_request_params(handler, &blob, hashes)?,
                resource_opts(path),
            )
            .await?
        }
        // A18-1: the version road is the files handler's own operation.
        Holder::Record {
            handler,
            peer,
            path,
            blob,
            version: Some(version),
        } => {
            remote_execute(
                dispatch,
                entity_sdk_content_handler::handler_uri(peer, handler),
                entity_sdk_files_handler::GET_VERSION_REQUEST.to_string(),
                entity_sdk_files_handler::get_version_request_params(&version, &blob, hashes)?,
                resource_opts(path),
            )
            .await?
        }
        Holder::Peer(pid) => {
            remote_execute(
                dispatch,
                format!("entity://{pid}/system/content"),
                "get".to_string(),
                get_params(hashes)?,
                resource_opts(namespace),
            )
            .await?
        }
        Holder::Local => {
            dispatch
                .execute(
                    "system/content".to_string(),
                    "get".to_string(),
                    get_params(hashes)?,
                    resource_opts(namespace),
                )
                .await?
        }
    };
    if result.status != 200 {
        return Err(HoldError::of_result(
            &result,
            match holder {
                Holder::Record {
                    path,
                    version: None,
                    ..
                } => {
                    format!("{path}: get-request refused: status {}", result.status)
                }
                Holder::Record { path, .. } => {
                    format!(
                        "{path}: get-version-request refused: status {}",
                        result.status
                    )
                }
                _ => format!("content get refused: status {}", result.status),
            },
            format!(
                "not asked: no connection to {} was open, and this walk opens none",
                holder.pid(dispatch)
            ),
        ));
    }
    let refused = keep_included(store.as_ref(), &result.included);
    if refused > 0 {
        // The holder chose the bytes behind a hash we asked for: its answer is
        // unreadable, and the caller moves on to the next holder (`B-337`).
        return Err(format!("{refused} served bodies do not hash to their address").into());
    }
    Ok(())
}

/// ⛔ **Keep an `included` body only if it re-hashes to its key** (host-bytes
/// distrust, V7 §1.2; the MUST on core-rust's `decode_entity_parts`). The wire
/// checks that a key equals the hash the entry CARRIES, never its bytes, and an
/// in-memory store keeps what it is given, so without this a holder chooses the
/// bytes behind a hash we asked for (`B-337`). Returns how many were refused;
/// a refused body is not kept, so its hash stays missing.
pub fn keep_included<'a>(
    store: &dyn ContentStore,
    included: impl IntoIterator<Item = (&'a Hash, &'a Entity)>,
) -> usize {
    let mut refused = 0;
    for (key, entity) in included {
        let rehashes = Hash::compute_format(&entity.entity_type, &entity.data, key.format_code())
            .is_ok_and(|h| h == *key);
        if rehashes {
            // A put that fails (encoding) leaves the hash missing, which the
            // caller's loop reports: never a partial file.
            let _ = store.put(entity.clone());
        } else {
            refused += 1;
        }
    }
    refused
}

#[cfg(any(test, feature = "test-rig"))]
thread_local! {
    /// Hashes asked for by [`fetch_into`] on this thread: what a read cost.
    pub static FETCHED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// [`FETCHED`] so far, for a gate in another module on what a pass cost.
#[cfg(any(test, feature = "test-rig"))]
pub fn fetched_so_far() -> usize {
    FETCHED.with(|f| f.get())
}

#[cfg(test)]
mod keep_included_tests {
    use super::*;

    fn chunk(bytes: &[u8]) -> Entity {
        let data = to_ecf(&ecf_bytes(bytes.to_vec()));
        let content_hash = Hash::compute_format(
            "system/content/chunk",
            &data,
            entity_hash::HASH_ALGORITHM_SHA256,
        )
        .unwrap();
        Entity {
            entity_type: "system/content/chunk".into(),
            data,
            content_hash,
        }
    }

    /// ⭐ **A body that does not re-hash to its key is not kept** (`B-337`), even
    /// when it carries the key as its own `content_hash`, which is exactly what
    /// the wire's key check passes: the forgery is the bytes, not the label.
    #[test]
    fn a_served_body_is_kept_only_if_it_rehashes_to_its_key() {
        let real = chunk(b"the bytes that were published");
        let mut forged = chunk(b"the bytes a holder would rather we had");
        forged.content_hash = real.content_hash;
        let store = MemoryContentStore::new();

        assert_eq!(
            keep_included(&store, [(&real.content_hash, &forged)]),
            1,
            "the forgery was kept"
        );
        assert!(
            !store.has(&real.content_hash),
            "a refused body must leave its hash missing"
        );

        assert_eq!(keep_included(&store, [(&real.content_hash, &real)]), 0);
        assert!(store.has(&real.content_hash), "the real body is kept");
    }
}

#[cfg(test)]
mod hold_error_tests {
    use super::HoldError;
    use entity_sdk_dispatch::error::DispatchError;

    /// ⛔ **A walk's failure is classified by what happened, never by its
    /// sentence** (`CR-09g-5`): a fault that merely QUOTES `status 403`,
    /// `status 404` or the give-up phrase is none of them, and the text a
    /// person reads is the text the walk always produced.
    #[test]
    fn a_hold_error_is_its_variant_and_never_its_sentence() {
        let refused = HoldError::answered(403, "p: get-request refused: status 403".into());
        let gone = HoldError::answered(404, "p: get-request refused: status 404".into());
        let other = HoldError::answered(500, "p: get-request refused: status 500".into());
        assert!(refused.is_refused() && !refused.is_not_served());
        assert!(gone.is_not_served() && !gone.is_refused());
        assert!(!other.is_refused() && !other.is_not_served() && !other.is_unreachable());
        assert_eq!(refused.to_string(), "p: get-request refused: status 403");

        for quoting in [
            "a log line about status 403".to_string(),
            "a log line about status 404".to_string(),
            format!("x — {}", entity_sdk_dispatch::remote_read::NO_PATH),
            format!("peer p {} (abc)", super::NOT_SERVED),
        ] {
            let e = HoldError::from(quoting.clone());
            assert!(
                !e.is_refused() && !e.is_not_served() && !e.is_unreachable(),
                "{quoting}"
            );
            assert_eq!(String::from(e), quoting);
        }

        // `B-352`: the kernel's open-only refusal is *nothing asked*, and only that one `503`.
        let no_link = HoldError::of_result(
            &entity_handler::no_open_connection_result("P"),
            "content get refused: status 503".into(),
            "not asked".into(),
        );
        assert!(
            no_link.is_no_open_link() && !no_link.is_unreachable(),
            "{no_link:?}"
        );
        assert_eq!(no_link.text(), "not asked");
        let busy = HoldError::of_result(
            &entity_handler::HandlerResult::error(
                entity_handler::STATUS_UNAVAILABLE,
                entity_handler::error_entity("rate_limited", "try later"),
            ),
            "content get refused: status 503".into(),
            "not asked".into(),
        );
        assert_eq!(
            busy,
            HoldError::Failed {
                text: "content get refused: status 503".into()
            }
        );
        let refused_err = DispatchError::Peer {
            status: Some(entity_handler::STATUS_UNAVAILABLE),
            code: Some(entity_handler::CODE_NO_OPEN_CONNECTION.into()),
            text: "connect_to(x): an open-only handle opens no connection".into(),
        };
        assert!(HoldError::from(refused_err).is_no_open_link());

        let once = DispatchError::worker("the channel dropped".into());
        let gave_up = DispatchError::Unreachable {
            attempts: 10,
            last: Box::new(once.clone()),
        };
        assert!(!HoldError::from(once.clone()).is_unreachable());
        let typed = HoldError::from(gave_up.clone());
        assert!(typed.is_unreachable());
        assert_eq!(typed.to_string(), gave_up.to_string());
    }

    /// Wrapping the sentence for a person keeps the variant: `held_here`'s
    /// *its bytes are not here (…)* is still a refusal when it was one.
    #[test]
    fn a_reworded_hold_error_keeps_its_variant() {
        let e = HoldError::answered(403, "status 403".into())
            .reworded(|t| format!("its bytes are not here ({t})"));
        assert!(e.is_refused());
        assert_eq!(e.text(), "its bytes are not here (status 403)");
    }
}
