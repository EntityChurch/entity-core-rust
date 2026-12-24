//! HTTP-poll consumer — the two-hop fetch/verify **mechanism**.
//!
//! This is the "how a click becomes HTTP-poll" core, isolated from any
//! network or async so it is fully native-testable. The async `fetch()`
//! glue + the app's `ContentResolver` impl
//! that drives it land in the next increment; this module owns the part
//! with all the protocol risk: the **two-hop indirection** (Amendment 6)
//! and the **content-hash auth gate**.
//!
//! ## Why a consumer at all (the layer boundary)
//!
//! A content site can be published as plain static files behind any HTTP
//! server (`entity-publish` → a `python -m http.server` dir). There is
//! **no live peer, no SDK, no dispatch** at the other end — just files.
//! Upstream `entity-core-rust` builds the HTTP-poll *server* but
//! deliberately leaves the browser consumer to this layer
//! (`core/peer/src/http_live.rs:85` — "the WASM target's HTTP path is the
//! browser's `fetch()` which lives in … entity-browser-rust"). So this is an L5 app
//! feature, ours to build — on the core codec primitives (`entity_ecf`,
//! `entity_hash`), reused, never reinvented.
//!
//! ## The wire shapes (verified against `http_live.rs` + `publish.go`)
//!
//! Both poll artifacts are **bare 2-key hashable ECF maps**
//! `ECF({data, type})` (`entity_ecf::ecf_for_hash`) — **not** the 3-key
//! wire entity (no `content_hash` field), so `entity_wire::decode_entity`
//! is the *wrong* tool and we decode with `ciborium` directly:
//!
//! - A tree leaf `.bin` is a **`system/hash` pointer** whose `data` is a
//!   CBOR bstr of the 33-byte wire hash `H` ([`crack_pointer`]). It is
//!   **not** the entity — `path → hash`, hop 1.
//! - The content body at `/content/{hex33(H)}` ([`content_url`],
//!   sharded-2-4) is the bare hashable pre-image of the real entity —
//!   `hash → bytes`, hop 2.
//!
//! ## The auth gate (`verify_and_decode`)
//!
//! A static origin signs nothing on reads, so the **content address is
//! the integrity proof**: `Hash::compute(type, data)` is precisely
//! `sha(ecf_for_hash(type, data))`, and the content body *is* that
//! pre-image. We re-derive the canonical `(type, data)`, recompute the
//! hash under `H`'s algorithm, and reject any body that does not hash to
//! `H` — the anti-graveyard "trust by hash-verify" contract. We render
//! the canonicalized entity (what we hashed), not the raw bytes.
//!
//! Implements network HTTP pathing (Amendment 5 + 6) and the
//! static-origin floor from the progressive-discovery render-closure design.

use std::future::Future;
use std::pin::Pin;

use entity_entity::Entity;
use entity_hash::Hash;

/// The byte source and its errors are the host's (`host-port`, `DESIGN-2026-12-08-j`), re-exported at
/// their old path.
pub use entity_sdk_port::fetch::*;

/// Entity type of an Amendment-6 tree-leaf pointer.
pub const HASH_POINTER_TYPE: &str = "system/hash";

/// Build the content URL for a hash under an origin, **sharded-2-4**:
/// `{origin}/content/{hex[0:2]}/{hex[2:4]}/{hex}`. `hex` is the full wire
/// form (66 chars for SHA-256, `00`-prefixed — the algorithm byte is part
/// of the address, V7 §1.2), matching the `entity-publish` layout.
pub fn content_url(origin: &str, h: &Hash) -> String {
    let hex = h.to_hex();
    let origin = origin.trim_end_matches('/');
    // hex is always ≥ 4 chars (≥66 for any supported algorithm).
    format!("{}/content/{}/{}/{}", origin, &hex[0..2], &hex[2..4], hex)
}

/// HTTP URL of **any** peer-relative tree key's `.bin` leaf under a published
/// origin — `{origin}/{peer_id}/{key}.bin`.
///
/// The three site builders around it are this with a key spelled out, and they
/// are written that way rather than repeating the join: the peer-first layout
/// and the `.bin` suffix are one convention, and three copies of it is the shape
/// that drifts (C15).
///
/// It is public because `APP-CONVENTION-FEED` §6 needs a key that belongs to no
/// vocabulary this module knows: a mirror's carried entries are bound under
/// **their own author** at `app/feed/entries/{hex}`, and a consumer reaching
/// them has a `(peer, key)` pair and nothing else. Adding a
/// `mirror_entry_bin_url` beside the site three would have been the vocabulary
/// coupling `REVIEW-2026-09-10` measured this file as already holding too much
/// of.
pub fn tree_bin_url(origin: &str, peer_id: &str, key: &str) -> String {
    format!("{}/{}/{}.bin", origin.trim_end_matches('/'), peer_id, key)
}

/// What a [`CountingSource`] reports each completed fetch to: its byte count.
/// The caller says who is counting (the System Monitor, for a window), so this
/// module names no surface (`tools/part-map.py`).
pub type FetchNote = std::rc::Rc<dyn Fn(f64)>;

/// A [`BinSource`] that reports how many bytes it fetched to a [`FetchNote`] —
/// the System Monitor's, for one window (the app's `shell::monitor::window_note`) (BACKLOG B-6: *"you
/// download this stuff from the entity tree, you should track it"*).
///
/// **At the source, not at each caller.** Every foreign byte this app fetches
/// goes through a `BinSource`, so a window that wraps the one it hands to
/// `foreign_cache` / `http_poll` is counted whatever those modules fetch —
/// pointers, catalogs, bundles, page closures — with no call site inside them
/// to remember. A window that does not wrap its source is simply not counted,
/// which the monitor states rather than showing zero. Costs nothing while no
/// monitor is open: the sampler hook returns on a `Cell` read.
pub struct CountingSource<S> {
    inner: S,
    note: Option<FetchNote>,
}

impl<S> CountingSource<S> {
    pub fn new(inner: S, note: Option<FetchNote>) -> Self {
        Self { inner, note }
    }
}

impl<S: BinSource> BinSource for CountingSource<S> {
    fn get(
        &self,
        url: String,
        freshness: Freshness,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, PollError>>>> {
        let fut = self.inner.get(url, freshness);
        let note = self.note.clone();
        Box::pin(async move {
            let got = fut.await;
            if let (Some(note), Ok(bytes)) = (note, &got) {
                note(bytes.len() as f64);
            }
            got
        })
    }
}

/// ⛔ **The most one cross-site fetch may hand this tab** (`B-153` M14) — one
/// URL is one entity, and nothing a publisher can name is bigger: a file is
/// chunked (FastCDC's largest chunk is 2 MiB), and the largest single entity
/// shipped, a deployed app bundle, is ~15 MB. Twice [`entity_sdk_files::bytes::MAX_OFFER_BYTES`]
/// — the ceiling a whole file is held at — leaves that room and still refuses
/// an origin that answers with a gigabyte, which before this was copied into
/// wasm whole and killed the tab.
pub const MAX_FETCH_BYTES: u64 = 2 * entity_sdk_files::bytes::MAX_OFFER_BYTES;

/// Refuse a response that **declares** more than [`MAX_FETCH_BYTES`] — read off
/// `Content-Length` before the body is read. `None` (no header, or not a
/// number) admits: [`admit_body`] is the check that cannot be skipped.
pub fn admit_declared(url: &str, content_length: Option<&str>) -> Result<(), PollError> {
    match content_length.and_then(|v| v.trim().parse::<u64>().ok()) {
        Some(n) => admit_body(url, n),
        None => Ok(()),
    }
}

/// Refuse a body of `len` bytes over [`MAX_FETCH_BYTES`] — checked before it is
/// copied into wasm. (A compressed response's `Content-Length` is the wire size,
/// and a chunked one has none, so this runs on every body.)
pub fn admit_body(url: &str, len: u64) -> Result<(), PollError> {
    if len > MAX_FETCH_BYTES {
        return Err(PollError::Decode(format!(
            "{url} answered with {}, over the {} one fetch may bring in",
            entity_sdk_files::bytes::human_bytes(len),
            entity_sdk_files::bytes::human_bytes(MAX_FETCH_BYTES),
        )));
    }
    Ok(())
}

/// Fetch a `system/content/blob` and every chunk it names, over the
/// hash-addressed content route.
///
/// **This is `entity_content::ensure_closure`'s job done over HTTP.** That
/// function takes a `&dyn Dispatcher` and speaks `system/content:get` to a
/// peer; a published static origin is not a peer and answers only
/// [`content_url`] GETs, so the walk is here. What is *not* re-implemented is
/// the blob's wire shape — `asset_store::blob_closure_via` asks the kernel,
/// which is why this function only supplies a lookup.
///
/// Every hop is `Freshness::Immutable`: each URL is its own content address,
/// so a cached copy is correct by construction and a changed blob is a
/// different URL.
pub async fn fetch_blob_closure(
    src: &dyn BinSource,
    origin: &str,
    blob: &Hash,
) -> Result<Vec<Entity>, PollError> {
    // `blob_closure_via` wants a synchronous lookup, and these are network
    // reads — so fetch the blob first, ask what it names, then fetch those.
    // Two awaited passes rather than one closure.
    let blob_ent = fetch_content(src, origin, blob).await?;
    let chunks = entity_sdk_files::blob::chunk_hashes_of(&blob_ent).map_err(PollError::Decode)?;
    let mut out = Vec::with_capacity(chunks.len() + 1);
    out.push(blob_ent);
    for ch in chunks {
        out.push(fetch_content(src, origin, &ch).await?);
    }
    Ok(out)
}

/// Fetch one entity by its `.bin` leaf URL via the Amendment-6 two-hop:
/// GET the pointer → [`crack_pointer`] → GET `/content/{hex33}` →
/// [`verify_and_decode`].
pub async fn fetch_entity_two_hop(
    src: &dyn BinSource,
    origin: &str,
    bin_url: &str,
) -> Result<Entity, PollError> {
    let h = fetch_pointer(src, bin_url).await?;
    fetch_content(src, origin, &h).await
}

/// **Hop 1 alone: what does the origin say this path holds RIGHT NOW?**
///
/// The pointer is a mutable tree node at a stable path, fetched `no-store`, and
/// it is 58 bytes. Its content changes **if and only if** the entity changed, so
/// this is exact change detection — not a TTL, not a heuristic, not a guess —
/// for the price of one conditional GET.
///
/// Split out of [`fetch_entity_two_hop`] so a caller can ask *"has this moved?"*
/// without paying for the body. That question is the whole of
/// the app's `content_site::foreign_cache`, and the reason it is a separate
/// function is that **every cache-staleness defect this repo has had was a
/// consumer that never issued this hop** (AP30's cache shape): it decided from a
/// presence check in its own store that it already had the artifact, which
/// short-circuits `Freshness::Mutable` by never issuing a request at all.
pub async fn fetch_pointer(src: &dyn BinSource, bin_url: &str) -> Result<Hash, PollError> {
    let bin = src.get(bin_url.to_string(), Freshness::Mutable).await?;
    crack_pointer(&bin)
}

/// **Hop 2 alone: the content blob for a hash we already hold.**
///
/// Addressed by its hash and verified against it, so a cached copy is always
/// correct and a changed entity always has a different URL — which is why this
/// half is `Freshness::Immutable` and why re-fetching it is only ever needed
/// when [`fetch_pointer`] says the hash moved.
pub async fn fetch_content(
    src: &dyn BinSource,
    origin: &str,
    h: &Hash,
) -> Result<Entity, PollError> {
    let body = src
        .get(content_url(origin, h), Freshness::Immutable)
        .await?;
    verify_and_decode(&body, h)
}

/// Hop 1: decode a fetched `.bin` leaf as a `system/hash` pointer and
/// extract the content hash `H` it points at. The pointer is a bare
/// 2-key `ECF({type:"system/hash", data:<bstr 33B>})`.
pub fn crack_pointer(bin_bytes: &[u8]) -> Result<Hash, PollError> {
    let (etype, data_val) = decode_bare_pair(bin_bytes)?;
    if etype != HASH_POINTER_TYPE {
        return Err(PollError::NotAPointer);
    }
    let bytes = data_val
        .as_bytes()
        .ok_or_else(|| PollError::BadPointer("pointer data is not a bstr".into()))?;
    Hash::from_bytes(bytes).map_err(|e| PollError::BadPointer(format!("{e:?}")))
}

/// Hop 2: decode fetched content bytes into an [`Entity`], **verifying
/// the canonical `(type, data)` hashes to `expected`** before returning.
/// Recomputes the hash under `expected`'s algorithm; a tampered body is
/// rejected with [`PollError::HashMismatch`]. The returned entity carries
/// the canonical `data` (exactly what was verified).
pub fn verify_and_decode(body: &[u8], expected: &Hash) -> Result<Entity, PollError> {
    let (etype, data_val) = decode_bare_pair(body)?;
    // Canonical re-encode of the embedded data value (entity_ecf::Value IS
    // ciborium::Value, so no conversion). For canonical content this equals
    // the producer's original `data` bytes byte-for-byte.
    let data = entity_ecf::to_ecf(&data_val);
    Hash::validate(&etype, &data, expected).map_err(|_| PollError::HashMismatch)?;
    Entity::new(&etype, data).map_err(|e| PollError::Decode(format!("{e:?}")))
}

/// Decode a bare 2-key hashable ECF map `ECF({data, type})` into its
/// `(type, data-value)`. The body is `entity_ecf::ecf_for_hash(...)`
/// output — a plain CBOR map, decoded with `ciborium`.
fn decode_bare_pair(bytes: &[u8]) -> Result<(String, entity_ecf::Value), PollError> {
    let val: entity_ecf::Value =
        ciborium::from_reader(bytes).map_err(|e| PollError::Decode(format!("{e:?}")))?;
    let map = val
        .as_map()
        .ok_or_else(|| PollError::Decode("not a CBOR map".into()))?;
    let mut etype: Option<String> = None;
    let mut data: Option<entity_ecf::Value> = None;
    for (k, v) in map {
        match k.as_text() {
            Some("type") => etype = v.as_text().map(str::to_string),
            Some("data") => data = Some(v.clone()),
            _ => {}
        }
    }
    let etype = etype.ok_or_else(|| PollError::Decode("missing 'type'".into()))?;
    let data = data.ok_or_else(|| PollError::Decode("missing 'data'".into()))?;
    Ok((etype, data))
}

/// ⛔ **Did the origin answer a file it does not hold with its own page?**
///
/// A single-page-app host answers an absent path with `200` and `index.html`,
/// and says nothing about having done so. Tauri's `tauri://` protocol does it
/// (`p` → `p.html` → `p/index.html` → `index.html`, `tauri` 2.11
/// `AppManager::get_asset`), and so do the SPA-fallback rules of the common
/// static hosts. Read as data, the page is a malformed deployment document,
/// a pointer that will not decode, or a `sites.list` of 2,474 "site ids" that
/// are lines of our own HTML and script — each then polled as a site
/// (measured on the desktop, 12-03 (g)). `B-231` closed this for the desktop's
/// app server with `ExactPaths`; the WebView never goes through that server,
/// so it is closed here, for every origin, where the read is made.
///
/// The rule: an HTML body for an address that is not a page is the host's
/// fallback, i.e. **absent**. A page is a path ending in `/`, `.html` or
/// `.htm` — `build_update` reads `/` and must still get it.
///
/// ⛔ **The BODY decides, not the label** (`B-271`). Tauri labels every
/// address with no file ending `text/html` (`tauri-utils` `MimeType::parse`
/// falls back to `Html`), so a real content entity at `content/00/ab/00ab…`
/// arrives labelled HTML. Judged on the label alone, every app release the
/// desktop serves read as absent. A fallback page starts with `<`; no CBOR
/// entity can (`0x3C` is a reserved initial byte), and neither can JSON or a
/// `sites.list`.
pub fn is_page_fallback(url: &str, content_type: Option<&str>, body: &[u8]) -> bool {
    let is_html = content_type
        .map(|ct| ct.trim().to_ascii_lowercase().starts_with("text/html"))
        .unwrap_or(false);
    if !is_html {
        return false;
    }
    let body = body
        .strip_prefix(b"\xEF\xBB\xBF".as_slice())
        .unwrap_or(body);
    if body.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'<') {
        return false;
    }
    let path = url.split(['?', '#']).next().unwrap_or("");
    let path = path
        .split_once("://")
        .map_or(path, |(_, rest)| rest.find('/').map_or("/", |i| &rest[i..]));
    let path = path.to_ascii_lowercase();
    !(path.is_empty() || path.ends_with('/') || path.ends_with(".html") || path.ends_with(".htm"))
}
