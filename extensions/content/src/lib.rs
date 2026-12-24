//! EXTENSION-CONTENT v3.9 — content blobs, chunks, descriptors, chunkers
//! and the optional `system/content` handler.
//!
//! Spec: `entity-system-architecture` `specs/extensions/EXTENSION-CONTENT.md` v3.5.
//!
//! Surfaces this crate exposes:
//!
//! - [`chunker`] — the canonical producer ([`create_blob`]: FastCDC at 1 MiB,
//!   v3.9 OC1), and the fixed-size (§3.2) and FastCDC (§3.6) chunkers at a
//!   declared pair for a reader that chunks again. They write blob + chunk
//!   entities into a [`entity_store::ContentStore`] and return the blob's
//!   entity hash.
//! - [`fastcdc`] — gear table derivation and boundary finder (§3.6.1,
//!   §3.6.3). Pure functions; no I/O.
//! - [`verify`] — completeness + total-size verification (§3.3) and
//!   in-order reassembly (§3.4).
//! - [`handler::SystemContentHandler`] — optional handler bound at
//!   `system/content` with `get` (§6.2) + `ingest` (§6.3). Both require
//!   a `resource` field (§6.2/§6.3 v3.5 normative tightening — without
//!   one the handler returns `path_required`).

pub mod chunker;
pub mod closure;
pub mod fastcdc;
pub mod handler;
pub mod miss_hook;
pub mod verify;

pub use chunker::{
    blob_hash_in_format, blob_hash_of, create_blob, create_blob_fastcdc,
    create_blob_fastcdc_stream, create_blob_fixed, create_blob_stream, ChunkerError,
    FastCdcChunker, CANONICAL_CHUNK_SIZE,
};
pub use closure::{at_peer, ensure_closure, EnsureClosureError, GET_BATCH_SIZE};
pub use handler::{
    admit_content_leaf, admit_content_leaf_for_writer, content_response, content_serve_bound,
    Admission, SystemContentHandler,
};
pub use miss_hook::{MissOutcome, MissResolver};
pub use verify::{
    blob_chunk_hashes_async, blob_chunk_size, blob_chunking, blob_entity_chunk_hashes,
    blob_entity_chunk_sizes, chunk_payload_size, chunks_covering, reassemble_async,
    reassemble_stream_async, verify_content_async, VerifyError,
};
