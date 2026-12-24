//! Byte sizes: the one ceiling on a file held whole in this tab's memory, and how a size reads.
//!
//! Both were written in `file_offer`, the first module to need them, and every road that holds a
//! file whole — an app's files, the person's files, the legacy catalogs, a site fetch — reached up
//! into file transfer for them (`PLAN-2026-11-20-a` P4, *base helpers (bytes)*).

/// The largest file this peer will offer — **a stated limit, refused at the
/// door, rather than an unstated one discovered as a dead tab.**
///
/// It is not a protocol bound. The *pull* side is already streaming-shaped
/// (`FETCH_BATCH` chunks ≈ 4 MiB per response, well inside the 16 MiB
/// frame budget), so what sets the ceiling is the **offer** side, and it is
/// memory: `file_offer::chunk_bytes` holds the whole file and a full set of chunk entities
/// at once, `file_offer::ingest_params` then encodes *every* chunk into one CBOR envelope,
/// and the picker handed us a `Vec` copied out of a JS `ArrayBuffer` before any
/// of that. That is ~4 live copies at the peak, in a wasm linear memory a
/// WebView may refuse to grow (`AGENTS.md`: WebKit denying `memory.grow` under
/// pressure) — and the failure mode of exceeding it is an OOM abort or a frozen
/// tab, neither of which tells the user what went wrong.
///
/// 16 MiB therefore buys a ~64 MiB peak, which is survivable everywhere we run.
/// **Raising it is a streaming-ingest change, not a bigger number**: ingest the
/// chunks in batches the way the pull already fetches them, and the constant
/// stops being the binding one.
/// The canonical v1 chunk size: **1 MiB FastCDC average** (min/avg/max = 256 KiB /
/// 1 MiB / 2 MiB), content-site §6.1's `[LOCKED — G-PIN-4]` default, and the one
/// every road that chunks uses, so identical bytes are identical chunks
/// (`DOMAIN-LOCAL-FILES` §6, `B-60`). The app's `site_format` re-exports it and
/// carries the conformance rationale.
pub const CANONICAL_CHUNK_SIZE: usize = entity_content::CANONICAL_CHUNK_SIZE;

pub const MAX_OFFER_BYTES: u64 = 16 * 1024 * 1024;

/// A byte count in human terms. Lives below the DOM because the
/// first thing that needed it was a *refusal message* from the model
/// (`MAX_OFFER_BYTES`), and a size the window prints must read identically to a
/// size the model prints — `dom::file_transfer::human_size` delegates here.
pub fn human_bytes(n: u64) -> String {
    if n < 1024 {
        format!("{n} B") // i18n-ignore — byte unit, language-neutral
    } else if n < 1024 * 1024 {
        format!("{:.1} KB", n as f64 / 1024.0)
    } else {
        format!("{:.1} MB", n as f64 / (1024.0 * 1024.0))
    }
}
