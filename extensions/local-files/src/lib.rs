//! EXTENSION-HOST-FILESYSTEM 0.4 — the `host/filesystem` handler over EXTENSION-CONTENT.
//!
//! Spec: `entity-system-architecture` `specs/extra-extensions/EXTENSION-HOST-FILESYSTEM.md`.
//!
//! Maps a host filesystem subtree into the entity tree. File bytes are
//! chunked via FastCDC + persisted through the CONTENT v3.5 substrate
//! (`system/content/blob` + `system/content/chunk`); file entities carry
//! a `system/hash` reference into the content store. Cross-handler
//! dedup is structural — the same bytes through any handler produce
//! the same blob and chunks.
//!
//! Surfaces:
//! - [`LocalFilesHandler`] — the `local/files` handler, registered at
//!   peer build via `core/peer`.
//! - [`reverse::start_reverse_write`] — wires the tree-change subscription
//!   for §5 reverse write (tree → filesystem).
//! - Types in [`types`] (every target) and config helpers in [`config`]
//!   (native).
//!
//! Two halves, split by target. The vocabulary — [`types`] (the `*Data`
//! structs, `TYPE_*` tags, `HANDLER_PATTERN` and the decoders a replica
//! reads with) and [`domain_types`] — is pure data and
//! compiles everywhere, so a wasm32 host can speak `local/files`' nouns
//! without hand-spelling them. The handler, watcher, reverse write, atomic
//! rename, stat cache and config helpers use `std::fs` and `notify` and
//! are native-only, each gated at its `mod` and its re-export.
//!
//! ⚠ A module added here is cross-target unless it is gated. `make wasm`
//! builds this crate for wasm32, so a native import in the vocabulary
//! half fails that lane rather than a consumer.

#[cfg(not(target_arch = "wasm32"))]
pub mod atomic;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod bound;
#[cfg(not(target_arch = "wasm32"))]
pub mod config;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod diskstate;
pub mod domain_types;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod entry;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod get_request;
#[cfg(not(target_arch = "wasm32"))]
pub mod handler;
#[cfg(not(target_arch = "wasm32"))]
pub mod modes;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod names;
#[cfg(not(target_arch = "wasm32"))]
pub mod operations;
#[cfg(not(target_arch = "wasm32"))]
pub mod own_state;
#[cfg(not(target_arch = "wasm32"))]
pub mod reverse;
#[cfg(not(target_arch = "wasm32"))]
pub mod stat_cache;
pub mod types;
#[cfg(not(target_arch = "wasm32"))]
pub mod watcher;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod writes;

pub use domain_types::all_domain_types;
#[cfg(not(target_arch = "wasm32"))]
pub use stat_cache::StatCache;

#[cfg(not(target_arch = "wasm32"))]
pub use config::{
    file_skipped, matches_exclude, matches_include, resolve_fs_path, PathRefusal, RootMapping,
};
#[cfg(not(target_arch = "wasm32"))]
pub use handler::{root_cover_entries, LocalFilesHandler, RootCover};
#[cfg(not(target_arch = "wasm32"))]
pub use modes::ModeProbe;
#[cfg(not(target_arch = "wasm32"))]
pub use own_state::{Declared, KeepOutPatternError, OwnState};
#[cfg(not(target_arch = "wasm32"))]
pub use reverse::{
    start_reverse_write, start_reverse_write_on, ReverseWriteSink, REVERSE_WRITE_QUEUE,
};
pub use types::{
    declared_prefix, decode_hash_record, entry_floor_key, floor_hex, folder_of, is_folder_reserved,
    lowest_declaration, value_to_u64, BundleEntry, DeclarationData, DeletedData, DirectoryData,
    DirectoryEntryData, FileData, GetRequestData, ListRequestData, MalformedEntry, RootConfigData,
    WatchRequestData, WatcherConfigData, WriteRequestData, DECLARED_DIR,
    DEFAULT_MAX_UNBIND_FRACTION, FOLDER_RESERVED, HANDLER_PATTERN, LIST_DEFAULT_LIMIT,
    LIST_MAX_LIMIT, TYPE_APP_FILE, TYPE_BUNDLE_DIRECTORY, TYPE_BUNDLE_FILE, TYPE_BUNDLE_LINK,
    TYPE_DELETED, TYPE_DIRECTORY, TYPE_DIRECTORY_ENTRY, TYPE_FILE, TYPE_FILE_DECLARATION,
    TYPE_GET_REQUEST, TYPE_LIST_REQUEST, TYPE_ROOT_CONFIG, TYPE_WATCHER_CONFIG, TYPE_WATCH_REQUEST,
    TYPE_WRITE_REQUEST,
};
#[allow(deprecated)]
pub use types::{file_record_content, AppFileData};
