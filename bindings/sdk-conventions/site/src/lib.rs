//! **The content-site convention's records** — what any host reads a content site with.
//!
//! A *content site* is a content subgraph (manifest + pages + assets + nav) rooted at a manifest,
//! at a publisher-chosen tree path (`/{pid}/sites/{site_id}/…`). Moved out of entity-browser-rust
//! (`B-345` slice 3); the app re-exports each module at its old path.
//!
//! - [`site_format`] — the entity types (manifest / page / nav / asset) and their CBOR codec.
//! - [`location`] — a location in a site, and the entity-native link classifier.
//! - [`name_dispatch`] — a name resolved through a pinned registry to a verified page.
//!
//! Not here: rendering a page body (Markdown, the sandboxed document) and the embed directive's
//! Markdown pass stay with each host, and so does the resolver that fills a host's page cache.

pub mod location;
pub mod name_dispatch;
pub mod site_format;
