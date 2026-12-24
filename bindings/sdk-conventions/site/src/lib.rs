//! **The content-site convention's records** — what any host reads a content site with.
//!
//! A *content site* is a content subgraph (manifest + pages + assets + nav) rooted at a manifest,
//! at a publisher-chosen tree path (`/{pid}/sites/{site_id}/…`). Moved out of entity-browser-rust
//! (`B-345` slice 3); the app re-exports each module at its old path.
//!
//! - [`site_format`] — the entity types (manifest / page / nav / asset) and their CBOR codec.
//! - [`location`] — a location in a site, and the entity-native link classifier.
//! - [`name_dispatch`] — a name resolved through a pinned registry to a verified page.
//! - [`blocks`] — the container directive: a page body read for `:::` fences, the floor reading,
//!   a block's `extends` walk (`APP-CONVENTION-THEME` DRAFT 1 §2).
//! - [`theme`] — the `app/theme` record: value forms, schemes, per-block values, ranked sheets,
//!   and the values' web projection (DRAFT 1 §3, §4.3, §11).
//! - [`web`] — a themed page as its own web document: a sheet confined to the site's assets, the
//!   values layer, the document §4.3 fixes and the policy it carries (DRAFT 1 §4.2, §4.3).
//!
//! Not here: rendering a run of Markdown, mounting the sandboxed document and the embed directive's
//! Markdown pass stay with each host, and so does the resolver that fills a host's page cache.

pub mod blocks;
pub mod location;
pub mod name_dispatch;
pub mod site_format;
pub mod theme;
pub mod web;
