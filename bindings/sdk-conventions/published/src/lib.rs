//! **Reading another peer's published tree** (`DESIGN-2026-12-07-g` §13, B-324 slice 4b).
//!
//! The two-hop fetch and its hash gate (`http`), the signed root and its walk (`signed_fetch`), and
//! where a published tree's files are (`publish_layout`). Moved out of the app's `content_site` so a
//! peer with no page (B) reads a published feed by the same rules; the app re-exports each module at
//! its old path. **The byte source is the host's**: the page's `FetchBinSource` (the browser's
//! `fetch`), and B's [`native::HttpBinSource`] behind `native-http`.

pub mod floor;
pub mod http;
#[cfg(feature = "native-http")]
pub mod native;
pub mod origins;
pub mod publish_layout;
pub mod signed_fetch;
