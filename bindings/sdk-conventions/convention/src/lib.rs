//! **The convention records' addresses and names** — where a host keeps what it keeps and where two
//! peers meet on a share or an offer, as pure path builders, under [`app_paths::CONVENTION_NS`].
//!
//! A package because a host with no window writes these too: B keeps the folder record at the same
//! address the window does (`DESIGN-2026-11-27-j` S3). Pure, with no dependencies, so it builds for
//! wasm and native alike. The app's own window and workspace paths are not here (`base::app_paths`,
//! `DESIGN-2026-12-09-f` §3), and the app re-exports [`app_paths`] there.

pub mod app_paths;
/// The records this app writes about the conversations it keeps.
pub mod chat;
/// The feed subtree a share over *my feed* names.
pub mod feed;
/// A peer's description of itself: where it names itself (`B-441`).
pub mod peer;
