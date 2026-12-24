//! ⭐⭐ **What a package needs from the peer it runs on** — `DESIGN-2026-12-08-j` §3.
//!
//! The bottom of our package layer: every package (`files-host`, `exchange-host`, `published-host`,
//! `feed-host`, …) is written against [`port::HostPeer`], and each host implements it **once** — the
//! page over its `Peers` façade (`src/adapters/entity/folder_peer.rs`), B over its own `PeerContext`
//! ([`port::DirectPeer`]). **That impl is the only per-host code a duty or a verb may need**; a package
//! that asks its host for anything else is the seam this crate exists to close.

/// What a host can fetch over HTTP: [`fetch::BinSource`] and its errors.
pub mod fetch;
/// ⭐ The port: our own tree, a watch, the dispatch handle, renew, a remote subscribe, whether a link is
/// open, and what the host can fetch over HTTP.
pub mod port;
/// ⭐ The native runtime: the duty thread a native host runs a peer's duties on.
#[cfg(not(target_arch = "wasm32"))]
pub mod runtime;
/// ⭐ The spawner is the host's (seam 4): a host installs one on its thread.
pub mod spawn;
/// Who replaced whom: the re-key record, read the same by every host.
pub mod supersession;
/// ⭐⭐ The one write engine: a write bound to what was read, the detached writes, and `PortWrite`.
pub mod write;
