//! ⭐⭐ **The arm-agnostic dispatch floor.**
//!
//! A flow that reads a result and dispatches again — list, then read each row; pull a folder's
//! records, then fetch the bytes each one names — cannot hold a `&Peers` across its first `.await`.
//! [`dispatch_handle::DispatchHandle`] is what it holds instead: the transport itself, one arm each
//! for Direct (`Arc<PeerContext>`) and Worker (`Rc<WorkerProxy>`), cloneable into a spawned task.
//!
//! ## Why this is a package and not a module
//!
//! `DESIGN-2026-11-27-a` §1 counted the files/share cluster — `folder_sync`, `person_files`,
//! `file_offer`, `share` — and found **265 functions bisected with no overlap: 33 take the `Peers`
//! façade (reading a record to render, watching a prefix, scheduling), 78 take `&DispatchHandle`,
//! 154 take neither, and ZERO take both.** The duty that keeps a folder current is in the second
//! and third groups. So the boundary that lets a non-window host run it — `backend/`, B, which does
//! not and must not link the front-end app — is **here**, at the handle, and not at the 6,983-line
//! façade that reaches browser connectivity.
//!
//! ⛔ **Nothing in this crate may name the app library, a window, or a DOM.** The app re-exports these
//! modules at their old paths, so a call site inside the app reads exactly as it did.
//!
//! ## ⛔ What is deliberately NOT here: the spawner
//!
//! [`fence`] numbers the writes a host has spawned and lets a save mark wait on a range of them. It
//! does **not** spawn. `spawn_tracked` — begin, run, end — needs a runtime, and the three that exist
//! are the host's: `wasm_bindgen_futures` on the page, a `LocalSet` on B, a deferred queue in a
//! native test. The app library's `run_local` has a native arm that **polls once and gives up**,
//! correct for the one render that uses it and a silent drop for anything else, so a portable crate
//! that picked a spawner would be handing B an expired premise (`D26`). The host composes it out of
//! [`fence::begin`] and [`fence::end`].

pub mod dispatch_handle;
/// ⭐ Why a dispatch did not answer, typed (`CR-09g-5`): a caller branches on the variant, never the text.
pub mod error;
pub mod fence;
/// ⭐ Why a typed operation did not answer what was asked: the host's `status`/`code`, typed (`CR-14h-2`).
pub mod op_error;
pub mod remote_read;
