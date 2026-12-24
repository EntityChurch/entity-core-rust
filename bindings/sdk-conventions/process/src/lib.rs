//! **`host/process`** (`EXTENSION-HOST-PROCESS` DRAFT 1, Amendments 1–3): a host's processes, reached
//! by grant. `run` (a program started with pipes and waited for), `spawn` (a long-lived one, with pipes
//! or a terminal), `input`, `resize`, `signal`.
//!
//! What every process keeps, each answering a defect the pre-split handlers had (§9):
//! - ⛔ **§4.1 a literal grant, and no grant, no process.** Only a grant entry naming `host/process` as
//!   its handler, a path under `host/process` as its resource and the operation admits — **a wildcard
//!   never does**, and the peer's own act starts nothing ([`authority`]).
//! - **13.3 `allowances.programs`**, matched literally, and `allowances.terminal`, both on one entry.
//! - **§4.3 direct execution**: `program` with `args` as its argument vector, no shell.
//! - **§4.4 a declared environment**: the request's variables plus `PATH`, `HOME`, `USER`, `LANG` (and
//!   `TERM` for a terminal); the peer's own environment and working directory are never inherited.
//! - **§4.5 a record before the start**, ended from what the OS reports; one that cannot be written
//!   starts nothing.
//! - **§4.6 input by request, never by connection**: the owner (the request's author), or a caller whose
//!   grant names that process's own path.
//! - **§5.2 output as an append log**, bytes not lines, pipes drained concurrently, a terminal one channel.
//! - **§5.3 input in each caller's own `seq` order** (`A-HP-2` item 1), a repeat applied once.
//! - **§5.4 a timeout or a hangup ends the process group**; `lost` after a restart, and an orderly stop
//!   ends what the bridge holds.
//! - **13.1 `idempotency_key`**: a repeat starts nothing and answers the record it caused.
//!
//! Not yet built: 13.2's terminal of a workload run (`within`), `both` mode (§7, deferred by the text),
//! and `pause` on a spawn (no release exists, `A-HP-2` item 2). A browser peer serves no
//! `host/process/` (13.4): this crate is native.

#![cfg(not(target_arch = "wasm32"))]

pub mod authority;
pub mod bridge;
mod exec;
pub mod handler;
mod pty;
pub mod records;

pub use bridge::{Bridge, BridgeConfig};
pub use handler::{install_on, run_params};
pub use records::{
    resize_params, signal_params, InputRequest, ProcessRecord, RunRequest, SpawnRequest, Terminal,
    CHANNEL_TERMINAL, TYPE_INPUT, TYPE_INPUT_RESULT, TYPE_OUTPUT_HEAD, TYPE_OUTPUT_PAGE,
    TYPE_RECORD, TYPE_RESIZE, TYPE_RESULT, TYPE_RUN, TYPE_SIGNAL, TYPE_SPAWN,
};

/// The handler's pattern and the namespace it writes (§3).
pub const PATTERN: &str = "host/process";
