//! **`host/process`** (`EXTENSION-HOST-PROCESS` DRAFT 1, Amendments 1–9): a host's processes, reached
//! by grant. `run` (a program started with pipes and waited for), `spawn` (a long-lived one, with pipes
//! or a terminal), `input`, `resize`, `signal`.
//!
//! What every process keeps, each answering a defect the pre-split handlers had (§9):
//! - ⛔ **Am. 5 16.2 the grant is read as the core reads it.** Dispatch admits; the bridge applies the
//!   `allowances` of the entry that authorized the request and adds no rule ([`authority`]). An entry
//!   with none starts nothing, so the peer's own act, which holds none, starts nothing.
//! - **16.4 `allowances.programs`**, each the exact string or `"*"` for any, and `allowances.terminal`,
//!   both on the authorizing entry.
//! - **§4.3 direct execution**: `program` with `args` as its argument vector, no shell.
//! - **§4.4 a declared environment**: the request's variables plus `PATH`, `HOME`, `USER`, `LANG` (and
//!   `TERM` for a terminal); the peer's own environment and working directory are never inherited.
//! - **§4.5 a record before the start**, ended from what the OS reports; one that cannot be written
//!   starts nothing.
//! - **16.3 a process is reached by the grant covering its path**, whoever started it; the record's
//!   `author` (the request's author, never the connection) authorizes nothing.
//! - **§5.2 output as an append log**, bytes not lines, pipes drained concurrently, a terminal one channel.
//! - **§5.3 input in each caller's own `seq` order** (`A-HP-2` item 1), a repeat applied once.
//! - **§5.4 a timeout or a hangup ends the process group**; `lost` after a restart, and an orderly stop
//!   ends what the bridge holds.
//! - **13.1 `idempotency_key`**: a repeat starts nothing and answers the record it caused.
//! - ⛔ **Am. 7 18.2 a start names the prefix it is started under**, `host/process/{prefix}`, which the
//!   caller's grant covers; the record is at `host/process/{prefix}{id}`, its `id` the one segment the
//!   bridge minted (Am. 9). No path is both a record and a prefix (19.2).
//! - ⛔ **Am. 8 19.1 the output log is its own subtree**, `host/process-output/{prefix}{id}/output`, so a
//!   grant that lists records reads no terminal. The record has nothing beneath it.
//! - ⛔ **Am. 11 a terminal has one screen, and the bridge keeps it**: a `resize` item where the size
//!   changed (22.2), the program's questions answered once by the bridge's emulator (22.3), and the
//!   screen at `host/process-output/{prefix}{id}/screen` before `oldest` passes it and at the end
//!   (22.4). The emulator is `avt`, with what moves no cell read beside it ([`emulator`]'s docs).
//!
//! Not yet built: 13.2's terminal of a workload run (`within`), and so 19.3's place for it under
//! `host/process/workload/{name}/` (`PROC-27`), `both` mode (§7, deferred by the text),
//! and `pause` on a spawn (no release exists, `A-HP-2` item 2).
//!
//! **Two halves.** The bridge and the handler start host processes, so they are native: a browser
//! peer serves no `host/process/` (13.4). [`records`] is the wire — every operation's params, its
//! answer, the record and an output page, written and read — and builds everywhere, so a caller in a
//! browser (a terminal pane over a native peer's process, `B-375`) speaks it from the same code.
//!
//! [`caller`] is the caller's behaviour over that wire — input in its own sequence, output followed
//! page by page — as state machines, so a pane and a command line drive the same logic.
//!
//! [`client`] is the caller's operations over dispatch — start a terminal, type, resize, signal, read
//! the record, follow the output — so every client of a process (a page's pane, a command line, an
//! agent) runs one code over the same wire.

#[cfg(not(target_arch = "wasm32"))]
pub mod authority;
#[cfg(not(target_arch = "wasm32"))]
pub mod bridge;
pub mod caller;
pub mod client;
#[cfg(not(target_arch = "wasm32"))]
mod emulator;
#[cfg(not(target_arch = "wasm32"))]
mod exec;
#[cfg(not(target_arch = "wasm32"))]
pub mod handler;
pub mod named_set;
#[cfg(all(not(target_arch = "wasm32"), unix))]
mod pty;
#[cfg(all(not(target_arch = "wasm32"), not(unix)))]
#[path = "pty_none.rs"]
mod pty;
pub mod records;

#[cfg(not(target_arch = "wasm32"))]
pub use bridge::{Bridge, BridgeConfig};
#[cfg(not(target_arch = "wasm32"))]
pub use handler::{install_on, run_params};
pub use records::{
    resize_params, signal_params, InputRequest, Item, ProcessRecord, RunRequest, Screen,
    SpawnRequest, Terminal, CHANNEL_RESIZE, CHANNEL_TERMINAL, TYPE_INPUT, TYPE_INPUT_RESULT,
    TYPE_OUTPUT_HEAD, TYPE_OUTPUT_PAGE, TYPE_RECORD, TYPE_RESIZE, TYPE_RESULT, TYPE_RUN,
    TYPE_SCREEN, TYPE_SIGNAL, TYPE_SPAWN,
};

/// The handler's pattern and the namespace its records are at (§3).
pub const PATTERN: &str = "host/process";

/// The namespace the output logs are at (Am. 8 19.1): `host/process-output/{prefix}{id}/output`.
pub const OUTPUT_PATTERN: &str = "host/process-output";

/// The operations (§5.1). `get` and `list` are tree reads of the namespace, not operations.
pub const OP_RUN: &str = "run";
pub const OP_SPAWN: &str = "spawn";
pub const OP_INPUT: &str = "input";
pub const OP_RESIZE: &str = "resize";
pub const OP_SIGNAL: &str = "signal";
