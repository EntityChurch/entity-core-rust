//! **The compute-program convention's host half** — Mount-only (never Author).
//!
//! A transferable EXTENSION-COMPUTE program (Life, Snake, Asteroids — authored once by
//! workbench-go) is mounted from its unchanged IR artifacts: read the descriptor at
//! `<root>/interface`, admit by shape capability, seed, clock the tick (`eval(step)` → put
//! `state_path` → refresh `source`-bearing output ports), and let shape drivers render the port
//! entities. The host names no program and decodes no program state — the one rule per port is
//! `if source: put(path, eval(source)); read path`.
//!
//! Contract: `PROPOSAL-APP-CONVENTION-COMPUTE-PROGRAM` + the workbench-go de-facto ABI. Design:
//! entity-browser-rust's `DESIGN-COMPUTE-PROGRAM-HOST-POC` (F2 answers, arm matrix, tick
//! pipeline). Moved out of that app (`B-345` slice 3); the tick loop over a peer, and the
//! programs a host embeds, stay with the host.
//!
//! - [`bundle`] — the `program-dump` bundle format and its per-entity hash verification.
//! - [`descriptor`] — the program's interface: ports, shapes, tick, admission.
//! - [`shapes`] — the display shapes' entities (text frame, display list).
//! - [`input`] / [`controls`] — the input shapes' entities and the key→input mapping.
//! - [`sexpr`] — the IR's printed form.

pub mod bundle;
pub mod controls;
pub mod descriptor;
pub mod input;
pub mod sexpr;
pub mod shapes;
