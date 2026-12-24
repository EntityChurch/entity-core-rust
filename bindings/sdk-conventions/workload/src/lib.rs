//! **`host/workload/` — the backend peer's supervisor** (G10; arch `-11-e` R-11e-1..3).
//!
//! A job is applied by description hash (WORKLOAD §3.1, §4.4), admitted against a runner this host
//! `offered` only after a no-op run on it passed (RUNNER 15.2; R-11e-2), and run under a run
//! record written **before** the attempt starts (§3.6, WL-8). When it ends, the ended run is kept at
//! `app/builds/runs/{run_hex}` (PACKAGE A3-3) and, for a build step, one signed `build-provenance`
//! attestation per output at `app/builds/provenance/{attested_hex}/{attestation_hex}` (§2, §4.6).
//!
//! Native only: a driver starts host processes. The first driver is rootless podman for
//! `container-stack` on an image named by OCI manifest digest (RUNNER 12.6) — [`podman`].
#![cfg(not(target_arch = "wasm32"))]

pub mod bundle;
pub mod driver;
pub mod podman;
pub mod records;
pub mod supervisor;

pub use driver::{Cancel, Described, Driver, EndedBy, RunEnd, RunSpec};
pub use supervisor::{ApplyRequest, BuildStep, Supervisor};

/// The handler's bare pattern, and the namespace it owns (WORKLOAD Amendment 1).
pub const PATTERN: &str = "host/workload";

mod handler;
pub use handler::{
    apply_params, install_on, OP_APPLY, OP_STOP, TYPE_APPLIED, TYPE_APPLY, TYPE_STOP,
};
