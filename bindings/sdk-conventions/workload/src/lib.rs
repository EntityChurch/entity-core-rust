//! **`host/workload/` — the backend peer's supervisor** (G10; arch `-11-e` R-11e-1..3).
//!
//! A job is applied by description hash (WORKLOAD §3.1, §4.4), admitted against a runner this host
//! `offered` only after a no-op run on it passed (RUNNER 15.2; R-11e-2), and run under a run
//! record written **before** the attempt starts (§3.6, WL-8). When it ends, the ended run is kept at
//! `app/builds/runs/{run_hex}` (PACKAGE A3-3) and, for a build step, one signed `build-provenance`
//! attestation per output at `app/builds/provenance/{attested_hex}/{attestation_hex}` (§2, §4.6).
//!
//! **Two halves, by target.** The host's half is native only, because a driver starts host
//! processes: the supervisor, the driver, [`podman`] (the first driver, rootless podman for
//! `container-stack` on an image named by OCI manifest digest, RUNNER 12.6), the handler and the
//! bundle lift. The **caller's half builds on every target**: [`records`] and [`client`], the typed
//! operations a verb and a window call, on a native peer or in a page (arch `-15-p` R-15p-4).

pub mod client;
pub mod manifest;
pub mod records;
pub mod review;

#[cfg(not(target_arch = "wasm32"))]
pub mod bundle;
#[cfg(not(target_arch = "wasm32"))]
pub mod driver;
#[cfg(not(target_arch = "wasm32"))]
pub mod images;
#[cfg(not(target_arch = "wasm32"))]
mod live_log;
#[cfg(not(target_arch = "wasm32"))]
pub mod native;
#[cfg(not(target_arch = "wasm32"))]
pub mod podman;
#[cfg(not(target_arch = "wasm32"))]
pub mod supervisor;

#[cfg(not(target_arch = "wasm32"))]
pub use driver::{Cancel, Described, Driver, EndedBy, RunEnd, RunSpec};
pub use records::{
    apply_params, BuildStep, OP_APPLY, OP_STOP, TYPE_APPLIED, TYPE_APPLY, TYPE_STOP,
};
#[cfg(not(target_arch = "wasm32"))]
pub use supervisor::{Admission, ApplyRequest, Supervisor};

/// The handler's bare pattern, and the namespace it owns (WORKLOAD Amendment 1).
pub const PATTERN: &str = "host/workload";

#[cfg(not(target_arch = "wasm32"))]
mod handler;
#[cfg(not(target_arch = "wasm32"))]
mod host_fs;
#[cfg(not(target_arch = "wasm32"))]
pub use handler::install_on;
