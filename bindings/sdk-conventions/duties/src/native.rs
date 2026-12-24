//! ⭐ **A native host runs the roster on its duty thread** (`-09-h` step 2). The loop the desktop peer
//! ran as `backend/src/folder_loop.rs`, moved here so every native host (the desktop peer, a CLI, a
//! test) runs the same one: one [`Duties`] over the host's port, ticked every [`TICK`] on an
//! [`entity_sdk_port::runtime::DutyThread`], stopped with it.
//!
//! **What survives a restart is the tree, not this loop**: the keep records, the folders, the ledgers.
//! Each watch starts dirty, so the first tick after a boot is a full pass over what the tree says.
//!
//! ⭐ **A native host keeps the standard kinds and no extra** ([`Duties::new`]'s `extra` is empty): a
//! kind a host adds is the page's, until its records are a package's.

use std::time::Duration;

use entity_sdk_port::port::HostPeer;
use entity_sdk_port::runtime::{DutyThread, Stopped};

use crate::Duties;

/// How often a native host looks. Each duty is one flag check unless something is due; the page ticks
/// every frame and every second, and a native host has no frame, so this is short enough that the
/// doorbell's 300 ms settle is not swamped by it.
pub const TICK: Duration = Duration::from_millis(250);

/// Milliseconds since the epoch, the clock the duties plan against (the page passes `Date.now()`).
pub fn now_ms() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as f64)
        .unwrap_or(0.0)
}

/// ⭐ **A native host's roster**: the standard kinds and no extra. The one constructor [`start`] runs, so a
/// host's gate asserts what runs, not a copy of it.
pub fn roster(port: &dyn HostPeer) -> Duties {
    Duties::new(port, Vec::new())
}

/// ⭐ **Start the roster on `duty`.** `port` is called ON the duty thread to build the port the duties
/// run over (a port may hold `Rc`s, so it is built where it lives); the loop then ticks every [`TICK`]
/// until the duty thread stops. `Err(Stopped)` if the thread has already stopped.
pub fn start<P, F>(duty: &DutyThread, port: F) -> Result<(), Stopped>
where
    F: FnOnce() -> P + Send + 'static,
    P: HostPeer + 'static,
{
    duty.spawn(move || async move {
        let port = port();
        let mut duties = roster(&port);
        let mut every = tokio::time::interval(TICK);
        every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let pid = duties.peer_id().to_string();
        tracing::info!(
            "duties: running for {} ({:?})",
            &pid[..12.min(pid.len())],
            duties.kinds()
        );
        loop {
            every.tick().await;
            duties.tick(&port, now_ms());
        }
    })
}
