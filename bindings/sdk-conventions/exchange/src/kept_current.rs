//! ⭐⭐ **Keep the kept set current** — `B-323` slice 3b, `DESIGN-2026-12-07-g` §5–§6, **lifted into the
//! SDK** (`entity_sdk::keep`, `B-345`; the operator, 2026-12-09: the loop goes into the SDK). The duty,
//! its triggers, its self-spacing, the connection event and its gate are there now. What stays here is
//! this app's port family ([`HostPorts`]): a kind implements `KeptKind<HostPorts>` and gets the whole
//! [`HostPeer`](entity_sdk_port::port::HostPeer) port.

pub use entity_sdk_port::port::HostPorts;
use std::rc::Rc;

use entity_sdk_port::port::HostPeer;

use crate::declarations::Kept;

pub use entity_sdk::keep::{declaration_prefixes, KeptKind, Status};

/// ⭐⭐ **The duty**, over this app's port: hold one per peer; call `plan` from the host's clock.
pub type KeptCurrent = entity_sdk::keep::KeptCurrent<HostPorts>;

/// ⭐ **The kept set**, sorted, over this app's port: the SDK's, taking any port that is a [`HostPeer`].
pub fn kept_set(port: &dyn HostPeer, kinds: &[Rc<dyn KeptKind<HostPorts>>]) -> Vec<Kept> {
    entity_sdk::keep::kept_set::<HostPorts>(port, kinds)
}
