//! ⛔ **NO HANDLER'S CODE SENDS AROUND THE OUTBOUND GATE** (core §1.4 F65/E2;
//! arch `-11-p` §4 item 3, go `-11-c` §3 item 1: *"every peer-level remote send
//! reachable from extension code passes the outbound gate"*; go's
//! `TestExtNeverSendsAroundTheOutboundGate`).
//!
//! The gate exempts exactly one ceiling, `DispatchCeiling::PeerRoot`: a
//! dispatch that spends the peer's own root authority. A handler's code that
//! dispatched under it would leave with authority its grant does not hold, and
//! every row on that road would stay green, because the remote judges only the
//! credential it is shown. Extension crates cannot send at all (they do not
//! depend on `entity-peer`); they reach a send through a seam `core/peer`
//! implements, so the seams are where this is decided.
//!
//! Two rules, each a build failure:
//!
//! 1. **Every production file naming `DispatchCeiling::PeerRoot` is listed**
//!    (`PEER_ROOT`), with why each is the peer's own act or a host's, never a
//!    handler's code. A new one owes its line, and `extensions/` owes none.
//! 2. **Every raw send that does not go through `make_execute_fn` is listed**
//!    (`RAW_SENDS`): `send_execute(`, `.dispatch_raw(`, `.dispatch_envelope(`.
//!    Each says what authorizes it.
//!
//! **What it measured when it was written:** SUBSCRIPTION's delivery engine
//! sent a remote delivery under `PeerRoot` from `core/peer/src/lib.rs`, and
//! NETWORK's `close` sent `connect:close` under it through `self_execute`
//! (retired by N-16). The first is now the handler's grant
//! (`a_remote_delivery_spends_the_subscription_handlers_grant.rs`).
//!
//! ⚠ **What this does not see:** a send whose ceiling is computed, not named,
//! and a construction in a comment-free macro. Both would be new shapes, and a
//! new shape owes its matcher here in the same edit.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// `file → DispatchCeiling::PeerRoot` occurrences, and why each is not a
/// handler's code sending around the gate.
const PEER_ROOT: &[(&str, usize, &str)] = &[
    (
        "bindings/sdk/src/follow.rs",
        3,
        "REVISION follow: the SDK host's own act (arch -11-o, G-11e-1), not REVISION's code",
    ),
    (
        "bindings/sdk/src/identity_bootstrap.rs",
        1,
        "the host bootstrapping this peer's identity",
    ),
    (
        "bindings/sdk/src/reconcile.rs",
        2,
        "the host reconciling its declared state",
    ),
    (
        "bindings/sdk/src/sdk.rs",
        7,
        "the SDK's entry points: the host acting as this peer",
    ),
    (
        "bindings/sdk/src/subscription.rs",
        5,
        "the host's own subscriptions and their deliveries to the host",
    ),
    (
        "core/peer/src/connection.rs",
        4,
        "the gate itself and the dispatcher reading the variant: no construction",
    ),
    (
        "core/peer/src/lib.rs",
        1,
        "`Peer::execute_with_options`: the peer's own act (D1)",
    ),
    (
        "core/peer/src/network_link.rs",
        1,
        "`PeerLink::self_execute`: every caller targets a LOCAL uri, where the gate does not \
         run (its comment says to keep it so); NETWORK's own sends are `own_code_execute`",
    ),
];

/// `file → raw sends`, and what authorizes each.
const RAW_SENDS: &[(&str, usize, &str)] = &[
    (
        "cmd/signaling-meet/src/main.rs",
        1,
        "a command-line client: the operator's act",
    ),
    (
        "cmd/signaling-punch/src/main.rs",
        2,
        "a command-line client: the operator's act",
    ),
    (
        "core/peer/src/carrier.rs",
        1,
        "this peer's transport establishment, to the rendezvous node, under the grant that \
         node issued: no handler grant is spent",
    ),
    (
        "core/peer/src/connection.rs",
        2,
        "`make_execute_fn`'s own send, after the gate; and a result's delivery to its \
         `deliver_to`, the core's act under the caller's deliver token",
    ),
    (
        "core/peer/src/keepalive.rs",
        1,
        "`connect:ping` (§5.0): a `connect` operation, pre-authorized",
    ),
    (
        "core/peer/src/relay_forwarder.rs",
        3,
        "RELAY's forward and terminal deposit, each after `hop_authorized` (the gate, under \
         RELAY's grant)",
    ),
    (
        "core/peer/src/remote.rs",
        5,
        "`send_execute` and `dispatch_envelope` themselves, and `connect:renew` (§4.4)",
    ),
    (
        "core/peer/src/srflx.rs",
        2,
        "the reflexive-address probes: `connect` operations",
    ),
];

#[test]
fn every_peer_root_ceiling_is_the_peers_own_act_or_a_hosts() {
    let found = count("DispatchCeiling::PeerRoot");
    assert!(
        !found.keys().any(|f| f.starts_with("extensions/")),
        "an extension names `DispatchCeiling::PeerRoot`: a handler's code would leave under \
         the peer's root. {found:#?}"
    );
    let pinned = pinned(PEER_ROOT);
    assert_eq!(
        found, pinned,
        "a `DispatchCeiling::PeerRoot` appeared, moved or vanished.\n\n\
         §1.4: a dispatch that spends a handler's grant passes the outbound gate; only the \
         peer's own act (or a host's) is exempt. A new site: say whose act it is in \
         `PEER_ROOT`, or give it the handler's grant (`DispatchCeiling::Handler`). \
         \n\nfound: {found:#?}\npinned: {pinned:#?}"
    );
}

#[test]
fn every_raw_send_says_what_authorizes_it() {
    let mut found = BTreeMap::new();
    for needle in ["send_execute(", ".dispatch_raw(", ".dispatch_envelope("] {
        for (file, n) in count(needle) {
            *found.entry(file).or_insert(0) += n;
        }
    }
    let pinned = pinned(RAW_SENDS);
    assert_eq!(
        found, pinned,
        "a raw send appeared, moved or vanished. It does not pass `make_execute_fn`, so \
         nothing gates it unless its own site does: say what authorizes it in `RAW_SENDS`.\
         \n\nfound: {found:#?}\npinned: {pinned:#?}"
    );
    assert!(
        found.values().sum::<usize>() >= 15,
        "the scan stopped matching the tree"
    );
}

fn pinned(sites: &[(&str, usize, &str)]) -> BTreeMap<String, usize> {
    sites
        .iter()
        .map(|(f, n, _)| ((*f).to_string(), *n))
        .collect()
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

/// Occurrences of `needle` per non-test source file, outside comment lines:
/// `tests/` directories, `tests.rs` modules and everything after a file's first
/// `#[cfg(test)]` are excluded (as `issuance_record_sites.rs` reads the tree).
fn count(needle: &str) -> BTreeMap<String, usize> {
    let root = workspace_root();
    let mut files = Vec::new();
    for dir in ["core", "extensions", "cmd", "bindings"] {
        collect_rs(&root.join(dir), &mut files);
    }
    assert!(files.len() > 100, "the scan stopped looking at the tree");
    let mut out = BTreeMap::new();
    for path in files {
        let src = std::fs::read_to_string(&path).unwrap_or_default();
        let src = match src.find("#[cfg(test)]") {
            Some(i) => &src[..i],
            None => &src[..],
        };
        let n: usize = src
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .map(|l| l.matches(needle).count())
            .sum();
        if n > 0 {
            let rel = path
                .strip_prefix(&root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            out.insert(rel, n);
        }
    }
    out
}

fn collect_rs(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            if name == "tests" || name == "target" {
                continue;
            }
            collect_rs(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs")
            && path.file_name().is_some_and(|n| n != "tests.rs")
        {
            out.push(path);
        }
    }
}
