//! ⭐ **The peer network: what each connected peer serves, read from the peer itself, and what that makes it.**
//!
//! browser-rust's operator, 2026-12-20 (f): *"classify the different peers when you connect to them — what they have,
//! what their capabilities are"*; *"ones with native access are obviously more reliable, so flag them more, but I
//! want to see when browser peers are there too."* The Peer Network window, the `network` shell verb and a native
//! peer all read through [`read`] and [`classify`], so a face never derives its own answer.
//!
//! **The fact is the peer's own handler roster**, `/{peer}/system/handler/`, read over the link. Core's default
//! connection grant covers `system/tree:get` there for any authenticated connection, so a peer that granted us
//! nothing else still answers (*"what have you got installed"* is a question the protocol answers a stranger).
//! ⛔ **A class is never guessed** from an address, a transport, a label or the window's own OS: a peer is what it
//! serves. ⛔ **Join on the BINDING path**, never the manifest's advertised `pattern` (core §6.6).
//!
//! ⚠ **A recursive walk, not one call** (a listing carries immediate children): about `1 + depth + one get per
//! handler` round trips. Read it on connect and keep it against the peer id; never on a render.

use entity_sdk::HandlerInfo;
use entity_sdk_dispatch::dispatch_handle::DispatchHandle;
use entity_sdk_dispatch::remote_read::{list_children_at, read_entity_at, RemoteReadError};

/// A peer's composition as the dispatcher sees it: binding (the path under `system/handler/`) → manifest.
pub type Bindings = Vec<(String, HandlerInfo)>;

/// The handler registry's subtree under a peer's root.
pub const HANDLER_SUBTREE: &str = "system/handler/";

/// Bindings under this are a peer's live subscriptions, not its composition.
pub const SUBSCRIPTION_PREFIX: &str = "system/sdk/subs/";

/// How deep the walk goes below `system/handler/`. The deepest binding in any default build is three segments
/// (`system/registry/local-name`); the bound keeps a hostile or broken listing from walking forever.
pub const MAX_DEPTH: usize = 6;

/// How many handlers the walk reads at most. A default build has about forty.
pub const MAX_HANDLERS: usize = 256;

/// ⭐ **What the peer is, by what it serves.**
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerClass {
    /// It serves at least one `host/` handler: its disk, its processes, its builds. A program installed on a
    /// machine, which keeps running and keeps data when every browser is closed.
    Native,
    /// It serves no `host/` handler. In this ecosystem, a peer in a browser tab: it comes and goes with the tab.
    Browser,
}

/// ⭐ **What a peer offers, each from one operation it serves.** Every field is a fact about the roster.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capabilities {
    pub class: PeerClass,
    /// `host/filesystem` `list`: folders on its disk.
    pub disk: bool,
    /// `host/process` `spawn`: a terminal or a program on its machine.
    pub terminal: bool,
    /// `host/workload` `apply`: builds and jobs.
    pub builds: bool,
    /// `system/signaling` `offer`: a meeting point where browsers find each other.
    pub meeting_point: bool,
    /// `app/folder-sync` `join`: it keeps a shared folder when asked to.
    pub keeps_folders: bool,
    /// How many handlers it serves, subscriptions left out.
    pub handlers: usize,
}

/// Does `bindings` serve `operation` at exactly `binding`.
pub fn supports(bindings: &[(String, HandlerInfo)], binding: &str, operation: &str) -> bool {
    bindings
        .iter()
        .any(|(b, info)| b == binding && info.operations.iter().any(|op| op == operation))
}

/// ⭐ **The one classification.** Pure: a face, the verb and a test call it on a roster they already hold.
pub fn classify(bindings: &[(String, HandlerInfo)]) -> Capabilities {
    let composition: Vec<&(String, HandlerInfo)> = bindings
        .iter()
        .filter(|(b, _)| !b.starts_with(SUBSCRIPTION_PREFIX))
        .collect();
    let native = composition.iter().any(|(b, _)| b.starts_with("host/"));
    Capabilities {
        class: if native {
            PeerClass::Native
        } else {
            PeerClass::Browser
        },
        disk: supports(bindings, "host/filesystem", "list"),
        terminal: supports(bindings, "host/process", "spawn"),
        builds: supports(bindings, "host/workload", "apply"),
        meeting_point: supports(bindings, "system/signaling", "offer"),
        keeps_folders: supports(bindings, "app/folder-sync", "join"),
        handlers: composition.len(),
    }
}

/// ⭐ **Read `peer`'s roster over the link**: every handler bound under `/{peer}/system/handler/`, by binding.
///
/// A `403` anywhere is an error ([`RemoteReadError::NotShared`]), never an empty roster: a peer that would not
/// say is not a peer that serves nothing. A manifest that does not decode costs that one handler.
pub async fn read(dispatch: &DispatchHandle, peer: &str) -> Result<Bindings, RemoteReadError> {
    let root = format!("/{peer}/{HANDLER_SUBTREE}");
    let mut out: Bindings = Vec::new();
    // (prefix to list, depth below the root)
    let mut stack: Vec<(String, usize)> = vec![(root.clone(), 0)];
    while let Some((prefix, depth)) = stack.pop() {
        for child in list_children_at(dispatch, peer, &prefix).await? {
            let path = format!("{prefix}{}", child.name);
            if child.bound && out.len() < MAX_HANDLERS {
                if let Some(entity) = read_entity_at(dispatch, peer, &path).await? {
                    if let Some(info) = HandlerInfo::from_entity(&entity) {
                        let binding = path.strip_prefix(&root).unwrap_or(&path).to_string();
                        out.push((binding, info));
                    }
                }
            }
            if child.has_children && depth + 1 < MAX_DEPTH {
                stack.push((format!("{path}/"), depth + 1));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// One line for a person or a log: the class, then what it offers.
pub fn describe(c: &Capabilities) -> String {
    let mut parts: Vec<&str> = vec![match c.class {
        PeerClass::Native => "native access",
        PeerClass::Browser => "browser peer",
    }];
    for (on, word) in [
        (c.disk, "disk"),
        (c.terminal, "terminal"),
        (c.builds, "builds"),
        (c.meeting_point, "meeting point"),
        (c.keeps_folders, "keeps folders"),
    ] {
        if on {
            parts.push(word);
        }
    }
    parts.join(" · ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(binding: &str, ops: &[&str]) -> (String, HandlerInfo) {
        (
            binding.to_string(),
            HandlerInfo {
                pattern: binding.to_string(),
                name: binding.to_string(),
                operations: ops.iter().map(|s| s.to_string()).collect(),
            },
        )
    }

    /// A browser peer serves the kernel's handlers and its app's, and nothing under `host/`.
    #[test]
    fn a_peer_serving_nothing_under_host_is_a_browser_peer() {
        let roster = vec![
            h("system/tree", &["get", "put"]),
            h("system/revision", &["pull"]),
            h("app/files", &["get"]),
        ];
        let c = classify(&roster);
        assert_eq!(c.class, PeerClass::Browser);
        assert!(!c.disk && !c.terminal && !c.builds && !c.meeting_point && !c.keeps_folders);
        assert_eq!(describe(&c), "browser peer");
    }

    /// A native peer is native by what it serves, and each offer is its own operation.
    #[test]
    fn a_peer_serving_its_disk_is_native_and_each_offer_is_an_operation() {
        let roster = vec![
            h("system/tree", &["get"]),
            h("host/filesystem", &["list", "read", "write"]),
            h("system/signaling", &["offer", "collect", "advertise"]),
            h("app/folder-sync", &["join"]),
        ];
        let c = classify(&roster);
        assert_eq!(c.class, PeerClass::Native);
        assert!(c.disk && c.meeting_point && c.keeps_folders);
        assert!(
            !c.terminal && !c.builds,
            "a Windows native peer serves no terminal and no builds"
        );
        assert_eq!(
            describe(&c),
            "native access · disk · meeting point · keeps folders"
        );
    }

    /// The key is the binding: a handler whose advertised pattern says `host/…` but is bound elsewhere does not
    /// make a peer native, and a binding without the operation does not offer it.
    #[test]
    fn the_binding_decides_never_the_advertised_pattern() {
        let mut advertised = h("app/thing", &["list"]);
        advertised.1.pattern = "host/filesystem".into();
        assert_eq!(classify(&[advertised]).class, PeerClass::Browser);
        let no_spawn = vec![h("host/process", &["run"])];
        let c = classify(&no_spawn);
        assert_eq!(c.class, PeerClass::Native);
        assert!(!c.terminal, "`run` without `spawn` is not a terminal");
    }

    /// A subscription is bound under `system/sdk/subs/`; it is not part of what a peer serves.
    #[test]
    fn subscriptions_are_not_the_composition() {
        let roster = vec![
            h("system/tree", &["get"]),
            h("system/sdk/subs/123", &["notify"]),
        ];
        assert_eq!(classify(&roster).handlers, 1);
    }
}
