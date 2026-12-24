//! ⛔ **Who may act on this bridge** (§4.1, §4.6, 13.3), read at the call site.
//!
//! **No grant, no process, and a wildcard never reaches this bridge.** Dispatch admits a request on
//! the first grant entry that covers it, and `run`/`spawn` name no resource, so a `*` handler entry
//! passes dispatch. Here the caller's capability is cut down to what it names **literally** — the
//! handler `host/process`, a resource under `host/process` (on a named peer, or `*` for the peer), the
//! operation itself — and each surviving entry is judged **alone** by the core's own row-1 predicate
//! (`entity_capability::check_caller_path`) at the path the operation acts on. So:
//! - a `*`, `/*/*` or `/{peer}/*` resource, a `*` handler or a `*` operation counts for nothing;
//! - a literal entry behind a wildcard one is still found — nothing is *selected* before the check;
//! - `allowances` (13.3) are read per admitting entry: `programs` and `terminal` are judged on **one**
//!   entry, never one entry's program with another's terminal.
//!
//! ⛔ **The peer's own act is refused** (§4.1 *"no grant, no process … runs nothing for anyone"*; and
//! §5.1's `capability` is required, which holds only if every run presents one). It was admitted here
//! until `-13-i` §1, on a reading carried from WORKLOAD that the process draft does not make.
//!
//! **The owner is the request's author** (§5.1 `owner: peer_id`, §4.6), resolved to its peer id —
//! never the connection that carried the request, which over a relay (§5.5) is the relay.

use entity_capability::{CapabilityToken, GrantEntry, IdScope, PathScope};
use entity_entity::Entity;
use entity_handler::{ActAuthority, HandlerContext};
use entity_hash::Hash;

use crate::PATTERN;

pub(crate) const CODE_CAPABILITY_DENIED: &str = "capability_denied";

/// One literal entry that admitted the operation, with what it allows (13.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Admitting {
    pub programs: Vec<String>,
    pub terminal: bool,
    /// Its resource names the judged path itself or a path beneath it — not only the namespace (§4.6:
    /// *"a grant that names that process's path"*, R-13i-3).
    pub names_path: bool,
}

/// The caller an operation runs for (§6 question 1): who, what it presented, and which entries
/// admitted it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authority {
    /// §5.1 `owner`: the author's peer id.
    pub owner: String,
    /// The capability presented (§4.5).
    pub capability: Hash,
    /// Every literal entry that admitted, each its own.
    pub entries: Vec<Admitting>,
}

impl Authority {
    /// 13.3: **one** admitting entry names `program` literally and, for a terminal, allows one. A
    /// grant naming no program starts none.
    pub fn admits_program(&self, program: &str, terminal: bool) -> bool {
        self.entries
            .iter()
            .any(|e| e.programs.iter().any(|p| p == program) && (!terminal || e.terminal))
    }

    /// §4.6: an admitting entry names the process's own path, so a caller who is not the owner may
    /// act on it. A grant over the namespace serves its holder's own processes only.
    pub fn names_path(&self) -> bool {
        self.entries.iter().any(|e| e.names_path)
    }
}

/// The authority `operation` at `path` runs under, or why there is none (`403 capability_denied`).
/// `lookup` resolves an identity the envelope did not carry (the peer's content store).
pub fn authority(
    ctx: &HandlerContext,
    pid: &str,
    operation: &str,
    path: &str,
    lookup: impl Fn(&Hash) -> Option<Entity>,
) -> Result<Authority, String> {
    let hash = match ctx.act_authority() {
        ActAuthority::Caller { hash, .. } => hash,
        ActAuthority::PeerOwnAct => return Err(
            "host/process: the peer's own act presents no grant, and no grant runs nothing (§4.1)"
                .into(),
        ),
        _ => return Err("host/process: an operation here needs a caller's grant (§4.1)".into()),
    };
    let hash = hash.ok_or("host/process: the presented capability has no hash to record (§4.5)")?;
    let principal = ctx
        .principal_capability
        .as_ref()
        .ok_or("host/process: a caller with no principal capability")?;
    let granter = entity_capability::resolve_granter_peer_id(&principal.granter, pid, |h| {
        ctx.included.get(h)
    })
    .ok_or("host/process: the capability's granter does not resolve")?;
    let ceiling = ctx
        .serve_bound
        .as_ref()
        .ok_or("host/process: no serve bound")?;
    let mut entries = Vec::new();
    for entry in principal
        .grants
        .iter()
        .filter_map(|g| literal_entry(g, operation))
    {
        let one = CapabilityToken {
            grants: vec![entry.clone()],
            ..principal.clone()
        };
        if entity_capability::check_caller_path(
            operation, path, &one, ceiling, PATTERN, pid, &granter,
        ) {
            entries.push(admitting(&entry, pid, path));
        }
    }
    if entries.is_empty() {
        return Err(format!(
            "host/process: no grant entry names `{PATTERN}`, `{path}` and `{operation}` literally \
             (§4.1: a wildcard never reaches this bridge)"
        ));
    }
    let owner = ctx
        .author_peer_id(lookup)
        .ok_or("host/process: the request's author does not resolve to a peer id (§5.1 `owner`)")?;
    Ok(Authority {
        owner,
        capability: hash,
        entries,
    })
}

/// `grant` cut down to what it names literally for `operation` on this bridge, or `None` when nothing
/// survives in one of the three dimensions. Excludes are kept: they only narrow.
fn literal_entry(grant: &GrantEntry, operation: &str) -> Option<GrantEntry> {
    let handlers: Vec<String> = grant
        .handlers
        .include
        .iter()
        .filter(|h| h.as_str() == PATTERN || h.trim_start_matches('/') == PATTERN)
        .cloned()
        .collect();
    let resources: Vec<String> = grant
        .resources
        .include
        .iter()
        .filter(|r| names_this_bridge(r))
        .cloned()
        .collect();
    let operations: Vec<String> = grant
        .operations
        .include
        .iter()
        .filter(|o| o.as_str() == operation)
        .cloned()
        .collect();
    if handlers.is_empty() || resources.is_empty() || operations.is_empty() {
        return None;
    }
    Some(GrantEntry {
        handlers: PathScope {
            include: handlers,
            exclude: grant.handlers.exclude.clone(),
        },
        resources: PathScope {
            include: resources,
            exclude: grant.resources.exclude.clone(),
        },
        operations: IdScope {
            include: operations,
            exclude: grant.operations.exclude.clone(),
        },
        ..grant.clone()
    })
}

/// A resource pattern naming `host/process` (or a path beneath it) literally: `/{peer}/host/process…`
/// with a named peer **or `*` for the peer** — it still names this bridge, and §4.1's reason is
/// consent: whoever wrote `host/process` meant processes — or the peer-relative `host/process…`.
/// `*`, `/*/*` and `/{peer}/*` do not.
fn names_this_bridge(pattern: &str) -> bool {
    let rest = match pattern.strip_prefix('/') {
        Some(after) => match after.split_once('/') {
            Some((peer, rest)) if peer == "*" || (!peer.is_empty() && !peer.contains('*')) => rest,
            _ => return false,
        },
        None => pattern,
    };
    rest == PATTERN || rest.starts_with(&format!("{PATTERN}/"))
}

/// A literal resource pattern naming `own` (a peer-relative path such as `host/process/{id}`) or a path
/// beneath it — `…/{id}` or `…/{id}/*`, never `…/*` over the namespace.
fn names_exactly(pattern: &str, own: &str) -> bool {
    let rest = match pattern.strip_prefix('/') {
        Some(after) => match after.split_once('/') {
            Some((_, rest)) => rest,
            None => return false,
        },
        None => pattern,
    };
    rest == own || rest.starts_with(&format!("{own}/"))
}

/// 13.3 `allowances.programs` and `allowances.terminal`: expanding, and absent is the most restricted
/// mode — no program, no terminal.
fn admitting(entry: &GrantEntry, pid: &str, path: &str) -> Admitting {
    let allowances = entry.allowances.as_ref();
    let own = path
        .strip_prefix(&format!("/{pid}/"))
        .unwrap_or(path)
        .to_string();
    Admitting {
        names_path: entry
            .resources
            .include
            .iter()
            .any(|r| names_exactly(r, &own)),
        programs: allowances
            .and_then(|a| a.get("programs"))
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|p| p.as_text().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default(),
        terminal: allowances
            .and_then(|a| a.get("terminal"))
            .and_then(|v| v.as_bool())
            == Some(true),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_pattern_naming_this_bridge_literally_survives() {
        for yes in [
            "/abc/host/process",
            "/abc/host/process/*",
            "/abc/host/process/p1",
            "/*/host/process/*",
            "host/process/*",
        ] {
            assert!(names_this_bridge(yes), "{yes}");
        }
        for no in [
            "*",
            "/*/*",
            "/abc/*",
            "/a*/host/process/*",
            "/abc/host/processes",
            "/abc/host/*",
            "host/*",
        ] {
            assert!(!names_this_bridge(no), "{no}");
        }
    }

    #[test]
    fn only_a_pattern_naming_the_process_itself_names_its_path() {
        let own = "host/process/p1";
        for yes in [
            "/abc/host/process/p1",
            "/abc/host/process/p1/*",
            "/*/host/process/p1",
            "host/process/p1",
        ] {
            assert!(names_exactly(yes, own), "{yes}");
        }
        for no in [
            "/abc/host/process/*",
            "/abc/host/process",
            "/abc/host/process/p10",
            "host/process/*",
        ] {
            assert!(!names_exactly(no, own), "{no}");
        }
    }

    #[test]
    fn programs_and_the_terminal_are_judged_on_one_entry() {
        let a = Authority {
            owner: "o".into(),
            capability: Entity::new("t", vec![1]).unwrap().content_hash,
            entries: vec![
                Admitting {
                    programs: vec!["/bin/sh".into()],
                    terminal: false,
                    names_path: false,
                },
                Admitting {
                    programs: vec!["/bin/bash".into()],
                    terminal: true,
                    names_path: false,
                },
            ],
        };
        assert!(a.admits_program("/bin/sh", false));
        assert!(a.admits_program("/bin/bash", true));
        assert!(
            !a.admits_program("/bin/sh", true),
            "one entry's program never borrows another entry's terminal"
        );
        assert!(!a.admits_program("/bin/zsh", false));
    }
}
