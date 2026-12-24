//! ⛔ **EVERY HOOK THE PEER REGISTERS SAYS WHOSE AUTHORITY ITS WRITES SPEND**
//! (core `-C` Amendment 8 §14, row 64 arm (d)).
//!
//! > *"Only the peer's own code is peer-level. Code a handler runs — a hook, a
//! > sweep, a timer, a recovery, at startup or later — is that handler's,
//! > whether or not it dispatches, and its writes are *Autonomous writes* under
//! > its grant `[MUST]`."*
//!
//! A hook writes through the pipeline it was built with, and the peer's own
//! pipeline checks no authority. So the question every registration owes is
//! *which pipeline did this hook get?* — and the answer is invisible at the
//! registration line, which is why this gate exists: before it, every writing
//! hook had been handed the peer's pipeline and no row could see it.
//!
//! Two closed tables, both two-sided:
//!
//! - [`REGISTRATIONS`] — every `register_hook` / `register_pre_bind_hook` /
//!   `register_post_merge_hook` call in `PeerBuilder::build`, each classified:
//!   it writes under one handler's own grant (built over
//!   `own_grant_pipeline("{pattern}")`, with a row in
//!   `row64_d_a_hooks_write_is_its_handlers.rs`), it writes nothing to the
//!   tree, or it is the peer's own code (and says why).
//! - [`OWN_GRANT_USES`] — every `own_grant_pipeline("{pattern}")` call, by
//!   pattern. A hook moved back onto `pipeline` drops a count here.
//!
//! ⚠ **What this does not see:** a hook registered somewhere other than
//! `core/peer/src/lib.rs` (none today), and a writing road that is not a hook
//! (a timer: NETWORK's backoff advance has its own row). A new registration
//! fails the build until someone answers *whose authority*.

use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Writes {
    /// Under the named handler's own grant: built over
    /// `own_grant_pipeline(pattern)`.
    OwnGrant(&'static str),
    /// Writes nothing to the tree (an in-memory or side index, an observer).
    Nothing,
    /// The peer's own code, not a handler's (§6.8 *Peer-level writes*).
    PeerOwn,
}

/// `(the registration's argument as [`registrations`] reads it → count,
/// class, why)`.
const REGISTRATIONS: &[(&str, usize, Writes, &str)] = &[
    (
        "Arc::new(entity_handler::ArmedEndHook::n",
        1,
        Writes::PeerOwn,
        "§25.1's armed ender (`entity_handler::armed`): removes the armed binding of what a \
         path bound before, on any committed write there — this peer's own record-keeping \
         about its own proofs, under `system/runtime/armed/` (§6.8 *Peer-level writes*)",
    ),
    (
        "Arc::new(entity_query::QueryIndexHook::n",
        1,
        Writes::Nothing,
        "QUERY's indexer writes its side `QueryIndexStore`, never the tree",
    ),
    (
        "Arc::new(entity_store::RetentionEndHook:",
        1,
        Writes::Nothing,
        "settles in-memory retentions only",
    ),
    (
        "attestation_hook",
        1,
        Writes::Nothing,
        "ATTESTATION's index is in memory",
    ),
    (
        "Arc::new(quorum_handler.for_its_own_code",
        1,
        Writes::OwnGrant("system/quorum"),
        "QUORUM's sync keeper (item 34): keeps signatures under QUORUM's grant",
    ),
    (
        "identity_own_code.clone()",
        2,
        Writes::OwnGrant("system/identity"),
        "IDENTITY's sync keeper and arrival pass, one instance over IDENTITY's own-grant \
         pipeline (`for_its_own_code`); rows `d_identity_*`",
    ),
    (
        "Arc::new(entity_identity::link_cascade::",
        1,
        Writes::OwnGrant("system/identity"),
        "IDENTITY's peer_config link cascade, over the same instance; rows `d_identity_*`",
    ),
    (
        "exclusion_sweep_hook",
        1,
        Writes::OwnGrant("system/role"),
        "ROLE's exclusion sweep; rows `d_role_*`",
    ),
    (
        "clock_engine.clone()",
        1,
        Writes::OwnGrant("system/clock"),
        "CLOCK's advance; rows `d_clock_*`",
    ),
    (
        "history_engine.clone()",
        1,
        Writes::OwnGrant("system/history"),
        "HISTORY's transition recorder; rows `d_history_*`",
    ),
    (
        "compute_engine",
        1,
        Writes::OwnGrant("system/compute"),
        "COMPUTE's reactive re-evaluation. ⚠ No row: COMPUTE's own grant is \
         `unrestricted_handler_scope()`, so nothing it writes can be refused until that \
         grant is narrowed (a grant finding)",
    ),
    (
        "root_tracker.clone()",
        1,
        Writes::OwnGrant("system/tree"),
        "the tree's root tracker, its boot pass included; rows `d_tree_*`",
    ),
    (
        "hook.clone()",
        1,
        Writes::PeerOwn,
        "the published-root publisher (`core/peer/src/published_root.rs`): core peer code, \
         registered only when the HOST configures a published root, signing this peer's \
         manifest root with this peer's key — application integration (§6.8 *Peer-level \
         writes*), not a handler's code",
    ),
    (
        "config_coord",
        1,
        Writes::OwnGrant("system/revision"),
        "REVISION's config coordination hook; rows `d_revision_*tracking_config*`",
    ),
    (
        "revision_engine.clone()",
        1,
        Writes::OwnGrant("system/revision"),
        "REVISION's auto-version; rows `d_revision_auto_version_*`",
    ),
    (
        "sub_engine.clone()",
        1,
        Writes::OwnGrant("system/subscription"),
        "SUBSCRIPTION's notifier; rows `d_subscription_*`",
    ),
    (
        "Arc::new(BindingObserver{name,f})",
        1,
        Writes::Nothing,
        "the host's observe-only binding stream",
    ),
];

/// `own_grant_pipeline("{pattern}")` calls, by pattern.
const OWN_GRANT_USES: &[(&str, usize)] = &[
    ("system/inbox", 1),
    ("system/subscription", 1),
    ("system/compute", 1),
    ("system/quorum", 1),
    ("system/identity", 1),
    ("system/role", 1),
    ("host/filesystem", 1),
    ("system/clock", 1),
    ("system/revision", 2),
    ("system/history", 1),
    ("system/tree", 1),
    // binding-admits §23.6: CONTINUATION's sweeps and markers (not a hook;
    // row `continuation_own_code_writes_under_its_grant`).
    ("system/continuation", 1),
];

const NEEDLES: &[&str] = &[
    "register_hook(",
    "register_pre_bind_hook(",
    "register_post_merge_hook(",
];

fn lib_source() -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/lib.rs");
    let src = std::fs::read_to_string(path).unwrap();
    // The production part: above the crate's unit-test module.
    match src.find("\n#[cfg(test)]\nmod tests") {
        Some(at) => src[..at].to_string(),
        None => src,
    }
}

/// Every registration's argument — up to its balancing parenthesis,
/// whitespace removed, cut at 40 characters — by count. A `//` comment naming
/// a needle is not a call.
fn registrations(src: &str) -> BTreeMap<String, usize> {
    let code: String = src
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    let mut found = BTreeMap::new();
    for needle in NEEDLES {
        let mut rest = code.as_str();
        while let Some(at) = rest.find(needle) {
            let after = &rest[at + needle.len()..];
            let mut depth = 1usize;
            let mut arg = String::new();
            for c in after.chars() {
                match c {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    _ => {}
                }
                if !c.is_whitespace() {
                    arg.push(c);
                }
            }
            let key: String = arg.chars().take(40).collect();
            *found.entry(key).or_insert(0) += 1;
            rest = after;
        }
    }
    found
}

fn own_grant_uses(src: &str) -> BTreeMap<String, usize> {
    let mut found = BTreeMap::new();
    let needle = "own_grant_pipeline(\"";
    let mut rest = src;
    while let Some(at) = rest.find(needle) {
        let after = &rest[at + needle.len()..];
        let pattern: String = after.chars().take_while(|c| *c != '"').collect();
        *found.entry(pattern).or_insert(0) += 1;
        rest = after;
    }
    found
}

#[test]
fn the_matcher_reads_a_registration_and_skips_a_comment() {
    let fixture = "\
        // emit_dispatcher.register_hook(not_a_call);\n\
        emit_dispatcher.register_hook(clock_engine.clone());\n\
        emit_dispatcher.register_pre_bind_hook(Arc::new(\n    quorum_handler.for_its_own_code(own_grant_pipeline(\"system/quorum\")),\n));\n";
    let found = registrations(fixture);
    assert_eq!(found.get("clock_engine.clone()"), Some(&1));
    assert_eq!(
        found.get("Arc::new(quorum_handler.for_its_own_code"),
        Some(&1)
    );
    assert_eq!(found.len(), 2, "{found:?}");
    assert_eq!(
        own_grant_uses(fixture).get("system/quorum"),
        Some(&1),
        "the use matcher"
    );
}

#[test]
fn every_hook_registration_says_whose_authority_its_writes_spend() {
    let src = lib_source();
    let found = registrations(&src);
    let pinned: BTreeMap<String, usize> = REGISTRATIONS
        .iter()
        .map(|(k, n, _, _)| ((*k).to_string(), *n))
        .collect();
    assert_eq!(
        found, pinned,
        "a hook registration appeared, moved or vanished in `PeerBuilder::build`.\n\n\
         Core -C Amendment 8 §14: a hook is its handler's code, and its writes are under that \
         handler's grant. Build a writing hook over `own_grant_pipeline(\"{{its pattern}}\")`, \
         never over `pipeline`; add a row to `row64_d_a_hooks_write_is_its_handlers.rs`; then \
         classify it in `REGISTRATIONS`, in this edit.\n\nfound: {found:#?}\npinned: {pinned:#?}"
    );
    assert!(
        found.values().sum::<usize>() >= 15,
        "the matcher stopped matching"
    );
}

#[test]
fn every_writing_hook_is_built_over_its_handlers_own_grant_pipeline() {
    let src = lib_source();
    let found = own_grant_uses(&src);
    let pinned: BTreeMap<String, usize> = OWN_GRANT_USES
        .iter()
        .map(|(p, n)| ((*p).to_string(), *n))
        .collect();
    assert_eq!(
        found, pinned,
        "an `own_grant_pipeline` use appeared or vanished: a hook moved onto (or off) its \
         handler's grant. A use that vanished is a hook writing through the peer's pipeline \
         again, which §14 forbids.\n\nfound: {found:#?}\npinned: {pinned:#?}"
    );
    for (_, _, writes, why) in REGISTRATIONS {
        if let Writes::OwnGrant(pattern) = writes {
            assert!(
                found.contains_key(*pattern),
                "a hook classified under {pattern}'s grant ({why}), and no \
                 `own_grant_pipeline(\"{pattern}\")` builds one"
            );
        }
    }
}
