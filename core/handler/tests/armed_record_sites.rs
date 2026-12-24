//! ⛔ **A STORED RECORD ARMS ONLY THROUGH `entity_handler::armed`, AND EVERY
//! SITE THAT ARMS, DISARMS OR CHECKS ONE IS LISTED** (binding-admission draft
//! §20.1, §22.1–§22.3; G-10g-3, `DESIGN-2026-12-11-c`).
//!
//! Four rules, each a build failure:
//!
//! 1. **The arming sites are a CLOSED set** (`ARMS`). §22.1: every writer of an
//!    armed kind arms, or its records go silent — the reader refuses them, and
//!    nothing else fails. A site whose call vanished is a writer whose records
//!    no longer arm.
//! 2. **The disarming sites are a CLOSED set** (`DISARMS`). A site whose call
//!    vanished leaves a consumed record armed: its bytes, bound again by a
//!    `put`-holder, re-arm (the replay the armed binding exists to stop).
//! 3. **The checking sites are a CLOSED set** (`CHECKS`). A reader of an armed
//!    kind that stops calling `is_armed_async` acts on whatever is bound, and
//!    every row on the validating operation's own road stays green.
//! 4. **The armed path is spelled in ONE production file**, the helper's: a
//!    second spelling is a road that binds or reads an armed record around it.
//!
//! ⚠ **What this does not see:** a NEW reader of an armed kind that never
//! called the helper. Each site's `*-PLANT-1` row (§22.3) is its witness; a new
//! reader owes a line here and a row in the same edit. ⚠ **Nor a remover that
//! never called `disarm_record_async`** (§24.1): from the day `subscribe`
//! armed its records (G-10g-3 step 5) the SDK's start-up sweep unbound them
//! and left them armed, every row here green, found only by its ARM-REPLAY-1
//! row. Each consumer's witness is an `arm_replay_1_*` row. **On a peer every
//! such remover is now ended by `ArmedEndHook`** (§25.1: any committed write
//! or removal, whoever makes it; rows `arm_replay_2_*`), so this list pins the
//! sites' own ends, which are all a pipeline-less deployment has.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// `file → arm_record_async( calls`, and which record kind each arms.
const ARMS: &[(&str, usize, &str)] = &[
    ("core/handler/src/armed.rs", 1, "the definition"),
    (
        "extensions/continuation/src/lib.rs",
        1,
        "`ContinuationHandler::arm`, a continuation or a join (its callers: `WRAPPED`)",
    ),
    (
        "extensions/compute/src/lib.rs",
        1,
        "`ComputeHandler::arm`: `install`'s subgraph record (its caller: `WRAPPED`)",
    ),
    (
        "extensions/identity/src/handler.rs",
        1,
        "`IdentityHandler::arm`: `configure`'s `peer_config` (its caller: `WRAPPED`)",
    ),
    (
        "extensions/subscription/src/engine.rs",
        1,
        "`Engine::arm`: `subscribe`'s record, a renewal's too (its caller: `WRAPPED`)",
    ),
    (
        "extensions/revision/src/applying.rs",
        1,
        "`arm_apply`: the `applying` record, before the apply's first binding (KEPT §3l)",
    ),
    (
        "extensions/network/src/lib.rs",
        1,
        "`bind_continuation`: `maintain-peer`'s graph, §22.1's own-code writer",
    ),
];

/// `file → disarm_record_async( calls`, and which end each one is.
const DISARMS: &[(&str, usize, &str)] = &[
    (
        "core/handler/src/armed.rs",
        2,
        "the definition, and `ArmedEndHook`: §25.1's ender, every committed write or removal \
         at a path, whoever writes (ARM-REPLAY-2, `arm_replay_2_*`; registered first on the \
         peer's pipeline)",
    ),
    (
        "bindings/sdk/src/subscription.rs",
        1,
        "`sweep_previous_sessions`: a previous session's subscription removed at start \
         (ARM-REPLAY-1, `arm_replay_1_the_sweep_removes_a_subscription_and_its_bytes_re_arm_\
         nothing`)",
    ),
    (
        "extensions/continuation/src/lib.rs",
        1,
        "`ContinuationHandler::disarm` (its callers: `WRAPPED`)",
    ),
    (
        "extensions/compute/src/engine.rs",
        1,
        "`ComputeEngine::disarm`: a freeze's rewrite (its caller: `WRAPPED`)",
    ),
    (
        "extensions/compute/src/lib.rs",
        1,
        "`ComputeHandler::disarm`: `install`'s replaced or refused record, `uninstall` (its \
         callers: `WRAPPED`)",
    ),
    (
        "extensions/identity/src/handler.rs",
        1,
        "`IdentityHandler::disarm`: a reconfigure's replaced or refused record (its callers: \
         `WRAPPED`)",
    ),
    (
        "extensions/subscription/src/engine.rs",
        1,
        "`Engine::disarm`: `unsubscribe`, a liveness end, a renewal's replaced or refused \
         record (its callers: `WRAPPED`)",
    ),
    (
        "extensions/revision/src/applying.rs",
        1,
        "`end_record`: an `applying` record completed, withdrawn or ended after head moved \
         (its callers: `WRAPPED`)",
    ),
    (
        "extensions/network/src/lib.rs",
        1,
        "`NetworkHandler::disarm`: a graph record replaced, or removed by `release-peer`",
    ),
];

/// `file → is_armed_async( calls`, and which reader each one guards.
const CHECKS: &[(&str, usize, &str)] = &[
    ("core/handler/src/armed.rs", 1, "the definition"),
    (
        "bindings/sdk/src/identity_bootstrap.rs",
        1,
        "`peer_config_at`: the SDK's bootstrap status, the ceremony's guard and the bundle's \
         (§23.4)",
    ),
    (
        "extensions/continuation/src/lib.rs",
        1,
        "`ContinuationHandler::armed` (its callers: `WRAPPED`)",
    ),
    (
        "extensions/compute/src/engine.rs",
        1,
        "`ComputeEngine::armed`: the boot rebuild and the reaction (COMPUTE-PLANT-1; its \
         callers: `WRAPPED`)",
    ),
    (
        "extensions/network/src/lib.rs",
        1,
        "`has_tree_resident_graph`: a graph that survived a restart is a relationship only \
         armed (NETWORK-OWN-RECORD-1)",
    ),
    (
        "extensions/subscription/src/engine.rs",
        1,
        "`Engine::armed`: the boot load's `rearm` (its caller: `WRAPPED`)",
    ),
    (
        "extensions/revision/src/applying.rs",
        1,
        "`pending_at`: §3l's one statement, read by completion and the auto-version engine",
    ),
];

/// `file → is_armed_over( calls`: a reader deciding inside a read-ahead pass.
const CHECKS_OVER: &[(&str, usize, &str)] = &[
    ("core/handler/src/armed.rs", 1, "the definition"),
    (
        "extensions/identity/src/lifecycle.rs",
        1,
        "`agent_config`: §23.4, the one read of `peer-config` every decision takes (the \
         anchor every recognition reads, and the controller-capability mint's grants; \
         IDENTITY-CONFIG-PLANT-1)",
    ),
    (
        "extensions/role/src/policy.rs",
        1,
        "`read_trusted_quorum`: §23.4, a planted quorum mints no initial role",
    ),
];

/// A handler's own wrapper, called at more than one site: `(file, needle,
/// count, the sites)`. A per-file count of the helper sees the wrapper once,
/// so a vanished call site of the WRAPPER would read green.
const WRAPPED: &[(&str, &str, usize, &str)] = &[
    (
        "extensions/continuation/src/lib.rs",
        "self.arm(",
        3,
        "`install`, the `remaining_executions` rebind, `store_join_on` (every join rebind)",
    ),
    (
        "extensions/continuation/src/lib.rs",
        "self.armed(",
        5,
        "the forward advance, the join-slot advance and its re-read after a reap, the \
         deadline sweep, the count rebind (§22.2's three roads, and the rebind that would \
         otherwise arm a planted record)",
    ),
    (
        "extensions/continuation/src/lib.rs",
        "self.disarm(",
        8,
        "the consume, the count rebind (won: the old; lost: the new), a join rebind \
         (refused: the new; done: the old), an exhausted join, `install` (refused: the new; \
         done: what it replaced)",
    ),
    (
        "extensions/compute/src/lib.rs",
        "self.arm(",
        1,
        "`install`, before the subgraph binds",
    ),
    (
        "extensions/compute/src/lib.rs",
        "self.disarm(",
        4,
        "`install` (the store failed or the bind was refused: the new; done: what it \
         replaced), `uninstall`",
    ),
    (
        "extensions/compute/src/engine.rs",
        "self.armed(",
        2,
        "`rebuild_index_async` (boot) and the reaction hook, before a freeze or an evaluation \
         writes the result path the record names",
    ),
    (
        "extensions/compute/src/engine.rs",
        "self.disarm(",
        1,
        "`freeze_subgraph_async`: the frozen record is not armed, and the active one it \
         replaced is disarmed",
    ),
    (
        "extensions/subscription/src/lib.rs",
        "self.engine.arm(",
        1,
        "`bind_subscription` (`subscribe`, a renewal), before the record binds",
    ),
    (
        "extensions/subscription/src/lib.rs",
        "self.engine.disarm(",
        4,
        "`bind_subscription` (the store failed or the bind was refused: the new; done: what \
         it replaced), `unsubscribe`",
    ),
    (
        "extensions/subscription/src/engine.rs",
        "self.armed(",
        1,
        "`rearm`: the boot load re-arms only a record `subscribe` wrote",
    ),
    (
        "extensions/subscription/src/engine.rs",
        "self.disarm(",
        1,
        "`terminate_subscription_async`: a liveness or limit end",
    ),
    (
        "extensions/revision/src/applying.rs",
        "self.end_record(",
        3,
        "`withdraw`, and `complete_pending`'s two ends (head already moved; completed)",
    ),
    (
        "extensions/revision/src/lib.rs",
        "self.end_record(",
        1,
        "the transcription, once head moves",
    ),
    (
        "extensions/identity/src/ops/configure.rs",
        "self.arm(",
        1,
        "`configure`, before the `peer_config` binds",
    ),
    (
        "extensions/identity/src/ops/configure.rs",
        "self.disarm(",
        2,
        "`configure` (the bind did not commit: the new; done: what it replaced)",
    ),
    (
        "extensions/network/src/lib.rs",
        "self.disarm(",
        2,
        "`bind_continuation` (refused: the new; done: what it replaced), `release-peer`",
    ),
];

#[test]
fn every_arming_site_is_listed() {
    assert_sites(
        "arm_record_async(",
        ARMS,
        "§22.1: every writer of an armed kind arms in its validating operation. A new site: \
         add it to `ARMS` and name the record kind. A vanished one: that writer's records no \
         longer arm, and the reader refuses every one of them.",
    );
}

#[test]
fn every_disarming_site_is_listed() {
    assert_sites(
        "disarm_record_async(",
        DISARMS,
        "the operation that consumes, replaces or removes an armed record disarms it. A new \
         site: add it to `DISARMS` and name the end. A vanished one: a consumed record stays \
         armed, and its bytes bound again re-arm.",
    );
}

#[test]
fn every_checking_site_is_listed() {
    assert_sites(
        "is_armed_async(",
        CHECKS,
        "§20.1: a reader acts on a stored record only if it is armed. A new reader: add it to \
         `CHECKS`, with its *-PLANT-1 row. A vanished one: that reader acts on whatever a \
         `put` bound.",
    );
}

#[test]
fn every_checking_site_over_reads_is_listed() {
    assert_sites(
        "is_armed_over(",
        CHECKS_OVER,
        "§20.1, §23.4: a reader that decides inside a read-ahead pass checks the same \
         predicate. A new one: add it to `CHECKS_OVER`, with its row. A vanished one: that \
         reader acts on whatever a `put` bound.",
    );
}

#[test]
fn every_wrapped_site_is_listed() {
    for (file, needle, want, sites) in WRAPPED {
        let found = count(needle).get(*file).copied().unwrap_or(0);
        assert_eq!(
            found, *want,
            "{file}: `{needle}` sites moved ({sites}). A new one: name its validating \
             operation or reader here. A vanished one: that writer's records go silent, or \
             that reader acts on a planted record."
        );
    }
}

#[test]
fn the_armed_path_is_spelled_only_in_the_helper() {
    let found = count("system/runtime/armed/");
    let mut want = BTreeMap::new();
    // `ARMED_PREFIX`, and three docs naming it: the module's two (the
    // binding, who can defeat it) and `armed_record_path`'s.
    want.insert("core/handler/src/armed.rs".to_string(), 4usize);
    assert_eq!(
        found, want,
        "the armed binding's path is the helper's: a second spelling binds or reads an armed \
         record around `arm_record_async` / `is_armed_async`."
    );
}

/// The matcher must not count `disarm_record_async(` as `arm_record_async(`:
/// a needle preceded by an identifier character is another name.
#[test]
fn the_matcher_reads_a_name_not_a_suffix() {
    assert_eq!(
        occurrences(
            "x.disarm_record_async(a); arm_record_async(b)",
            "arm_record_async("
        ),
        1
    );
    assert_eq!(
        occurrences("entity_handler::arm_record_async(b)", "arm_record_async("),
        1
    );
}

fn assert_sites(needle: &str, sites: &[(&str, usize, &str)], why: &str) {
    let found = count(needle);
    let pinned: BTreeMap<String, usize> = sites
        .iter()
        .map(|(f, n, _)| ((*f).to_string(), *n))
        .collect();
    assert_eq!(
        found, pinned,
        "a `{needle}` site appeared, moved or vanished.\n\n{why}\n\nfound: {found:#?}\npinned: \
         {pinned:#?}"
    );
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

/// `needle` occurrences not preceded by an identifier character.
fn occurrences(src: &str, needle: &str) -> usize {
    src.match_indices(needle)
        .filter(|(i, _)| {
            src[..*i]
                .chars()
                .next_back()
                .is_none_or(|c| !(c.is_alphanumeric() || c == '_'))
        })
        .count()
}

/// Occurrences of `needle` per non-test source file: `tests/` directories,
/// `tests.rs` modules and everything after a file's first `#[cfg(test)]` are
/// excluded (sound: `the_production_part_ends_at_the_first_cfg_test.rs`).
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
        let n = occurrences(src, needle);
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
