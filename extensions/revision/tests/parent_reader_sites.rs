//! ⛔ **EVERY FUNCTION THAT READS A VERSION'S PARENTS IS CLASSIFIED FOR HOW IT PLACES A SET NODE,
//! AND A NEW ONE FAILS THE BUILD UNTIL IT IS** (`EXTENSION-REVISION` 3.21 §3.4; per-file DRAFT 7
//! §14.3, the fold condition's *check over every parent reader*).
//!
//! **The cause this gate exists for.** A set node (3.21's cross-link; per-file's derived version)
//! has a SET as its parents: the content versions under it. When the set grows, `{A, B}` becomes
//! `{A, B, C}`, and the new node does not descend from the old. Any code that asks *"is `v` at or
//! behind `h`?"* by walking parents alone then answers wrong. That cause met seven readers across
//! two kernels and three harnesses (go's admission, `since`, the relationship, the fetch walk's
//! stop, two harness claims), and **three rounds of listing the sites by hand missed some** — so
//! arch asks each kernel for a check over its readers, not a list.
//!
//! **What this asserts.** Every `fn` in `extensions/revision/src` whose production body reads
//! `.parents` (or names `parents_of`) is in [`CLASSIFIED`], with why it is right about set nodes;
//! and every entry in [`CLASSIFIED`] still reads them. A new reader, or a stale entry, fails here.
//!
//! ⚠ **The production cut is per item, never at a file's first `#[cfg(test)]`**: an item carrying
//! that attribute is skipped by brace matching, and the scan resumes after it. A cut at the first
//! one once hid sixteen files' production from every scanner (`TESTING-AND-EVIDENCE.md`). The
//! matcher lexes strings, chars and comments, so a `"{"` in a format string moves nothing, and it
//! reads `rustfmt`'s output. Its liveness is the positive control below, not a count.

use std::collections::{BTreeMap, BTreeSet};

mod scan;
use scan::{fn_sites, opens_cfg_test};

/// How each reader places a set node. **A reader that compares a version with a head, or names
/// one as a position, places it by [`content_reached`]/[`content_under`] (3.21 §3.4) — never by
/// the parents alone.** The others read parents for a reason that is not placement, and say so.
const CLASSIFIED: &[(&str, &str, &str)] = &[
    // --- the definition itself ---
    (
        "dag.rs",
        "build_revision_entry",
        "the encoder: writes the `parents` member, places nothing",
    ),
    (
        "dag.rs",
        "is_set_node",
        "§3.4's ONE classifier: a set node is ≥2 parents each of its own root. Per-file's `derived: true` is one edit here",
    ),
    (
        "dag.rs",
        "content_reached",
        "§3.4's `under`: descends through set nodes only, so a set is placed by its members",
    ),
    // --- placement: by the cover ---
    (
        "dag.rs",
        "walk_toward",
        "the relationship's walk TOWARD the content versions under the other head (`placed_by`), never toward the head itself",
    ),
    // --- walks over the whole DAG, which place nothing ---
    (
        "dag.rs",
        "walk_history",
        "`log`'s listing: every version reachable, set nodes included as entries; compares nothing with a head",
    ),
    (
        "dag.rs",
        "fetch_walk_with",
        "serves versions reachable from the start and not behind `since` by ANCESTRY: a set node the caller may lack is served (SPEC-AMBIGUITIES REV-SINCE-BEHIND); `pull`'s start is what places by cover",
    ),
    (
        "dag.rs",
        "contains",
        "`Behind`, `since`'s exclusion set: what the caller HOLDS by ancestry, deliberately not by cover (see fetch_walk_with), expanded down to the asked version's generation",
    ),
    (
        "dag.rs",
        "of",
        "`Generations`: one more than the highest held parent's, an order for the walk below `since`; compares no head's place",
    ),
    (
        "dag.rs",
        "ancestry",
        "the merge base's walk: common ancestors of two heads by ancestry, which a set node's members are; compares no head's place",
    ),
    (
        "dag.rs",
        "is_ancestor",
        "plain ancestry, a building block: a caller that places a set node calls `check_relationship`, not this",
    ),
    // --- reach: what a reference makes readable or what to ask for, never a place ---
    (
        "admit.rs",
        "reach",
        "A-67 admission: a version reachable from a reference, by ancestry — reach, not place. ⚠ per-file §12.4 site 1 is a derived tree computed, never admitted by reach",
    ),
    (
        "admit.rs",
        "contains",
        "`History`, A-67 admission: every version reachable from a reference, asked lazily — reach, not place",
    ),
    (
        "transfer.rs",
        "page_frontier",
        "the next page asks for parents neither received nor held: holding, not placement",
    ),
    (
        "transfer.rs",
        "versions_to_admit_staged",
        "what the pointer makes reachable for the first time (-L Am. 5 item 1), by ancestry: reach, not place",
    ),
    // --- operations that read a parent as a parent ---
    (
        "lib.rs",
        "handle_cherry_pick",
        "diffs a version against its one parent; a set node (≥2 parents) asks which parent, as any merge does",
    ),
    (
        "lib.rs",
        "handle_revert",
        "diffs a version against its one parent; a set node (≥2 parents) asks which parent, as any merge does",
    ),
    (
        "lib.rs",
        "unheld_parents",
        "`pull`'s deepen: the boundary's parents that are not held — holding, not placement",
    ),
    (
        "lib.rs",
        "plan_fast_forward_conflicts",
        "KEPT §3f.2: a fast-forward to a TWO-parent merge records that merge's conflicts from its two sides. A cross-link has one root, so no path differs; ≥3 parents is skipped. Retired by per-file (the record travels in the version)",
    ),
    // --- per-file DRAFT 7 (feature `perfile`), §14.3's check over the second kernel ---
    (
        "perfile/mod.rs",
        "decode_entry",
        "decodes a version entry and its `derived` mark; places nothing",
    ),
    (
        "perfile/mod.rs",
        "generation",
        "a topological rank (a child above its parents) that orders the walks' queues; places nothing and compares no head",
    ),
    (
        "perfile/mod.rs",
        "maximal",
        "drops a member another descends from, over WRITING versions only (a cover's members, or writes to a path), where no set node occurs: ancestry is the definition there (§3 step 1, §2.2)",
    ),
    (
        "perfile/mod.rs",
        "parents_below",
        "§3 step 1 itself, for `writing_under`: the parents a derived version's descent goes through to the writing versions under it, which is the placement (§14.3's definition, widened to every version whose parents are its cover); and `base_root`'s check that they are held. A parent not held is `Shallow` naming the version (4.0 §3.4's `under`, §3.5)",
    ),
    (
        "perfile/mod.rs",
        "base_root",
        "§2.1's base state: one parent's tree, or the sync merge of the parents; reads the parents as inputs and places nothing",
    ),
    (
        "perfile/mod.rs",
        "write_set",
        "collects the versions under `v` whose writes are unknown, to compute them oldest first (§13.1); places nothing",
    ),
    (
        "perfile/mod.rs",
        "frontier_walk",
        "§2.2's frontier (`frontier_of` wraps it): *descends from* is the ancestry walk by the draft's definition, over every version; a derived version writes nothing and is passed through. A line ends at a version whose parents are not all held, and the walk never asks it what it writes (per-file Am. 14 §23.2)",
    ),
    (
        "perfile/mod.rs",
        "walk_down",
        "`reaches` (§5's sides and §15.1's deciding members) and `judge_cuts`: whether a WRITE (a frontier write to a path) or a boundary is a head or under it, which is §5's *reachable* and §2.2's *descends from* by definition, over every version; a write is never a set node, so nothing is placed by its parents alone. It prunes only on an exact generation, and reports the boundaries it met, which `reaches` judges (4.0 §3.5)",
    ),
    (
        "perfile/mod.rs",
        "direct_writes",
        "§9.3's paint: the frontier of a path under a write's parents, ancestry by definition",
    ),
    (
        "perfile/sync.rs",
        "check_derived",
        "§10.4: a derived version's parents are checked to BE their own cover, which places them by `cover`, not by ancestry alone",
    ),
    (
        "perfile/sync.rs",
        "check_history",
        "collects the versions under a head to check each once, oldest first (§9.2, §13.1); places nothing",
    ),
];

#[test]
fn every_parent_reader_is_classified() {
    let (src, files) = scan::production_files();
    let mut found: BTreeMap<(String, String), usize> = BTreeMap::new();
    for path in &files {
        let file = path
            .strip_prefix(&src)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let text = std::fs::read_to_string(path).unwrap();
        for (func, line) in parent_readers(&text) {
            found.entry((file.clone(), func)).or_insert(line);
        }
    }
    let classified: BTreeSet<(String, String)> = CLASSIFIED
        .iter()
        .map(|(f, func, _)| ((*f).to_string(), (*func).to_string()))
        .collect();
    let unclassified: Vec<_> = found
        .iter()
        .filter(|(k, _)| !classified.contains(*k))
        .map(|((f, func), line)| format!("{f}:{line} `{func}`"))
        .collect();
    let stale: Vec<_> = classified
        .iter()
        .filter(|k| !found.contains_key(*k))
        .map(|(f, func)| format!("{f} `{func}`"))
        .collect();
    assert!(
        unclassified.is_empty() && stale.is_empty(),
        "\n⛔ A function reads a version's parents and is not classified for how it places a set \
         node (3.21 §3.4; per-file §14.3). If it compares a version with a head, or names one as a \
         position, place it by `dag::content_reached`/`content_under` — never by the parents \
         alone — then add it to CLASSIFIED with why it is right.\n  unclassified: \
         {unclassified:#?}\n  classified but no longer reading parents (remove): {stale:#?}"
    );
}

/// ⭐ The positive control: the detector finds a reader, attributes it to its innermost named
/// `fn`, skips a `#[cfg(test)]` item WITHOUT skipping production after it, and is not moved by a
/// brace in a string, a char or a comment.
#[test]
fn the_detector_finds_a_reader_and_skips_only_test_items() {
    let text = r##"
fn builds(root: Hash, parents: Vec<Hash>) -> E { E { root, parents } }
fn reads(e: &E) -> usize {
    let s = "}}}{";
    let c = '}';
    // } a comment brace
    /* } */
    e.parents.len()
}
#[cfg(test)]
mod tests {
    fn in_a_test(e: &E) -> usize { e.parents.len() }
}
#[cfg(test)]
fn a_test_fn(e: &E) -> usize { e.parents.len() }
pub(crate) async fn after_the_tests<'a>(e: &'a E) -> &'a [Hash] {
    let raw = r#"{"#;
    &e.parents
}
fn by_map(xs: Vec<E>) -> Vec<Vec<Hash>> { xs.into_iter().map(|e| e.parents).collect() }
fn by_name(m: &M) { let parents_of = m; }
"##;
    let got: Vec<String> = parent_readers(text).into_iter().map(|(f, _)| f).collect();
    assert_eq!(got, ["reads", "after_the_tests", "by_map", "by_name"]);
}

/// ⭐ The control for the inner attribute: only `#![cfg(test)]` ahead of every item excludes a
/// file. One after an item, an outer `#[cfg(test)]`, or another inner `cfg` excludes nothing,
/// so production stays in the scan.
#[test]
fn only_a_leading_inner_cfg_test_makes_a_file_test_code() {
    assert!(opens_cfg_test(
        "//! docs\n// a note\n\n#![cfg(test)]\nfn f() {}\n"
    ));
    assert!(opens_cfg_test("/* a\n block */ #![cfg(test)]\nuse x::y;\n"));
    assert!(!opens_cfg_test("//! docs\nfn f(e: &E) { e.parents; }\n"));
    assert!(!opens_cfg_test("use x::y;\n#![cfg(test)]\n"));
    assert!(!opens_cfg_test("#[cfg(test)]\nmod tests {}\n"));
    assert!(!opens_cfg_test(
        "#![cfg(feature = \"perfile\")]\nfn f() {}\n"
    ));
}

/// Every `(fn, line)` whose production body reads `.parents` or names `parents_of`.
fn parent_readers(text: &str) -> Vec<(String, usize)> {
    fn_sites(text, |toks, i| match toks[i].0.as_str() {
        "parents_of" => true,
        "." => toks.get(i + 1).is_some_and(|(n, _)| n == "parents"),
        _ => false,
    })
}
