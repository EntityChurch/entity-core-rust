//! ⛔ **EVERY FUNCTION THAT NAMES `.merge-rule` IS CLASSIFIED, AND A NEW ONE FAILS THE BUILD UNTIL
//! IT IS** (`EXTENSION-REVISION` 4.0 §2.3a; arch A-19h-3).
//!
//! **The cause this gate exists for.** *"A conflict at `.merge-rule` itself leaves no rule record:
//! the default rule decides until it is resolved"* is a rule about **every** reader of a state's
//! rule, not about the sync merge. Once the record travels, an open `.merge-rule` still binds the
//! entity it shows, so a reader that looks up the path alone reads a rule from a conflict. Two of
//! our three readers did (the asked merge and own resolution), and no row reached either until
//! the one in `perfile/tests.rs`. The rule is stated once, in `PfWalk::rule_in`.
//!
//! **What this asserts.** Every `fn` in `extensions/revision/src` whose production body names
//! `MERGE_RULE_PATH` or spells `".merge-rule"` is in [`CLASSIFIED`], with why; and every entry
//! still names it. A new reader, or a stale entry, fails here. **A new reader of a state's rule
//! calls `rule_in`** and never appears in this list.

use std::collections::{BTreeMap, BTreeSet};

mod scan;
use scan::fn_sites;

const CLASSIFIED: &[(&str, &str, &str)] = &[
    (
        "perfile/mod.rs",
        "rule_in",
        "THE reader: the rule a state gives, none while `.conflicts/.merge-rule` binds a record",
    ),
    (
        "perfile/sync.rs",
        "sync_merge",
        "decides `.merge-rule` itself, under the default rule, before the paths it rules (§3.6 step 2); reads every other state's rule through `rule_in`",
    ),
    (
        "base.rs",
        "base_rule_of",
        "3.21's merge base, which reads the base version's rule; retires with the 3.21 path (A-19h-1)",
    ),
];

#[test]
fn every_merge_rule_reader_is_classified() {
    let (src, files) = scan::production_files();
    let mut found: BTreeMap<(String, String), usize> = BTreeMap::new();
    for path in &files {
        let file = path
            .strip_prefix(&src)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let text = std::fs::read_to_string(path).unwrap();
        for (func, line) in rule_readers(&text) {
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
        "\n⛔ A function names `.merge-rule` and is not classified (4.0 §2.3a). If it reads the \
         rule a state gives, call `PfWalk::rule_in` instead: an open `.merge-rule` gives no rule. \
         Otherwise add it to CLASSIFIED with why it is right.\n  unclassified: \
         {unclassified:#?}\n  classified but no longer naming it (remove): {stale:#?}"
    );
}

/// ⭐ The positive control: the detector finds the constant and the spelled path, attributes each
/// to its innermost named `fn`, skips a `#[cfg(test)]` item, and does not take
/// `notes/.merge-rule` (an ordinary path, §2.3a) or a comment for the rule.
#[test]
fn the_detector_finds_a_rule_reader_and_skips_only_test_items() {
    let text = r##"
fn by_const(w: &W) -> R { w.at(root, MERGE_RULE_PATH) }
fn by_path(w: &W) -> R { w.at(root, crate::merge::MERGE_RULE_PATH) }
fn by_literal(t: &T) -> Option<&H> { t.get(".merge-rule") }
// fn in_a_comment() { MERGE_RULE_PATH }
fn ordinary(t: &T) -> Option<&H> { t.get("notes/.merge-rule") }
#[cfg(test)]
mod tests {
    fn in_a_test(t: &T) -> Option<&H> { t.get(".merge-rule") }
}
fn after(t: &T) -> Option<&H> { let s = "}"; t.get(MERGE_RULE_PATH) }
"##;
    let got: Vec<String> = rule_readers(text).into_iter().map(|(f, _)| f).collect();
    assert_eq!(got, ["by_const", "by_path", "by_literal", "after"]);
}

/// Every `(fn, line)` whose production body names `MERGE_RULE_PATH` or spells `".merge-rule"`.
fn rule_readers(text: &str) -> Vec<(String, usize)> {
    fn_sites(text, |toks, i| {
        matches!(toks[i].0.as_str(), "MERGE_RULE_PATH" | "\".merge-rule")
    })
}
