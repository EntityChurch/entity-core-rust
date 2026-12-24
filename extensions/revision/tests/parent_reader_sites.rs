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
use std::path::Path;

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
        "fetch_walk",
        "serves versions reachable from the start and not behind `since` by ANCESTRY: a set node the caller may lack is served (SPEC-AMBIGUITIES REV-SINCE-BEHIND); `pull`'s start is what places by cover",
    ),
    (
        "dag.rs",
        "ancestors_inclusive",
        "`since`'s exclusion set: what the caller HOLDS by ancestry, deliberately not by cover (see fetch_walk)",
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
        "history_set",
        "A-67 admission: every version reachable from a reference — reach, not place",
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
        "perform_commit",
        "a commit whose root is head's reports head's first parent as `parent` (CommitResult); places nothing",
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
        "writing_under",
        "§3 step 1 itself: descends through derived versions to the writing versions under them, which is the placement (§14.3's definition, widened to every version whose parents are its cover)",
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
        "frontier_of",
        "§2.2's frontier: *descends from* is the ancestry walk by the draft's definition, over every version; a derived version writes nothing and is passed through",
    ),
    (
        "perfile/mod.rs",
        "reaches",
        "§5's sides and §15.1's deciding members: whether a WRITE (a frontier write to a path) is a head or under it, which is §5's *reachable* and §2.2's *descends from* by definition, over every version; a write is never a set node, so nothing is placed by its parents alone",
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
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut found: BTreeMap<(String, String), usize> = BTreeMap::new();
    // ⛔ Recursive: a module in a directory (`perfile/`) was invisible to a
    // `read_dir` of `src/` alone, and the gate passed with a dozen readers in
    // it (a new carrier is invisible rather than noisy).
    let mut files = Vec::new();
    let mut dirs = vec![src.clone()];
    while let Some(dir) = dirs.pop() {
        for e in std::fs::read_dir(&dir).expect("src/ is readable") {
            let path = e.unwrap().path();
            if path.is_dir() {
                dirs.push(path);
            } else if path.extension().is_some_and(|x| x == "rs") {
                files.push(path);
            }
        }
    }
    files.sort();
    // A file that is a `#[cfg(test)] mod name;` of its directory's module is
    // test code, as an inline `#[cfg(test)] mod` is.
    let mut test_only = BTreeSet::new();
    for path in &files {
        let text = std::fs::read_to_string(path).unwrap();
        let dir = path.parent().unwrap();
        let mut lines = text.lines().map(str::trim).peekable();
        while let Some(line) = lines.next() {
            if line == "#[cfg(test)]" {
                if let Some(name) = lines
                    .peek()
                    .and_then(|l| l.strip_prefix("mod "))
                    .and_then(|l| l.strip_suffix(';'))
                {
                    test_only.insert(dir.join(format!("{name}.rs")));
                    test_only.insert(dir.join(name).join("mod.rs"));
                }
            }
        }
    }
    files.retain(|p| !test_only.contains(p));
    // A file that declares itself test code (`#![cfg(test)]` before any item)
    // is, wherever it is mounted from: a `mod` inside an inline `mod tests`
    // has no `#[cfg(test)] mod name;` line in its own directory to find.
    files.retain(|p| !opens_cfg_test(&std::fs::read_to_string(p).unwrap()));
    assert!(
        files.len() >= 5,
        "control: the scan sees the crate ({files:?})"
    );
    assert!(
        files.iter().any(|p| p.parent() != Some(src.as_path())),
        "control: the scan sees a module in a directory ({files:?})"
    );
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

/// The file's first tokens are `#![cfg(test)]`: comments and doc comments aside, nothing before.
fn opens_cfg_test(text: &str) -> bool {
    let toks = lex(text);
    let want = ["#", "!", "[", "cfg", "(", "test", ")", "]"];
    want.iter()
        .enumerate()
        .all(|(k, w)| toks.get(k).is_some_and(|(t, _)| t == w))
}

/// Every `(fn, line)` whose production body reads `.parents` or names `parents_of`.
fn parent_readers(text: &str) -> Vec<(String, usize)> {
    let toks = lex(text);
    let mut out: Vec<(String, usize)> = Vec::new();
    // Stack of (fn name, brace depth its body opened at).
    let mut fns: Vec<(String, usize)> = Vec::new();
    let mut pending_fn: Option<String> = None;
    let mut depth = 0usize;
    let mut i = 0;
    while i < toks.len() {
        let (t, line) = (&toks[i].0, toks[i].1);
        match t.as_str() {
            "#" if is_cfg_test(&toks, i) => {
                i = skip_item(&toks, i);
                continue;
            }
            "fn" => {
                if let Some((name, _)) = toks.get(i + 1) {
                    pending_fn = Some(name.clone());
                }
            }
            ";" if pending_fn.is_some() => {
                // A declaration with no body (a trait method): no body to read.
                pending_fn = None;
            }
            "{" => {
                depth += 1;
                if let Some(name) = pending_fn.take() {
                    fns.push((name, depth));
                }
            }
            "}" => {
                if fns.last().is_some_and(|(_, d)| *d == depth) {
                    fns.pop();
                }
                depth = depth.saturating_sub(1);
            }
            "parents_of" => record(&mut out, &fns, line),
            "." if toks.get(i + 1).is_some_and(|(n, _)| n == "parents") => {
                record(&mut out, &fns, line)
            }
            _ => {}
        }
        i += 1;
    }
    out
}

fn record(out: &mut Vec<(String, usize)>, fns: &[(String, usize)], line: usize) {
    if let Some((name, _)) = fns.last() {
        if !out.iter().any(|(n, _)| n == name) {
            out.push((name.clone(), line));
        }
    }
}

/// `#` `[` `cfg` `(` `test` `)` `]`.
fn is_cfg_test(toks: &[(String, usize)], i: usize) -> bool {
    let want = ["#", "[", "cfg", "(", "test", ")", "]"];
    want.iter()
        .enumerate()
        .all(|(k, w)| toks.get(i + k).is_some_and(|(t, _)| t == w))
}

/// The index just past the item the attribute at `i` annotates: its `{ … }`, or its `;`.
fn skip_item(toks: &[(String, usize)], i: usize) -> usize {
    let mut j = i + 7;
    while j < toks.len() && toks[j].0 != "{" && toks[j].0 != ";" {
        j += 1;
    }
    if j < toks.len() && toks[j].0 == ";" {
        return j + 1;
    }
    let mut d = 0usize;
    while j < toks.len() {
        match toks[j].0.as_str() {
            "{" => d += 1,
            "}" => {
                d -= 1;
                if d == 0 {
                    return j + 1;
                }
            }
            _ => {}
        }
        j += 1;
    }
    j
}

/// A small Rust lexer: identifiers and single punctuation characters, with strings (plain, byte
/// and raw), char literals and comments dropped. Lifetimes (`'a`) are kept apart from chars.
fn lex(text: &str) -> Vec<(String, usize)> {
    let b: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let (mut i, mut line) = (0usize, 1usize);
    let n = b.len();
    while i < n {
        let c = b[i];
        if c == '\n' {
            line += 1;
            i += 1;
        } else if c.is_whitespace() {
            i += 1;
        } else if c == '/' && i + 1 < n && b[i + 1] == '/' {
            while i < n && b[i] != '\n' {
                i += 1;
            }
        } else if c == '/' && i + 1 < n && b[i + 1] == '*' {
            let mut d = 0;
            while i < n {
                if b[i] == '/' && i + 1 < n && b[i + 1] == '*' {
                    d += 1;
                    i += 2;
                } else if b[i] == '*' && i + 1 < n && b[i + 1] == '/' {
                    d -= 1;
                    i += 2;
                    if d == 0 {
                        break;
                    }
                } else {
                    if b[i] == '\n' {
                        line += 1;
                    }
                    i += 1;
                }
            }
        } else if (c == 'r' || (c == 'b' && i + 1 < n && b[i + 1] == 'r'))
            && raw_string_start(&b, i).is_some()
        {
            let (hashes, body) = raw_string_start(&b, i).unwrap();
            i = body;
            loop {
                if i >= n {
                    break;
                }
                if b[i] == '"' && (0..hashes).all(|k| i + 1 + k < n && b[i + 1 + k] == '#') {
                    i += 1 + hashes;
                    break;
                }
                if b[i] == '\n' {
                    line += 1;
                }
                i += 1;
            }
        } else if c == '"' || (c == 'b' && i + 1 < n && b[i + 1] == '"') {
            i += if c == 'b' { 2 } else { 1 };
            while i < n && b[i] != '"' {
                if b[i] == '\\' {
                    i += 1;
                }
                if i < n && b[i] == '\n' {
                    line += 1;
                }
                i += 1;
            }
            i += 1;
        } else if c == '\'' {
            // A char literal closes within a few characters; a lifetime does not.
            if i + 2 < n && b[i + 1] == '\\' {
                i += 2;
                while i < n && b[i] != '\'' {
                    i += 1;
                }
                i += 1;
            } else if i + 2 < n && b[i + 2] == '\'' {
                i += 3;
            } else {
                i += 1; // a lifetime's tick; its name lexes as an identifier
            }
        } else if c.is_alphanumeric() || c == '_' {
            let s = i;
            while i < n && (b[i].is_alphanumeric() || b[i] == '_') {
                i += 1;
            }
            out.push((b[s..i].iter().collect(), line));
        } else {
            out.push((c.to_string(), line));
            i += 1;
        }
    }
    out
}

/// At `i`, `r#*"` or `br#*"`: the number of `#`s and the index after the opening quote.
fn raw_string_start(b: &[char], i: usize) -> Option<(usize, usize)> {
    let mut j = i + if b[i] == 'b' { 2 } else { 1 };
    let mut hashes = 0;
    while j < b.len() && b[j] == '#' {
        hashes += 1;
        j += 1;
    }
    (j < b.len() && b[j] == '"').then_some((hashes, j + 1))
}
