//! ⛔ **A HANDLER APPLIES THE TERMS OF THE ENTRY THAT AUTHORIZED THE ACCESS — THE FIRST PASSING
//! ENTRY THAT ADMITS IT — AND RE-DECIDES NOTHING FROM THE CALLER'S GRANTS** (core `-P` DRAFT 4
//! §5.2: *"A grant grants what each of its entries grants … Each access has one authorizing entry:
//! the first entry, in order, that admits it"*; *"The handler reads the terms only of entries the
//! check passed, in order. It does not match the other dimensions itself."*).
//!
//! **Re-taken 2026-12-14 for `-P`.** This file pinned `HandlerContext::matching_grant` — the FIRST
//! passing entry — as the entry whose terms apply. That is the rule `-P` withdraws: an earlier entry
//! that grants less hid a later one that grants the access. Its rows are re-taken, not ported.
//!
//! Three scans, each a closed table, and **a new site in any fails the build**:
//! - **every production call of `authorizing_entry`**: the one statement of `-P`'s selection, and
//!   the ONLY road from `ctx.passing()` to a term. Each names the handler and its terms;
//! - **every production read of `.matching_grant`**: the first passing entry. Each says why the
//!   first entry is what it means — or that it is a first-entry reader still owed its conversion;
//! - **every production call of admission's own check** (`check_permission_passing`,
//!   `check_permission_with_grant`, `chain_of_held`), each saying why it is not a handler re-deciding.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// `file → (calls of authorizing_entry, the handler and the terms it selects an entry for)`.
const ENTRY_SELECTORS: &[(&str, usize, &str)] = &[
    (
        "bindings/sdk-conventions/process/src/authority.rs",
        1,
        "host/process Am. 7 §18.1 (`Authority::admits`): `programs` and `terminal` from the one \
         entry that names the program asked; both refuse.",
    ),
    (
        "bindings/sdk-conventions/workload/src/supervisor.rs",
        2,
        "WORKLOAD Am. 7 §15 (`Authority::admits_kind`): `payload_kinds` from the one entry that \
         names the kind the description asks; the kind is known here, not in the handler. \
         (`Authority::admits_reach`, B-381): the same selection, and the entry must also carry \
         `allowances.reach` admitting it (Am. 12 §20) when the description asks `requests.reach`.",
    ),
    (
        "extensions/compute/src/lib.rs",
        1,
        "COMPUTE §5.2/§5.5 (companion DRAFT 3 §2): `authorizing_compute_entry` — operations, depth \
         and the content-store tier asked, judged per entry; read by `eval`, `install`, \
         entity-native dispatch and the reactive road's re-derivation.",
    ),
    (
        "extensions/query/src/lib.rs",
        1,
        "QUERY §5.2 step 1 (companion DRAFT 3 §1.3): scope, types and count asked, judged per entry.",
    ),
    (
        "extensions/storage-substitute-sources/src/lib.rs",
        1,
        "SUBSTITUTE §8 (companion DRAFT 3 §2a): `consult_admitted` — each source consulted is its \
         own access, its publisher and type judged per entry.",
    ),
];

/// `file → (reads of .matching_grant, why the first passing entry is what this site means)`.
const SELECTED_ENTRY_READERS: &[(&str, usize, &str)] = &[
    (
        "core/handler/src/lib.rs",
        4,
        "`HandlerContextBuilder` stores it (set to `passing_grants`' first) and moves it into the \
         context; `HandlerContext::passing` reads it as a one-entry list for a context built with \
         it alone. Neither judges a term.",
    ),
    (
        "extensions/revision/src/lib.rs",
        1,
        "a sub-dispatch's context copies its parent's (with `passing_grants`): it judges nothing.",
    ),
];

/// `file → (calls, why this runs admission's check and is not a handler re-deciding from grants)`.
const ADMISSION_CHECK_CALLERS: &[(&str, usize, &str)] = &[
    (
        "bindings/sdk-conventions/builds-handler/src/build_op.rs",
        1,
        "`app/builds` `build`'s door (browser-rust CR-17j-1): a secondary operation, each step's \
         `host/workload` `apply` that the host makes as its own act on the caller's word, decided \
         by the core's check over the caller's presented capability and then the supervisor's \
         own selection (`admits_kind`, `admits_reach`), as core §5.2's last sentence names; \
         nothing matched by hand. Rows `builds-handler/tests/build_on_the_host.rs`.",
    ),
    (
        "core/capability/src/lib.rs",
        1,
        "`check_permission_with_grant` is `check_permission_passing`'s first element: one loop, \
         so the two cannot drift.",
    ),
    (
        "core/peer/src/connection.rs",
        1,
        "dispatch: §5.2's check itself; every passing entry becomes `passing_grants`.",
    ),
    (
        "extensions/compute/src/engine.rs",
        1,
        "`installation_entry`: a re-evaluation has no dispatch, so it re-derives what dispatch \
         passed at install through the core's own check, then selects through \
         `authorizing_compute_entry` from install's recorded ask (companion Am. 1, `C-P-5`).",
    ),
    (
        "extensions/storage-substitute-sources/src/lib.rs",
        1,
        "the consult gate (SUBSTITUTE §3 step 2, §8): the consult is reached from CONTENT's miss \
         hook with no dispatcher, so this IS admission's check — under the consult's own \
         declaration — and its passing entries feed `consult_admitted`.",
    ),
];

/// The scans' floor: a scan that finds nothing reports clean. The readers that stay when every
/// OWED one converts: `core/handler` (4) and `revision` (1).
const READERS_FLOOR: usize = 5;

#[test]
fn every_selection_of_an_authorizing_entry_is_named_with_its_terms() {
    let found = scan(entry_selector_calls);
    let pinned = pinned(ENTRY_SELECTORS);
    assert_eq!(
        found, pinned,
        "a call to `authorizing_entry` appeared, moved or vanished.\n\n\
         Core `-P` §5.2: a handler that reads `allowances` or `constraints` selects the first \
         passing entry that ADMITS what the request asks, through `authorizing_entry` over \
         `ctx.passing()`. Name the new site here with the terms it judges.\n\n\
         found: {found:#?}\npinned: {pinned:#?}"
    );
}

#[test]
fn every_reader_of_the_first_passing_entry_is_named_with_its_text() {
    let found = scan(selected_entry_reads);
    let pinned = pinned(SELECTED_ENTRY_READERS);
    assert_eq!(
        found, pinned,
        "a read of `HandlerContext::matching_grant` appeared, moved or vanished.\n\n\
         It is the FIRST entry dispatch passed — NOT the entry whose terms apply (core `-P` \
         §5.2). A handler reading a term from it is first-entry-wins: an earlier entry that grants \
         less hides a later one that grants the access. Read terms through `authorizing_entry` \
         over `ctx.passing()`; name a site here only if the first entry is what it means.\n\n\
         found: {found:#?}\npinned: {pinned:#?}"
    );
    let total: usize = found.values().sum();
    assert!(
        total >= READERS_FLOOR,
        "the scan matched {total} reads, below the floor of {READERS_FLOOR} — it has stopped \
         seeing the tree"
    );
}

#[test]
fn no_handler_runs_admission_again_from_the_callers_grants() {
    let found = scan(admission_check_calls);
    let pinned = pinned(ADMISSION_CHECK_CALLERS);
    assert_eq!(
        found, pinned,
        "a call to `check_permission_passing`, `check_permission_with_grant` or `chain_of_held` \
         appeared, moved or vanished.\n\n\
         ⛔ Core §5.2: dispatch admits and hands the handler every passing entry; the handler \
         selects among THOSE (`authorizing_entry`). A handler that walks the presented grants or \
         the chain to judge a rule of its own (a literal entry, an owner, consent at every link) \
         is a second permission system — withdrawn from host/process and host/workload on \
         2026-12-13. A grant that reaches too far is fixed in the grant.\n\n\
         found: {found:#?}\npinned: {pinned:#?}"
    );
}

/// Calls of `authorizing_entry` — never its definition or a `use`.
fn entry_selector_calls(src: &str) -> usize {
    calls_of(src, &["authorizing_entry"])
}

/// Calls of admission's own check — never the definition.
fn admission_check_calls(src: &str) -> usize {
    calls_of(
        src,
        &[
            "check_permission_passing",
            "check_permission_with_grant",
            "chain_of_held",
        ],
    )
}

/// Calls of any of `names` — a name followed by `(`, not a `fn` definition, not a longer
/// identifier's tail; whitespace between the name and `(` survives `rustfmt`.
fn calls_of(src: &str, names: &[&str]) -> usize {
    names
        .iter()
        .map(|name| {
            src.match_indices(name)
                .filter(|(i, m)| {
                    let before = src[..*i].trim_end();
                    let after = src[i + m.len()..].trim_start();
                    after.starts_with('(')
                        && !before.ends_with("fn")
                        && !src[..*i].ends_with(|c: char| c.is_alphanumeric() || c == '_')
                })
                .count()
        })
        .sum()
}

#[test]
fn the_admission_matcher_counts_a_call_and_not_a_definition() {
    assert_eq!(
        admission_check_calls("entity_capability::check_permission_with_grant(a, b)"),
        1
    );
    assert_eq!(admission_check_calls("chain_of_held\n    (p, &i, &l)"), 1);
    assert_eq!(admission_check_calls("pub fn chain_of_held(p: &C)"), 0);
    assert_eq!(admission_check_calls("my_chain_of_held(x)"), 0);
    assert_eq!(
        admission_check_calls("use x::check_permission_with_grant;"),
        0
    );
    // The carrier dispatch moved to (2026-12-14): invisible to a matcher that does not name it.
    assert_eq!(
        admission_check_calls("entity_capability::check_permission_passing(\n a)"),
        1
    );
    assert_eq!(
        entry_selector_calls("let j = authorizing_entry(ctx.passing(), |e| x);"),
        1
    );
    assert_eq!(entry_selector_calls("pub fn authorizing_entry<'a, R>("), 0);
    assert_eq!(
        entry_selector_calls("use entity_handler::{authorizing_entry, X};"),
        0
    );
}

#[test]
fn the_matcher_counts_a_read_and_not_a_builder_call() {
    assert_eq!(selected_entry_reads("ctx.matching_grant.as_ref()"), 1);
    assert_eq!(selected_entry_reads("parse(&ctx.matching_grant)"), 1);
    assert_eq!(
        selected_entry_reads("ctx\n    .matching_grant\n    .as_ref()"),
        1
    );
    assert_eq!(selected_entry_reads("builder.matching_grant(mg)"), 0);
    assert_eq!(selected_entry_reads("builder.matching_grant (mg)"), 0);
    assert_eq!(selected_entry_reads("ctx.matching_grants_of(x)"), 0);
}

/// Reads of `.matching_grant` — a field access, never the builder method. An assignment
/// (`x.matching_grant = …`) counts: it is a context built by hand, which the table names too.
fn selected_entry_reads(src: &str) -> usize {
    src.match_indices(".matching_grant")
        .filter(|(i, m)| {
            let after = &src[i + m.len()..];
            let next = after.trim_start().chars().next();
            !matches!(next, Some('('))
                && !after.starts_with(|c: char| c.is_alphanumeric() || c == '_')
        })
        .count()
}

fn strip_comments_and_strings(src: &str) -> String {
    let b = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'/' && b.get(i + 1) == Some(&b'/') {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
        } else if b[i] == b'/' && b.get(i + 1) == Some(&b'*') {
            i += 2;
            while i < b.len() && !(b[i] == b'*' && b.get(i + 1) == Some(&b'/')) {
                i += 1;
            }
            i += 2;
        } else if b[i] == b'"' {
            i += 1;
            while i < b.len() && b[i] != b'"' {
                if b[i] == b'\\' {
                    i += 1;
                }
                i += 1;
            }
            i += 1;
            out.push_str("\"\"");
        } else {
            let c = src[i..].chars().next().unwrap();
            out.push(c);
            i += c.len_utf8();
        }
    }
    out
}

/// `src` with every `#[cfg(test)]` item removed — a block by brace matching,
/// a `mod x;`-shaped item up to its `;`.
fn production(src: &str) -> String {
    let mut s = src.to_string();
    while let Some(at) = s.find("#[cfg(test)]") {
        let rest = &s[at..];
        let brace = rest.find('{');
        let semi = rest.find(';');
        let end = match (brace, semi) {
            (Some(b), Some(sc)) if sc < b => at + sc + 1,
            (Some(b), _) => {
                let mut depth = 0i32;
                let mut end = s.len();
                for (i, c) in s[at + b..].char_indices() {
                    match c {
                        '{' => depth += 1,
                        '}' => {
                            depth -= 1;
                            if depth == 0 {
                                end = at + b + i + 1;
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                end
            }
            (None, Some(sc)) => at + sc + 1,
            (None, None) => s.len(),
        };
        s.replace_range(at..end, "");
    }
    s
}

fn pinned(table: &[(&str, usize, &str)]) -> BTreeMap<String, usize> {
    table
        .iter()
        .map(|(f, n, _)| ((*f).to_string(), *n))
        .collect()
}

/// `count(production source)` for every production file, nonzero only.
fn scan(count: impl Fn(&str) -> usize) -> BTreeMap<String, usize> {
    let root = workspace_root();
    let files = production_files();
    assert!(
        files.len() > 100,
        "the scan found only {} .rs files — it has stopped looking at the tree",
        files.len()
    );
    let mut out = BTreeMap::new();
    for path in files {
        let src = std::fs::read_to_string(&path).unwrap_or_default();
        let n = count(&production(&strip_comments_and_strings(&src)));
        if n > 0 {
            out.insert(rel(&root, &path), n);
        }
    }
    out
}

fn production_files() -> Vec<PathBuf> {
    let root = workspace_root();
    let mut files = Vec::new();
    for dir in ["core", "extensions", "cmd", "bindings"] {
        collect_rs(&root.join(dir), &mut files);
    }
    files
}

fn rel(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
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
