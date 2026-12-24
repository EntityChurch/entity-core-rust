//! ⛔ **Every producer writes the canonical blob** (CONTENT v3.9,
//! `PROPOSAL-ONE-CHUNKER-FOR-ALL-CONTENT-…` OC1/OC2): FastCDC/NC2 at the 1 MiB
//! target, through `create_blob`, `create_blob_stream` or
//! `FastCdcChunker::canonical`, which take no size because a producer chooses
//! none.
//!
//! The forms that take a `(chunking, chunk_size)` pair build a blob **as its
//! author declared it** — for a reader that chunks bytes again to compare
//! (CONTENT §3.3, LOCAL-FILES §5.5, which uses the store-free `blob_hash_of`)
//! and for fixtures. A production call to one of them is a producer choosing a
//! size, which splits deduplication along that choice; the same bytes stop
//! being one blob. **No production site outside the chunker's own definitions
//! calls them**, and a new one fails here.
//!
//! Scope: production code only, by the same rules as
//! `core/hash/tests/floor_constructor_sites.rs` — `#[cfg(test)] mod` blocks are
//! stripped by brace counting (never cut to EOF), comment lines are skipped, and
//! `tests/` and `tests.rs` are test code.

use std::path::{Path, PathBuf};

const NEEDLES: &[&str] = &[
    "create_blob_fixed(",
    "create_blob_fastcdc(",
    "create_blob_fastcdc_stream(",
    "FastCdcChunker::new(",
];

/// The definitions, and the canonical entry points that delegate to them.
const DEFINITION: &str = "extensions/content/src/chunker.rs";

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

fn collect_rs(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            if p.file_name().is_some_and(|n| n == "target" || n == ".git") {
                continue;
            }
            collect_rs(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// `#[cfg(test)] mod … { … }` removed by brace counting; `#[cfg(test)]` on a
/// single item is left in. Unbalanced → stop stripping rather than go blind.
fn strip_test_modules(source: &str) -> String {
    let mut out = String::with_capacity(source.len());
    let mut rest = source;
    while let Some(idx) = rest.find("#[cfg(test)]") {
        let (before, after) = rest.split_at(idx);
        let Some(brace) = after.find('{') else {
            out.push_str(rest);
            return out;
        };
        if !after[..brace].contains("mod ") {
            out.push_str(&rest[..idx + "#[cfg(test)]".len()]);
            rest = &rest[idx + "#[cfg(test)]".len()..];
            continue;
        }
        out.push_str(before);
        let mut depth = 0usize;
        let mut end = None;
        for (i, c) in after.char_indices().skip(brace) {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(i + 1);
                        break;
                    }
                }
                _ => {}
            }
        }
        match end {
            Some(e) => rest = &after[e..],
            None => {
                out.push_str(after);
                return out;
            }
        }
    }
    out.push_str(rest);
    out
}

fn sites(source: &str) -> Vec<String> {
    strip_test_modules(source)
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .filter(|l| NEEDLES.iter().any(|n| l.contains(n)))
        .map(|l| l.trim().to_string())
        .collect()
}

#[test]
fn no_production_site_chooses_a_chunk_size() {
    let root = repo_root();
    let mut files = Vec::new();
    for top in ["core", "extensions", "bindings", "cmd", "tools"] {
        collect_rs(&root.join(top), &mut files);
    }
    assert!(
        files.len() > 100,
        "the scan found {} files: it is looking in the wrong place",
        files.len()
    );
    let mut found = Vec::new();
    let mut definitions = 0usize;
    for path in &files {
        let rel = path
            .strip_prefix(&root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        if rel.contains("/tests/") || rel.ends_with("/tests.rs") {
            continue;
        }
        let Ok(source) = std::fs::read_to_string(path) else {
            continue;
        };
        let hits = sites(&source);
        if rel == DEFINITION {
            definitions = hits.len();
            continue;
        }
        found.extend(hits.into_iter().map(|l| format!("{rel}: {l}")));
    }
    // The scanner sees the shapes it is looking for (a gate is only as wide as
    // the shapes in it): the definitions themselves are found.
    assert!(
        definitions >= NEEDLES.len(),
        "the scan found {definitions} sites in {DEFINITION}, fewer than the {} definitions: \
         a needle no longer matches the source",
        NEEDLES.len()
    );
    assert!(
        found.is_empty(),
        "⛔ a production site chooses a chunk size (CONTENT v3.9 OC1: every producer writes \
         FastCDC at 1 MiB — call `create_blob`, `create_blob_stream` or \
         `FastCdcChunker::canonical`; a reader comparing bytes uses `blob_hash_of`):\n  {}",
        found.join("\n  ")
    );
}

/// The stripper's own row: a needle inside a `#[cfg(test)] mod` is not a
/// production site, one after it is.
#[test]
fn the_scanner_strips_test_modules_and_nothing_after_them() {
    let src = "fn a() {}\n#[cfg(test)]\nmod t { fn b() { create_blob_fixed(x); } }\n\
               fn c() { create_blob_fastcdc(y); }\n";
    assert_eq!(sites(src), vec!["fn c() { create_blob_fastcdc(y); }"]);
}
