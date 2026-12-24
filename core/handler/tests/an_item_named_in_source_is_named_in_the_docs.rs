//! ⛔ **An item id a source comment cites (`R-XXX-N`) resolves in `docs/`.**
//!
//! Found 2026-12-09: `core/peer/src/remote.rs` deferred §4.7's *"the proof's
//! `peer_id` is the peer it dialed"* to *"`R-DIAL-1`, the item for threading the
//! caller's choice through"*, an id that appeared in no tracker, ambiguity log or
//! memory file. The MUST went unbuilt for weeks, and every pooled dial accepted
//! whichever peer answered. A second id, `R-OSC-1`, was cited as a
//! `SPEC-AMBIGUITIES` entry that existed under its heading text only. An item
//! named only where the code is cannot be found by anyone reading the docs.
//!
//! The rule: every `R-<LETTERS>-<DIGITS>` id in the tree's Rust sources occurs
//! in some file under `docs/` (a tracker, `SPEC-AMBIGUITIES.md`, memory, a
//! status doc). Deleting the doc line for an id the source still cites makes
//! this red.
//!
//! The trackers live in `docs/status/`, which never publishes
//! (`CANONICAL-DOCS.toml`: `publishes = false`), so on a published clone the
//! directory is absent and the rule has nothing to resolve against: the test
//! says so, naming the directory, and checks nothing. Where `docs/status/`
//! exists, it runs in full.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

fn walk(dir: &Path, ext: &str, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if path.file_name().is_some_and(|n| n == "target") {
                continue;
            }
            walk(&path, ext, out);
        } else if path.extension().is_some_and(|e| e == ext) {
            out.push(path);
        }
    }
}

/// `R-` then one or more ASCII uppercase letters, `-`, one or more digits, with
/// no identifier character on either side.
fn item_ids(text: &str) -> BTreeSet<String> {
    let bytes = text.as_bytes();
    let mut ids = BTreeSet::new();
    let ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-';
    let mut i = 0;
    while i + 1 < bytes.len() {
        if bytes[i] == b'R' && bytes[i + 1] == b'-' && (i == 0 || !ident(bytes[i - 1])) {
            let mut j = i + 2;
            let letters = j;
            while j < bytes.len() && bytes[j].is_ascii_uppercase() {
                j += 1;
            }
            if j > letters && j < bytes.len() && bytes[j] == b'-' {
                let digits = j + 1;
                let mut k = digits;
                while k < bytes.len() && bytes[k].is_ascii_digit() {
                    k += 1;
                }
                if k > digits && (k == bytes.len() || !ident(bytes[k])) {
                    ids.insert(text[i..k].to_string());
                    i = k;
                    continue;
                }
            }
        }
        i += 1;
    }
    ids
}

#[test]
fn every_item_id_cited_in_source_occurs_under_docs() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");

    let status = root.join("docs/status");
    if let Err(e) = std::fs::metadata(&status) {
        assert_eq!(
            e.kind(),
            std::io::ErrorKind::NotFound,
            "{} is unreadable: {e}",
            status.display()
        );
        eprintln!(
            "SKIP: {} is absent: docs/status does not publish, so a published clone has no \
             trackers to resolve an item id against",
            status.display()
        );
        return;
    }

    let mut sources = Vec::new();
    for dir in ["core", "extensions", "cmd", "bindings"] {
        walk(&root.join(dir), "rs", &mut sources);
    }
    assert!(
        sources.len() > 100,
        "the scan found only {} .rs files: it has stopped looking at the tree",
        sources.len()
    );
    let this_file = Path::new(file!()).file_name().unwrap();
    let mut cited: BTreeSet<(String, String)> = BTreeSet::new();
    for path in &sources {
        // This file names ids as examples of the rule.
        if path.file_name() == Some(this_file) {
            continue;
        }
        let text = std::fs::read_to_string(path).unwrap_or_default();
        for id in item_ids(&text) {
            let shown = path.strip_prefix(&root).unwrap_or(path);
            cited.insert((id, shown.display().to_string()));
        }
    }
    assert!(
        !cited.is_empty(),
        "no item id found anywhere: the matcher is broken, not the tree clean"
    );

    let mut docs = Vec::new();
    walk(&root.join("docs"), "md", &mut docs);
    let corpus: String = docs
        .iter()
        .map(|p| std::fs::read_to_string(p).unwrap_or_default())
        .collect::<Vec<_>>()
        .join("\n");

    let missing: Vec<String> = cited
        .iter()
        .filter(|(id, _)| !corpus.contains(id.as_str()))
        .map(|(id, file)| format!("{id} (cited in {file})"))
        .collect();
    assert!(
        missing.is_empty(),
        "an item id cited in source occurs nowhere under docs/, so nobody reading the \
         docs can find it: {missing:?}. Record it where it is tracked (a tracker, \
         SPEC-AMBIGUITIES.md, memory), or do the item and drop the citation."
    );
}

#[test]
fn the_matcher_finds_an_id_and_only_an_id() {
    let ids = item_ids("see R-DIAL-1, `R-OSC-12` and xR-NO-1, R-no-1, R-NO-, AR-B-2");
    assert_eq!(
        ids.into_iter().collect::<Vec<_>>(),
        vec!["R-DIAL-1".to_string(), "R-OSC-12".to_string()]
    );
}
