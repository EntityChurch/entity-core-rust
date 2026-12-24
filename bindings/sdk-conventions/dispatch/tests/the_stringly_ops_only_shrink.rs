//! ⭐ **A public async op in `sdk-conventions` answers an [`OpError`], and the ones that still answer
//! a `String` only shrink** (browser-rust `CR-14e-2`, agreed in core-rust `CR-14h-2`).
//!
//! A verb is a parser over the typed op a window also calls; moving it off `PeerData` delivers a typed
//! *call*, and the error is typed only when the op's is. An op answering `Result<_, String>` has
//! flattened the host's `status` and `code` into a sentence, so the verb, the pane and an agent can
//! only print it. **The rule:** the per-crate count below never rises. Type an op's error, lower its
//! row in the same edit; a new op answers [`OpError`] (or a type that carries it) from the start.
//!
//! ⛔ **The matcher reads a signature `rustfmt` breaks across lines** (core-rust's one requirement):
//! a one-line regex sees 14 of the 63 found on 2026-12-14, and would read *shrinking* while the long
//! signatures grew. It takes the return type between the parameters' closing `)` and the body's `{`
//! (or a `where`), whitespace removed, so `-> Result<\n    Vec<X>,\n    String,\n>` is one.
//!
//! [`OpError`]: entity_sdk_dispatch::op_error::OpError

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// `crate dir under bindings/sdk-conventions → public async ops answering Result<_, String>`.
/// **Shrink-only.** 2026-12-14: 63 → 53 — `process` 11 → 1, its client typed; what remains is
/// `install_on`, the host registering its handler, which no face calls.
const STRINGLY: &[(&str, usize)] = &[
    ("append-log", 1),
    ("dispatch", 4),
    ("feed-handler", 1),
    ("files", 36),
    ("files-handler", 2),
    ("process", 1),
    ("workload", 8),
];

/// The scan's floor: public async ops seen in all, so a scan that stopped seeing the tree is red.
const OPS_FLOOR: usize = 140;

fn conventions() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("a source dir reads") {
        let p = entry.expect("a dir entry").path();
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().is_some_and(|e| e == "rs") {
            out.push(p);
        }
    }
}

/// Each `pub async fn`'s return type, whitespace removed (`"->Result<X,String>"`, or `""` for none).
/// Comment lines are dropped first, so a signature quoted in a doc is not counted.
fn return_types(src: &str) -> Vec<String> {
    let code: String = src
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    let mut out = Vec::new();
    let mut rest = code.as_str();
    while let Some(i) = rest.find("pub async fn ") {
        let after = &rest[i..];
        let open = after.find('(').expect("a fn has parameters");
        let mut depth = 0usize;
        let mut close = open;
        for (k, c) in after[open..].char_indices() {
            match c {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        close = open + k;
                        break;
                    }
                }
                _ => {}
            }
        }
        let tail = &after[close + 1..];
        let end = [tail.find('{'), tail.find(';'), tail.find("where")]
            .into_iter()
            .flatten()
            .min()
            .expect("a signature ends");
        out.push(tail[..end].split_whitespace().collect());
        rest = &after[close + 1 + end..];
    }
    out
}

/// `Result<…, String>`, with or without the trailing comma `rustfmt` adds to a broken argument list.
fn is_stringly(return_type: &str) -> bool {
    let rt = return_type.replace(",>", ">");
    rt.starts_with("->Result<") && rt.ends_with(",String>")
}

/// `crate → (stringly, all)` over every `src/` under `sdk-conventions`.
fn census() -> BTreeMap<String, (usize, usize)> {
    let mut by_crate = BTreeMap::new();
    for entry in std::fs::read_dir(conventions()).expect("sdk-conventions reads") {
        let dir = entry.expect("a dir entry").path();
        let src = dir.join("src");
        if !src.is_dir() {
            continue;
        }
        let name = dir.file_name().unwrap().to_string_lossy().into_owned();
        let mut files = Vec::new();
        rust_files(&src, &mut files);
        let (mut stringly, mut all) = (0, 0);
        for f in files {
            for rt in return_types(&std::fs::read_to_string(&f).expect("a source reads")) {
                all += 1;
                stringly += usize::from(is_stringly(&rt));
            }
        }
        by_crate.insert(name, (stringly, all));
    }
    by_crate
}

#[test]
fn a_stringly_op_is_never_added_and_a_typed_one_lowers_its_row() {
    let census = census();
    let found: BTreeMap<&str, usize> = census
        .iter()
        .filter(|(_, (s, _))| *s > 0)
        .map(|(k, (s, _))| (k.as_str(), *s))
        .collect();
    let pinned: BTreeMap<&str, usize> = STRINGLY.iter().copied().collect();
    assert_eq!(
        found, pinned,
        "a public async op answering `Result<_, String>` appeared or was typed.\n\n\
         Typed it: lower its crate's row in STRINGLY in the same edit (delete a row at 0).\n\
         Added one: answer `entity_sdk_dispatch::op_error::OpError` instead, so the host's \
         `status` and `code` reach the verb and the window (`CR-14e-2`)."
    );
    let all: usize = census.values().map(|(_, a)| a).sum();
    assert!(
        all >= OPS_FLOOR,
        "the scan saw {all} public async ops, below the floor of {OPS_FLOOR}: it has stopped \
         seeing the tree"
    );
}

#[test]
fn the_matcher_reads_a_signature_rustfmt_broke_across_lines() {
    let src = "pub async fn a(x: u8) -> Result<(), String> {}\n\
               pub async fn b(\n    d: &D,\n    f: impl Fn(u8) -> u8,\n) -> Result<\n    Vec<(u64, \
               Vec<u8>)>,\n    String,\n> {\n}\n\
               pub async fn c(d: &D) -> Result<Answer, OpError> {}\n\
               // pub async fn quoted() -> Result<(), String> {}\n\
               pub async fn d<T>(t: T) -> Result<T, String>\nwhere\n    T: Send,\n{}\n\
               pub async fn e() {}\n";
    let rts = return_types(src);
    assert_eq!(
        rts.iter().map(|r| is_stringly(r)).collect::<Vec<_>>(),
        [true, true, false, true, false],
        "{rts:#?}"
    );
}
