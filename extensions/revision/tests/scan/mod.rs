//! The production scan the revision crate's site gates share (`parent_reader_sites.rs`,
//! `merge_rule_reader_sites.rs`): which files under `src/` are production, which `fn` a token is
//! in, and a small lexer that reads `rustfmt`'s output.
//!
//! ⚠ **The production cut is per item, never at a file's first `#[cfg(test)]`**: an item carrying
//! that attribute is skipped by brace matching, and the scan resumes after it. A cut at the first
//! one once hid sixteen files' production from every scanner (`TESTING-AND-EVIDENCE.md`). Each
//! gate's liveness is its own positive control, not a count.

#![allow(dead_code)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// `src/`, and every production `.rs` file under it, sorted: recursive, less a file mounted as
/// `#[cfg(test)] mod name;` and a file that opens `#![cfg(test)]`. Asserts the scan sees the
/// crate and a module in a directory.
pub fn production_files() -> (PathBuf, Vec<PathBuf>) {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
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
    (src, files)
}

/// The file's first tokens are `#![cfg(test)]`: comments and doc comments aside, nothing before.
pub fn opens_cfg_test(text: &str) -> bool {
    let toks = lex(text);
    let want = ["#", "!", "[", "cfg", "(", "test", ")", "]"];
    want.iter()
        .enumerate()
        .all(|(k, w)| toks.get(k).is_some_and(|(t, _)| t == w))
}

/// Every `(fn, line)`, the innermost named `fn`, whose production body holds a token at which
/// `is_site` holds; once per `fn`, at its first. An item under `#[cfg(test)]` is skipped and the
/// scan resumes after it.
pub fn fn_sites(
    text: &str,
    is_site: impl Fn(&[(String, usize)], usize) -> bool,
) -> Vec<(String, usize)> {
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
            _ if is_site(&toks, i) => record(&mut out, &fns, line),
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

/// A small Rust lexer: identifiers and single punctuation characters; a string (plain, byte or
/// raw) is ONE token, [`string_token`] of its body as written; char literals and comments are
/// dropped. Lifetimes (`'a`) are kept apart from chars.
pub fn lex(text: &str) -> Vec<(String, usize)> {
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
            let at = line;
            loop {
                if i >= n {
                    break;
                }
                if b[i] == '"' && (0..hashes).all(|k| i + 1 + k < n && b[i + 1 + k] == '#') {
                    out.push((string_token(&b[body..i]), at));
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
            let (s, at) = (i, line);
            while i < n && b[i] != '"' {
                if b[i] == '\\' {
                    i += 1;
                }
                if i < n && b[i] == '\n' {
                    line += 1;
                }
                i += 1;
            }
            out.push((string_token(&b[s..i.min(n)]), at));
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

/// A string literal's token: `"` and its body as written, escapes unread — a gate matches the
/// spelling, and no identifier begins with `"`.
fn string_token(body: &[char]) -> String {
    std::iter::once('"').chain(body.iter().copied()).collect()
}
