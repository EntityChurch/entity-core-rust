//! ⛔ **AN OWNER IS THE REQUEST'S AUTHOR, NEVER THE CONNECTION THAT CARRIED IT** (`-13-i` R-13i-5).
//!
//! `HandlerContext::session_peer_id` is the peer at the other end of the **connection** — over a relay
//! (`EXTENSION-RELAY` §2.2) the relay, not whoever signed the request. `host/process` recorded it as a
//! process's `owner` and `host/workload` as an instance's (process §4.6 and workload §3.5 match later
//! requests against that owner), so a relayed request made the relay the owner and refused the person.
//! Both read it because the second copied the first. The rule's one function is
//! `HandlerContext::author_peer_id`.
//!
//! [`CONNECTION_READERS`] is every production read of `.session_peer_id`, each saying why **the
//! connection** is what it means. **A new one fails the build**: a site naming a caller reads
//! `author_peer_id`. Builder calls (`.session_peer_id(…)`) set the value and are not counted.
//!
//! ⚠ **What this does not see:** a site that names the caller from something else connection-shaped
//! (a transport address, `remote_peer_id` off a link). Review catches that, not this scan.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// `file → (reads of .session_peer_id, why the connection is what this site means)`.
const CONNECTION_READERS: &[(&str, usize, &str)] = &[
    (
        "core/handler/src/lib.rs",
        2,
        "`HandlerContextBuilder`: the builder stores the value and moves it into the context. \
         It names nobody.",
    ),
    (
        "extensions/network/src/lib.rs",
        2,
        "`observe-address` and `check-reachability` rate-limit per requester (§6.7.2, §6.7.4): \
         an amplifier is limited per CONNECTION, which is what spends the bandwidth.",
    ),
    (
        "extensions/relay/src/handler.rs",
        1,
        "RELAY §2.2 `put_by`: the placer is the connecting peer, not the wire author, by the \
         specification's own words.",
    ),
    (
        "extensions/revision/src/lib.rs",
        1,
        "a sub-dispatch's context copies its parent's: it carries the value on, naming nobody.",
    ),
    (
        "extensions/signaling/src/handler.rs",
        2,
        "a log line names the connection a signaling message arrived on.",
    ),
];

/// The scan's floor: a scan that finds nothing reports clean.
const READERS_FLOOR: usize = 8;

#[test]
fn every_reader_of_the_connections_peer_means_the_connection() {
    let found = scan(connection_reads);
    let pinned = pinned(CONNECTION_READERS);
    assert_eq!(
        found, pinned,
        "a read of `HandlerContext::session_peer_id` appeared, moved or vanished.\n\n\
         It is the CONNECTION's peer — over a relay, the relay. A site naming who asked (an \
         owner, a requester whose later requests are matched, a record's author) reads \
         `HandlerContext::author_peer_id` instead. A site that truly means the connection says \
         why here.\n\nfound: {found:#?}\npinned: {pinned:#?}"
    );
    let total: usize = found.values().sum();
    assert!(
        total >= READERS_FLOOR,
        "the scan matched {total} reads, below the floor of {READERS_FLOOR} — it has stopped \
         seeing the tree"
    );
}

#[test]
fn the_matcher_counts_a_read_and_not_a_builder_call() {
    assert_eq!(connection_reads("let a = ctx.session_peer_id.clone();"), 1);
    assert_eq!(
        connection_reads("match ctx\n    .session_peer_id\n    .as_deref()"),
        1
    );
    assert_eq!(connection_reads("builder.session_peer_id(sp)"), 0);
    assert_eq!(connection_reads("builder.session_peer_id (sp)"), 0);
    assert_eq!(connection_reads("ctx.author_peer_id(lookup)"), 0);
}

/// Reads of `.session_peer_id` — a field access, never the builder method.
fn connection_reads(src: &str) -> usize {
    src.match_indices(".session_peer_id")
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
