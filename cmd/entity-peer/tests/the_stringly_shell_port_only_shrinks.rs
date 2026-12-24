//! ⭐ **`PeerData`, the shell's stringly mirror of the SDK, only shrinks** (`DESIGN-2026-12-14-b` D2,
//! `DESIGN-2026-12-14-d` §2; arch `GUIDE-SHELL-FRAMING` §8.1, `BR-14l-1`; our CR-14c-3).
//!
//! A verb is a parser over the typed SDK op a window also calls, with its answer projected to text in
//! the shell. `PeerData` is the inverted seam: every method is the SDK op again, answering pre-formatted
//! text and a `String` error, with one production implementation (`ShellBinding`). The transition moves
//! one verb at a time onto the typed op and deletes its method here; [`every_shell_verb_runs_headless`]
//! is what proves each converted verb unchanged.
//!
//! **The rule:** the trait's method count never rises above [`PEER_DATA_CEILING`]. Remove a method,
//! lower the ceiling in the same edit. When the trait is gone, nothing in `bindings/shell` names it.
//!
//! [`every_shell_verb_runs_headless`]: ./every_shell_verb_runs_headless.rs

use std::path::{Path, PathBuf};

/// Methods on `entity_shell::binding::PeerData`. **Shrink-only.** 2026-12-14: 26 (20, plus the
/// six `process_*` the `process` verb added before CR-14c-3).
const PEER_DATA_CEILING: usize = 20;

fn shell_src() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../bindings/shell/src")
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("bindings/shell/src reads") {
        let p = entry.expect("a dir entry").path();
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().is_some_and(|e| e == "rs") {
            out.push(p);
        }
    }
}

/// The method names declared in `pub trait PeerData { … }`, or `None` when no file declares it.
/// A method is a line at the trait's own indent starting `fn `, which `rustfmt` keeps however a
/// signature wraps. The body ends at the first `}` in column 0.
fn peer_data_methods(files: &[PathBuf]) -> Option<(PathBuf, Vec<String>)> {
    for f in files {
        let text = std::fs::read_to_string(f).expect("a shell source reads");
        let Some(start) = text.find("\npub trait PeerData") else {
            continue;
        };
        let body = &text[start + 1..];
        let end = body
            .find("\n}")
            .expect("the trait's body closes in column 0");
        let methods = body[..end]
            .lines()
            .filter_map(|l| l.strip_prefix("    fn "))
            .map(|l| l.split(['(', '<']).next().unwrap_or(l).trim().to_owned())
            .collect();
        return Some((f.clone(), methods));
    }
    None
}

#[test]
fn the_peer_data_port_never_grows() {
    let mut files = Vec::new();
    rust_files(&shell_src(), &mut files);
    assert!(
        files.len() > 5,
        "the scan found {} files under {}: the path moved, and a gate that reads nothing passes",
        files.len(),
        shell_src().display()
    );

    match peer_data_methods(&files) {
        Some((file, methods)) => {
            assert!(
                !methods.is_empty(),
                "`pub trait PeerData` in {} parsed to no methods: the matcher no longer fits the \
                 source, so this gate would pass on any growth. Fix the matcher.",
                file.display()
            );
            assert!(
                methods.len() <= PEER_DATA_CEILING,
                "PeerData has {} methods, ceiling {PEER_DATA_CEILING}: {methods:?}.\n\
                 A new verb calls its typed SDK op and projects the answer in the shell; it adds no \
                 PeerData method (CR-14c-3, DESIGN-2026-12-14-d §2).",
                methods.len()
            );
            assert!(
                methods.len() == PEER_DATA_CEILING,
                "PeerData shrank to {} methods: lower PEER_DATA_CEILING to {} in this edit, so the \
                 room it freed cannot be spent again.",
                methods.len(),
                methods.len()
            );
        }
        None => {
            // D2 complete, or the trait moved. Only the first passes.
            let named: Vec<_> = files
                .iter()
                .filter(|f| {
                    std::fs::read_to_string(f)
                        .expect("a shell source reads")
                        .contains("PeerData")
                })
                .collect();
            assert!(
                named.is_empty(),
                "no `pub trait PeerData` declaration found, but these files still name PeerData: \
                 {named:?}. The trait moved or changed shape; teach this scan the new carrier."
            );
        }
    }
}
