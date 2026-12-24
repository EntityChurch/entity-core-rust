//! ⛔ **One implementation of `put_entity` in all trees** (`-09-h` step 4's done-when; C3's gate,
//! widened by C5): the shell's data half, `entity_shell::PeerData`, is implemented once, by
//! `ShellBinding`. A host writes its session (`entity_shell::PeerSession` +
//! `entity_shell_port::HostPeers`) and runs `ShellBinding`; it implements neither `PeerData` nor
//! `PeerBinding` (the two halves together, implemented for every type that has both) itself. Godot
//! did, and wrote through L0, reported nothing, refused JSON, and had no `exec`, `query` or `count`
//! (A10).
//!
//! Scans every `.rs` in the workspace, `bindings/godot` (outside `default-members`) included. **Whole
//! files**: a cut at a file's first `#[cfg(test)]` hid sixteen files' production from every scanner
//! once. The match spans whitespace and newlines, so a header `rustfmt` wraps is still found. Red with
//! Godot's `impl PeerBinding for GodotPeerBinding` restored, and with an `impl PeerData for` it.
//!
//! Allowed: `entity-shell` itself (the trait, and its verbs' test stubs) and `entity-shell-port`.

use std::path::{Path, PathBuf};

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if path.is_dir() {
            if name == "target" || name.starts_with('.') || name == "node_modules" {
                continue;
            }
            rust_files(&path, out);
        } else if name.ends_with(".rs") {
            out.push(path);
        }
    }
}

/// Every `impl … PeerBinding for …` or `impl … PeerData for …` in `src`, as the text from `impl` to
/// `for`, whitespace collapsed.
fn data_half_impls(src: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut rest = src;
    while let Some(at) = rest.find("impl") {
        let tail = &rest[at..];
        let boundary_before = rest[..at]
            .chars()
            .next_back()
            .is_none_or(|c| !(c.is_alphanumeric() || c == '_'));
        let header_end = tail.find(['{', ';']).unwrap_or(tail.len());
        let header: String = tail[..header_end]
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        if boundary_before
            && (header.starts_with("impl ") || header.starts_with("impl<"))
            && header.contains(" for ")
        {
            let trait_part = header.split(" for ").next().unwrap_or("");
            if trait_part
                .split(|c: char| !(c.is_alphanumeric() || c == '_'))
                .any(|word| word == "PeerBinding" || word == "PeerData")
            {
                found.push(header);
            }
        }
        rest = &rest[at + 4..];
    }
    found
}

#[test]
fn only_entity_shell_and_entity_shell_port_implement_the_data_half() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let root = root.canonicalize().expect("workspace root");
    let mut files = Vec::new();
    rust_files(&root, &mut files);
    assert!(
        files
            .iter()
            .any(|f| f.ends_with("bindings/godot/src/shell_node.rs")),
        "the scan must reach bindings/godot, outside default-members"
    );

    let allowed = [
        root.join("bindings/shell/src"),
        root.join("bindings/shell-port/src"),
    ];
    let offenders: Vec<String> = files
        .iter()
        .filter(|f| !allowed.iter().any(|a| f.starts_with(a)))
        .filter(|f| !f.ends_with("tests/one_put_entity_implementation.rs"))
        .flat_map(|f| {
            let src = std::fs::read_to_string(f).unwrap_or_default();
            let shown = f.strip_prefix(&root).unwrap_or(f).display().to_string();
            data_half_impls(&src)
                .into_iter()
                .map(move |h| format!("{shown}: {h}"))
        })
        .collect();
    assert!(
        offenders.is_empty(),
        "a host implements the data half itself; it writes PeerSession + HostPeers and runs ShellBinding:\n{}",
        offenders.join("\n")
    );
}

#[test]
fn the_matcher_finds_every_shape_rustfmt_leaves() {
    let shapes = [
        "impl PeerBinding for GodotPeerBinding {",
        "impl<'a> PeerBinding for PeersBinding<'a> {",
        "impl<S> entity_shell::PeerBinding\n    for Wrapped<S>\nwhere\n    S: Clone,\n{",
        "impl  PeerBinding  for\n  X {}",
        "impl entity_shell::PeerData for GodotData {",
        "impl<S: Clone>\n    PeerData\n    for Mine<S>\n{",
    ];
    for s in shapes {
        assert_eq!(data_half_impls(s).len(), 1, "{s:?}");
    }
    let not = [
        "impl PeerSession for GodotSession {",
        "impl<S: PeerSession + HostPeers> PeerData for ShellBinding<S> {",
        "fn simple() { let x = 1; }",
        "// impl Foo for Bar {",
    ];
    // The second is a real impl and is found; the scan's allow-list is what admits its file.
    assert_eq!(data_half_impls(not[0]).len(), 0);
    assert_eq!(data_half_impls(not[1]).len(), 1);
    assert_eq!(data_half_impls(not[2]).len(), 0);
    assert_eq!(data_half_impls(not[3]).len(), 0);
}
