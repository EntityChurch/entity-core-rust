//! The convention SDK never names the application that first published it (entity-browser-rust
//! `DESIGN-2026-12-09-f` §3). Its records live under [`CONVENTION_NS`], a wire fact another peer
//! reads a share at, never under an app's own `APP_ID`. So in every crate under
//! `bindings/sdk-conventions/`, in production code (above a file's first `#[cfg(test)]`, the
//! layout rule every scanner here keys on):
//!
//! * `APP_ID` is never named;
//! * `entity-browser` appears only at `CONVENTION_NS`'s definition or in a type tag minted under
//!   it (`…_TYPE: &str = "app/entity-browser/…";`): a tag is a wire fact and keeps its spelling.
//!
//! browser-rust runs the same rule (`tools/convention-ns-lint.py`) from its own tree; this is the
//! copy an edit made here meets. The population is every crate in the directory, and an empty one
//! fails.
//!
//! [`CONVENTION_NS`]: entity_sdk_convention::app_paths::CONVENTION_NS

use std::path::{Path, PathBuf};

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read a source directory") {
        let path = entry.expect("a directory entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// The line with a trailing `//` comment cut, outside a string literal.
fn code_of(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_str = false;
    for i in 0..bytes.len() {
        match bytes[i] {
            b'"' if i == 0 || bytes[i - 1] != b'\\' => in_str = !in_str,
            b'/' if !in_str && bytes.get(i + 1) == Some(&b'/') => return &line[..i],
            _ => {}
        }
    }
    line
}

fn allowed(code: &str) -> bool {
    let c = code.trim();
    if c == r#"pub const CONVENTION_NS: &str = "entity-browser";"# {
        return true;
    }
    // A type tag: `[pub[(crate)]] const X_TYPE: &str = "app/entity-browser/<slug>";`
    let Some((lhs, rhs)) = c.split_once(" = ") else {
        return false;
    };
    let slug = rhs
        .strip_prefix("\"app/entity-browser/")
        .and_then(|r| r.strip_suffix("\";"));
    lhs.ends_with("_TYPE: &str")
        && slug.is_some_and(|s| {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

#[test]
fn no_convention_crate_names_an_app_in_production_code() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("bindings/sdk-conventions");
    let mut crates = 0;
    let mut files = Vec::new();
    for entry in std::fs::read_dir(root).expect("read bindings/sdk-conventions") {
        let src = entry.expect("an entry").path().join("src");
        if src.is_dir() {
            crates += 1;
            rust_files(&src, &mut files);
        }
    }
    assert!(
        crates > 0 && !files.is_empty(),
        "an empty population measures nothing"
    );

    let mut bad = Vec::new();
    for file in &files {
        let text = std::fs::read_to_string(file).expect("read a source file");
        for (n, line) in text.lines().enumerate() {
            if line.trim() == "#[cfg(test)]" {
                break;
            }
            let code = code_of(line);
            let names_app_id = code.match_indices("APP_ID").any(|(i, _)| {
                let before = code[..i].chars().next_back();
                let after = code[i + "APP_ID".len()..].chars().next();
                !before.is_some_and(|c| c.is_alphanumeric() || c == '_')
                    && !after.is_some_and(|c| c.is_alphanumeric() || c == '_')
            });
            if names_app_id || (code.contains("entity-browser") && !allowed(code)) {
                bad.push(format!(
                    "{}:{}: {}",
                    file.strip_prefix(root).unwrap_or(file).display(),
                    n + 1,
                    line.trim()
                ));
            }
        }
    }
    assert!(
        bad.is_empty(),
        "the convention SDK names an app; use CONVENTION_NS, or mint a `…_TYPE` tag under it:\n{}",
        bad.join("\n")
    );
}

#[test]
fn the_matcher_refuses_what_it_should() {
    assert!(allowed(
        r#"pub(crate) const MEMBER_TYPE: &str = "app/entity-browser/folder-member";"#
    ));
    assert!(allowed(
        r#"    pub const CONVENTION_NS: &str = "entity-browser";"#
    ));
    assert!(!allowed(
        r#"let p = format!("/{me}/app/entity-browser/settings");"#
    ));
    assert!(!allowed(r#"const X: &str = "app/entity-browser/x";"#));
    assert!(!allowed(r#"const X_TYPE: &str = "app/entity-browser/";"#));
    assert_eq!(code_of(r#"let a = "//x"; // c"#), r#"let a = "//x"; "#);
}
