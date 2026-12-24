//! ⛔ **EVERY SOURCE SCAN READS A FILE'S PRODUCTION PART AS EVERYTHING ABOVE ITS
//! FIRST `#[cfg(test)]` — SO NOTHING OF PRODUCTION MAY SIT BELOW IT.**
//!
//! Thirteen gates here (`issuance_record_sites.rs`, `signature_bind_sites.rs`,
//! `floor_constructor_sites.rs`, `liveness_is_not_validity.rs`, …) cut each
//! file at its first `#[cfg(test)]`. Measured 2026-12-07: sixteen files put a
//! test item (`mod tests;`, a test-only `use` or method, an inline module)
//! near the top, and the production code below it was invisible to every one
//! of them: 1,810 lines of `extensions/compute/src/lib.rs`, ATTESTATION's
//! `verify_attestation_signature` calls, `stamp_policy_entry`'s encoder. A
//! site there could appear, move or vanish with every gate green: a gate that
//! cannot see a region passes rather than fails.
//!
//! The rule, so the cut is sound: the first `#[cfg(test)]` stands at column 0,
//! and every top-level item after it carries a `cfg(test)` attribute. A
//! test-only method goes in a `#[cfg(test)] impl` at the file's end, a test
//! module's declaration last.

use std::path::{Path, PathBuf};

#[test]
fn nothing_of_production_sits_below_a_files_first_cfg_test() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    for dir in ["core", "extensions", "cmd", "bindings"] {
        collect_rs(&root.join(dir), &mut files);
    }
    assert!(files.len() > 100, "the scan stopped looking at the tree");
    let mut offenders = Vec::new();
    for path in files {
        let src = std::fs::read_to_string(&path).unwrap_or_default();
        let Some(first) = src.find("#[cfg(test)]") else {
            continue;
        };
        let rel = path
            .strip_prefix(&root)
            .unwrap_or(&path)
            .display()
            .to_string();
        // The cut is where the scanners make it, a raw `find`: a comment that
        // mentions the attribute cuts there too, and is harmless; an indented
        // attribute (a test-only method) cuts mid-`impl`, and is not.
        let line_start = src[..first].rfind('\n').map_or(0, |i| i + 1);
        let cut_line = src[line_start..].lines().next().unwrap_or_default();
        if line_start != first && !cut_line.trim_start().starts_with("//") {
            offenders.push(format!(
                "{rel}: the first `#[cfg(test)]` is indented (inside an item)"
            ));
            continue;
        }
        let mut attrs = String::new();
        let mut in_test_body = false;
        for line in src[line_start..].lines() {
            if in_test_body {
                in_test_body = line != "}";
                continue;
            }
            if line.is_empty()
                || line.starts_with(char::is_whitespace)
                || line.starts_with("//")
                || line.starts_with('}')
                || line.starts_with(')')
                || line.starts_with(']')
            {
                continue;
            }
            if line.starts_with("#[") {
                attrs.push_str(line);
                continue;
            }
            if attrs.contains("cfg(test") || attrs.contains("cfg(all(test") {
                in_test_body = line.trim_end().ends_with('{');
            } else {
                offenders.push(format!("{rel}: `{line}` below the first `#[cfg(test)]`"));
            }
            attrs.clear();
        }
    }
    assert!(
        offenders.is_empty(),
        "production code below a file's first `#[cfg(test)]` is invisible to every \
         source-scan gate. Move the test item to the file's end:\n{}",
        offenders.join("\n")
    );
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
