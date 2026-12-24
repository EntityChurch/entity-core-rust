//! ⛔ **A row that needs the OS to refuse runs as a process the OS refuses.** `make test` runs as
//! root in its container, and root reads a mode-000 file and writes a mode-555 directory, so a
//! row that only `chmod`s its fixture passes vacuously there — one of ours skipped its EACCES arm
//! whenever privileged and never ran in the gate (2026-12-14). Every source file that sets a
//! refusing mode through `set_permissions` must also call `as_nobody(`, which re-runs the row as
//! uid 65534 when root and fails rather than skip. The signature is `0o000`, a mode only root
//! reads: `0o555` alone is also a production mode (RUNNER's presented executable), and every
//! refusal row that uses it here uses `0o000` beside it.
//!
//! The scan is the whole repository's `.rs` files, so a new crate's row is in it from its first
//! line. `TESTING-AND-EVIDENCE.md`: *a refusal row run as root passes vacuously*.

use std::path::{Path, PathBuf};

fn rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        let name = e.file_name();
        if name == "target" || name == ".git" || name == "node_modules" {
            continue;
        }
        if p.is_dir() {
            rs_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

#[test]
fn every_refusing_mode_fixture_drops_privilege() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    rs_files(&repo, &mut files);
    assert!(files.len() > 100, "the scan reached the repository");
    let this = file!().rsplit('/').next().unwrap();
    let mut setting = 0;
    let offenders: Vec<String> = files
        .iter()
        .filter(|p| !p.ends_with(this))
        .filter_map(|p| {
            let s = std::fs::read_to_string(p).ok()?;
            let refuses = s.contains("set_permissions") && s.contains("0o000");
            if !refuses {
                return None;
            }
            setting += 1;
            (!s.contains("as_nobody(")).then(|| p.display().to_string())
        })
        .collect();
    assert!(
        setting >= 3,
        "the scan sees the refusal rows it was written for ({setting})"
    );
    assert!(
        offenders.is_empty(),
        "a row sets a refusing mode and never drops privilege; as root it measures nothing: {offenders:?}"
    );
}
