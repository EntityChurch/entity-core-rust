//! **What changed between two versions** (§2.2): by path, from the two bundles, so every reader computes
//! the same answer from the versions alone; and, for one file, which lines.
//!
//! A version is a file bundle, so a change is a path whose entry differs: added, removed, or changed (its
//! bytes, its executable bit, or what kind of entry it is). Nothing is read here: the caller hands two
//! [`VersionFiles`] it read from wherever the versions are ([`crate::bundle::version_files_in`]).

use std::collections::BTreeMap;

use entity_local_files::BundleEntry;

use crate::bundle::VersionFiles;

/// One path's change from one version to the next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    Added(BundleEntry),
    Removed(BundleEntry),
    Changed { from: BundleEntry, to: BundleEntry },
}

/// **Every path whose entry differs from `from` to `to`**, in path order. An empty map: the two versions
/// hold the same files (their bundle names are equal), whatever their histories.
pub fn between(from: &VersionFiles, to: &VersionFiles) -> BTreeMap<String, Change> {
    let mut out = BTreeMap::new();
    if from.bundle == to.bundle {
        return out;
    }
    for (rel, a) in &from.entries {
        match to.entries.get(rel) {
            None => {
                out.insert(rel.clone(), Change::Removed(a.clone()));
            }
            Some(b) if b != a => {
                out.insert(
                    rel.clone(),
                    Change::Changed {
                        from: a.clone(),
                        to: b.clone(),
                    },
                );
            }
            Some(_) => {}
        }
    }
    for (rel, b) in &to.entries {
        if !from.entries.contains_key(rel) {
            out.insert(rel.clone(), Change::Added(b.clone()));
        }
    }
    out
}

/// One line of a text diff.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Line<'a> {
    Same(&'a str),
    Removed(&'a str),
    Added(&'a str),
}

/// The most edits [`lines`] looks for before it answers [`TooDifferent`]. Work grows with the edits times
/// the length and memory with the edits squared (≤ 16 MiB here), never with the length alone, so a long
/// file with a small change is cheap.
pub const MAX_EDITS: usize = 2_000;

/// Two texts further apart than [`MAX_EDITS`] lines: shown whole, not compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TooDifferent;

/// **The lines of `to` against the lines of `from`**, a shortest edit script (Myers, O((N+M)·D)): each
/// line of either text once, in order, as kept, removed or added.
pub fn lines<'a>(from: &'a str, to: &'a str) -> Result<Vec<Line<'a>>, TooDifferent> {
    let a: Vec<&str> = from.lines().collect();
    let b: Vec<&str> = to.lines().collect();
    let (n, m) = (a.len() as isize, b.len() as isize);
    let max = (n + m) as usize;
    let offset = max as isize + 1;
    let mut v = vec![0isize; 2 * max + 3];
    // `trace[d]`: the frontier before step `d`, diagonals `-d-1..=d+1` only (what step `d` reads).
    let mut trace: Vec<Vec<i32>> = Vec::new();
    let mut found = None;
    for d in 0..=max.min(MAX_EDITS) as isize {
        let lo = (offset - d - 1) as usize;
        trace.push(
            v[lo..=lo + 2 * d as usize + 2]
                .iter()
                .map(|&x| x as i32)
                .collect(),
        );
        let mut k = -d;
        while k <= d {
            let i = (k + offset) as usize;
            let mut x = if k == -d || (k != d && v[i - 1] < v[i + 1]) {
                v[i + 1]
            } else {
                v[i - 1] + 1
            };
            let mut y = x - k;
            while x < n && y < m && a[x as usize] == b[y as usize] {
                x += 1;
                y += 1;
            }
            v[i] = x;
            if x >= n && y >= m {
                found = Some(d);
                break;
            }
            k += 2;
        }
        if found.is_some() {
            break;
        }
    }
    let Some(depth) = found else {
        return Err(TooDifferent);
    };

    // Walk back through the saved frontiers, from the end to the start.
    let mut out = Vec::with_capacity((n + m) as usize);
    let (mut x, mut y) = (n, m);
    for d in (1..=depth).rev() {
        let frontier = &trace[d as usize];
        let at = |k: isize| frontier[(k + d + 1) as usize] as isize;
        let k = x - y;
        let prev_k = if k == -d || (k != d && at(k - 1) < at(k + 1)) {
            k + 1
        } else {
            k - 1
        };
        let prev_x = at(prev_k);
        let prev_y = prev_x - prev_k;
        while x > prev_x && y > prev_y {
            x -= 1;
            y -= 1;
            out.push(Line::Same(a[x as usize]));
        }
        if x == prev_x {
            y -= 1;
            out.push(Line::Added(b[y as usize]));
        } else {
            x -= 1;
            out.push(Line::Removed(a[x as usize]));
        }
    }
    while x > 0 && y > 0 {
        x -= 1;
        y -= 1;
        out.push(Line::Same(a[x as usize]));
    }
    out.reverse();
    Ok(out)
}

/// **A unified diff of one file**, `from` (absent when added) to `to` (absent when removed): every line
/// once, `-` removed, `+` added, ` ` kept, as a `diff` highlighter colours them.
pub fn unified(from: Option<&str>, to: Option<&str>) -> Result<String, TooDifferent> {
    let mut out = String::new();
    for l in lines(from.unwrap_or(""), to.unwrap_or(""))? {
        let (mark, text) = match l {
            Line::Same(t) => (' ', t),
            Line::Removed(t) => ('-', t),
            Line::Added(t) => ('+', t),
        };
        out.push(mark);
        out.push_str(text);
        out.push('\n');
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn render(d: &[Line]) -> String {
        d.iter()
            .map(|l| match l {
                Line::Same(s) => format!(" {s}"),
                Line::Removed(s) => format!("-{s}"),
                Line::Added(s) => format!("+{s}"),
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn a_changed_line_is_one_removed_and_one_added_and_the_rest_is_kept() {
        let d = lines("a\nb\nc\nd\n", "a\nB\nc\nd\ne\n").unwrap();
        assert_eq!(render(&d), " a\n-b\n+B\n c\n d\n+e");
    }

    #[test]
    fn every_line_of_both_texts_appears_once_in_order() {
        let (from, to) = ("x\ny\nz\nx\ny\n", "y\nx\nz\nz\ny\nq\n");
        let d = lines(from, to).unwrap();
        let kept_or_removed: Vec<&str> = d
            .iter()
            .filter_map(|l| match l {
                Line::Same(s) | Line::Removed(s) => Some(*s),
                _ => None,
            })
            .collect();
        let kept_or_added: Vec<&str> = d
            .iter()
            .filter_map(|l| match l {
                Line::Same(s) | Line::Added(s) => Some(*s),
                _ => None,
            })
            .collect();
        assert_eq!(kept_or_removed, from.lines().collect::<Vec<_>>());
        assert_eq!(kept_or_added, to.lines().collect::<Vec<_>>());
    }

    #[test]
    fn a_change_is_every_line_once_marked_kept_removed_or_added() {
        assert_eq!(
            unified(Some("a\nb\nc\n"), Some("a\nB\nc\n")).unwrap(),
            " a\n-b\n+B\n c\n"
        );
        assert_eq!(unified(None, Some("new\n")).unwrap(), "+new\n");
        assert_eq!(unified(Some("gone\n"), None).unwrap(), "-gone\n");
    }

    #[test]
    fn empty_texts_and_identical_texts_have_no_edits() {
        assert_eq!(lines("", "").unwrap(), vec![]);
        assert_eq!(lines("", "a\n").unwrap(), vec![Line::Added("a")]);
        assert_eq!(lines("a\n", "").unwrap(), vec![Line::Removed("a")]);
        assert!(lines("a\nb\n", "a\nb\n")
            .unwrap()
            .iter()
            .all(|l| matches!(l, Line::Same(_))));
    }

    #[test]
    fn two_texts_with_nothing_in_common_past_the_bound_are_too_different() {
        let from: String = (0..MAX_EDITS).map(|i| format!("a{i}\n")).collect();
        let to: String = (0..MAX_EDITS).map(|i| format!("b{i}\n")).collect();
        assert_eq!(lines(&from, &to), Err(TooDifferent));
        // A long text with one change is cheap: the work is the edits, not the length.
        let long: String = (0..50_000).map(|i| format!("l{i}\n")).collect();
        let edited = long.replacen("l25000\n", "changed\n", 1);
        let d = lines(&long, &edited).unwrap();
        assert_eq!(d.iter().filter(|l| !matches!(l, Line::Same(_))).count(), 2);
    }
}
