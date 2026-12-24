//! A line diff of two texts, for showing a person what differs between two
//! versions of one file (`B-136`). Pure: no DOM, no tree.
//!
//! ⚠ **For reading, never for merging.** This tells a person which lines
//! differ so they can choose a version. It does not produce merged bytes: a
//! merge of a file's content is the revision extension's handler hook
//! (`EXTENSION-REVISION` §5.3, arch `A-145`), and a merged file that its app
//! cannot open is the failure that road has to rule out.
//!
//! The common prefix and suffix are trimmed first, so the quadratic LCS runs
//! only over the changed middle. That middle is capped ([`MAX_CELLS`]), and
//! past the cap the answer is `None` (*too large to compare*), never a slow tab.

/// One line, and which side has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Line {
    Same(String),
    /// Only in *mine*.
    Mine(String),
    /// Only in *theirs*.
    Theirs(String),
}

/// What a renderer draws: a line, or a run of unchanged lines folded away.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Row {
    Line(Line),
    Skipped(usize),
}

/// The LCS table's size cap for the changed middle: 4M cells is about 2000 ×
/// 2000 lines, 16 MB of `u32`, and well under a second.
pub(crate) const MAX_CELLS: usize = 4_000_000;

/// Diff `mine` against `theirs`, line by line. `None` when the changed middle
/// is past [`MAX_CELLS`].
pub fn diff(mine: &str, theirs: &str) -> Option<Vec<Line>> {
    let a: Vec<&str> = mine.lines().collect();
    let b: Vec<&str> = theirs.lines().collect();
    let prefix = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
    let suffix = a[prefix..]
        .iter()
        .rev()
        .zip(b[prefix..].iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    let (am, bm) = (&a[prefix..a.len() - suffix], &b[prefix..b.len() - suffix]);
    if (am.len() + 1).saturating_mul(bm.len() + 1) > MAX_CELLS {
        return None;
    }
    let mut out: Vec<Line> = a[..prefix]
        .iter()
        .map(|l| Line::Same(l.to_string()))
        .collect();
    // lcs[i][j] = LCS length of am[i..] and bm[j..].
    let w = bm.len() + 1;
    let mut lcs = vec![0u32; (am.len() + 1) * w];
    for i in (0..am.len()).rev() {
        for j in (0..bm.len()).rev() {
            lcs[i * w + j] = if am[i] == bm[j] {
                lcs[(i + 1) * w + j + 1] + 1
            } else {
                lcs[(i + 1) * w + j].max(lcs[i * w + j + 1])
            };
        }
    }
    let (mut i, mut j) = (0, 0);
    while i < am.len() || j < bm.len() {
        if i < am.len() && j < bm.len() && am[i] == bm[j] {
            out.push(Line::Same(am[i].to_string()));
            i += 1;
            j += 1;
        } else if j < bm.len() && (i == am.len() || lcs[i * w + j + 1] >= lcs[(i + 1) * w + j]) {
            out.push(Line::Theirs(bm[j].to_string()));
            j += 1;
        } else {
            out.push(Line::Mine(am[i].to_string()));
            i += 1;
        }
    }
    out.extend(
        a[a.len() - suffix..]
            .iter()
            .map(|l| Line::Same(l.to_string())),
    );
    Some(out)
}

/// Fold every run of unchanged lines longer than `2 × context` down to
/// `context` lines either side of a change (a leading or trailing run keeps
/// only the side that touches a change).
pub fn collapse(lines: Vec<Line>, context: usize) -> Vec<Row> {
    let mut out = Vec::new();
    let mut run: Vec<Line> = Vec::new();
    let flush = |run: &mut Vec<Line>, out: &mut Vec<Row>, at_start: bool, at_end: bool| {
        let keep_head = if at_start { 0 } else { context };
        let keep_tail = if at_end { 0 } else { context };
        if run.len() > keep_head + keep_tail {
            let n = run.len() - keep_head - keep_tail;
            let tail = run.split_off(run.len() - keep_tail);
            run.truncate(keep_head);
            out.extend(run.drain(..).map(Row::Line));
            out.push(Row::Skipped(n));
            out.extend(tail.into_iter().map(Row::Line));
        } else {
            out.extend(run.drain(..).map(Row::Line));
        }
    };
    let mut at_start = true;
    for line in lines {
        if matches!(line, Line::Same(_)) {
            run.push(line);
        } else {
            flush(&mut run, &mut out, at_start, false);
            at_start = false;
            out.push(Row::Line(line));
        }
    }
    if !at_start {
        flush(&mut run, &mut out, false, true);
    } else {
        // No change at all: nothing to show but the count.
        if !run.is_empty() {
            out.push(Row::Skipped(run.len()));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(x: &str) -> Line {
        Line::Same(x.into())
    }
    fn m(x: &str) -> Line {
        Line::Mine(x.into())
    }
    fn t(x: &str) -> Line {
        Line::Theirs(x.into())
    }

    #[test]
    fn a_changed_line_is_one_out_and_one_in() {
        assert_eq!(
            diff("a\nb\nc", "a\nB\nc").unwrap(),
            vec![s("a"), t("B"), m("b"), s("c")]
        );
    }

    #[test]
    fn additions_and_removals_on_either_side() {
        assert_eq!(
            diff("a\nc", "a\nb\nc").unwrap(),
            vec![s("a"), t("b"), s("c")]
        );
        assert_eq!(
            diff("a\nb\nc", "a\nc").unwrap(),
            vec![s("a"), m("b"), s("c")]
        );
        assert_eq!(diff("", "x").unwrap(), vec![t("x")]);
        assert_eq!(diff("x", "").unwrap(), vec![m("x")]);
        assert_eq!(diff("same", "same").unwrap(), vec![s("same")]);
    }

    #[test]
    fn every_line_of_both_sides_appears_once_in_order() {
        let (a, b) = ("1\n2\n3\n4\n5\n6", "1\n3\nx\n4\n6\n7");
        let d = diff(a, b).unwrap();
        let mine: Vec<&str> = d
            .iter()
            .filter_map(|l| match l {
                Line::Same(x) | Line::Mine(x) => Some(x.as_str()),
                _ => None,
            })
            .collect();
        let theirs: Vec<&str> = d
            .iter()
            .filter_map(|l| match l {
                Line::Same(x) | Line::Theirs(x) => Some(x.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(mine, a.lines().collect::<Vec<_>>());
        assert_eq!(theirs, b.lines().collect::<Vec<_>>());
        assert_eq!(
            d.iter().filter(|l| matches!(l, Line::Same(_))).count(),
            4,
            "1,3,4,6 is the longest common run"
        );
    }

    #[test]
    fn past_the_cap_the_answer_is_too_large_not_slow() {
        let a: String = (0..3000).map(|i| format!("a{i}\n")).collect();
        let b: String = (0..3000).map(|i| format!("b{i}\n")).collect();
        assert!(diff(&a, &b).is_none());
        // A large file with a small change trims to a tiny middle and diffs.
        let c = a.replacen("a1500\n", "changed\n", 1);
        assert_eq!(
            diff(&a, &c)
                .unwrap()
                .iter()
                .filter(|l| !matches!(l, Line::Same(_)))
                .count(),
            2
        );
    }

    #[test]
    fn unchanged_runs_fold_to_their_context() {
        let a: String = (0..20).map(|i| format!("{i}\n")).collect();
        let b = a.replacen("10\n", "ten\n", 1);
        let rows = collapse(diff(&a, &b).unwrap(), 2);
        assert_eq!(
            rows.first(),
            Some(&Row::Skipped(8)),
            "0..=7 fold, 8 and 9 stay"
        );
        assert_eq!(
            rows.last(),
            Some(&Row::Skipped(7)),
            "11 and 12 stay, 13..=19 fold"
        );
        assert_eq!(rows.iter().filter(|r| matches!(r, Row::Line(_))).count(), 6);
        assert_eq!(
            collapse(diff("x\ny", "x\ny").unwrap(), 2),
            vec![Row::Skipped(2)]
        );
    }
}
