// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` LCS line-by-line side-by-side visual diff engine for Agent Guard review.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

/// Maximum lines per side fed into the `#![no_std]` LCS diff table.
pub const MAX_DIFF_LINES: usize = 64;
/// Maximum characters retained per rendered side-by-side diff line.
pub const MAX_DIFF_LINE_LEN: usize = 120;

/// One aligned row in a side-by-side visual diff between live (`left`) and branch (`right`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SideBySideRow {
    /// `"same"`, `"del"`, `"add"`, or `"chg"`.
    pub kind: &'static str,
    /// 1-based line number in the live workspace file (`0` when blank).
    pub left_no: u64,
    /// Live workspace line text (clipped to [`MAX_DIFF_LINE_LEN`]).
    pub left: String,
    /// 1-based line number in the mission branch file (`0` when blank).
    pub right_no: u64,
    /// Mission branch line text (clipped to [`MAX_DIFF_LINE_LEN`]).
    pub right: String,
}

/// Summary statistics paired with aligned side-by-side diff rows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SideBySideDiff {
    pub rows: Vec<SideBySideRow>,
    pub added_lines: u64,
    pub removed_lines: u64,
    pub truncated: bool,
}

fn clip_diff_line(raw: &str) -> String {
    let trimmed = raw.strip_suffix('\r').unwrap_or(raw);
    let mut out = String::new();
    for ch in trimmed.chars().take(MAX_DIFF_LINE_LEN) {
        if ch == '\t' {
            out.push_str("  ");
        } else if ch.is_control() {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RawOp {
    Same(usize, usize),
    Del(usize),
    Add(usize),
}

/// Computes an exact LCS-aligned side-by-side line diff between `left_text` (live)
/// and `right_text` (branch), merging adjacent delete+insert runs into `"chg"` rows.
pub fn compute_side_by_side_diff(left_text: &str, right_text: &str) -> SideBySideDiff {
    let all_left: Vec<&str> = left_text.lines().collect();
    let all_right: Vec<&str> = right_text.lines().collect();

    let truncated = all_left.len() > MAX_DIFF_LINES || all_right.len() > MAX_DIFF_LINES;
    let left = &all_left[..all_left.len().min(MAX_DIFF_LINES)];
    let right = &all_right[..all_right.len().min(MAX_DIFF_LINES)];
    let n = left.len();
    let m = right.len();
    let stride = m + 1;

    let mut dp = vec![0u16; (n + 1) * stride];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i * stride + j] = if left[i] == right[j] {
                dp[(i + 1) * stride + (j + 1)] + 1
            } else {
                dp[(i + 1) * stride + j].max(dp[i * stride + (j + 1)])
            };
        }
    }

    let mut ops = Vec::with_capacity(n + m);
    let (mut i, mut j) = (0usize, 0usize);
    while i < n && j < m {
        if left[i] == right[j] {
            ops.push(RawOp::Same(i, j));
            i += 1;
            j += 1;
        } else if dp[(i + 1) * stride + j] >= dp[i * stride + (j + 1)] {
            ops.push(RawOp::Del(i));
            i += 1;
        } else {
            ops.push(RawOp::Add(j));
            j += 1;
        }
    }
    while i < n {
        ops.push(RawOp::Del(i));
        i += 1;
    }
    while j < m {
        ops.push(RawOp::Add(j));
        j += 1;
    }

    let mut rows = Vec::with_capacity(ops.len());
    let mut added_lines = 0u64;
    let mut removed_lines = 0u64;
    let mut idx = 0usize;
    while idx < ops.len() {
        match ops[idx] {
            RawOp::Same(li, rj) => {
                rows.push(SideBySideRow {
                    kind: "same",
                    left_no: (li + 1) as u64,
                    left: clip_diff_line(left[li]),
                    right_no: (rj + 1) as u64,
                    right: clip_diff_line(right[rj]),
                });
                idx += 1;
            }
            RawOp::Del(_) | RawOp::Add(_) => {
                let mut dels = Vec::new();
                let mut adds = Vec::new();
                while idx < ops.len() {
                    match ops[idx] {
                        RawOp::Del(li) => {
                            dels.push(li);
                            idx += 1;
                        }
                        RawOp::Add(rj) => {
                            adds.push(rj);
                            idx += 1;
                        }
                        RawOp::Same(_, _) => break,
                    }
                }
                let pairs = dels.len().max(adds.len());
                for k in 0..pairs {
                    match (dels.get(k).copied(), adds.get(k).copied()) {
                        (Some(li), Some(rj)) => {
                            removed_lines += 1;
                            added_lines += 1;
                            rows.push(SideBySideRow {
                                kind: "chg",
                                left_no: (li + 1) as u64,
                                left: clip_diff_line(left[li]),
                                right_no: (rj + 1) as u64,
                                right: clip_diff_line(right[rj]),
                            });
                        }
                        (Some(li), None) => {
                            removed_lines += 1;
                            rows.push(SideBySideRow {
                                kind: "del",
                                left_no: (li + 1) as u64,
                                left: clip_diff_line(left[li]),
                                right_no: 0,
                                right: String::new(),
                            });
                        }
                        (None, Some(rj)) => {
                            added_lines += 1;
                            rows.push(SideBySideRow {
                                kind: "add",
                                left_no: 0,
                                left: String::new(),
                                right_no: (rj + 1) as u64,
                                right: clip_diff_line(right[rj]),
                            });
                        }
                        (None, None) => {}
                    }
                }
            }
        }
    }

    if truncated {
        rows.push(SideBySideRow {
            kind: "same",
            left_no: 0,
            left: format!("... ({} total lines)", all_left.len()),
            right_no: 0,
            right: format!("... ({} total lines)", all_right.len()),
        });
    }

    SideBySideDiff {
        rows,
        added_lines,
        removed_lines,
        truncated,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn side_by_side_diff_aligns_changes_insertions_and_deletions() {
        let base = "fn main() {\n    let x = 1;\n    old_line();\n    println!(\"{x}\");\n}";
        let staged =
            "fn main() {\n    let x = 42;\n    let y = 7;\n    println!(\"{x}\");\n    done();\n}";
        let diff = compute_side_by_side_diff(base, staged);
        assert!(!diff.truncated);
        assert_eq!(diff.removed_lines, 2);
        assert_eq!(diff.added_lines, 3);
        assert_eq!(diff.rows[0].kind, "same");
        assert_eq!(diff.rows[1].kind, "chg");
        assert_eq!(diff.rows[1].left, "    let x = 1;");
        assert_eq!(diff.rows[1].right, "    let x = 42;");
        assert_eq!(diff.rows[4].kind, "add");
        assert_eq!(diff.rows[4].right, "    done();");
    }
}
