// SPDX-License-Identifier: Apache-2.0
//! Initial mission quotas and RusticFS branch disk limits.

use rustic_vfs::{BranchLimits, Change};

/// Maximum concurrently open or submitted missions across the broker.
pub const MAX_OPEN_MISSIONS: usize = 16;
/// Maximum concurrently open or submitted missions held by a single non-admin subject.
pub const MAX_OPEN_MISSIONS_PER_SUBJECT: usize = 4;
/// Maximum mission records retained in memory (active + terminal history).
pub const MAX_RETAINED_MISSIONS: usize = 64;
/// Maximum changed files accepted in a single mission review/submit/diff.
pub const MAX_REVIEW_FILES: usize = 500;
/// Maximum aggregate byte size of changed files in a single mission review/submit (16 MiB).
pub const MAX_REVIEW_BYTES: u64 = 16 * 1024 * 1024;
/// Default mutation step budget when `max_steps` is omitted.
pub const DEFAULT_MISSION_STEPS: u64 = 16;
/// Hard ceiling on a single mission's mutation step budget.
pub const MAX_MISSION_STEPS: u64 = 64;
/// Maximum UTF-8 byte length of a mission name/title.
pub const MAX_MISSION_NAME_LEN: usize = 48;
/// Maximum UTF-8 byte length of a mission review comment or reconcile note.
pub const MAX_MISSION_COMMENT_LEN: usize = 256;
/// Maximum step audit entries retained in memory per mission.
pub const MAX_MISSION_STEP_LOG: usize = 16;
/// Per-mission RusticFS CoW disk quota as a percentage of total volume blocks (10%).
pub const PER_MISSION_DISK_PCT: u64 = 10;
/// Aggregate unmerged RusticFS CoW disk quota as a percentage of total volume blocks (50%).
pub const AGGREGATE_DISK_PCT: u64 = 50;

/// Quota violation returned by mission admission or review checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuotaError {
    TooManyOpenMissions { active: usize, limit: usize },
    TooManySubjectMissions { active: usize, limit: usize },
    TooManyReviewFiles { files: usize, limit: usize },
    ReviewBytesExceeded { bytes: u64, limit: u64 },
}

impl QuotaError {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TooManyOpenMissions { .. } => "max_open_missions_exceeded",
            Self::TooManySubjectMissions { .. } => "subject_open_missions_exceeded",
            Self::TooManyReviewFiles { .. } => "review_files_limit_exceeded",
            Self::ReviewBytesExceeded { .. } => "review_bytes_limit_exceeded",
        }
    }
}

/// Measured file and byte totals for a mission review set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReviewSummary {
    pub files: usize,
    pub total_bytes: u64,
}

/// Computes RusticFS per-branch (10%) and aggregate (50%) CoW block limits for a volume.
pub const fn branch_limits_for_volume(total_blocks: u64) -> BranchLimits {
    BranchLimits {
        per_branch: total_blocks.saturating_mul(PER_MISSION_DISK_PCT) / 100,
        all_branches: total_blocks.saturating_mul(AGGREGATE_DISK_PCT) / 100,
    }
}

/// Enforces global (`MAX_OPEN_MISSIONS`) and per-subject open mission caps.
pub const fn check_open_mission_quota(
    active_total: usize,
    active_for_subject: usize,
    subject_limit: usize,
) -> Result<(), QuotaError> {
    if active_total >= MAX_OPEN_MISSIONS {
        return Err(QuotaError::TooManyOpenMissions {
            active: active_total,
            limit: MAX_OPEN_MISSIONS,
        });
    }
    if active_for_subject >= subject_limit {
        return Err(QuotaError::TooManySubjectMissions {
            active: active_for_subject,
            limit: subject_limit,
        });
    }
    Ok(())
}

/// Verifies that a branch's change set fits within `MAX_REVIEW_FILES` and `MAX_REVIEW_BYTES`.
pub fn check_review_limits(changes: &[Change]) -> Result<ReviewSummary, QuotaError> {
    let files = changes.len();
    if files > MAX_REVIEW_FILES {
        return Err(QuotaError::TooManyReviewFiles {
            files,
            limit: MAX_REVIEW_FILES,
        });
    }
    let mut total_bytes = 0u64;
    for chg in changes {
        let size = chg
            .new
            .map(|v| v.size)
            .or_else(|| chg.old.map(|v| v.size))
            .unwrap_or(0);
        total_bytes = total_bytes.saturating_add(size);
        if total_bytes > MAX_REVIEW_BYTES {
            return Err(QuotaError::ReviewBytesExceeded {
                bytes: total_bytes,
                limit: MAX_REVIEW_BYTES,
            });
        }
    }
    Ok(ReviewSummary { files, total_bytes })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::string::String;
    use alloc::vec::Vec;
    use rustic_vfs::{ChangeKind, FileKind, Version};

    fn sample_change(idx: usize, size: u64) -> Change {
        Change {
            path: format!("/work/f{idx}.txt"),
            old_path: None,
            kind: ChangeKind::Added,
            file_kind: FileKind::File,
            old: None,
            new: Some(Version {
                ino: idx as u64 + 10,
                size,
                generation: 2,
            }),
        }
    }

    #[test]
    fn disk_limits_match_10_and_50_percent_of_volume() {
        let limits = branch_limits_for_volume(131_072); // 512 MiB in 4 KiB blocks
        assert_eq!(limits.per_branch, 13_107);
        assert_eq!(limits.all_branches, 65_536);
        assert_eq!(limits, BranchLimits::for_volume(131_072));
    }

    #[test]
    fn open_mission_quotas_enforce_global_and_per_subject_caps() {
        assert_eq!(check_open_mission_quota(0, 0, 4), Ok(()));
        assert_eq!(check_open_mission_quota(15, 3, 4), Ok(()));
        assert_eq!(
            check_open_mission_quota(16, 0, 16),
            Err(QuotaError::TooManyOpenMissions {
                active: 16,
                limit: 16
            })
        );
        assert_eq!(
            check_open_mission_quota(4, 4, 4),
            Err(QuotaError::TooManySubjectMissions {
                active: 4,
                limit: 4
            })
        );
    }

    #[test]
    fn review_limits_reject_excess_files_and_excess_bytes() {
        let ok: Vec<Change> = (0..MAX_REVIEW_FILES)
            .map(|i| sample_change(i, 1024))
            .collect();
        let summary = check_review_limits(&ok).unwrap();
        assert_eq!(summary.files, MAX_REVIEW_FILES);
        assert_eq!(summary.total_bytes, (MAX_REVIEW_FILES as u64) * 1024);

        let too_many: Vec<Change> = (0..=MAX_REVIEW_FILES)
            .map(|i| sample_change(i, 1))
            .collect();
        assert_eq!(
            check_review_limits(&too_many),
            Err(QuotaError::TooManyReviewFiles {
                files: MAX_REVIEW_FILES + 1,
                limit: MAX_REVIEW_FILES,
            })
        );

        let oversized = [
            Change {
                path: String::from("/work/big1.bin"),
                old_path: None,
                kind: ChangeKind::Added,
                file_kind: FileKind::File,
                old: None,
                new: Some(Version {
                    ino: 1,
                    size: MAX_REVIEW_BYTES,
                    generation: 1,
                }),
            },
            sample_change(2, 1),
        ];
        assert_eq!(
            check_review_limits(&oversized),
            Err(QuotaError::ReviewBytesExceeded {
                bytes: MAX_REVIEW_BYTES + 1,
                limit: MAX_REVIEW_BYTES,
            })
        );
    }
}
