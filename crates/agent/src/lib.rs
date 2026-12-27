// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` persistent mission state machine, quotas, atomic `/var/agents/missions`
//! metadata store, boot/rollback reconciliation, and side-by-side visual diff helpers.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod diff;
pub mod limits;
pub mod mission;
pub mod reconcile;
pub mod store;

pub use diff::{
    MAX_DIFF_LINE_LEN, MAX_DIFF_LINES, SideBySideDiff, SideBySideRow, compute_side_by_side_diff,
};
pub use limits::{
    AGGREGATE_DISK_PCT, DEFAULT_MISSION_STEPS, MAX_MISSION_COMMENT_LEN, MAX_MISSION_NAME_LEN,
    MAX_MISSION_STEP_LOG, MAX_MISSION_STEPS, MAX_OPEN_MISSIONS, MAX_OPEN_MISSIONS_PER_SUBJECT,
    MAX_RETAINED_MISSIONS, MAX_REVIEW_BYTES, MAX_REVIEW_FILES, PER_MISSION_DISK_PCT, QuotaError,
    ReviewSummary, branch_limits_for_volume, check_open_mission_quota, check_review_limits,
};
pub use mission::{
    AGENTS_DIR, MISSIONS_DIR, MissionEgressPolicy, MissionError, MissionId, MissionRecord,
    MissionState, NewMissionParams, ReconcileStatus, VAR_DIR, compute_review_digest,
    mission_branch_root, mission_vfs_path, path_within_scope, sanitize_mission_comment,
    sanitize_mission_name, validate_mission_scope,
};
pub use reconcile::{
    MismatchKind, MissionMismatch, OrphanBranch, ReconcileReport, ReconcileTrigger,
    reconcile_missions,
};
pub use store::{
    LoadReport, MISSION_FORMAT_VERSION, MissionStoreFs, StoreError, load_all_missions, meta_path,
    parse_meta_filename, parse_mission, save_mission, serialize_mission, tmp_meta_path,
};
