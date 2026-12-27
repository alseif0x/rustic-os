// SPDX-License-Identifier: Apache-2.0
//! Persistent mission diffing, live `Stat.generation` conflict detection, and side-by-side
//! review payload formatting for `mission.diff` and Agent Guard.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_rbus::{CallRequest, RBusError, Value};
use rustic_sdk::vfs::{Change, ChangeKind, Conflict, ConflictReason, FileKind, VfsError};

use crate::engine::{
    BrokerEngine, BrokerFs, CallerContext, ExecFailure, ExecSuccess, map_vfs_error,
};
use crate::mission::{
    MissionRecord, check_review_limits, compute_review_digest, compute_side_by_side_diff,
    map_quota_error, mission_vfs_path,
};

/// Maximum file byte length read into memory for line-by-line side-by-side diff preview.
const MAX_PREVIEW_FILE_BYTES: u64 = 64 * 1024;

pub(crate) const fn change_kind_str(kind: ChangeKind) -> &'static str {
    match kind {
        ChangeKind::Added => "added",
        ChangeKind::Removed => "deleted",
        ChangeKind::Modified => "modified",
        ChangeKind::Moved { .. } => "moved",
    }
}

pub(crate) const fn conflict_reason_str(reason: ConflictReason) -> &'static str {
    match reason {
        ConflictReason::BothChanged => "both_changed",
        ConflictReason::NameTaken => "name_taken",
        ConflictReason::FolderMoved => "folder_moved",
        ConflictReason::FolderMissing => "folder_missing",
        ConflictReason::FolderNotEmpty => "folder_not_empty",
        ConflictReason::OutsideScope => "outside_scope",
        ConflictReason::ScopeMoved => "scope_moved",
    }
}

/// Formats RusticFS merge/undo conflicts into structured RBus values.
pub(crate) fn encode_conflicts(conflicts: &[Conflict]) -> Vec<Value> {
    conflicts
        .iter()
        .map(|c| {
            Value::Map(vec![
                (String::from("path"), Value::Str(c.path.clone())),
                (
                    String::from("reason"),
                    Value::Str(String::from(conflict_reason_str(c.reason))),
                ),
            ])
        })
        .collect()
}

/// Checks whether `change` conflicts with the current live tree using real `Stat.generation`
/// and inode metadata. Returns `(is_conflict, base_version, live_version)`.
pub(crate) fn check_change_live_conflict<F: BrokerFs>(
    fs: &mut F,
    change: &Change,
) -> (bool, u64, u64) {
    let base_ver = change.old.map_or(0, |v| v.generation);
    match change.kind {
        ChangeKind::Added => match fs.stat(&change.path) {
            Ok(live) => (true, 0, live.generation),
            Err(VfsError::NotFound) => (false, 0, 0),
            Err(_) => (true, 0, 0),
        },
        ChangeKind::Modified | ChangeKind::Removed => {
            let Some(old) = change.old else {
                return (false, 0, 0);
            };
            match fs.stat(&change.path) {
                Ok(live) => {
                    let conflict = live.ino != old.ino
                        || live.generation != old.generation
                        || live.size != old.size;
                    (conflict, old.generation, live.generation)
                }
                Err(VfsError::NotFound) => (true, old.generation, 0),
                Err(_) => (true, old.generation, 0),
            }
        }
        ChangeKind::Moved { .. } => {
            let old_path = change.old_path.as_deref().unwrap_or(&change.path);
            let old_conflict = match (change.old, fs.stat(old_path)) {
                (Some(old), Ok(live)) => {
                    live.ino != old.ino
                        || live.generation != old.generation
                        || live.size != old.size
                }
                (Some(_), Err(_)) => true,
                (None, _) => false,
            };
            let dest_stat = fs.stat(&change.path).ok();
            let dest_conflict = old_path != change.path && dest_stat.is_some();
            (
                old_conflict || dest_conflict,
                base_ver,
                dest_stat.map_or(0, |s| s.generation),
            )
        }
    }
}

/// Returns `(changes_count, conflicts_count)` for an active or suspended mission.
pub(crate) fn mission_change_counts<F: BrokerFs>(
    fs: &mut F,
    mission: &MissionRecord,
) -> (u64, u64) {
    if !matches!(
        mission.state,
        rustic_agent::MissionState::Open
            | rustic_agent::MissionState::Submitted { .. }
            | rustic_agent::MissionState::Suspended
    ) {
        return (0, 0);
    }
    let Ok(changes) = fs.branch_changes(mission.branch_id) else {
        return (0, 0);
    };
    let mut conflicts = 0u64;
    for chg in &changes {
        if check_change_live_conflict(fs, chg).0 {
            conflicts += 1;
        }
    }
    (changes.len() as u64, conflicts)
}

fn read_preview_text<F: BrokerFs>(fs: &mut F, path: &str) -> String {
    match fs.stat(path) {
        Ok(st) if st.kind == FileKind::File && st.size <= MAX_PREVIEW_FILE_BYTES => {
            match fs.read_file(path) {
                Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
                Err(_) => String::new(),
            }
        }
        Ok(st) if st.kind == FileKind::File => {
            format!("<file too large for preview: {} bytes>", st.size)
        }
        _ => String::new(),
    }
}

impl<F: BrokerFs> BrokerEngine<F> {
    pub(crate) fn exec_mission_diff(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let mission = self
            .missions
            .resolve_request_target(req, caller.subject, caller.is_admin)
            .ok_or_else(|| ExecFailure::with_detail(RBusError::NotFound, "mission_not_found"))?
            .clone();
        if !caller.is_admin && mission.owner() != caller.subject {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "mission_subject_mismatch",
            ));
        }

        let changes = match self.fs.branch_changes(mission.branch_id) {
            Ok(list) => list,
            Err(VfsError::NotFound)
                if matches!(
                    mission.state,
                    rustic_agent::MissionState::Discarded | rustic_agent::MissionState::Undone
                ) =>
            {
                Vec::new()
            }
            Err(err) => return Err(ExecFailure::from_err(map_vfs_error(err))),
        };
        let summary = check_review_limits(&changes)
            .map_err(|err| ExecFailure::with_detail(map_quota_error(err), err.as_str()))?;
        let branch_gen = self
            .fs
            .branch_info(mission.branch_id)
            .map_or(0, |st| st.info.generation);
        let digest = mission.review_digest.clone().unwrap_or_else(|| {
            compute_review_digest(mission.branch_id, &mission.scope, branch_gen, &changes)
        });

        let mut total_conflicts = 0u64;
        let mut files = Vec::with_capacity(changes.len());
        for chg in &changes {
            let (conflict, base_version, live_version) =
                check_change_live_conflict(&mut self.fs, chg);
            if conflict {
                total_conflicts += 1;
            }
            let live_path = chg.old_path.as_deref().unwrap_or(&chg.path);
            let live_text = if matches!(chg.kind, ChangeKind::Added) {
                String::new()
            } else {
                read_preview_text(&mut self.fs, live_path)
            };
            let staged_text = if matches!(chg.kind, ChangeKind::Removed) {
                String::new()
            } else if let Ok(bp) = mission_vfs_path(mission.branch_id, &mission.scope, &chg.path) {
                read_preview_text(&mut self.fs, &bp)
            } else {
                String::new()
            };

            let sbs = compute_side_by_side_diff(&live_text, &staged_text);
            let row_vals: Vec<Value> = sbs
                .rows
                .into_iter()
                .map(|r| {
                    Value::Map(vec![
                        (String::from("kind"), Value::Str(String::from(r.kind))),
                        (String::from("left_no"), Value::U64(r.left_no)),
                        (String::from("left"), Value::Str(r.left)),
                        (String::from("right_no"), Value::U64(r.right_no)),
                        (String::from("right"), Value::Str(r.right)),
                    ])
                })
                .collect();

            files.push(Value::Map(vec![
                (String::from("path"), Value::Str(chg.path.clone())),
                (
                    String::from("old_path"),
                    Value::Str(chg.old_path.clone().unwrap_or_default()),
                ),
                (
                    String::from("kind"),
                    Value::Str(String::from(change_kind_str(chg.kind))),
                ),
                (String::from("conflict"), Value::Bool(conflict)),
                (String::from("base_version"), Value::U64(base_version)),
                (String::from("live_version"), Value::U64(live_version)),
                (
                    String::from("bytes"),
                    Value::U64(chg.new.map_or(0, |v| v.size)),
                ),
                (String::from("added_lines"), Value::U64(sbs.added_lines)),
                (String::from("removed_lines"), Value::U64(sbs.removed_lines)),
                (String::from("truncated"), Value::Bool(sbs.truncated)),
                (String::from("rows"), Value::List(row_vals)),
            ]));
        }

        let display_branch = mission.display_branch();
        let payload = Value::Map(vec![
            (String::from("mission_id"), Value::U64(mission.id)),
            (String::from("branch_id"), Value::U64(mission.branch_id)),
            (String::from("name"), Value::Str(mission.name.clone())),
            (String::from("title"), Value::Str(mission.name.clone())),
            (String::from("branch"), Value::Str(mission.branch_root())),
            (
                String::from("display_branch"),
                Value::Str(display_branch.clone()),
            ),
            (
                String::from("state"),
                Value::Str(String::from(mission.state.as_str())),
            ),
            (String::from("review_digest"), Value::Str(digest)),
            (String::from("steps_used"), Value::U64(mission.steps_used)),
            (String::from("max_steps"), Value::U64(mission.max_steps)),
            (String::from("changes"), Value::U64(summary.files as u64)),
            (String::from("total_bytes"), Value::U64(summary.total_bytes)),
            (String::from("conflicts"), Value::U64(total_conflicts)),
            (String::from("files"), Value::List(files)),
        ]);
        Ok((None, payload, display_branch))
    }
}
