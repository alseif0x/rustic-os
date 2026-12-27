// SPDX-License-Identifier: Apache-2.0
//! CoW Mission Sandboxes & Transactional Agent Branches (M61).
//!
//! Each delegated AI mission binds together:
//! - an O(1) `RusticFS` base snapshot (`mission-base-<id>`) and isolated CoW
//!   sandbox branch (`mission-<id>`, displayed as `mission/<id>`),
//! - scoped `ADR-0002` capability grants tracked by [`GrantId`] so mission
//!   completion, abort, or rollback revokes every ephemeral grant atomically,
//! - an explicit per-subject egress policy (`deny` by default or pinned `allow_host`),
//! - a strict action/step budget (`steps_used <= max_steps`), and
//! - a pure `#![no_std]` LCS line-by-line side-by-side diff engine powering
//!   visual review in Agent Guard (`/bin/approvals.elf`).

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_rbus::{GrantId, RBusError, SubjectId, normalize_workspace_path};

/// Maximum concurrently retained mission records in the broker.
pub const MAX_MISSIONS: usize = 16;
/// Default mutation step budget when `max_steps` is omitted on `mission.create`.
pub const DEFAULT_MISSION_STEPS: u64 = 16;
/// Hard ceiling on a single mission's mutation step budget.
pub const MAX_MISSION_STEPS: u64 = 64;
/// Maximum UTF-8 byte length of a mission title.
pub const MAX_MISSION_TITLE_LEN: usize = 48;
/// Maximum step audit entries retained per mission.
pub const MAX_MISSION_STEP_LOG: usize = 16;
/// Maximum lines per side fed into the `#![no_std]` LCS diff table.
pub const MAX_DIFF_LINES: usize = 64;
/// Maximum characters retained per rendered side-by-side diff line.
pub const MAX_DIFF_LINE_LEN: usize = 120;

/// Lifecycle state of a CoW Mission Sandbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MissionState {
    /// Active sandbox: agent stages edits inside `branch_name` within `max_steps`.
    Open,
    /// Atomically merged into live `RusticFS` with pre-merge CoW `merge_snapshot`.
    Merged { merge_snapshot: String },
    /// Rolled back (discarded while open, or CoW-restored after merge).
    RolledBack,
}

impl MissionState {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Merged { .. } => "merged",
            Self::RolledBack => "rolled_back",
        }
    }

    pub fn merge_snapshot(&self) -> &str {
        match self {
            Self::Merged { merge_snapshot } => merge_snapshot.as_str(),
            _ => "",
        }
    }
}

/// Network egress policy attached to a mission's bound subject PID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MissionEgressPolicy {
    /// Default-deny: no outbound network calls permitted for the mission subject.
    Deny,
    /// Pinned to a single `(host, port)` endpoint (`port == 0` allows any port).
    AllowHost { host: String, port: u16 },
}

impl MissionEgressPolicy {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Deny => "deny",
            Self::AllowHost { .. } => "allow_host",
        }
    }

    pub fn host(&self) -> &str {
        match self {
            Self::AllowHost { host, .. } => host.as_str(),
            Self::Deny => "",
        }
    }

    pub const fn port(&self) -> u16 {
        match self {
            Self::AllowHost { port, .. } => *port,
            Self::Deny => 0,
        }
    }
}

/// Complete broker record for one transactional CoW mission sandbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MissionRecord {
    pub id: u64,
    pub title: String,
    pub branch_name: String,
    pub display_branch: String,
    pub subject: SubjectId,
    pub scope: String,
    pub base_snapshot: String,
    pub grant_ids: Vec<GrantId>,
    pub egress_policy: MissionEgressPolicy,
    pub egress_applied: bool,
    pub max_steps: u64,
    pub steps_used: u64,
    pub created_tick: u64,
    pub expires_tick: Option<u64>,
    pub state: MissionState,
    pub step_log: Vec<String>,
}

impl MissionRecord {
    pub fn remaining_steps(&self) -> u64 {
        self.max_steps.saturating_sub(self.steps_used)
    }

    pub fn is_expired(&self, tick: u64) -> bool {
        self.expires_tick.is_some_and(|exp| tick >= exp)
    }
}

/// Parameters validated before allocating a new [`MissionRecord`].
pub struct CreateMissionParams {
    pub id: u64,
    pub title: String,
    pub branch_name: String,
    pub display_branch: String,
    pub subject: SubjectId,
    pub scope: String,
    pub base_snapshot: String,
    pub grant_ids: Vec<GrantId>,
    pub egress_policy: MissionEgressPolicy,
    pub egress_applied: bool,
    pub max_steps: u64,
    pub created_tick: u64,
    pub expires_tick: Option<u64>,
}

/// Sanitizes a human-readable mission title (printable ASCII, bounded length).
pub fn sanitize_mission_title(raw: &str) -> Result<String, RBusError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(RBusError::Invalid);
    }
    let cleaned: String = trimmed
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_MISSION_TITLE_LEN)
        .collect();
    if cleaned.is_empty() {
        return Err(RBusError::Invalid);
    }
    Ok(cleaned)
}

/// Bounded registry owning all live and recently closed CoW missions.
#[derive(Default)]
pub struct MissionManager {
    missions: Vec<MissionRecord>,
    next_id: u64,
}

impl MissionManager {
    pub const fn new() -> Self {
        Self {
            missions: Vec::new(),
            next_id: 1,
        }
    }

    /// Allocates the next monotonic mission identifier (`1..`).
    pub fn alloc_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        id
    }

    /// Inserts a newly prepared mission record, evicting the oldest closed mission
    /// when at [`MAX_MISSIONS`] capacity.
    pub fn insert(&mut self, params: CreateMissionParams) -> Result<&MissionRecord, RBusError> {
        let scope = normalize_workspace_path(&params.scope).map_err(|_| RBusError::Invalid)?;
        if params.max_steps == 0 || params.max_steps > MAX_MISSION_STEPS {
            return Err(RBusError::Invalid);
        }
        if self.missions.len() >= MAX_MISSIONS {
            if let Some(pos) = self
                .missions
                .iter()
                .position(|m| !matches!(m.state, MissionState::Open))
            {
                self.missions.remove(pos);
            } else {
                return Err(RBusError::Full);
            }
        }
        self.missions.push(MissionRecord {
            id: params.id,
            title: params.title,
            branch_name: params.branch_name,
            display_branch: params.display_branch,
            subject: params.subject,
            scope,
            base_snapshot: params.base_snapshot,
            grant_ids: params.grant_ids,
            egress_policy: params.egress_policy,
            egress_applied: params.egress_applied,
            max_steps: params.max_steps,
            steps_used: 0,
            created_tick: params.created_tick,
            expires_tick: params.expires_tick,
            state: MissionState::Open,
            step_log: Vec::new(),
        });
        Ok(self.missions.last().expect("just pushed"))
    }

    pub fn get(&self, id: u64) -> Option<&MissionRecord> {
        self.missions.iter().find(|m| m.id == id)
    }

    pub fn get_mut(&mut self, id: u64) -> Option<&mut MissionRecord> {
        self.missions.iter_mut().find(|m| m.id == id)
    }

    pub fn find_by_branch(&self, branch_name: &str) -> Option<&MissionRecord> {
        self.missions.iter().find(|m| m.branch_name == branch_name)
    }

    /// Closes the open mission on `branch_name` after that branch was discarded.
    pub fn roll_back_open(&mut self, branch_name: &str) {
        for mission in &mut self.missions {
            if mission.branch_name == branch_name && matches!(mission.state, MissionState::Open) {
                mission.state = MissionState::RolledBack;
            }
        }
    }

    pub fn all(&self) -> &[MissionRecord] {
        &self.missions
    }

    /// Checks mission ownership, open state, TTL, and step budget without mutating state.
    pub fn check_step_budget(
        &self,
        id: u64,
        caller: SubjectId,
        is_admin: bool,
        tick: u64,
    ) -> Result<&MissionRecord, (RBusError, &'static str)> {
        let mission = self
            .get(id)
            .ok_or((RBusError::NotFound, "mission_not_found"))?;
        if !matches!(mission.state, MissionState::Open) {
            return Err((RBusError::Invalid, "mission_not_open"));
        }
        if !is_admin && mission.subject != caller {
            return Err((RBusError::Denied, "mission_subject_mismatch"));
        }
        if mission.is_expired(tick) {
            return Err((RBusError::Expired, "mission_expired"));
        }
        if mission.steps_used >= mission.max_steps {
            return Err((RBusError::Full, "mission_budget_exceeded"));
        }
        Ok(mission)
    }

    /// Records a consumed step after the branch mutation succeeded.
    pub fn record_step(&mut self, id: u64, summary: String) -> Option<(u64, u64)> {
        let mission = self.get_mut(id)?;
        mission.steps_used = mission.steps_used.saturating_add(1);
        if mission.step_log.len() >= MAX_MISSION_STEP_LOG {
            mission.step_log.remove(0);
        }
        mission.step_log.push(summary);
        Some((mission.steps_used, mission.max_steps))
    }
}

/// One aligned row in a side-by-side visual diff between live (`left`) and staged (`right`).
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
    /// Mission branch staged line text (clipped to [`MAX_DIFF_LINE_LEN`]).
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
/// and `right_text` (staged), merging adjacent delete+insert runs into `"chg"` rows.
pub fn compute_side_by_side_diff(left_text: &str, right_text: &str) -> SideBySideDiff {
    let all_left: Vec<&str> = left_text.lines().collect();
    let all_right: Vec<&str> = right_text.lines().collect();

    let truncated = all_left.len() > MAX_DIFF_LINES || all_right.len() > MAX_DIFF_LINES;
    let left = &all_left[..all_left.len().min(MAX_DIFF_LINES)];
    let right = &all_right[..all_right.len().min(MAX_DIFF_LINES)];
    let n = left.len();
    let m = right.len();
    let stride = m + 1;

    // Classic bottom-up LCS length table (at most 65 * 65 * 2 = 8,450 bytes).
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

    // Coalesce contiguous delete/add hunks into paired side-by-side rows.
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
        assert_eq!(diff.rows[0].left, "fn main() {");
        assert_eq!(diff.rows[1].kind, "chg");
        assert_eq!(diff.rows[1].left, "    let x = 1;");
        assert_eq!(diff.rows[1].right, "    let x = 42;");
        assert_eq!(diff.rows[2].kind, "chg");
        assert_eq!(diff.rows[2].left, "    old_line();");
        assert_eq!(diff.rows[2].right, "    let y = 7;");
        assert_eq!(diff.rows[3].kind, "same");
        assert_eq!(diff.rows[4].kind, "add");
        assert_eq!(diff.rows[4].left_no, 0);
        assert_eq!(diff.rows[4].right, "    done();");
        assert_eq!(diff.rows[5].kind, "same");
    }

    #[test]
    fn side_by_side_diff_handles_brand_new_and_deleted_files() {
        let added = compute_side_by_side_diff("", "alpha\nbeta");
        assert_eq!(added.added_lines, 2);
        assert_eq!(added.removed_lines, 0);
        assert!(added.rows.iter().all(|r| r.kind == "add" && r.left_no == 0));

        let deleted = compute_side_by_side_diff("alpha\nbeta", "");
        assert_eq!(deleted.added_lines, 0);
        assert_eq!(deleted.removed_lines, 2);
        assert!(
            deleted
                .rows
                .iter()
                .all(|r| r.kind == "del" && r.right_no == 0)
        );
    }

    #[test]
    fn mission_manager_enforces_budget_ttl_and_ownership() {
        let mut mgr = MissionManager::new();
        let id = mgr.alloc_id();
        let owner = SubjectId::new(1, 22);
        let other = SubjectId::new(1, 99);
        mgr.insert(CreateMissionParams {
            id,
            title: sanitize_mission_title("Refactor net").unwrap(),
            branch_name: format!("mission-{id}"),
            display_branch: format!("mission/{id}"),
            subject: owner,
            scope: String::from("/work"),
            base_snapshot: format!("mission-base-{id}"),
            grant_ids: Vec::new(),
            egress_policy: MissionEgressPolicy::Deny,
            egress_applied: true,
            max_steps: 2,
            created_tick: 10,
            expires_tick: Some(50),
        })
        .unwrap();

        assert_eq!(
            mgr.check_step_budget(id, other, false, 15).unwrap_err().0,
            RBusError::Denied
        );
        assert_eq!(
            mgr.check_step_budget(id, owner, false, 50).unwrap_err().0,
            RBusError::Expired
        );
        assert!(mgr.check_step_budget(id, owner, false, 20).is_ok());
        assert_eq!(mgr.record_step(id, String::from("step1")), Some((1, 2)));
        assert_eq!(mgr.record_step(id, String::from("step2")), Some((2, 2)));
        assert_eq!(
            mgr.check_step_budget(id, owner, false, 25).unwrap_err(),
            (RBusError::Full, "mission_budget_exceeded")
        );
    }
}
