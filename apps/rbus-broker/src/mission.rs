// SPDX-License-Identifier: Apache-2.0
//! Persistent RusticFS-backed mission registry and `/var/agents/missions` store adapter
//! built on [`rustic_agent`].

use alloc::string::String;
use alloc::vec::Vec;

pub use rustic_agent::{
    DEFAULT_MISSION_STEPS, MAX_MISSION_NAME_LEN, MAX_MISSION_STEPS, MAX_OPEN_MISSIONS,
    MAX_OPEN_MISSIONS_PER_SUBJECT, MAX_RETAINED_MISSIONS, MAX_REVIEW_BYTES, MAX_REVIEW_FILES,
    MISSIONS_DIR, MissionEgressPolicy, MissionError, MissionId, MissionRecord, MissionState,
    NewMissionParams, QuotaError, ReconcileReport, ReconcileStatus, ReconcileTrigger,
    SideBySideDiff, SideBySideRow, StoreError, check_open_mission_quota, check_review_limits,
    compute_review_digest, compute_side_by_side_diff, load_all_missions, mission_branch_root,
    mission_vfs_path, path_within_scope, reconcile_missions, sanitize_mission_comment,
    sanitize_mission_name, save_mission, validate_mission_scope,
};
use rustic_rbus::{CallRequest, RBusError, SubjectId, Value};
use rustic_sdk::vfs::{BranchId, DirEntry, VfsError};

use crate::engine::BrokerFs;

/// Maximum UTF-8 byte length of a workflow rule/definition/snapshot identifier.
pub const MAX_IDENTIFIER_LEN: usize = 32;

/// Validates an identifier (`[a-zA-Z0-9._-]`, 1..=32 bytes, no leading `.` or `..`).
pub fn validate_identifier_name(name: &str) -> Result<(), RBusError> {
    if name.is_empty() || name.len() > MAX_IDENTIFIER_LEN {
        return Err(RBusError::Invalid);
    }
    if name.starts_with('.') || name.contains("..") {
        return Err(RBusError::Invalid);
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(RBusError::Invalid);
    }
    Ok(())
}

/// Adapts any [`BrokerFs`] into [`rustic_agent::MissionStoreFs`] for atomic metadata persistence.
pub struct BrokerMissionStoreFs<'a, F: BrokerFs>(pub &'a mut F);

impl<F: BrokerFs> rustic_agent::MissionStoreFs for BrokerMissionStoreFs<'_, F> {
    fn ensure_dir(&mut self, path: &str) -> Result<(), VfsError> {
        match self.0.mkdir(path) {
            Ok(_) | Err(VfsError::AlreadyExists) => Ok(()),
            Err(err) => Err(err),
        }
    }

    fn readdir(&mut self, path: &str) -> Result<Vec<DirEntry>, VfsError> {
        self.0.readdir(path)
    }

    fn read_file(&mut self, path: &str) -> Result<Vec<u8>, VfsError> {
        self.0.read_file(path)
    }

    fn write_file_truncate(&mut self, path: &str, data: &[u8]) -> Result<(), VfsError> {
        self.0.write_file(path, data, false)
    }

    fn rename(&mut self, old: &str, new: &str) -> Result<(), VfsError> {
        self.0.rename(old, new)
    }

    fn sync_path(&mut self, path: &str) -> Result<(), VfsError> {
        self.0.sync_path(path)
    }
}

/// Maps a [`MissionError`] into an [`RBusError`].
pub const fn map_mission_error(err: MissionError) -> RBusError {
    match err {
        MissionError::VaultScopeForbidden
        | MissionError::MissionsScopeForbidden
        | MissionError::PathOutsideScope => RBusError::Denied,
        MissionError::InvalidName
        | MissionError::InvalidScope
        | MissionError::InvalidTransition
        | MissionError::UndoUnavailable
        | MissionError::InvalidDigest => RBusError::Invalid,
    }
}

/// Maps a [`QuotaError`] into an [`RBusError`].
pub const fn map_quota_error(err: QuotaError) -> RBusError {
    match err {
        QuotaError::TooManyOpenMissions { .. } | QuotaError::TooManySubjectMissions { .. } => {
            RBusError::Full
        }
        QuotaError::TooManyReviewFiles { .. } | QuotaError::ReviewBytesExceeded { .. } => {
            RBusError::TooLarge
        }
    }
}

/// Broker-owned registry of persistent RusticFS-backed missions.
pub struct MissionRegistry {
    missions: Vec<MissionRecord>,
    next_id: MissionId,
    last_reconcile: ReconcileReport,
    parse_errors: Vec<(String, StoreError)>,
}

impl Default for MissionRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl MissionRegistry {
    pub fn new() -> Self {
        Self {
            missions: Vec::new(),
            next_id: 1,
            last_reconcile: ReconcileReport::empty(ReconcileTrigger::Boot),
            parse_errors: Vec::new(),
        }
    }

    /// Loads `/var/agents/missions/*.meta`, reconciles against live RusticFS branches,
    /// persists any modified metadata records, and updates `next_id`.
    pub fn load_and_reconcile<F: BrokerFs>(
        &mut self,
        fs: &mut F,
        trigger: ReconcileTrigger,
        tick: u64,
    ) -> ReconcileReport {
        let loaded = load_all_missions(&mut BrokerMissionStoreFs(fs)).unwrap_or_default();
        let mut records = loaded.records;
        self.parse_errors = loaded.parse_errors;

        let live_branches = fs.branch_list().unwrap_or_default();
        let report = reconcile_missions(&mut records, &live_branches, trigger, tick);

        for dirty_id in &report.dirty_missions {
            if let Some(rec) = records.iter().find(|r| r.id == *dirty_id) {
                let _ = save_mission(&mut BrokerMissionStoreFs(fs), rec);
            }
        }

        let max_id = records.iter().map(|r| r.id).max().unwrap_or(0);
        self.next_id = self.next_id.max(max_id.saturating_add(1));
        self.missions = records;
        self.last_reconcile = report.clone();
        report
    }

    /// Reconciles the currently loaded in-memory records against live RusticFS branches
    /// without discarding live ephemeral grants, persisting any updated `.meta` notes.
    pub fn reconcile_live<F: BrokerFs>(&mut self, fs: &mut F, tick: u64) -> ReconcileReport {
        let live_branches = fs.branch_list().unwrap_or_default();
        let report = reconcile_missions(
            &mut self.missions,
            &live_branches,
            ReconcileTrigger::Manual,
            tick,
        );
        for dirty_id in &report.dirty_missions {
            if let Some(rec) = self.missions.iter().find(|r| r.id == *dirty_id) {
                let _ = save_mission(&mut BrokerMissionStoreFs(fs), rec);
            }
        }
        self.last_reconcile = report.clone();
        report
    }

    /// Allocates the next monotonic mission identifier (`1..`).
    pub fn alloc_id(&mut self) -> MissionId {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        id
    }

    /// Counts currently active (`Open | Submitted`) missions globally.
    pub fn open_count(&self) -> usize {
        self.missions
            .iter()
            .filter(|m| m.state.counts_as_open())
            .count()
    }

    /// Counts currently active (`Open | Submitted`) missions owned by `owner`.
    pub fn open_count_for(&self, owner: SubjectId) -> usize {
        self.missions
            .iter()
            .filter(|m| m.owner() == owner && m.state.counts_as_open())
            .count()
    }

    /// Checks whether a new open mission may be admitted for `owner` under `subject_limit`.
    pub fn check_quota(&self, owner: SubjectId, subject_limit: usize) -> Result<(), QuotaError> {
        check_open_mission_quota(self.open_count(), self.open_count_for(owner), subject_limit)
    }

    /// Inserts a newly opened mission record, evicting the oldest terminal record if
    /// `MAX_RETAINED_MISSIONS` is reached.
    pub fn insert(
        &mut self,
        record: MissionRecord,
        subject_limit: usize,
    ) -> Result<&MissionRecord, RBusError> {
        self.check_quota(record.owner(), subject_limit)
            .map_err(map_quota_error)?;
        if self.missions.len() >= MAX_RETAINED_MISSIONS {
            if let Some(pos) = self
                .missions
                .iter()
                .position(|m| matches!(m.state, MissionState::Discarded | MissionState::Undone))
            {
                self.missions.remove(pos);
            } else if let Some(pos) = self.missions.iter().position(|m| !m.state.counts_as_open()) {
                self.missions.remove(pos);
            } else {
                return Err(RBusError::Full);
            }
        }
        self.missions.push(record);
        Ok(self.missions.last().expect("just pushed"))
    }

    pub fn get(&self, id: MissionId) -> Option<&MissionRecord> {
        self.missions.iter().find(|m| m.id == id)
    }

    pub fn get_mut(&mut self, id: MissionId) -> Option<&mut MissionRecord> {
        self.missions.iter_mut().find(|m| m.id == id)
    }

    pub fn find_by_branch_id(&self, branch_id: BranchId) -> Option<&MissionRecord> {
        self.missions.iter().find(|m| m.branch_id == branch_id)
    }

    /// Finds the most recent mission matching `name` (or `"mission-<id>"` / `"mission/<id>"`),
    /// preferring active missions when multiple historical records share a name.
    pub fn find_by_name(&self, raw: &str, owner: Option<SubjectId>) -> Option<&MissionRecord> {
        if let Some(id) = parse_mission_alias_id(raw) {
            return self
                .get(id)
                .filter(|m| owner.is_none_or(|o| m.owner() == o));
        }
        // Prefer an active (Open/Submitted) match first, then newest historical match.
        self.missions
            .iter()
            .rev()
            .find(|m| m.name == raw && m.state.is_active() && owner.is_none_or(|o| m.owner() == o))
            .or_else(|| {
                self.missions
                    .iter()
                    .rev()
                    .find(|m| m.name == raw && owner.is_none_or(|o| m.owner() == o))
            })
    }

    /// Finds the most recent mission matching `raw` owned by `(owner, session_id)`, falling
    /// back to any mission matching `raw` so callers attempting cross-session access hit
    /// explicit ownership denial instead of silent lookup confusion.
    pub fn find_by_name_for_session(
        &self,
        raw: &str,
        owner: SubjectId,
        session_id: Option<u64>,
    ) -> Option<&MissionRecord> {
        if let Some(id) = parse_mission_alias_id(raw) {
            return self.get(id);
        }
        self.missions
            .iter()
            .rev()
            .find(|m| {
                m.name == raw
                    && m.state.is_active()
                    && m.owner() == owner
                    && m.session_id == session_id
            })
            .or_else(|| {
                self.missions
                    .iter()
                    .rev()
                    .find(|m| m.name == raw && m.owner() == owner && m.session_id == session_id)
            })
            .or_else(|| self.find_by_name(raw, None))
    }

    /// Finds an active `Open` mission owned by `(owner, session_id)` matching `name` and `scope`.
    pub fn find_open_by_name_and_scope(
        &self,
        name: &str,
        owner: SubjectId,
        session_id: Option<u64>,
        scope: &str,
    ) -> Option<&MissionRecord> {
        self.missions.iter().rev().find(|m| {
            m.name == name
                && m.owner() == owner
                && m.session_id == session_id
                && m.scope == scope
                && matches!(m.state, MissionState::Open)
        })
    }

    /// Resolves a mission targeted by `mission_id`, `name`, or legacy `branch` argument,
    /// preferring missions belonging to `(caller, caller_session_id)` for non-admin callers.
    pub fn resolve_request_target_for_session(
        &self,
        req: &CallRequest,
        caller: SubjectId,
        caller_session_id: Option<u64>,
        is_admin: bool,
    ) -> Option<&MissionRecord> {
        if let Some(id) = req
            .arg("mission_id")
            .and_then(Value::as_u64)
            .filter(|&n| n > 0)
        {
            return self.get(id);
        }
        let target_name = req
            .arg("name")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                req.arg("branch")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
            })?;
        if is_admin {
            self.find_by_name(target_name, None)
        } else {
            self.find_by_name_for_session(target_name, caller, caller_session_id)
        }
    }

    /// Resolves a mission targeted by `mission_id`, `name`, or legacy `branch` argument.
    pub fn resolve_request_target(
        &self,
        req: &CallRequest,
        caller: SubjectId,
        is_admin: bool,
    ) -> Option<&MissionRecord> {
        self.resolve_request_target_for_session(req, caller, None, is_admin)
    }

    pub fn all(&self) -> &[MissionRecord] {
        &self.missions
    }

    pub fn all_mut(&mut self) -> &mut [MissionRecord] {
        &mut self.missions
    }

    pub fn last_reconcile(&self) -> &ReconcileReport {
        &self.last_reconcile
    }

    pub fn parse_errors(&self) -> &[(String, StoreError)] {
        &self.parse_errors
    }

    /// Checks ownership, `Open` state, expiry, and mutation step budget without mutating state.
    pub fn check_step_budget(
        &self,
        id: MissionId,
        caller: SubjectId,
        caller_session_id: Option<u64>,
        is_admin: bool,
        tick: u64,
    ) -> Result<&MissionRecord, (RBusError, &'static str)> {
        let mission = self
            .get(id)
            .ok_or((RBusError::NotFound, "mission_not_found"))?;
        if !matches!(mission.state, MissionState::Open) {
            return Err((RBusError::Invalid, "mission_not_open"));
        }
        if !is_admin && mission.owner() != caller {
            return Err((RBusError::Denied, "mission_subject_mismatch"));
        }
        if !is_admin && mission.session_id != caller_session_id {
            return Err((RBusError::Denied, "mission_session_mismatch"));
        }
        if mission.is_expired(tick) {
            return Err((RBusError::Expired, "mission_expired"));
        }
        if mission.steps_used >= mission.max_steps {
            return Err((RBusError::Full, "mission_budget_exceeded"));
        }
        Ok(mission)
    }
}

fn parse_mission_alias_id(raw: &str) -> Option<MissionId> {
    let rest = raw
        .strip_prefix("mission-")
        .or_else(|| raw.strip_prefix("mission/"))?;
    let id = rest.parse::<MissionId>().ok()?;
    (id > 0).then_some(id)
}

/// Parses a `/missions/<branch_id>` or `/missions/<branch_id>/...` path into `branch_id`.
pub fn parse_branch_id_from_vfs_path(norm_path: &str) -> Option<BranchId> {
    let rest = norm_path.strip_prefix("/missions/")?;
    let seg = rest.split('/').next()?;
    if seg.is_empty()
        || (seg.len() > 1 && seg.starts_with('0'))
        || !seg.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let id = seg.parse::<BranchId>().ok()?;
    (id > 0).then_some(id)
}
