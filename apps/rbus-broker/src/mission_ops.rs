// SPDX-License-Identifier: Apache-2.0
//! First-party `mission` `RBus` service backed by persistent RusticFS CoW branches,
//! `/var/agents/missions/<id>.meta`, `ADR-0002` grants, and `crates/agent` state/reconciliation.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_rbus::{
    ActionMask, AutonomyMode, CallRequest, ConfirmationPolicy, RBusError, ResourceScope, SubjectId,
    Value, normalize_workspace_path,
};
use rustic_sdk::vfs::{BranchState, Change, ChangeKind, FileKind, MergeOutcome, VfsError};

use crate::app_firewall::AppEgressMode;
use crate::engine::{
    BOOT_GEN, BrokerEngine, BrokerFs, CallerContext, ExecFailure, ExecSuccess, map_vfs_error,
    optional_str_arg, require_str_arg, sandbox_scope_arg,
};
use crate::mission::{
    BrokerMissionStoreFs, DEFAULT_MISSION_STEPS, MAX_MISSION_STEPS, MissionEgressPolicy, MissionId,
    MissionRecord, MissionState, NewMissionParams, check_review_limits, compute_review_digest,
    map_mission_error, map_quota_error, mission_vfs_path, path_within_scope,
    sanitize_mission_comment, sanitize_mission_name, save_mission, validate_mission_scope,
};
use crate::mission_diff::{encode_conflicts, mission_change_counts};
pub(crate) use crate::mission_schema::register_mission_schema;
use crate::mission_schema::{encode_orphans, mission_summary_fields};

pub(crate) fn ensure_branch_parent_dirs<F: BrokerFs>(fs: &mut F, branch_vfs_path: &str) {
    let mut parts = Vec::new();
    for seg in branch_vfs_path.split('/').filter(|s| !s.is_empty()) {
        parts.push(seg);
    }
    // Skip `/missions/<branch_id>` root components (indices 0 and 1).
    if parts.len() <= 3 {
        return;
    }
    let mut cur = format!("/{}/{}", parts[0], parts[1]);
    for seg in &parts[2..parts.len() - 1] {
        cur.push('/');
        cur.push_str(seg);
        let _ = fs.mkdir(&cur);
    }
}

/// Parameters for opening a persistent RusticFS-backed mission from broker internals
/// (`mission.open`, `workflow.run`, `workflow.run_plan`, and workflow triggers).
pub(crate) struct OpenMissionSpec {
    pub(crate) name: String,
    pub(crate) owner: SubjectId,
    pub(crate) session_id: Option<u64>,
    pub(crate) scope: String,
    pub(crate) max_steps: u64,
    pub(crate) expires_tick: Option<u64>,
    pub(crate) egress_policy: MissionEgressPolicy,
    pub(crate) apply_fw: bool,
    pub(crate) mint_grants: bool,
    pub(crate) grant_write: bool,
    pub(crate) comment: String,
}

impl<F: BrokerFs> BrokerEngine<F> {
    pub(crate) fn persist_mission_record(&mut self, id: MissionId) -> Result<(), ExecFailure> {
        let Some(rec) = self.missions.get(id).cloned() else {
            return Err(ExecFailure::with_detail(
                RBusError::NotFound,
                "mission_not_found",
            ));
        };
        save_mission(&mut BrokerMissionStoreFs(&mut self.fs), &rec).map_err(|err| {
            let rbus_err = match err {
                crate::mission::StoreError::Io(vfs_err) => map_vfs_error(vfs_err),
                _ => RBusError::Io,
            };
            ExecFailure::with_detail(rbus_err, err.as_str())
        })
    }

    pub(crate) fn open_persistent_mission(
        &mut self,
        spec: OpenMissionSpec,
        tick: u64,
    ) -> Result<MissionRecord, ExecFailure> {
        let name = sanitize_mission_name(&spec.name)
            .map_err(|e| ExecFailure::with_detail(map_mission_error(e), e.as_str()))?;
        let scope = validate_mission_scope(&spec.scope)
            .map_err(|e| ExecFailure::with_detail(map_mission_error(e), e.as_str()))?;
        if spec.max_steps == 0 || spec.max_steps > MAX_MISSION_STEPS {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_max_steps",
            ));
        }

        let subject_limit = self.max_open_missions(spec.owner);
        self.missions
            .check_quota(spec.owner, subject_limit)
            .map_err(|e| ExecFailure::with_detail(map_quota_error(e), e.as_str()))?;

        // Ensure RusticFS CoW branch creation succeeds before minting grants or touching firewall.
        let branch_info = self
            .fs
            .branch_create(&scope)
            .map_err(|err| ExecFailure::from_err(map_vfs_error(err)))?;
        let branch_id = branch_info.id;
        let id = self.missions.alloc_id();

        // Refuse opening a mission for a subject whose agent session is stopping.
        if self.agent_sessions.is_subject_stopping(spec.owner) {
            return Err(ExecFailure::with_detail(
                RBusError::Revoked,
                "agent_session_stopping",
            ));
        }

        // If the target subject belongs to an active AgentSession, bind session_id and
        // enforce mandatory finite TTL capped at session.expires_tick on mission & grants.
        let active_session = self.agent_sessions.active_for_subject(spec.owner).cloned();
        let bound_session_id = spec
            .session_id
            .or_else(|| active_session.as_ref().map(|s| s.id));
        let effective_expires_tick = match (&active_session, spec.expires_tick) {
            (Some(sess), None) => Some(sess.expires_tick),
            (Some(sess), Some(exp)) => Some(exp.min(sess.expires_tick)),
            (None, exp) => exp,
        };

        let mut grant_ids = Vec::new();
        if spec.mint_grants {
            let mut ws_actions = ActionMask::READ | ActionMask::SNAPSHOT;
            if spec.grant_write {
                ws_actions |= ActionMask::WRITE;
            }
            if let Ok(ws_scope) = ResourceScope::workspace(&scope) {
                grant_ids.push(self.authority.issue_grant(
                    spec.owner,
                    ws_scope,
                    ws_actions,
                    AutonomyMode::Delegated,
                    ConfirmationPolicy::None,
                    tick,
                    effective_expires_tick,
                    None,
                ));
            }
            if let Ok(m_scope) = ResourceScope::service("mission") {
                grant_ids.push(self.authority.issue_grant(
                    spec.owner,
                    m_scope,
                    ActionMask::READ | ActionMask::SNAPSHOT,
                    AutonomyMode::Delegated,
                    ConfirmationPolicy::None,
                    tick,
                    effective_expires_tick,
                    None,
                ));
            }
            if let Ok(r_scope) = ResourceScope::service("run") {
                grant_ids.push(self.authority.issue_grant(
                    spec.owner,
                    r_scope,
                    ActionMask::READ | ActionMask::WRITE | ActionMask::EXEC,
                    AutonomyMode::Delegated,
                    ConfirmationPolicy::None,
                    tick,
                    effective_expires_tick,
                    None,
                ));
            }
        }

        let prev_fw = if spec.apply_fw {
            self.app_firewall.pid_policy(spec.owner.pid)
        } else {
            None
        };
        let egress_applied = if spec.apply_fw {
            let fw_mode = match &spec.egress_policy {
                MissionEgressPolicy::Deny => AppEgressMode::Deny,
                MissionEgressPolicy::AllowHost { host, port } => AppEgressMode::AllowHost {
                    host: host.clone(),
                    port: *port,
                },
            };
            self.app_firewall
                .set_pid_policy(spec.owner.pid, fw_mode)
                .is_ok()
        } else {
            false
        };

        let record = match MissionRecord::open(NewMissionParams {
            id,
            branch_id,
            name,
            scope: scope.clone(),
            owner: spec.owner,
            session_id: bound_session_id,
            created_tick: tick,
            expires_tick: effective_expires_tick,
            max_steps: spec.max_steps,
            egress_policy: spec.egress_policy,
            egress_applied,
            grant_ids: grant_ids.clone(),
            comment: spec.comment,
        }) {
            Ok(rec) => rec,
            Err(err) => {
                self.rollback_open_mission(
                    branch_id,
                    &grant_ids,
                    spec.owner.pid,
                    egress_applied,
                    prev_fw,
                    tick,
                );
                return Err(ExecFailure::with_detail(
                    map_mission_error(err),
                    err.as_str(),
                ));
            }
        };

        if let Err(err) = save_mission(&mut BrokerMissionStoreFs(&mut self.fs), &record) {
            self.rollback_open_mission(
                branch_id,
                &grant_ids,
                spec.owner.pid,
                egress_applied,
                prev_fw,
                tick,
            );
            let rbus_err = match err {
                crate::mission::StoreError::Io(v) => map_vfs_error(v),
                _ => RBusError::Io,
            };
            return Err(ExecFailure::with_detail(rbus_err, err.as_str()));
        }

        if let Err(err) = self.missions.insert(record.clone(), subject_limit) {
            self.rollback_open_mission(
                branch_id,
                &grant_ids,
                spec.owner.pid,
                egress_applied,
                prev_fw,
                tick,
            );
            return Err(ExecFailure::from_err(err));
        }

        if let Some(sid) = bound_session_id {
            let _ = self.agent_sessions.set_active_mission(sid, Some(record.id));
        }
        self.record_context_mission_status(&record, "open", record.owner_pid, 1, tick);

        Ok(record)
    }

    fn rollback_open_mission(
        &mut self,
        branch_id: u64,
        grant_ids: &[rustic_rbus::GrantId],
        owner_pid: u64,
        egress_applied: bool,
        prev_fw: Option<AppEgressMode>,
        tick: u64,
    ) {
        let _ = self.fs.branch_drop(branch_id);
        for &gid in grant_ids {
            let _ = self.revoke_grant(gid, tick);
        }
        if egress_applied {
            self.app_firewall.restore_pid_policy(owner_pid, prev_fw);
        }
    }

    pub(crate) fn revoke_mission_authority(&mut self, mission: &MissionRecord, tick: u64) -> u64 {
        let mut revoked = 0u64;
        for &gid in &mission.grant_ids {
            if self.revoke_grant(gid, tick).is_ok() {
                revoked += 1;
            }
        }
        self.app_firewall.clear_mission_egress(mission.id);
        if mission.egress_applied {
            let _ = self
                .app_firewall
                .set_pid_policy(mission.owner_pid, AppEgressMode::Deny);
        }
        revoked
    }

    fn require_target_mission(
        &self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<MissionRecord, ExecFailure> {
        let caller_sid = self.active_agent_session_id(caller.subject);
        let m = self
            .missions
            .resolve_request_target_for_session(req, caller.subject, caller_sid, caller.is_admin)
            .ok_or_else(|| ExecFailure::with_detail(RBusError::NotFound, "mission_not_found"))?;
        self.check_mission_ownership(caller, m)?;
        Ok(m.clone())
    }

    pub(crate) fn exec_mission_open(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let raw_name = match optional_str_arg(req, "name")? {
            Some(n) => n,
            None => require_str_arg(req, "title")?,
        };
        let target_pid = req
            .arg("subject_pid")
            .and_then(Value::as_u64)
            .unwrap_or(caller.subject.pid);
        if target_pid == 0 {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_subject_pid",
            ));
        }
        if !caller.is_admin && target_pid != caller.subject.pid {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "admin_required_for_other_pid",
            ));
        }
        let target_subject = SubjectId::new(BOOT_GEN, target_pid);
        let scope = sandbox_scope_arg(req)?;
        let max_steps = req
            .arg("max_steps")
            .and_then(Value::as_u64)
            .unwrap_or(DEFAULT_MISSION_STEPS);
        let ttl_ticks = req.arg("ttl_ticks").and_then(Value::as_u64);
        let expires_tick = ttl_ticks.and_then(|d| if d > 0 { tick.checked_add(d) } else { None });

        let default_egress = if caller.is_admin { "deny" } else { "inherit" };
        let raw_egress = optional_str_arg(req, "egress_policy")?.unwrap_or(default_egress);
        let (egress_policy, apply_fw) = match raw_egress {
            "inherit" => (MissionEgressPolicy::Deny, false),
            "deny" => (MissionEgressPolicy::Deny, true),
            "allow_host" => {
                if !caller.is_admin {
                    return Err(ExecFailure::with_detail(
                        RBusError::Denied,
                        "admin_required_for_egress_allow",
                    ));
                }
                let host = optional_str_arg(req, "egress_host")?
                    .map(str::trim)
                    .filter(|h| !h.is_empty() && h.len() <= 128)
                    .ok_or_else(|| {
                        ExecFailure::with_detail(RBusError::Invalid, "missing_egress_host")
                    })?;
                let port_u64 = req.arg("egress_port").and_then(Value::as_u64).unwrap_or(0);
                let port = u16::try_from(port_u64).map_err(|_| {
                    ExecFailure::with_detail(RBusError::Invalid, "invalid_egress_port")
                })?;
                (
                    MissionEgressPolicy::AllowHost {
                        host: String::from(host),
                        port,
                    },
                    true,
                )
            }
            _ => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_egress_policy",
                ));
            }
        };

        let grant_write = caller.is_admin
            && req
                .arg("grant_write")
                .and_then(Value::as_bool)
                .unwrap_or(false);
        let comment = optional_str_arg(req, "comment")?
            .map(sanitize_mission_comment)
            .unwrap_or_default();

        let target_session_id = self.active_agent_session_id(target_subject);
        let rec = self.open_persistent_mission(
            OpenMissionSpec {
                name: String::from(raw_name),
                owner: target_subject,
                session_id: target_session_id,
                scope: scope.clone(),
                max_steps,
                expires_tick,
                egress_policy,
                apply_fw,
                mint_grants: caller.is_admin,
                grant_write,
                comment,
            },
            tick,
        )?;

        let display_branch = rec.display_branch();
        let branch_path = rec.branch_root();
        let grant_vals: Vec<Value> = rec.grant_ids.iter().map(|g| Value::U64(g.raw())).collect();
        self.workflows.push_event(
            target_subject,
            "mission_open",
            &display_branch,
            &rec.scope,
            &format!(
                "pid={target_pid} branch_id={} max_steps={} egress={}",
                rec.branch_id,
                rec.max_steps,
                rec.egress_policy.as_str()
            ),
            tick,
        );

        let payload = Value::Map(vec![
            (String::from("mission_id"), Value::U64(rec.id)),
            (String::from("branch_id"), Value::U64(rec.branch_id)),
            (String::from("name"), Value::Str(rec.name.clone())),
            (String::from("title"), Value::Str(rec.name.clone())),
            (String::from("branch"), Value::Str(branch_path.clone())),
            (String::from("branch_path"), Value::Str(branch_path)),
            (
                String::from("display_branch"),
                Value::Str(display_branch.clone()),
            ),
            (String::from("subject_pid"), Value::U64(rec.owner_pid)),
            (
                String::from("session_id"),
                rec.session_id.map_or(Value::Null, Value::U64),
            ),
            (String::from("scope"), Value::Str(rec.scope.clone())),
            (String::from("state"), Value::Str(String::from("open"))),
            (String::from("max_steps"), Value::U64(rec.max_steps)),
            (String::from("steps_used"), Value::U64(0)),
            (
                String::from("egress_policy"),
                Value::Str(String::from(rec.egress_policy.as_str())),
            ),
            (
                String::from("egress_host"),
                Value::Str(String::from(rec.egress_policy.host())),
            ),
            (
                String::from("egress_port"),
                Value::U64(u64::from(rec.egress_policy.port())),
            ),
            (String::from("grant_ids"), Value::List(grant_vals)),
        ]);
        Ok((None, payload, display_branch))
    }

    pub(crate) fn exec_mission_status(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let m = self.require_target_mission(caller, req)?;
        let (changes, conflicts) = mission_change_counts(&mut self.fs, &m);
        let br_status = self.fs.branch_info(m.branch_id).ok();
        let active_grants = self.count_active_grants(&m);
        let display_branch = m.display_branch();
        let mut fields = mission_summary_fields(&m, changes, conflicts, active_grants);
        fields.push((
            String::from("branch_present"),
            Value::Bool(br_status.is_some()),
        ));
        if let Some(st) = br_status {
            fields.push((
                String::from("branch_generation"),
                Value::U64(st.info.generation),
            ));
            fields.push((String::from("own_blocks"), Value::U64(st.usage.own_blocks)));
            fields.push((
                String::from("reclaimable_blocks"),
                Value::U64(st.usage.reclaimable_blocks),
            ));
        }
        Ok((None, Value::Map(fields), display_branch))
    }

    pub(crate) fn exec_mission_list(
        &mut self,
        caller: CallerContext,
    ) -> Result<ExecSuccess, ExecFailure> {
        let visible: Vec<MissionRecord> = self
            .missions
            .all()
            .iter()
            .filter(|m| self.caller_owns_mission(caller, m))
            .cloned()
            .collect();
        let mut items = Vec::with_capacity(visible.len());
        for m in &visible {
            let (changes, conflicts) = mission_change_counts(&mut self.fs, m);
            let active_grants = self.count_active_grants(m);
            items.push(Value::Map(mission_summary_fields(
                m,
                changes,
                conflicts,
                active_grants,
            )));
        }
        let orphans = if caller.is_admin {
            encode_orphans(self.missions.last_reconcile())
        } else {
            Vec::new()
        };
        let payload = Value::Map(vec![
            (String::from("missions"), Value::List(items)),
            (String::from("orphans"), Value::List(orphans)),
        ]);
        Ok((None, payload, String::from("service:mission")))
    }

    pub(crate) fn exec_mission_step(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let mission = self.require_target_mission(caller, req)?;
        let op = require_str_arg(req, "op")?;
        let raw_path = require_str_arg(req, "path")?;
        let norm = normalize_workspace_path(raw_path).map_err(ExecFailure::from_err)?;
        if !path_within_scope(&norm, &mission.scope) {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "path_outside_mission_scope",
            ));
        }
        let branch_vfs_path = mission_vfs_path(mission.branch_id, &mission.scope, &norm)
            .map_err(|e| ExecFailure::with_detail(map_mission_error(e), e.as_str()))?;

        if op == "read" {
            let bytes = self
                .fs
                .read_file(&branch_vfs_path)
                .map_err(|e| ExecFailure::from_err(map_vfs_error(e)))?;
            let is_changed = self
                .fs
                .branch_changes(mission.branch_id)
                .ok()
                .is_some_and(|list| list.iter().any(|c| c.path == norm));
            let source = if is_changed { "staged" } else { "live" };
            let content = match String::from_utf8(bytes) {
                Ok(s) => Value::Str(s),
                Err(e) => Value::Bytes(e.into_bytes()),
            };
            let payload = Value::Map(vec![
                (String::from("mission_id"), Value::U64(mission.id)),
                (String::from("branch_id"), Value::U64(mission.branch_id)),
                (String::from("branch"), Value::Str(mission.branch_root())),
                (String::from("path"), Value::Str(norm.clone())),
                (String::from("source"), Value::Str(String::from(source))),
                (String::from("content"), content),
            ]);
            return Ok((None, payload, norm));
        }

        let caller_sid = self.active_agent_session_id(caller.subject);
        self.missions
            .check_step_budget(
                mission.id,
                caller.subject,
                caller_sid,
                caller.is_admin,
                tick,
            )
            .map_err(|(err, detail)| ExecFailure::with_detail(err, detail))?;

        let summary = match op {
            "write" => {
                let data = match req.arg("content") {
                    Some(Value::Str(s)) => s.as_bytes().to_vec(),
                    Some(Value::Bytes(b)) => b.clone(),
                    _ => {
                        return Err(ExecFailure::with_detail(
                            RBusError::Invalid,
                            "missing_content",
                        ));
                    }
                };
                let len = data.len();
                ensure_branch_parent_dirs(&mut self.fs, &branch_vfs_path);
                self.fs
                    .write_file(&branch_vfs_path, &data, false)
                    .map_err(|e| ExecFailure::from_err(map_vfs_error(e)))?;
                format!("write {norm} ({len}B)")
            }
            "delete" => {
                self.fs
                    .unlink(&branch_vfs_path)
                    .map_err(|e| ExecFailure::from_err(map_vfs_error(e)))?;
                format!("delete {norm}")
            }
            _ => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_step_op",
                ));
            }
        };

        let (steps_used, max_steps) = self
            .missions
            .get_mut(mission.id)
            .map_or((1, 1), |m| m.record_step(summary, tick));
        self.persist_mission_record(mission.id)?;
        let staged_count = self
            .fs
            .branch_changes(mission.branch_id)
            .map_or(0, |c| c.len() as u64);

        let payload = Value::Map(vec![
            (String::from("mission_id"), Value::U64(mission.id)),
            (String::from("branch_id"), Value::U64(mission.branch_id)),
            (String::from("branch"), Value::Str(mission.branch_root())),
            (String::from("op"), Value::Str(String::from(op))),
            (String::from("path"), Value::Str(norm.clone())),
            (String::from("steps_used"), Value::U64(steps_used)),
            (String::from("max_steps"), Value::U64(max_steps)),
            (
                String::from("remaining_steps"),
                Value::U64(max_steps.saturating_sub(steps_used)),
            ),
            (String::from("staged_count"), Value::U64(staged_count)),
        ]);
        Ok((None, payload, norm))
    }

    pub(crate) fn exec_mission_submit(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let mission = self.require_target_mission(caller, req)?;
        if !matches!(mission.state, MissionState::Open) {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "mission_not_open",
            ));
        }
        let changes = self
            .fs
            .branch_changes(mission.branch_id)
            .map_err(|e| ExecFailure::from_err(map_vfs_error(e)))?;
        let summary = check_review_limits(&changes)
            .map_err(|e| ExecFailure::with_detail(map_quota_error(e), e.as_str()))?;
        let frozen_gen = self
            .fs
            .branch_seal(mission.branch_id)
            .map_err(|e| ExecFailure::from_err(map_vfs_error(e)))?;
        let digest = compute_review_digest(mission.branch_id, &mission.scope, frozen_gen, &changes);
        let comment = optional_str_arg(req, "comment")?;
        if let Some(m) = self.missions.get_mut(mission.id) {
            m.submit(digest.clone(), frozen_gen, comment, tick)
                .map_err(|e| ExecFailure::with_detail(map_mission_error(e), e.as_str()))?;
        }
        self.persist_mission_record(mission.id)?;
        self.record_context_mission_status(
            &mission,
            "submitted",
            caller.subject.pid,
            frozen_gen,
            tick,
        );

        let display_branch = mission.display_branch();
        let payload = Value::Map(vec![
            (String::from("mission_id"), Value::U64(mission.id)),
            (String::from("branch_id"), Value::U64(mission.branch_id)),
            (String::from("state"), Value::Str(String::from("submitted"))),
            (String::from("review_digest"), Value::Str(digest)),
            (String::from("frozen_generation"), Value::U64(frozen_gen)),
            (
                String::from("files_changed"),
                Value::U64(summary.files as u64),
            ),
            (String::from("total_bytes"), Value::U64(summary.total_bytes)),
        ]);
        Ok((None, payload, display_branch))
    }

    /// Reopens a `Submitted` mission back to `Open`, unsealing its branch and recording `comment`.
    pub(crate) fn reopen_submitted_mission_with_comment(
        &mut self,
        mission_id: MissionId,
        comment: Option<&str>,
        tick: u64,
    ) -> Result<MissionRecord, ExecFailure> {
        let mission =
            self.missions.get(mission_id).cloned().ok_or_else(|| {
                ExecFailure::with_detail(RBusError::NotFound, "mission_not_found")
            })?;
        if !matches!(mission.state, MissionState::Submitted { .. }) {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "mission_not_submitted",
            ));
        }
        self.fs
            .branch_unseal(mission.branch_id)
            .map_err(|e| ExecFailure::from_err(map_vfs_error(e)))?;
        if let Some(m) = self.missions.get_mut(mission.id) {
            m.reopen_from_submitted(comment, tick)
                .map_err(|e| ExecFailure::with_detail(map_mission_error(e), e.as_str()))?;
        }
        self.persist_mission_record(mission.id)?;
        Ok(self.missions.get(mission.id).cloned().unwrap_or(mission))
    }

    pub(crate) fn exec_mission_request_changes(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        if !caller.is_admin {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "admin_required",
            ));
        }
        let mission = self.require_target_mission(caller, req)?;
        let comment = optional_str_arg(req, "comment")?;
        let reopened = self.reopen_submitted_mission_with_comment(mission.id, comment, tick)?;
        self.resolve_merge_approvals_request_changes(mission.id, tick, comment);
        let display_branch = reopened.display_branch();
        let payload = Value::Map(vec![
            (String::from("mission_id"), Value::U64(reopened.id)),
            (String::from("branch_id"), Value::U64(reopened.branch_id)),
            (String::from("state"), Value::Str(String::from("open"))),
            (
                String::from("comment"),
                if reopened.comment.is_empty() {
                    Value::Null
                } else {
                    Value::Str(reopened.comment)
                },
            ),
        ]);
        Ok((None, payload, display_branch))
    }

    pub(crate) fn exec_mission_merge(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        self.exec_mission_merge_inner(caller, req, tick, false)
    }

    pub(crate) fn exec_mission_merge_inner(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
        admin_approved: bool,
    ) -> Result<ExecSuccess, ExecFailure> {
        if !caller.is_admin && !admin_approved {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "admin_required",
            ));
        }
        let mission = self.require_target_mission(caller, req)?;
        let (expected_gen, digest) = match &mission.state {
            MissionState::Submitted {
                digest,
                frozen_branch_generation,
            } => (*frozen_branch_generation, digest.clone()),
            _ => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "mission_not_submitted",
                ));
            }
        };

        let req_review_digest = optional_str_arg(req, "expected_review_digest")?;
        let req_legacy_digest = optional_str_arg(req, "expected_digest")?;
        let provided_digest = match (req_review_digest, req_legacy_digest) {
            (Some(a), Some(b)) if a != b => {
                return Err(ExecFailure::with_detail(
                    RBusError::Conflict,
                    "review_digest_mismatch",
                ));
            }
            (Some(a), _) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        let Some(req_digest) = provided_digest.filter(|s| !s.trim().is_empty()) else {
            return Err(ExecFailure::with_detail(
                RBusError::Conflict,
                "review_digest_mismatch",
            ));
        };
        if req_digest != digest {
            return Err(ExecFailure::with_detail(
                RBusError::Conflict,
                "review_digest_mismatch",
            ));
        }

        let changes = self
            .fs
            .branch_changes(mission.branch_id)
            .map_err(|e| ExecFailure::from_err(map_vfs_error(e)))?;
        let _summary = check_review_limits(&changes)
            .map_err(|e| ExecFailure::with_detail(map_quota_error(e), e.as_str()))?;

        let outcome = self
            .fs
            .branch_merge(mission.branch_id, expected_gen)
            .map_err(|e| ExecFailure::from_err(map_vfs_error(e)))?;

        match outcome {
            MergeOutcome::Applied { generation, .. } => {
                self.refresh_index_after_merge(&changes);
                let revoked_grants = self.revoke_mission_authority(&mission, tick);
                self.close_approvals_for_mission(mission.id);
                if let Some(m) = self.missions.get_mut(mission.id) {
                    m.grant_ids.clear();
                    m.egress_applied = false;
                    m.mark_merged(Some(digest.clone()), tick)
                        .map_err(|e| ExecFailure::with_detail(map_mission_error(e), e.as_str()))?;
                }
                self.clear_session_active_mission(mission.session_id, mission.id);
                self.persist_mission_record(mission.id)?;
                self.record_context_merge_changes(caller.subject.pid, mission.id, &changes, tick);
                self.record_context_mission_status(
                    &mission,
                    "merged",
                    caller.subject.pid,
                    generation,
                    tick,
                );

                let display_branch = mission.display_branch();
                let applied = changes.len() as u64;
                self.workflows.push_event(
                    mission.owner(),
                    "mission_merge",
                    &display_branch,
                    &mission.scope,
                    &format!("applied={applied} gen={generation} revoked={revoked_grants}"),
                    tick,
                );
                let payload = Value::Map(vec![
                    (String::from("mission_id"), Value::U64(mission.id)),
                    (String::from("branch_id"), Value::U64(mission.branch_id)),
                    (String::from("branch"), Value::Str(mission.branch_root())),
                    (String::from("applied"), Value::U64(applied)),
                    (String::from("merge_generation"), Value::U64(generation)),
                    (String::from("review_digest"), Value::Str(digest)),
                    (String::from("undo_available"), Value::Bool(true)),
                    (String::from("revoked_grants"), Value::U64(revoked_grants)),
                    (String::from("state"), Value::Str(String::from("merged"))),
                ]);
                Ok((None, payload, display_branch))
            }
            MergeOutcome::Conflicts(conflicts) => {
                let _ = self.fs.branch_unseal(mission.branch_id);
                if let Some(m) = self.missions.get_mut(mission.id) {
                    let _ = m.reopen_from_submitted(Some("merge conflict detected"), tick);
                }
                let _ = self.persist_mission_record(mission.id);
                Err(ExecFailure {
                    error: RBusError::Conflict,
                    detail: "mission_merge_conflict",
                    new_version: None,
                    payload: Value::Map(vec![
                        (String::from("mission_id"), Value::U64(mission.id)),
                        (String::from("branch_id"), Value::U64(mission.branch_id)),
                        (
                            String::from("conflicts"),
                            Value::List(encode_conflicts(&conflicts)),
                        ),
                    ]),
                })
            }
            MergeOutcome::HeadMoved { generation } => {
                let _ = self.fs.branch_unseal(mission.branch_id);
                if let Some(m) = self.missions.get_mut(mission.id) {
                    let _ = m.reopen_from_submitted(Some("branch head moved"), tick);
                }
                let _ = self.persist_mission_record(mission.id);
                Err(ExecFailure {
                    error: RBusError::Conflict,
                    detail: "branch_head_moved",
                    new_version: Some(generation),
                    payload: Value::Map(vec![
                        (String::from("mission_id"), Value::U64(mission.id)),
                        (String::from("generation"), Value::U64(generation)),
                    ]),
                })
            }
        }
    }

    pub(crate) fn exec_mission_refresh(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let mission = self.require_target_mission(caller, req)?;
        let was_submitted = matches!(mission.state, MissionState::Submitted { .. });
        if !matches!(
            mission.state,
            MissionState::Open | MissionState::Submitted { .. }
        ) {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "mission_not_refreshable",
            ));
        }
        if was_submitted {
            self.fs
                .branch_unseal(mission.branch_id)
                .map_err(|e| ExecFailure::from_err(map_vfs_error(e)))?;
        }
        let outcome = self
            .fs
            .branch_refresh(mission.branch_id)
            .map_err(|e| ExecFailure::from_err(map_vfs_error(e)))?;
        match outcome {
            MergeOutcome::Applied {
                generation,
                settled,
            } => {
                if let Some(m) = self.missions.get_mut(mission.id) {
                    if was_submitted {
                        let _ = m.reopen_from_submitted(Some("refreshed onto live"), tick);
                    } else {
                        m.updated_tick = tick;
                    }
                    m.review_digest = None;
                }
                self.persist_mission_record(mission.id)?;
                let display_branch = mission.display_branch();
                let payload = Value::Map(vec![
                    (String::from("mission_id"), Value::U64(mission.id)),
                    (String::from("branch_id"), Value::U64(mission.branch_id)),
                    (String::from("state"), Value::Str(String::from("open"))),
                    (String::from("generation"), Value::U64(generation)),
                    (
                        String::from("settled"),
                        Value::List(encode_conflicts(&settled)),
                    ),
                ]);
                Ok((None, payload, display_branch))
            }
            MergeOutcome::Conflicts(conflicts) => Err(ExecFailure {
                error: RBusError::Conflict,
                detail: "mission_refresh_conflict",
                new_version: None,
                payload: Value::Map(vec![
                    (String::from("mission_id"), Value::U64(mission.id)),
                    (
                        String::from("conflicts"),
                        Value::List(encode_conflicts(&conflicts)),
                    ),
                ]),
            }),
            MergeOutcome::HeadMoved { .. } => Err(ExecFailure::with_detail(
                RBusError::Conflict,
                "branch_head_moved",
            )),
        }
    }

    pub(crate) fn exec_mission_undo(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
        allow_discard_active: bool,
    ) -> Result<ExecSuccess, ExecFailure> {
        if !caller.is_admin {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "admin_required",
            ));
        }
        let mission = self.require_target_mission(caller, req)?;
        match mission.state {
            MissionState::Merged {
                undo_available: true,
            } => {
                let outcome = self
                    .fs
                    .branch_undo(mission.branch_id)
                    .map_err(|e| ExecFailure::from_err(map_vfs_error(e)))?;
                match outcome {
                    MergeOutcome::Applied { generation, .. } => {
                        let _ = self.rebuild_index_under(&mission.scope);
                        let revoked = self.revoke_mission_authority(&mission, tick);
                        self.close_approvals_for_mission(mission.id);
                        if let Some(m) = self.missions.get_mut(mission.id) {
                            m.grant_ids.clear();
                            m.egress_applied = false;
                            m.mark_undone(tick).map_err(|e| {
                                ExecFailure::with_detail(map_mission_error(e), e.as_str())
                            })?;
                        }
                        self.persist_mission_record(mission.id)?;
                        self.record_context_mission_status(
                            &mission,
                            "undone",
                            caller.subject.pid,
                            generation,
                            tick,
                        );
                        let display_branch = mission.display_branch();
                        self.workflows.push_event(
                            mission.owner(),
                            "mission_undo",
                            &display_branch,
                            &mission.scope,
                            &format!("mode=branch_undo gen={generation} revoked={revoked}"),
                            tick,
                        );
                        let payload = Value::Map(vec![
                            (String::from("mission_id"), Value::U64(mission.id)),
                            (String::from("branch_id"), Value::U64(mission.branch_id)),
                            (
                                String::from("mode"),
                                Value::Str(String::from("branch_undo")),
                            ),
                            (String::from("generation"), Value::U64(generation)),
                            (String::from("revoked_grants"), Value::U64(revoked)),
                            (String::from("state"), Value::Str(String::from("undone"))),
                        ]);
                        Ok((None, payload, display_branch))
                    }
                    MergeOutcome::Conflicts(conflicts) => Err(ExecFailure {
                        error: RBusError::Conflict,
                        detail: "mission_undo_conflict",
                        new_version: None,
                        payload: Value::Map(vec![
                            (String::from("mission_id"), Value::U64(mission.id)),
                            (
                                String::from("conflicts"),
                                Value::List(encode_conflicts(&conflicts)),
                            ),
                        ]),
                    }),
                    MergeOutcome::HeadMoved { .. } => Err(ExecFailure::with_detail(
                        RBusError::Conflict,
                        "branch_head_moved",
                    )),
                }
            }
            MissionState::Open | MissionState::Submitted { .. } | MissionState::Suspended
                if allow_discard_active =>
            {
                self.finish_discard_mission(&mission, tick, "discarded_open")
            }
            _ => Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "mission_undo_unavailable",
            )),
        }
    }

    pub(crate) fn exec_mission_discard(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let mission = self.require_target_mission(caller, req)?;
        if !matches!(
            mission.state,
            MissionState::Open | MissionState::Submitted { .. } | MissionState::Suspended
        ) {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "mission_not_discardable",
            ));
        }
        self.finish_discard_mission(&mission, tick, "discarded")
    }

    fn finish_discard_mission(
        &mut self,
        mission: &MissionRecord,
        tick: u64,
        mode: &'static str,
    ) -> Result<ExecSuccess, ExecFailure> {
        let dropped_changes = self
            .fs
            .branch_changes(mission.branch_id)
            .map_or(0, |c| c.len() as u64);
        match self.fs.branch_drop(mission.branch_id) {
            Ok(()) | Err(VfsError::NotFound) => {}
            Err(err) => return Err(ExecFailure::from_err(map_vfs_error(err))),
        }
        let revoked = self.revoke_mission_authority(mission, tick);
        self.close_approvals_for_mission(mission.id);
        if let Some(m) = self.missions.get_mut(mission.id) {
            m.discard(tick)
                .map_err(|e| ExecFailure::with_detail(map_mission_error(e), e.as_str()))?;
        }
        self.clear_session_active_mission(mission.session_id, mission.id);
        self.persist_mission_record(mission.id)?;
        self.record_context_mission_status(
            mission,
            "discarded",
            mission.owner_pid,
            mission.steps_used,
            tick,
        );
        let display_branch = mission.display_branch();
        self.workflows.push_event(
            mission.owner(),
            "mission_discard",
            &display_branch,
            &mission.scope,
            &format!("mode={mode} dropped={dropped_changes} revoked={revoked}"),
            tick,
        );
        let payload = Value::Map(vec![
            (String::from("mission_id"), Value::U64(mission.id)),
            (String::from("branch_id"), Value::U64(mission.branch_id)),
            (String::from("mode"), Value::Str(String::from(mode))),
            (String::from("discarded"), Value::Bool(true)),
            (String::from("dropped_changes"), Value::U64(dropped_changes)),
            (String::from("revoked_grants"), Value::U64(revoked)),
            (String::from("state"), Value::Str(String::from("discarded"))),
        ]);
        Ok((None, payload, display_branch))
    }

    pub(crate) fn exec_mission_suspend(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let mission = self.require_target_mission(caller, req)?;
        if !mission.state.is_active() {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "mission_not_active",
            ));
        }
        let revoked = self.revoke_mission_authority(&mission, tick);
        self.close_approvals_for_mission(mission.id);
        let comment = optional_str_arg(req, "comment")?;
        if let Some(m) = self.missions.get_mut(mission.id) {
            m.suspend(comment, tick)
                .map_err(|e| ExecFailure::with_detail(map_mission_error(e), e.as_str()))?;
        }
        self.clear_session_active_mission(mission.session_id, mission.id);
        self.persist_mission_record(mission.id)?;
        self.record_context_mission_status(
            &mission,
            "suspended",
            caller.subject.pid,
            mission.steps_used,
            tick,
        );
        let display_branch = mission.display_branch();
        let payload = Value::Map(vec![
            (String::from("mission_id"), Value::U64(mission.id)),
            (String::from("branch_id"), Value::U64(mission.branch_id)),
            (String::from("revoked_grants"), Value::U64(revoked)),
            (String::from("state"), Value::Str(String::from("suspended"))),
        ]);
        Ok((None, payload, display_branch))
    }

    pub(crate) fn exec_mission_resume(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        if !caller.is_admin {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "admin_required",
            ));
        }
        let mission = self.require_target_mission(caller, req)?;
        if !matches!(mission.state, MissionState::Suspended) {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "mission_not_suspended",
            ));
        }
        let branch_status = self
            .fs
            .branch_info(mission.branch_id)
            .map_err(|e| ExecFailure::from_err(map_vfs_error(e)))?;
        match branch_status.info.state {
            BranchState::Open => {}
            BranchState::Sealed => {
                self.fs
                    .branch_unseal(mission.branch_id)
                    .map_err(|e| ExecFailure::from_err(map_vfs_error(e)))?;
            }
            BranchState::Merged => {
                return Err(ExecFailure::with_detail(
                    RBusError::Conflict,
                    "branch_already_merged",
                ));
            }
        }
        let new_owner = req
            .arg("subject_pid")
            .and_then(Value::as_u64)
            .filter(|&pid| pid > 0)
            .map(|pid| SubjectId::new(BOOT_GEN, pid));
        let effective_owner = new_owner.unwrap_or_else(|| mission.owner());
        let new_session_id = self.active_agent_session_id(effective_owner);
        if let Some(m) = self.missions.get_mut(mission.id) {
            m.resume(new_owner, tick)
                .map_err(|e| ExecFailure::with_detail(map_mission_error(e), e.as_str()))?;
            m.session_id = new_session_id;
        }
        if let Some(sid) = new_session_id {
            let _ = self
                .agent_sessions
                .set_active_mission(sid, Some(mission.id));
        }
        self.persist_mission_record(mission.id)?;
        let display_branch = mission.display_branch();
        let owner_pid = new_owner.map_or(mission.owner_pid, |s| s.pid);
        let payload = Value::Map(vec![
            (String::from("mission_id"), Value::U64(mission.id)),
            (String::from("branch_id"), Value::U64(mission.branch_id)),
            (String::from("subject_pid"), Value::U64(owner_pid)),
            (String::from("state"), Value::Str(String::from("open"))),
        ]);
        Ok((None, payload, display_branch))
    }

    pub(crate) fn exec_mission_reconcile(
        &mut self,
        caller: CallerContext,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        if !caller.is_admin {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "admin_required",
            ));
        }
        let report = self.missions.reconcile_live(&mut self.fs, tick);
        let mismatches: Vec<Value> = report
            .mismatches
            .iter()
            .map(|mm| {
                Value::Map(vec![
                    (String::from("mission_id"), Value::U64(mm.mission_id)),
                    (String::from("branch_id"), Value::U64(mm.branch_id)),
                    (
                        String::from("kind"),
                        Value::Str(String::from(mm.kind.as_str())),
                    ),
                    (String::from("detail"), Value::Str(mm.detail.clone())),
                ])
            })
            .collect();
        let orphans = encode_orphans(&report);
        let parse_errors: Vec<Value> = self
            .missions
            .parse_errors()
            .iter()
            .map(|(path, err)| {
                Value::Map(vec![
                    (String::from("path"), Value::Str(path.clone())),
                    (
                        String::from("error"),
                        Value::Str(String::from(err.as_str())),
                    ),
                ])
            })
            .collect();
        let payload = Value::Map(vec![
            (
                String::from("trigger"),
                Value::Str(String::from(report.trigger.as_str())),
            ),
            (
                String::from("mission_count"),
                Value::U64(self.missions.all().len() as u64),
            ),
            (String::from("mismatches"), Value::List(mismatches)),
            (String::from("orphans"), Value::List(orphans)),
            (String::from("parse_errors"), Value::List(parse_errors)),
        ]);
        Ok((None, payload, String::from("service:mission")))
    }

    /// Returns an immediate non-blocking review wait snapshot for `mission.wait` so an MCP
    /// client can poll cleanly within its 45s timeout without blocking the single-threaded broker.
    pub(crate) fn exec_mission_wait(
        &self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let mission = self.require_target_mission(caller, req)?;
        let (resolved, decision) = match &mission.state {
            MissionState::Submitted { .. } => (false, None),
            MissionState::Open => {
                if mission.review_digest.is_some() {
                    (true, Some("request_changes"))
                } else {
                    (true, None)
                }
            }
            MissionState::Merged { .. } => (true, Some("merged")),
            MissionState::Discarded => (true, Some("discarded")),
            MissionState::Suspended => (true, Some("suspended")),
            MissionState::Undone => (true, Some("undone")),
        };
        let poll_ms = if resolved {
            0
        } else {
            rustic_agent::APPROVAL_WAIT_RECOMMENDED_POLL_MS
        };
        let state_str = mission.state.as_str();
        let display_branch = mission.display_branch();
        let payload = Value::Map(vec![
            (String::from("mission_id"), Value::U64(mission.id)),
            (String::from("branch_id"), Value::U64(mission.branch_id)),
            (String::from("state"), Value::Str(String::from(state_str))),
            (String::from("status"), Value::Str(String::from(state_str))),
            (String::from("resolved"), Value::Bool(resolved)),
            (
                String::from("decision"),
                decision.map_or(Value::Null, |d| Value::Str(String::from(d))),
            ),
            (
                String::from("comment"),
                if mission.comment.is_empty() {
                    Value::Null
                } else {
                    Value::Str(mission.comment)
                },
            ),
            (
                String::from("review_digest"),
                mission.review_digest.map_or(Value::Null, Value::Str),
            ),
            (String::from("recommended_poll_ms"), Value::U64(poll_ms)),
            (
                String::from("max_wait_s"),
                Value::U64(rustic_agent::APPROVAL_WAIT_MAX_WAIT_S),
            ),
        ]);
        Ok((None, payload, display_branch))
    }

    fn refresh_index_after_merge(&mut self, changes: &[Change]) {
        for chg in changes {
            match chg.kind {
                ChangeKind::Removed => self.index.remove(&chg.path),
                ChangeKind::Added | ChangeKind::Modified | ChangeKind::Moved { .. } => {
                    if let Some(old_p) = chg.old_path.as_deref()
                        && old_p != chg.path
                    {
                        self.index.remove(old_p);
                    }
                    if chg.file_kind == FileKind::File
                        && !self.trust_center.suppress_optional_index()
                        && crate::index::is_indexable_path(&chg.path)
                        && let Ok(bytes) = self.fs.read_file(&chg.path)
                    {
                        self.index.upsert(&chg.path, &bytes);
                    }
                }
            }
        }
    }

    fn clear_session_active_mission(&mut self, session_id: Option<u64>, mission_id: MissionId) {
        if let Some(sid) = session_id
            && let Some(sess) = self.agent_sessions.get_mut(sid)
            && sess.active_mission_id == Some(mission_id)
        {
            sess.active_mission_id = None;
        }
    }

    fn count_active_grants(&self, m: &MissionRecord) -> u64 {
        m.grant_ids
            .iter()
            .filter(|gid| {
                self.authority
                    .list_grants()
                    .iter()
                    .any(|g| g.id == **gid && !g.revoked)
            })
            .count() as u64
    }
}
